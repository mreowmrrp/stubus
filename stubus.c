/*
 * Copyright 2025 lívia clara
 *
 * Redistribution and use in source and binary forms, with or without
   modification,
 * are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
   this
 * list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright notice,
 * this list of conditions and the following disclaimer in the documentation
   and/or
 * other materials provided with the distribution.
 *
 * 3. Neither the name of the copyright holder nor the names of its contributors
 * may be used to endorse or promote products derived from this software without
 * specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS “AS IS”
   AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
   FOR
 * ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 DAMAGES
 * (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
 * LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
 ON
 * ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static int sock = -1;

#define DEBUG_STUBUS

#ifdef DEBUG_STUBUS
#define DEBUG(fmt, ...) fprintf(stderr, fmt "\n", ##__VA_ARGS__)
#define DEBUG_HEX(data, len)                                                   \
  do {                                                                         \
    DEBUG("Hex dump (%zu bytes):", len);                                       \
    for (size_t i = 0; i < len; i++) {                                         \
      if (i % 16 == 0)                                                         \
        fprintf(stderr, "%04zx: ", i);                                         \
      fprintf(stderr, "%02x ", ((unsigned char *)(data))[i]);                  \
      if (i % 16 == 15 || i == len - 1)                                        \
        fprintf(stderr, "\n");                                                 \
    }                                                                          \
  } while (0)
#else
#define DEBUG(fmt, ...) ((void)0)
#define DEBUG_HEX(data, len) ((void)0)
#endif

static void cleanup(int sig) {
  (void)sig;
  if (sock >= 0) {
    close(sock);
  }
  _Exit(EXIT_SUCCESS);
}

static void die(const char *msg) {
  perror(msg);
  if (sock >= 0) {
    close(sock);
  }
  _Exit(EXIT_SUCCESS);
}

static bool write_all(int fd, const void *buf, size_t len) {
  DEBUG("writing %zu bytes:", len);
  DEBUG_HEX(buf, len);

  const unsigned char *p = buf;
  while (len) {
    ssize_t n = write(fd, p, len);
    if (n <= 0) {
      DEBUG("write failed :c %s", strerror(errno));
      return false;
    }
    p += n;
    len -= n;
  }
  return true;
}

static bool read_exact(int fd, void *buf, size_t len) {
  char *p = buf;
  while (len > 0) {
    ssize_t n = read(fd, p, len);
    if (n < 0) {
      if (errno == EINTR)
        continue;
      DEBUG("read failed :c %s", strerror(errno));
      return false;
    }
    if (n == 0) {
      DEBUG("unexpected end of input");
      return false;
    }
    p += n;
    len -= n;
  }
  return true;
}

static bool read_line(int fd, char *buf, size_t max) {
  size_t i = 0;
  while (i + 1 < max) {
    char c;
    ssize_t n = read(fd, &c, 1);
    if (n <= 0)
      return false;
    buf[i++] = c;
    if (c == '\n')
      break;
  }
  buf[i] = 0;
  return i;
}

static void ok(int fd) {
  constexpr const char reply[] = "OK 0123456789abcdef0123456789abcdef\r\n";
  write_all(fd, reply, sizeof(reply) - 1);
}

static void reject(int fd) {
  constexpr const char reply[] = "REJECTED EXTERNAL ANONYMOUS\r\n";
  write_all(fd, reply, sizeof(reply) - 1);
}

static void handle_sasl(int fd) {
  char nul;
  if (!read_exact(fd, &nul, 1) || nul != '\0') {
    DEBUG("bad sasl init (got 0x%02x instead of 0x00)", (unsigned char)nul);
    return;
  }

  bool done = false;

  for (;;) {
    char line[512];
    if (!read_line(fd, line, sizeof line))
      return;

    DEBUG("sasl: %s sasl.len: %zu", line, strlen(line));

    if (strncmp(line, "AUTH", 4) == 0) {
      if (line[4] == '\r' || line[4] == '\n') {
        reject(fd);
        continue;
      }
      char *space = strchr(line + 5, ' ');
      if (!space || space[1] == '\r' || space[1] == '\n') {
        write_all(fd, "DATA\r\n", 6);
        continue;
      }
      if (!done) {
        ok(fd);
        done = true;
      }
    } else if (strncmp(line, "BEGIN", 5) == 0) {
      DEBUG("connection established");
      return;
    } else if (strncmp(line, "CANCEL", 6) == 0 ||
               strncmp(line, "ERROR", 5) == 0) {
      done = false;
      write_all(fd, "REJECTED\r\n", 10);
      return;
    } else if (strncmp(line, "NEGOTIATE_UNIX_FD", 17) == 0) {
      write_all(fd, "ERROR \"ain't no unix fd for u :c\"\r\n", 35);
    } else if (strncmp(line, "DATA", 4) == 0) {
      if (!done) {
        ok(fd);
        done = true;
      }
      continue;
    } else {
      DEBUG("unsupported command, sending ERROR");
      write_all(fd, "ERROR \"Unknown command\"\r\n", 25);
    }
  }
}

static inline uint32_t pad8(uint32_t len) { return (len + 7) & ~7u; }

// d-bus' handshake protocol expects a reply to "hello"
static void haiii(int fd, uint32_t serial) {
  constexpr const char bus_name[] = ":1.0";
  constexpr char signature[] = "s";

  constexpr uint32_t bus_len = sizeof bus_name - 1;
  constexpr uint32_t sig_len = sizeof signature - 1;
  constexpr uint32_t body_len = 4 + bus_len + 1;

  // REPLY_SERIAL (5) + and SIGNATURE (8)
  // field code (1) + sig (1) + 'u' + nul + serial (4) = 8
  // field code (1) + sig (1) + 'g' + nul + length (1) + sig + nul = 6 + sig_len
  constexpr uint32_t header_len = 8 + 6 + sig_len;

  // little-endian, return (METHOD_RETURN = 2), flags (no reply = 0), version
  unsigned char reply[256] = {'l', 2, 0, 1};

  // length, serial, header length, headers
  *(uint32_t *)(reply + 4) = body_len;
  *(uint32_t *)(reply + 8) = serial;
  *(uint32_t *)(reply + 12) = header_len;
  unsigned char *fields = reply + 16;

  // structure: f. code (REPLY_SERIAL = 5), sig. len (1), sig, nul
  *fields++ = 5;
  *fields++ = 1;
  *fields++ = 'u';
  *fields++ = 0;
  *(uint32_t *)fields = serial;
  fields += 4;

  // structure: f. code (SIGNATURE = 5), sig. len (1), data type ('g' = sig),
  // nul-term, data
  *fields++ = 8;
  *fields++ = 1;
  *fields++ = 'g';
  *fields++ = 0;
  *fields++ = sig_len;

  // nul-term'd sig
  memcpy(fields, signature, sig_len);
  fields += sig_len;
  *fields++ = 0;

  // 8-byte boundary alignment
  while ((fields - reply) % 8 != 0) {
    *fields++ = 0;
  }

  // len, content, nul terminator
  unsigned char *body = fields;
  *(uint32_t *)body = bus_len;
  memcpy(body + 4, bus_name, bus_len);
  body[4 + bus_len] = 0;

  const uint32_t len = (body - reply) + 4 + bus_len + 1;
  DEBUG("handshake reply (serial %u)", serial);
  write_all(fd, reply, len);
}

static bool read_uint32_le(const unsigned char **buf, const unsigned char *end,
                           uint32_t *out_val) {
  if (*buf + sizeof(uint32_t) > end)
    return false;
  *out_val = *(const uint32_t *)*buf;
  *buf += sizeof(uint32_t);
  return true;
}

static bool read_dbus_string(const unsigned char **buf,
                             const unsigned char *end, const char **out_str,
                             uint32_t *out_len) {
  if (!read_uint32_le(buf, end, out_len))
    return false;
  if (*buf + *out_len + 1 > end)
    return false;

  *out_str = (const char *)*buf;
  *buf += *out_len + 1; // str + nul-term

  // 4-byte boundary alignment as per d-bus marshalling rules
  while ((uintptr_t)*buf % 4) {
    (*buf)++;
  }
  return true;
}

static bool read_dbus_signature(const unsigned char **buf,
                                const unsigned char *end) {
  while (*buf < end && **buf != '\0') {
    (*buf)++;
  }
  if (*buf >= end)
    return false;
  (*buf)++;
  return true;
}

// Main function to check if the message is a "Hello" method call.
static bool is_hello(const unsigned char *header, const unsigned char *data,
                     uint32_t header_len, uint32_t *serial) {
  // header[1] != (METHOD_CALL = 1)
  if (header[1] != 1)
    return false;

  const unsigned char *fields = data;
  const unsigned char *end = data + header_len;

  bool is_hello_method = false, is_dbus_interface = false;

  while (fields < end) {
    if (fields + 4 > end)
      return false;

    uint8_t code = fields[0];
    char type = fields[2];
    fields += 4; // padding

    switch (type) {
    case 's': {
      const char *str;
      uint32_t str_len;
      if (!read_dbus_string(&fields, end, &str, &str_len))
        return false;

      if (code == 2 && strncmp(str, "org.freedesktop.DBus", str_len) == 0) {
        is_dbus_interface = true;
      } else if (code == 3 && strncmp(str, "Hello", str_len) == 0) {
        is_hello_method = true;
      }
      break;
    }
    case 'u': {
      uint32_t value;
      if (!read_uint32_le(&fields, end, &value))
        return false;
      if (code == 5) {
        *serial = value;
      }
      break;
    }
    case 'g': {
      if (!read_dbus_signature(&fields, end))
        return false;
      break;
    }
    default: {
      while ((uintptr_t)fields % 4 && fields < end) {
        fields++;
      }
      break;
    }
    }
  }

  return is_hello_method && is_dbus_interface;
}

static void handle_incoming(int fd) {
  unsigned char inc[16];
  bool handshaked = false;

  while (read_exact(fd, inc, 16)) {
    uint32_t body = *(uint32_t *)(inc + 4);
    uint32_t serial = *(uint32_t *)(inc + 8);
    uint32_t header = *(uint32_t *)(inc + 12);

    DEBUG("inc type=%u flags=%u version=%u", inc[1], inc[2], inc[3]);
    DEBUG("  body.len=%u serial=%u header.len=%u", body, serial, header);

    unsigned char *fields = nullptr;
    if (header > 0) {
      fields = malloc(header);
      if (!fields || !read_exact(fd, fields, header)) {
        free(fields);
        return;
      }
      DEBUG_HEX(fields, (size_t)header);

      if (!handshaked && is_hello(inc, fields, header, &serial)) {
        printf("haii :3\n");
        haiii(fd, serial);
        handshaked = true;
      }
    }

    if (body > 0) {
      unsigned char *data = malloc(body);
      if (data) {
        read_exact(fd, data, body);
        DEBUG_HEX(data, (size_t)body);
        free(data);
      }
    }
    free(fields);
  }
}

static void *handle_client(void *arg) {
  int client = *(int *)arg;
  free(arg);

  handle_sasl(client);
  handle_incoming(client);

  close(client);
  return nullptr;
}

int main(void) {
  signal(SIGINT, cleanup);
  signal(SIGTERM, cleanup);
  signal(SIGPIPE, SIG_IGN);

  sock = socket(AF_UNIX, SOCK_STREAM, 0);
  if (sock < 0)
    die("socket");

  struct sockaddr_un addr = {.sun_family = AF_UNIX};

  char socket_name[64];
  snprintf(socket_name, sizeof socket_name, "stubus-%d", getpid());

  addr.sun_path[0] = '\0';
  strncpy(addr.sun_path + 1, socket_name, sizeof addr.sun_path - 2);

  if (bind(sock, (struct sockaddr *)&addr,
           sizeof(sa_family_t) + strlen(socket_name) + 1) < 0)
    die("bind");

  if (listen(sock, 8) < 0)
    die("listen");

  printf("DBUS_SESSION_BUS_ADDRESS=unix:abstract=%s\n", socket_name);
  fflush(stdout);

  for (;;) {
    int *client = malloc(sizeof *client);
    if (!client)
      continue;

    *client = accept(sock, nullptr, nullptr);
    if (*client < 0) {
      free(client);
      continue;
    }

    pthread_t thread;
    pthread_create(&thread, nullptr, handle_client, client);
    pthread_detach(thread);
  }
}
