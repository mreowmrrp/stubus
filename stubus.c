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
  fprintf(stderr, "write %zu bytes:\n", len);
  const unsigned char *p = buf;

  for (size_t i = 0; i < len; i++) {
    if (p[i] >= 32 && p[i] < 127)
      fprintf(stderr, "%c", p[i]);
    else
      fprintf(stderr, "<%02x>", p[i]);
  }
  fprintf(stderr, "\n");

  const unsigned char *orig_p = buf;
  while (len) {
    ssize_t n = write(fd, orig_p, len);
    if (n <= 0)
      return false;
    orig_p += n;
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
      return false;
    }
    if (n == 0)
      return false;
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
  const char *reply = "OK 0123456789abcdef0123456789abcdef\r\n";
  write_all(fd, reply, strlen(reply));
}

static void reject(int fd) {
  write_all(fd, "REJECTED EXTERNAL ANONYMOUS\r\n", 29);
}

static void handle_sasl(int fd) {
  char nul;
  if (!read_exact(fd, &nul, 1) || nul != '\0') {
    fprintf(stderr, "bad sasl init (got 0x%02x instead of 0x00)\n",
            (unsigned char)nul);
    return;
  }

  bool done = false;

  for (;;) {
    char line[512];
    if (!read_line(fd, line, sizeof line))
      return;

    fprintf(stderr, " sasl: %s sasl.len: %zu\n", line, strlen(line));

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
      fprintf(stderr, "connection established\n");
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
      fprintf(stderr, "unsupported command, sending ERROR\n");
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
  // field code (1) + sig (1) + 'g' + nul + length (1) + sig + nul = sig_len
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
  write_all(fd, reply, len);
}

#define CHECK_BYTES(needed)                                                    \
  do {                                                                         \
    if (fields + (needed) > end) {                                             \
      return false; /* malformed */                                            \
    }                                                                          \
  } while (0)

#define PARSE_STRING_FIELD(target_var, target_str)                             \
  do {                                                                         \
    if (sig_len == 1 && *fields == 's') {                                      \
      fields += 2; /* skip type and nul-term */                                \
      CHECK_BYTES(4);                                                          \
      uint32_t str_len = *(uint32_t *)fields;                                  \
      fields += 4;                                                             \
      CHECK_BYTES(str_len);                                                    \
      if (strncmp((char *)fields, target_str, str_len) == 0) {                 \
        target_var = true;                                                     \
      }                                                                        \
      fields += str_len + 1;                                                   \
    } else {                                                                   \
      fields += sig_len + 2;                                                   \
    }                                                                          \
  } while (0)

#define PARSE_UINT32_FIELD(target_var)                                         \
  do {                                                                         \
    if (sig_len == 1 && *fields == 'u') {                                      \
      fields += 2; /* skip type and nul-term */                                \
      CHECK_BYTES(4);                                                          \
      target_var = *(uint32_t *)fields;                                        \
      fields += 4;                                                             \
    } else {                                                                   \
      fields += sig_len + 2;                                                   \
    }                                                                          \
  } while (0)

// i don't fucking care anymore. kill me. i hate d-bus so much
#define SKIP_FIELD fields += sig_len + 2;

static bool is_hello(const unsigned char *header, const unsigned char *data,
                     uint32_t header_len, uint32_t *serial) {
  // first-byte != (METHOD_CALL = 1)
  if (header[1] != 1) {
    return false;
  }

  const unsigned char *fields = data;
  const unsigned char *end = data + header_len;

  bool is_hello = false;
  bool is_dbus_interface = false;

  while (fields < end) {
    CHECK_BYTES(2);

    unsigned char code = *fields++;
    unsigned char sig_len = *fields++;

    CHECK_BYTES(sig_len + 1);
    switch (code) {
    case 2: // INTERFACE
      PARSE_STRING_FIELD(is_dbus_interface, "org.freedesktop.DBus");
      break;
    case 3: // MEMBER
      PARSE_STRING_FIELD(is_hello, "Hello");
      break;
    case 5: // REPLY_SERIAL
      PARSE_UINT32_FIELD(*serial);
      break;
    default:
      SKIP_FIELD;
      break;
    }
  }

  return is_hello && is_dbus_interface;
}

static void handle_incoming(int fd) {
  unsigned char inc[16];

  bool handshaked = false;

  while (read_exact(fd, inc, 16)) {
    uint32_t body = *(uint32_t *)(inc + 4);
    uint32_t serial = *(uint32_t *)(inc + 8);
    uint32_t header = *(uint32_t *)(inc + 12);

    printf("Message received: type=%u flags=%u version=%u\n", inc[1], inc[2],
           inc[3]);
    printf("  body.len=%u serial=%u header.len=%u\n", body, serial, header);

    if (header > 0) {
      unsigned char *hdr = malloc(header);
      if (!hdr || !read_exact(fd, hdr, header)) {
        free(hdr);
        return;
      }
      printf("  header: ");
      for (uint32_t i = 0; i < header; i++) {
        if (hdr[i] >= 32 && hdr[i] < 127)
          putchar(hdr[i]);
        else
          printf("<%02x>", hdr[i]);
      }
      putchar('\n');
      if (is_hello(inc, hdr, header, &serial)) {
        printf("haii :3\n");
        haiii(fd, serial);
        handshaked = true;
      }
      free(hdr);

      // skip body in case we alr handled the handshake thingy
      if (handshaked) {
        if (body > 0) {
          unsigned char *data = malloc(body);
          if (data) {
            read_exact(fd, data, body);
            free(data);
          }
        }
        continue;
      }
    }

    if (body > 0) {
      unsigned char *data = malloc(body);
      if (!data || !read_exact(fd, data, body)) {
        free(data);
        return;
      }
      printf("  body: ");
      for (uint32_t i = 0; i < body; i++) {
        if (data[i] >= 32 && data[i] < 127)
          putchar(data[i]);
        else
          printf("<%02x>", data[i]);
      }
      putchar('\n');
      free(data);
    }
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
