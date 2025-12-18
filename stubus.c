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

  while (len) {
    ssize_t n = write(fd, p, len);
    if (n <= 0)
      return false;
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
  write_all(fd, "REJECTED EXTERNAL ANONYMOUS\r\n", 30);
}

static void handle_sasl(int fd) {
  char nul;
  if (!read_exact(fd, &nul, 1) || nul != '\0') {
    fprintf(stderr, "bad sasl init\n");
    return;
  }

  bool done = false;

  for (;;) {
    char line[512];
    if (!read_line(fd, line, sizeof line))
      return;

    fprintf(stderr, "sasl: %s", line);

    if (strncmp(line, "AUTH", 4) == 0) {
      if (line[4] == '\r' || line[4] == '\n') {
        reject(fd);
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
    } else {
      write_all(fd, "ERROR \"Unknown command\"\r\n", 25);
    }
  }
}

// d-bus expects at least a "hello" reply
static void haiii(int fd, uint32_t serial) {
  // little-endian, return, flags, version

  constexpr const char response[] = ":1.0";
  unsigned char reply[64] = {'l', 2, 0, 1};

  // body = uint32 len + string + NUL + pad
  constexpr uint32_t name = sizeof response - 1;
  constexpr uint32_t body = (4 + name + 1 + 3) & ~3;
  constexpr uint32_t header = 16;

  // length, serial, header length
  uint32_t *words = (uint32_t *)(reply + 4);
  words[0] = body;
  words[1] = serial;
  words[2] = header;

  // field code, pad, signature, pad
  unsigned char *ser = reply + 16;
  ser[0] = 1;
  ser[1] = 0;
  ser[2] = 'u';
  ser[3] = 0;
  *(uint32_t *)(ser + 4) = serial;

  // len, content, nul terminator
  unsigned char *payload = reply + 16 + header;
  *(uint32_t *)payload = name;
  memcpy(payload + 4, response, name);
  payload[4 + name] = 0;

  write_all(fd, reply, 16 + header + body);
}

static void handle_messages(int fd) {
  unsigned char header[16];

  while (read_exact(fd, header, 16)) {
    uint32_t body = *(uint32_t *)(header + 4);
    uint32_t serial = *(uint32_t *)(header + 8);
    uint32_t hd = *(uint32_t *)(header + 12);

    printf("Message received: type=%u flags=%u version=%u\n", header[1],
           header[2], header[3]);
    printf("  body.len=%u serial=%u header.len=%u\n", body, serial, hd);

    if (hd > 0) {
      unsigned char *hdr = malloc(hd);
      if (!hdr || !read_exact(fd, hdr, hd)) {
        free(hdr);
        return;
      }
      printf("  header: ");
      for (uint32_t i = 0; i < hd; i++) {
        if (hdr[i] >= 32 && hdr[i] < 127)
          putchar(hdr[i]);
        else
          printf("<%02x>", hdr[i]);
      }
      putchar('\n');
      free(hdr);
    }

    if (body > 0) {
      unsigned char *data = malloc(body);
      if (!body || !read_exact(fd, data, body)) {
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

    if (header[1] == 1) {
      printf("haii :3\n");
      haiii(fd, serial);
    }
  }
}

static void *handle_client(void *arg) {
  int client = *(int *)arg;
  free(arg);

  handle_sasl(client);
  handle_messages(client);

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

    pthread_t th;
    pthread_create(&th, nullptr, handle_client, client);
    pthread_detach(th);
  }
}
