CC = cc
CFLAGS = -std=c23 -Wall -Wextra -O2 -pthread
TARGET = stubus
PREFIX = $(HOME)/.local

all: $(TARGET)

$(TARGET): stubus.c
	$(CC) $(CFLAGS) -o $(TARGET) stubus.c

install: $(TARGET)
	mkdir -p $(PREFIX)/bin
	install -m 755 $(TARGET) $(PREFIX)/bin/

clean:
	rm -f $(TARGET)

.PHONY: all install clean
