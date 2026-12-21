CC      := gcc
CFLAGS  := -std=c99 -O2 -Wall -Wextra -Wpedantic -Wshadow -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE
LDFLAGS :=
TARGET  := sniffed
MANPAGE := sniffed.1

PREFIX  := /usr/local
BINDIR  := $(PREFIX)/bin
MANDIR  := $(PREFIX)/share/man/man1

SRCS := src/main.c src/capture.c src/decode.c src/ringbuf.c src/tui.c src/pcap.c
OBJS    := $(SRCS:.c=.o)

.PHONY: all clean debug test install uninstall

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)
	strip $(TARGET)

src/%.o: src/%.c
	$(CC) $(CFLAGS) -c -o $@ $<

debug: CFLAGS += -g3 -fsanitize=address,undefined
debug: LDFLAGS += -fsanitize=address,undefined
debug: clean all

test: tests/test_decode.c src/decode.c tests/test_ringbuf.c src/ringbuf.c tests/test_pcap.c src/pcap.c
	$(CC) -std=c99 -g3 -Wall -Wextra -Wpedantic -D_POSIX_C_SOURCE=200809L -fsanitize=address,undefined \
		-o test_decode tests/test_decode.c src/decode.c
	$(CC) -std=c99 -g3 -Wall -Wextra -Wpedantic -D_POSIX_C_SOURCE=200809L -fsanitize=address,undefined \
		-o test_ringbuf tests/test_ringbuf.c src/ringbuf.c
	$(CC) -std=c99 -g3 -Wall -Wextra -Wpedantic -D_POSIX_C_SOURCE=200809L -fsanitize=address,undefined \
		-o test_pcap tests/test_pcap.c src/pcap.c
	./test_decode
	./test_ringbuf
	./test_pcap
	rm -f test_decode test_ringbuf test_pcap

install: $(TARGET)
	install -Dm755 $(TARGET) "$(DESTDIR)$(BINDIR)/$(TARGET)"
	install -Dm644 $(MANPAGE) "$(DESTDIR)$(MANDIR)/$(MANPAGE)"

uninstall:
	rm -f "$(DESTDIR)$(BINDIR)/$(TARGET)"
	rm -f "$(DESTDIR)$(MANDIR)/$(MANPAGE)"

clean:
	rm -f $(OBJS) $(TARGET) test_decode
