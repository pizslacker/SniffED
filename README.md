# sniffED

`sniffED` - a zero-dependency `AF_PACKET` raw socket sniffer in `C99`.

## Features

- **Raw Capture:** Captures Ethernet II frames (including single 802.1Q VLAN tags) directly from Linux `AF_PACKET` (`SOCK_RAW`).
- **Bounds-Checked Decoding:** Safely parses IPv4, TCP, UDP, and ICMP headers without strict-aliasing or unaligned-access UB.
- **PCAP Write & Offline Inspection (`-w` / `-r`):** Zero-dependency `libpcap` writer (`DLT_EN10MB`, microsecond timestamps) and reader supporting microsecond, nanosecond, and byte-swapped captures—compatible with `tcpdump` and Wireshark.
- **Two Output Modes:**
  - Concise one-line `stdout` summaries with optional 16-byte hex/ASCII payload dumps (`-x`).
  - Interactive `termios` raw-mode TUI (`-T`) backed by a fixed-capacity packet ring buffer with dynamic `SIGWINCH` resizing.
- **Promiscuous Mode:** Cleanly toggles `IFF_PROMISC` via `ioctl` (`-p`) and restores interface flags on exit.

## Build & Install
```bash
# Release build
make

# Debug build with ASan + UBSan
make debug

# Run unit tests (decode + ringbuf + pcap) under ASan + UBSan
make test

# Install binary and manpage to /usr/local (override with PREFIX or DESTDIR)
sudo make install
sudo mandb

# Uninstall
sudo make uninstall
```

### Usage:
```
Usage: sniffed [-i iface] [-w file] [-p] [-x] [-T] [-h]
  -i iface  Bind capture to a specific network interface
  -r file   Read and inspect packets from a .pcap file (no root needed)\n"
  -w file   Write captured packets to a .pcap file
  -p        Enable promiscuous mode (requires -i)
  -x        Dump packet payload in hex/ASCII (stdout mode)
  -T        Launch interactive termios raw-mode TUI
  -h        Show this help message
```

## Examples
```bash
sudo sniffed                               # Capture on all interfaces
sudo sniffed -i lo -x                      # Loopback with hex/ASCII payload dumps
sudo sniffed -i eth0 -p -T -w capture.pcap # Promiscuous TUI + save to capture.pcap
./sniffed -r capture.pcap -x               # Inspect saved .pcap on stdout (no root)
./sniffed -r capture.pcap -T               # Browse saved .pcap in the TUI (no root)
man sniffed                                # View full manual page
```

### Privileges & Capabilities

Raw packet capture requires elevated privileges. Run with sudo, or grant Linux file capabilities to the binary:
```bash
sudo setcap cap_net_raw,cap_net_admin+ep ./sniffed
```

Example (sudo) output:
```bash
$ sudo ./sniffed lo
[sudo] password for ...:               
sniffED capturing on lo (Ctrl-C to stop)
#1      UDP  127.0.0.1:44258 -> 127.255.255.255:32414 ttl=64 pay=21B
#2      UDP  127.0.0.1:44258 -> 127.255.255.255:32414 ttl=64 pay=21B
#3      UDP  127.0.0.1:32414 -> 127.0.0.1:44258 ttl=64 pay=249B
#4      UDP  127.0.0.1:32414 -> 127.0.0.1:44258 ttl=64 pay=249B
#5      TCP  127.0.0.1:39836 -> 127.0.0.1:40761 [A] ttl=64 pay=0B
#6      TCP  127.0.0.1:39836 -> 127.0.0.1:40761 [A] ttl=64 pay=0B
#7      TCP  127.0.0.1:40761 -> 127.0.0.1:39836 [A] ttl=64 pay=0B
#8      TCP  127.0.0.1:40761 -> 127.0.0.1:39836 [A] ttl=64 pay=0B
#9      UDP  127.0.0.1:52762 -> 127.255.255.255:32412 ttl=64 pay=21B
#10     UDP  127.0.0.1:52762 -> 127.255.255.255:32412 ttl=64 pay=21B
#11     UDP  127.0.0.1:44258 -> 127.255.255.255:32414 ttl=64 pay=21B
#12     UDP  127.0.0.1:44258 -> 127.255.255.255:32414 ttl=64 pay=21B
#13     UDP  127.0.0.1:32414 -> 127.0.0.1:44258 ttl=64 pay=249B
#14     UDP  127.0.0.1:32414 -> 127.0.0.1:44258 ttl=64 pay=249B
#15     UDP  127.0.0.1:52762 -> 127.255.255.255:32412 ttl=64 pay=21B
#16     UDP  127.0.0.1:52762 -> 127.255.255.255:32412 ttl=64 pay=21B
^C
Captured 16 packets.
```

## Project Structure

```text
sniffed/
├── .github/
│   └── workflows/
│       └── main.yml        # GitHub Actions CI (GCC + Clang, ASan/UBSan tests)
├── src/
│   ├── capture.h / .c      # AF_PACKET raw socket setup & promiscuous mode ioctl
│   ├── decode.h / .c       # Bounds-checked Eth/VLAN/IPv4/TCP/UDP/ICMP parser & hexdump
│   ├── main.c              # CLI parsing (getopt), signals (SIGINT/SIGWINCH), poll() loop
│   ├── pcap.h / .c         # Zero-dependency libpcap (.pcap) writer & reader
│   ├── ringbuf.h / .c      # Fixed-capacity arena packet ring buffer for pause/scroll
│   └── tui.h / .c          # termios raw-mode TUI (packet list + hex/ASCII payload pane)
├── tests/
│   ├── test_decode.c       # Unit tests for valid, VLAN, and truncated frames
│   ├── test_pcap.c         # Unit tests for .pcap write/read, endianness, and truncation
│   └── test_ringbuf.c      # Unit tests for wrap-around, truncation, pause, and clear
├── Makefile                # C99 build, debug (ASan/UBSan), test, and install/uninstall
├── README.md               # Project documentation
└── sniffed.1               # groff manual page
```

### License

This project is open-source software licensed under the GNU General Public License v3.0 (GPLv3). See the [LICENSE](LICENSE) file for terms and conditions.

Copyright (C) k!M/pizslacker 2026
