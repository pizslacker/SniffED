/*
 * sniffed
 * Copyright (C) k!M/pizslacker 2026
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
*/

#include "capture.h"
#include "decode.h"
#include "pcap.h"
#include "ringbuf.h"
#include "tui.h"

#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t g_running = 1;
static volatile sig_atomic_t g_resized = 0;

static void handle_signal(int sig) {
    (void)sig;
    g_running = 0;
}

static void handle_winch(int sig) {
    (void)sig;
    g_resized = 1;
}

static void print_usage(const char *prog) {
    fprintf(stderr,
            "Usage: %s [-i iface] [-r file] [-w file] [-p] [-x] [-T] [-h]\n"
            "  -i iface  Bind capture to a specific network interface\n"
            "  -r file   Read and inspect packets from a .pcap file (no root needed)\n"
            "  -w file   Write captured packets to a .pcap file\n"
            "  -p        Enable promiscuous mode (requires -i)\n"
            "  -x        Dump packet payload in hex/ASCII (stdout mode)\n"
            "  -T        Launch interactive termios raw-mode TUI\n"
            "  -h        Show this help message\n",
            prog);
}

static int run_read_mode(const char *path, int opt_tui, int opt_hexdump,
                         uint64_t *out_count) {
    pcap_reader_t reader;
    if (pcap_open_read(&reader, path) != 0) {
        perror("pcap_open_read");
        return -1;
    }

    uint8_t buf[65536];
    size_t pkt_len = 0;
    struct timespec ts;
    uint64_t count = 0;

    if (!opt_tui) {
        sniff_packet_t pkt;
        int rc;
        while ((rc = pcap_read_packet(&reader, buf, sizeof(buf), &pkt_len, &ts)) == 1) {
            if (decode_frame(buf, pkt_len, &pkt) == 0) {
                print_packet_summary(++count, &pkt);
                if (opt_hexdump && pkt.payload && pkt.payload_len > 0) {
                    print_hexdump(pkt.payload, pkt.payload_len);
                }
            }
        }
        pcap_close_read(&reader);
        if (out_count) {
            *out_count = count;
        }
        return (rc == 0) ? 0 : -1;
    }

    /* TUI mode: preload frames into ringbuf, then browse interactively */
    ringbuf_t rb;
    if (ringbuf_init(&rb, 4096, 2048) != 0) {
        pcap_close_read(&reader);
        return -1;
    }

    int rc;
    while ((rc = pcap_read_packet(&reader, buf, sizeof(buf), &pkt_len, &ts)) == 1) {
        ringbuf_push(&rb, buf, pkt_len, &ts);
        count++;
    }
    pcap_close_read(&reader);

    tui_state_t tui;
    if (tui_init(&tui, path) != 0) {
        perror("tui_init");
        ringbuf_free(&rb);
        return -1;
    }

    tui.follow   = 0; /* Start at the oldest (first) packet in the file */
    tui.selected = 0;
    tui_render(&tui, &rb);

    struct pollfd pfd = { .fd = STDIN_FILENO, .events = POLLIN };
    while (g_running) {
        if (g_resized) {
            g_resized = 0;
            tui_update_size(&tui);
        }

        int ready = poll(&pfd, 1, 50);
        if (ready < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }

        if (ready > 0 && (pfd.revents & POLLIN)) {
            char seq[8];
            ssize_t kn = read(STDIN_FILENO, seq, sizeof(seq));
            if (kn > 0 && tui_handle_key(&tui, &rb, seq, (size_t)kn)) {
                break;
            }
        }

        if (tui.dirty) {
            tui_render(&tui, &rb);
        }
    }

    tui_cleanup(&tui);
    ringbuf_free(&rb);
    if (out_count) {
        *out_count = count;
    }
    return (rc == 0) ? 0 : -1;
}

static int run_tui_loop(int fd, const char *iface, FILE *pcap_fp, uint64_t *out_count) {
    ringbuf_t rb;
    if (ringbuf_init(&rb, 1024, 2048) != 0) {
        fprintf(stderr, "Error: failed to allocate packet ring buffer\n");
        return -1;
    }

    tui_state_t tui;
    if (tui_init(&tui, iface) != 0) {
        perror("tui_init");
        ringbuf_free(&rb);
        return -1;
    }

    uint8_t buf[65536];
    struct pollfd fds[2];
    fds[0].fd     = fd;
    fds[0].events = POLLIN;
    fds[1].fd     = STDIN_FILENO;
    fds[1].events = POLLIN;

    tui_render(&tui, &rb);

    while (g_running) {
        if (g_resized) {
            g_resized = 0;
            tui_update_size(&tui);
        }

        int ready = poll(fds, 2, 50);
        if (ready < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }

        if (fds[0].revents & POLLIN) {
            ssize_t n = recvfrom(fd, buf, sizeof(buf), 0, NULL, NULL);
            if (n > 0) {
                if (pcap_fp) {
                    struct timespec rts;
                    clock_gettime(CLOCK_REALTIME, &rts);
                    (void)pcap_write_packet(pcap_fp, buf, (size_t)n, &rts);
                }

                struct timespec ts;
                clock_gettime(CLOCK_MONOTONIC, &ts);
                if (ringbuf_push(&rb, buf, (size_t)n, &ts) == 1) {
                    tui.dirty = 1;
                }
            }
        }

        if (fds[1].revents & POLLIN) {
            char seq[8];
            ssize_t kn = read(STDIN_FILENO, seq, sizeof(seq));
            if (kn > 0 && tui_handle_key(&tui, &rb, seq, (size_t)kn)) {
                break;
            }
        }

        if (tui.dirty) {
            tui_render(&tui, &rb);
        }
    }

    if (out_count) {
        *out_count = (rb.next_id > 0) ? (rb.next_id - 1) : 0;
    }

    tui_cleanup(&tui);
    ringbuf_free(&rb);
    return 0;
}

int main(int argc, char *argv[]) {
    const char *iface       = NULL;
    const char *read_path   = NULL;
    const char *pcap_path   = NULL;
    int         opt_promisc = 0;
    int         opt_hexdump = 0;
    int         opt_tui     = 0;

    int opt;
    while ((opt = getopt(argc, argv, "i:r:w:pxTh")) != -1) {
        switch (opt) {
        case 'i':
            iface = optarg;
            break;
        case 'r':
            read_path = optarg;
            break;
        case 'w':
            pcap_path = optarg;
            break;
        case 'p':
            opt_promisc = 1;
            break;
        case 'x':
            opt_hexdump = 1;
            break;
        case 'T':
            opt_tui = 1;
            break;
        case 'h':
            print_usage(argv[0]);
            return EXIT_SUCCESS;
        default:
            print_usage(argv[0]);
            return EXIT_FAILURE;
        }
    }

    if (read_path && (iface || opt_promisc)) {
        fprintf(stderr, "Error: -r cannot be combined with -i or -p\n");
        return EXIT_FAILURE;
    }

    if (opt_promisc && !iface) {
        fprintf(stderr, "Error: -p (promiscuous mode) requires -i <iface>\n");
        return EXIT_FAILURE;
    }

    if (opt_tui && !isatty(STDIN_FILENO)) {
        fprintf(stderr, "Error: -T requires an interactive terminal\n");
        return EXIT_FAILURE;
    }

    struct sigaction sa;
    sa.sa_handler = handle_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    if (sigaction(SIGINT, &sa, NULL) < 0 || sigaction(SIGTERM, &sa, NULL) < 0) {
        perror("sigaction");
        return EXIT_FAILURE;
    }

    struct sigaction sa_winch;
    sa_winch.sa_handler = handle_winch;
    sigemptyset(&sa_winch.sa_mask);
    sa_winch.sa_flags = 0;
    if (sigaction(SIGWINCH, &sa_winch, NULL) < 0) {
        perror("sigaction(SIGWINCH)");
        return EXIT_FAILURE;
    }

    if (read_path) {
        uint64_t count = 0;
        int rc = run_read_mode(read_path, opt_tui, opt_hexdump, &count);
        printf("\nRead %lu packets from %s.\n", (unsigned long)count, read_path);
        return (rc == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
    }

    int fd = sniff_open(iface);
    if (fd < 0) {
        return EXIT_FAILURE;
    }

    int promisc_active = 0;
    if (opt_promisc) {
        if (sniff_set_promisc(fd, iface, 1) == 0) {
            promisc_active = 1;
        } else {
            close(fd);
            return EXIT_FAILURE;
        }
    }

    FILE *pcap_fp = NULL;
    if (pcap_path) {
        pcap_fp = pcap_open_write(pcap_path, 65535u);
        if (!pcap_fp) {
            perror("pcap_open_write");
            if (promisc_active) {
                sniff_set_promisc(fd, iface, 0);
            }
            close(fd);
            return EXIT_FAILURE;
        }
    }

    uint64_t count = 0;
    int status = EXIT_SUCCESS;

    if (opt_tui) {
        if (run_tui_loop(fd, iface, pcap_fp, &count) != 0) {
            status = EXIT_FAILURE;
        }
    } else {
        printf("sniffED capturing on %s%s%s (Ctrl-C to stop)\n",
               iface ? iface : "all interfaces",
               promisc_active ? " [PROMISC]" : "",
               pcap_fp ? " [PCAP]" : "");

        uint8_t        buf[65536];
        sniff_packet_t pkt;

        while (g_running) {
            ssize_t n = recvfrom(fd, buf, sizeof(buf), 0, NULL, NULL);
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                perror("recvfrom");
                status = EXIT_FAILURE;
                break;
            }

            if (pcap_fp) {
                struct timespec rts;
                clock_gettime(CLOCK_REALTIME, &rts);
                (void)pcap_write_packet(pcap_fp, buf, (size_t)n, &rts);
            }

            if (decode_frame(buf, (size_t)n, &pkt) == 0) {
                print_packet_summary(++count, &pkt);
                if (opt_hexdump && pkt.payload && pkt.payload_len > 0) {
                    print_hexdump(pkt.payload, pkt.payload_len);
                }
            }
        }
    }

    pcap_close(pcap_fp);
    if (promisc_active) {
        sniff_set_promisc(fd, iface, 0);
    }
    close(fd);
    printf("\nCaptured %lu packets.\n", (unsigned long)count);
    return status;
}
