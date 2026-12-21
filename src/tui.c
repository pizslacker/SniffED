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

#include "tui.h"
#include "decode.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include <errno.h>

static void write_str(const char *s) {
    size_t len = strlen(s);
    while (len > 0) {
        ssize_t n = write(STDOUT_FILENO, s, len);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        s   += (size_t)n;
        len -= (size_t)n;
    }
}

void tui_update_size(tui_state_t *tui) {
    struct winsize ws;
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_row > 0 && ws.ws_col > 0) {
        tui->rows = (int)ws.ws_row;
        tui->cols = (int)ws.ws_col;
    } else {
        tui->rows = 24;
        tui->cols = 80;
    }
    tui->dirty = 1;
}

int tui_init(tui_state_t *tui, const char *iface) {
    memset(tui, 0, sizeof(*tui));
    tui->iface  = iface ? iface : "all";
    tui->follow = 1;
    tui->dirty  = 1;

    if (tcgetattr(STDIN_FILENO, &tui->orig_termios) < 0) {
        return -1;
    }

    struct termios raw = tui->orig_termios;
    /* Disable canonical mode, echo, signals (handle Ctrl-C manually), and CR/LF translation */
    raw.c_lflag &= ~(unsigned long)(ECHO | ICANON | ISIG | IEXTEN);
    raw.c_iflag &= ~(unsigned long)(IXON | ICRNL | BRKINT | INPCK | ISTRIP);
    raw.c_oflag &= ~(unsigned long)(OPOST);
    raw.c_cc[VMIN]  = 0;
    raw.c_cc[VTIME] = 0;

    if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &raw) < 0) {
        return -1;
    }

    tui->raw_enabled = 1;
    tui_update_size(tui);

    /* Alternate screen + hide cursor + clear */
    write_str("\x1b[?1049h\x1b[?25l\x1b[2J\x1b[H");
    return 0;
}

void tui_cleanup(tui_state_t *tui) {
    if (!tui || !tui->raw_enabled) {
        return;
    }
    write_str("\x1b[0m\x1b[?25h\x1b[?1049l");
    (void)tcsetattr(STDIN_FILENO, TCSAFLUSH, &tui->orig_termios);
    tui->raw_enabled = 0;
}

static int list_pane_height(const tui_state_t *tui) {
    /* Reserve 1 header, 1 divider, 1 footer, and at least 6 rows for hex pane */
    int avail = tui->rows - 3 - 6;
    if (avail < 3) {
        return 3;
    }
    int target = (tui->rows * 3) / 5;
    if (target < 3) target = 3;
    if (target > avail) target = avail;
    return target;
}

static void clamp_selection(tui_state_t *tui, const ringbuf_t *rb) {
    if (rb->count == 0) {
        tui->selected   = 0;
        tui->scroll_top = 0;
        return;
    }

    if (tui->follow && !rb->paused) {
        tui->selected = rb->count - 1;
    } else if (tui->selected >= rb->count) {
        tui->selected = rb->count - 1;
    }

    int lh = list_pane_height(tui);
    if (tui->selected < tui->scroll_top) {
        tui->scroll_top = tui->selected;
    } else if (tui->selected >= tui->scroll_top + (size_t)lh) {
        tui->scroll_top = tui->selected - (size_t)lh + 1;
    }
}

int tui_handle_key(tui_state_t *tui, ringbuf_t *rb, const char *seq, size_t n) {
    if (n == 0) {
        return 0;
    }

    /* Quit on 'q' or Ctrl-C (0x03) */
    if (seq[0] == 'q' || seq[0] == 0x03) {
        return 1;
    }

    /* Space: pause / resume capture */
    if (seq[0] == ' ') {
        ringbuf_set_paused(rb, !rb->paused);
        tui->dirty = 1;
        return 0;
    }

    /* 'c': clear ring buffer */
    if (seq[0] == 'c') {
        ringbuf_clear(rb);
        tui->selected   = 0;
        tui->scroll_top = 0;
        tui->follow     = 1;
        tui->dirty      = 1;
        return 0;
    }

    /* 'g' / 'G': jump to oldest / newest */
    if (seq[0] == 'g' && rb->count > 0) {
        tui->selected = 0;
        tui->follow   = 0;
        tui->dirty    = 1;
        return 0;
    }
    if (seq[0] == 'G' && rb->count > 0) {
        tui->selected = rb->count - 1;
        tui->follow   = 1;
        tui->dirty    = 1;
        return 0;
    }

    /* Arrow keys (ESC [ A / ESC [ B) and vim keys (k / j) */
    int up   = (seq[0] == 'k') || (n >= 3 && seq[0] == '\x1b' && seq[1] == '[' && seq[2] == 'A');
    int down = (seq[0] == 'j') || (n >= 3 && seq[0] == '\x1b' && seq[1] == '[' && seq[2] == 'B');

    if (up && rb->count > 0) {
        if (tui->selected > 0) {
            tui->selected--;
        }
        tui->follow = 0;
        tui->dirty  = 1;
    } else if (down && rb->count > 0) {
        if (tui->selected + 1 < rb->count) {
            tui->selected++;
        }
        if (tui->selected + 1 == rb->count) {
            tui->follow = 1;
        }
        tui->dirty = 1;
    }

    return 0;
}

static size_t format_slot_line(const ringbuf_slot_t *slot, char *out, size_t cap) {
    sniff_packet_t pkt;
    if (decode_frame(slot->data, slot->cap_len, &pkt) != 0) {
        return (size_t)snprintf(out, cap, "#%-6lu [malformed %zuB]",
                                (unsigned long)slot->id, slot->orig_len);
    }

    if (!pkt.has_ipv4) {
        return (size_t)snprintf(out, cap, "#%-6lu ETH  type=0x%04x  %zuB",
                                (unsigned long)slot->id, pkt.eth_type, slot->orig_len);
    }

    const char *proto = "IPv4";
    if (pkt.proto == PROTO_TCP)       proto = "TCP ";
    else if (pkt.proto == PROTO_UDP)  proto = "UDP ";
    else if (pkt.proto == PROTO_ICMP) proto = "ICMP";

    if (pkt.has_ports) {
        return (size_t)snprintf(out, cap, "#%-6lu %s %u.%u.%u.%u:%u -> %u.%u.%u.%u:%u  pay=%zuB",
                                (unsigned long)slot->id, proto,
                                pkt.src_ip[0], pkt.src_ip[1], pkt.src_ip[2], pkt.src_ip[3], pkt.src_port,
                                pkt.dst_ip[0], pkt.dst_ip[1], pkt.dst_ip[2], pkt.dst_ip[3], pkt.dst_port,
                                pkt.payload_len);
    }

    return (size_t)snprintf(out, cap, "#%-6lu %s %u.%u.%u.%u -> %u.%u.%u.%u  %zuB",
                            (unsigned long)slot->id, proto,
                            pkt.src_ip[0], pkt.src_ip[1], pkt.src_ip[2], pkt.src_ip[3],
                            pkt.dst_ip[0], pkt.dst_ip[1], pkt.dst_ip[2], pkt.dst_ip[3],
                            slot->orig_len);
}

void tui_render(tui_state_t *tui, const ringbuf_t *rb) {
    clamp_selection(tui, rb);

    int lh       = list_pane_height(tui);
    int hex_rows = tui->rows - lh - 3;
    if (hex_rows < 0) hex_rows = 0;

    /* Move cursor home */
    write_str("\x1b[H");

    char line[512];

    /* 1. Header bar */
    snprintf(line, sizeof(line),
             "\x1b[7m sniffED | iface: %s | %s | stored: %zu/%zu | dropped: %lu \x1b[K\x1b[0m\r\n",
             tui->iface,
             rb->paused ? "PAUSED" : "LIVE",
             rb->count, rb->capacity,
             (unsigned long)rb->dropped);
    write_str(line);

    /* 2. Packet list pane */
    for (int r = 0; r < lh; r++) {
        size_t idx = tui->scroll_top + (size_t)r;
        if (idx < rb->count) {
            const ringbuf_slot_t *slot = ringbuf_get(rb, idx);
            char summary[256];
            format_slot_line(slot, summary, sizeof(summary));

            /* Truncate cleanly to terminal width */
            if ((int)strlen(summary) > tui->cols) {
                summary[tui->cols] = '\0';
            }

            if (idx == tui->selected) {
                snprintf(line, sizeof(line), "\x1b[7m%s\x1b[K\x1b[0m\r\n", summary);
            } else {
                snprintf(line, sizeof(line), "%s\x1b[K\r\n", summary);
            }
        } else {
            snprintf(line, sizeof(line), "\x1b[K\r\n");
        }
        write_str(line);
    }

    /* 3. Divider bar */
    const ringbuf_slot_t *sel = ringbuf_get(rb, tui->selected);
    if (sel) {
        snprintf(line, sizeof(line),
                 "\x1b[1;36m--- Payload: #%lu (stored %zu / wire %zu B) ---\x1b[K\x1b[0m\r\n",
                 (unsigned long)sel->id, sel->cap_len, sel->orig_len);
    } else {
        snprintf(line, sizeof(line),
                 "\x1b[1;36m--- Waiting for packets... ---\x1b[K\x1b[0m\r\n");
    }
    write_str(line);

    /* 4. Hex / ASCII payload pane */
    for (int r = 0; r < hex_rows; r++) {
        size_t off = (size_t)r * 16;
        if (sel && off < sel->cap_len) {
            char rowbuf[256];
            int  pos = snprintf(rowbuf, sizeof(rowbuf), " %04zx  ", off);

            for (int j = 0; j < 16; j++) {
                if (off + (size_t)j < sel->cap_len) {
                    pos += snprintf(rowbuf + pos, sizeof(rowbuf) - (size_t)pos,
                                    "%02x ", sel->data[off + (size_t)j]);
                } else {
                    pos += snprintf(rowbuf + pos, sizeof(rowbuf) - (size_t)pos, "   ");
                }
                if (j == 7) {
                    rowbuf[pos++] = ' ';
                }
            }

            rowbuf[pos++] = ' ';
            rowbuf[pos++] = '|';
            for (int j = 0; j < 16 && off + (size_t)j < sel->cap_len; j++) {
                unsigned char c = sel->data[off + (size_t)j];
                rowbuf[pos++] = isprint(c) ? (char)c : '.';
            }
            rowbuf[pos++] = '|';
            rowbuf[pos]   = '\0';

            snprintf(line, sizeof(line), "%s\x1b[K\r\n", rowbuf);
        } else {
            snprintf(line, sizeof(line), "\x1b[K\r\n");
        }
        write_str(line);
    }

    /* 5. Footer / help bar */
    snprintf(line, sizeof(line),
             "\x1b[7m Space: Pause/Resume | Up/Dn/j/k: Scroll | g/G: Top/End | c: Clear | q: Quit \x1b[K\x1b[0m");
    write_str(line);

    tui->dirty = 0;
}
