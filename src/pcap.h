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

#ifndef SNIFFED_PCAP_H
#define SNIFFED_PCAP_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>

typedef struct {
    FILE     *fp;
    int       swapped;   /* 1 if file byte order differs from host */
    int       nanosec;   /* 1 if magic is 0xa1b23c4d (nanosecond timestamps) */
    uint32_t  snaplen;
    uint32_t  network;
} pcap_reader_t;

/* Writer API (existing) */
FILE *pcap_open_write(const char *path, uint32_t snaplen);
int   pcap_write_packet(FILE *fp, const uint8_t *data, size_t len, const struct timespec *ts);
void  pcap_close(FILE *fp);

/* Reader API (new) */
int   pcap_open_read(pcap_reader_t *r, const char *path);
/* Returns 1 if a packet was read, 0 on clean EOF, -1 on error/truncation. */
int   pcap_read_packet(pcap_reader_t *r, uint8_t *buf, size_t buf_cap,
                       size_t *out_len, struct timespec *out_ts);
void  pcap_close_read(pcap_reader_t *r);

#endif /* SNIFFED_PCAP_H */