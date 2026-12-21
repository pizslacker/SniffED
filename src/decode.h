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

#ifndef SNIFFED_DECODE_H
#define SNIFFED_DECODE_H

#include <stddef.h>
#include <stdint.h>

typedef enum {
    PROTO_UNKNOWN = 0,
    PROTO_TCP,
    PROTO_UDP,
    PROTO_ICMP,
    PROTO_OTHER_IP
} sniff_proto_t;

typedef struct {
    size_t        raw_len;
    uint16_t      eth_type;
    uint8_t       src_mac[6];
    uint8_t       dst_mac[6];

    int           has_ipv4;
    uint8_t       src_ip[4];
    uint8_t       dst_ip[4];
    uint8_t       ttl;
    sniff_proto_t proto;

    int           has_ports;
    uint16_t      src_port;
    uint16_t      dst_port;
    uint8_t       tcp_flags;   /* Bitmask: FIN=0x01 SYN=0x02 RST=0x04 PSH=0x08 ACK=0x10 */
    uint8_t       icmp_type;
    uint8_t       icmp_code;

    const uint8_t *payload;
    size_t         payload_len;
} sniff_packet_t;

/* Safely decode a raw Ethernet frame into out.
 * Returns 0 on success, or -1 if the frame is malformed/truncated below Ethernet. */
int decode_frame(const uint8_t *buf, size_t len, sniff_packet_t *out);

/* Print a concise one-line summary of the decoded packet to stdout. */
void print_packet_summary(uint64_t pkt_num, const sniff_packet_t *pkt);

/* Print a classic 16-byte-wide hex + ASCII dump of a payload buffer. */
void print_hexdump(const uint8_t *data, size_t len);

#endif /* SNIFFED_DECODE_H */
