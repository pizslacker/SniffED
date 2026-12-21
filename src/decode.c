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

#include "decode.h"

#include <stdio.h>
#include <string.h>
#include <ctype.h>

/* Big-endian read helpers to avoid strict-aliasing and alignment UB */
static inline uint16_t read_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

int decode_frame(const uint8_t *buf, size_t len, sniff_packet_t *out) {
    if (!buf || !out || len < 14) {
        return -1;
    }

    memset(out, 0, sizeof(*out));
    out->raw_len = len;

    /* Ethernet II Header (14 bytes) */
    memcpy(out->dst_mac, buf, 6);
    memcpy(out->src_mac, buf + 6, 6);
    out->eth_type = read_be16(buf + 12);

    size_t offset = 14;

    /* Handle single 802.1Q VLAN tag (4 bytes) if present */
    if (out->eth_type == 0x8100) {
        if (len < offset + 4) {
            return 0; /* Truncated VLAN header */
        }
        out->eth_type = read_be16(buf + offset + 2);
        offset += 4;
    }

    /* Currently decoding IPv4 (0x0800) */
    if (out->eth_type != 0x0800) {
        return 0;
    }

    /* IPv4 Header (minimum 20 bytes) */
    if (len < offset + 20) {
        return 0;
    }

    uint8_t ver_ihl = buf[offset];
    uint8_t version = (uint8_t)(ver_ihl >> 4);
    size_t  ihl     = (size_t)(ver_ihl & 0x0F) * 4;

    if (version != 4 || ihl < 20 || len < offset + ihl) {
        return 0;
    }

    out->has_ipv4 = 1;
    out->ttl      = buf[offset + 8];
    uint8_t ip_p  = buf[offset + 9];
    memcpy(out->src_ip, buf + offset + 12, 4);
    memcpy(out->dst_ip, buf + offset + 16, 4);

    offset += ihl;

    /* Transport layer */
    switch (ip_p) {
    case 6: { /* TCP (minimum 20 bytes) */
        out->proto = PROTO_TCP;
        if (len < offset + 20) {
            return 0;
        }
        out->has_ports = 1;
        out->src_port  = read_be16(buf + offset);
        out->dst_port  = read_be16(buf + offset + 2);
        size_t data_off = (size_t)((buf[offset + 12] >> 4) & 0x0F) * 4;
        out->tcp_flags  = buf[offset + 13];

        if (data_off < 20 || len < offset + data_off) {
            return 0;
        }
        offset += data_off;
        break;
    }
    case 17: { /* UDP (8 bytes) */
        out->proto = PROTO_UDP;
        if (len < offset + 8) {
            return 0;
        }
        out->has_ports = 1;
        out->src_port  = read_be16(buf + offset);
        out->dst_port  = read_be16(buf + offset + 2);
        offset += 8;
        break;
    }
    case 1: { /* ICMP (minimum 4 bytes for type/code/checksum) */
        out->proto = PROTO_ICMP;
        if (len < offset + 4) {
            return 0;
        }
        out->icmp_type = buf[offset];
        out->icmp_code = buf[offset + 1];
        offset += 8; /* Standard ICMP header before payload */
        if (offset > len) {
            offset = len;
        }
        break;
    }
    default:
        out->proto = PROTO_OTHER_IP;
        break;
    }

    if (offset < len) {
        out->payload     = buf + offset;
        out->payload_len = len - offset;
    }

    return 0;
}

static void format_tcp_flags(uint8_t flags, char *out, size_t out_sz) {
    size_t pos = 0;
    if (out_sz == 0) {
        return;
    }
    out[0] = '\0';

    if ((flags & 0x02) && pos + 1 < out_sz) out[pos++] = 'S'; /* SYN */
    if ((flags & 0x10) && pos + 1 < out_sz) out[pos++] = 'A'; /* ACK */
    if ((flags & 0x01) && pos + 1 < out_sz) out[pos++] = 'F'; /* FIN */
    if ((flags & 0x04) && pos + 1 < out_sz) out[pos++] = 'R'; /* RST */
    if ((flags & 0x08) && pos + 1 < out_sz) out[pos++] = 'P'; /* PSH */
    out[pos] = '\0';
}

void print_packet_summary(uint64_t pkt_num, const sniff_packet_t *pkt) {
    if (!pkt) {
        return;
    }

    if (!pkt->has_ipv4) {
        printf("#%-6lu ETH  %02x:%02x:%02x:%02x:%02x:%02x -> %02x:%02x:%02x:%02x:%02x:%02x  type=0x%04x len=%zu\n",
               (unsigned long)pkt_num,
               pkt->src_mac[0], pkt->src_mac[1], pkt->src_mac[2],
               pkt->src_mac[3], pkt->src_mac[4], pkt->src_mac[5],
               pkt->dst_mac[0], pkt->dst_mac[1], pkt->dst_mac[2],
               pkt->dst_mac[3], pkt->dst_mac[4], pkt->dst_mac[5],
               pkt->eth_type, pkt->raw_len);
        return;
    }

    if (pkt->proto == PROTO_TCP && pkt->has_ports) {
        char flags[8];
        format_tcp_flags(pkt->tcp_flags, flags, sizeof(flags));
        printf("#%-6lu TCP  %u.%u.%u.%u:%u -> %u.%u.%u.%u:%u [%s] ttl=%u pay=%zuB\n",
               (unsigned long)pkt_num,
               pkt->src_ip[0], pkt->src_ip[1], pkt->src_ip[2], pkt->src_ip[3], pkt->src_port,
               pkt->dst_ip[0], pkt->dst_ip[1], pkt->dst_ip[2], pkt->dst_ip[3], pkt->dst_port,
               flags, pkt->ttl, pkt->payload_len);
    } else if (pkt->proto == PROTO_UDP && pkt->has_ports) {
        printf("#%-6lu UDP  %u.%u.%u.%u:%u -> %u.%u.%u.%u:%u ttl=%u pay=%zuB\n",
               (unsigned long)pkt_num,
               pkt->src_ip[0], pkt->src_ip[1], pkt->src_ip[2], pkt->src_ip[3], pkt->src_port,
               pkt->dst_ip[0], pkt->dst_ip[1], pkt->dst_ip[2], pkt->dst_ip[3], pkt->dst_port,
               pkt->ttl, pkt->payload_len);
    } else if (pkt->proto == PROTO_ICMP) {
        printf("#%-6lu ICMP %u.%u.%u.%u -> %u.%u.%u.%u type=%u code=%u ttl=%u len=%zuB\n",
               (unsigned long)pkt_num,
               pkt->src_ip[0], pkt->src_ip[1], pkt->src_ip[2], pkt->src_ip[3],
               pkt->dst_ip[0], pkt->dst_ip[1], pkt->dst_ip[2], pkt->dst_ip[3],
               pkt->icmp_type, pkt->icmp_code, pkt->ttl, pkt->raw_len);
    } else {
        printf("#%-6lu IPv4 %u.%u.%u.%u -> %u.%u.%u.%u ttl=%u len=%zuB\n",
               (unsigned long)pkt_num,
               pkt->src_ip[0], pkt->src_ip[1], pkt->src_ip[2], pkt->src_ip[3],
               pkt->dst_ip[0], pkt->dst_ip[1], pkt->dst_ip[2], pkt->dst_ip[3],
               pkt->ttl, pkt->raw_len);
    }
}

void print_hexdump(const uint8_t *data, size_t len) {
    if (!data || len == 0) {
        return;
    }

    for (size_t i = 0; i < len; i += 16) {
        printf("  %04zx  ", i);

        /* Hex column */
        for (size_t j = 0; j < 16; j++) {
            if (i + j < len) {
                printf("%02x ", data[i + j]);
            } else {
                printf("   ");
            }
            if (j == 7) {
                putchar(' ');
            }
        }

        /* ASCII column */
        printf(" |");
        for (size_t j = 0; j < 16 && i + j < len; j++) {
            unsigned char c = data[i + j];
            putchar(isprint(c) ? c : '.');
        }
        printf("|\n");
    }
}