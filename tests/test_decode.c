/*
 * sniffed - test_decode.c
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

#include "../src/decode.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static void test_truncated_ethernet(void) {
    sniff_packet_t pkt;
    uint8_t short_buf[13];
    memset(short_buf, 0xAA, sizeof(short_buf));

    assert(decode_frame(NULL, 14, &pkt) == -1);
    assert(decode_frame(short_buf, sizeof(short_buf), NULL) == -1);
    assert(decode_frame(short_buf, 0, &pkt) == -1);
    assert(decode_frame(short_buf, sizeof(short_buf), &pkt) == -1);

    printf("[PASS] test_truncated_ethernet\n");
}

static void test_non_ipv4_arp(void) {
    /* 14-byte Ethernet header with EtherType 0x0806 (ARP) + dummy body */
    uint8_t frame[28] = {
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, /* dst MAC */
        0xde, 0xad, 0xbe, 0xef, 0x00, 0x01, /* src MAC */
        0x08, 0x06,                         /* EtherType: ARP */
        0x00, 0x01, 0x08, 0x00, 0x06, 0x04,
        0x00, 0x01, 0xde, 0xad, 0xbe, 0xef, 0x00, 0x01
    };

    sniff_packet_t pkt;
    assert(decode_frame(frame, sizeof(frame), &pkt) == 0);
    assert(pkt.eth_type == 0x0806);
    assert(pkt.has_ipv4 == 0);
    assert(pkt.raw_len == sizeof(frame));
    assert(pkt.src_mac[0] == 0xde && pkt.src_mac[5] == 0x01);

    printf("[PASS] test_non_ipv4_arp\n");
}

static void test_valid_tcp_with_payload(void) {
    /* Ethernet (14) + IPv4 (20) + TCP (20) + Payload ("GET /") (5) = 59 bytes */
    uint8_t frame[] = {
        /* Ethernet II */
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, /* dst MAC */
        0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, /* src MAC */
        0x08, 0x00,                         /* IPv4 */
        /* IPv4 (20 bytes) */
        0x45, 0x00, 0x00, 0x2d,             /* ver=4, ihl=5 (20B), total_len=45 */
        0x00, 0x01, 0x00, 0x00,
        0x40, 0x06, 0x00, 0x00,             /* ttl=64, proto=6 (TCP) */
        192, 168, 1, 10,                    /* src IP */
        93, 184, 216, 34,                   /* dst IP */
        /* TCP (20 bytes) */
        0xc0, 0x00,                         /* src port: 49152 */
        0x00, 0x50,                         /* dst port: 80 */
        0x00, 0x00, 0x00, 0x01,             /* seq */
        0x00, 0x00, 0x00, 0x02,             /* ack */
        0x50, 0x18,                         /* data_off=5 (20B), flags=PSH|ACK (0x18) */
        0xfa, 0xf0, 0x00, 0x00, 0x00, 0x00,
        /* Payload */
        'G', 'E', 'T', ' ', '/'
    };

    sniff_packet_t pkt;
    assert(decode_frame(frame, sizeof(frame), &pkt) == 0);
    assert(pkt.has_ipv4 == 1);
    assert(pkt.proto == PROTO_TCP);
    assert(pkt.has_ports == 1);
    assert(pkt.ttl == 64);
    assert(pkt.src_ip[0] == 192 && pkt.src_ip[3] == 10);
    assert(pkt.dst_ip[0] == 93 && pkt.dst_ip[3] == 34);
    assert(pkt.src_port == 49152);
    assert(pkt.dst_port == 80);
    assert(pkt.tcp_flags == 0x18);
    assert(pkt.payload_len == 5);
    assert(memcmp(pkt.payload, "GET /", 5) == 0);

    printf("[PASS] test_valid_tcp_with_payload\n");
}

static void test_valid_udp_with_payload(void) {
    /* Ethernet (14) + IPv4 (20) + UDP (8) + Payload (4) = 46 bytes */
    uint8_t frame[] = {
        /* Ethernet II */
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
        0x08, 0x00,
        /* IPv4 (20 bytes) */
        0x45, 0x00, 0x00, 0x20,
        0x00, 0x00, 0x00, 0x00,
        0x32, 0x11, 0x00, 0x00,             /* ttl=50, proto=17 (UDP) */
        10, 0, 0, 5,
        1, 1, 1, 1,
        /* UDP (8 bytes) */
        0xd4, 0x31,                         /* src port: 54321 */
        0x00, 0x35,                         /* dst port: 53 */
        0x00, 0x0c, 0x00, 0x00,
        /* Payload */
        0x12, 0x34, 0x56, 0x78
    };

    sniff_packet_t pkt;
    assert(decode_frame(frame, sizeof(frame), &pkt) == 0);
    assert(pkt.has_ipv4 == 1);
    assert(pkt.proto == PROTO_UDP);
    assert(pkt.has_ports == 1);
    assert(pkt.ttl == 50);
    assert(pkt.src_port == 54321);
    assert(pkt.dst_port == 53);
    assert(pkt.payload_len == 4);
    assert(pkt.payload[0] == 0x12 && pkt.payload[3] == 0x78);

    printf("[PASS] test_valid_udp_with_payload\n");
}

static void test_valid_icmp(void) {
    /* Ethernet (14) + IPv4 (20) + ICMP (8) + Payload (2) = 44 bytes */
    uint8_t frame[] = {
        /* Ethernet II */
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x00,
        /* IPv4 (20 bytes) */
        0x45, 0x00, 0x00, 0x1e,
        0x00, 0x00, 0x00, 0x00,
        0x40, 0x01, 0x00, 0x00,             /* ttl=64, proto=1 (ICMP) */
        127, 0, 0, 1,
        127, 0, 0, 1,
        /* ICMP Echo Request (8 bytes) */
        0x08, 0x00, 0x00, 0x00,             /* type=8, code=0 */
        0x00, 0x01, 0x00, 0x02,
        /* Payload */
        0xde, 0xad
    };

    sniff_packet_t pkt;
    assert(decode_frame(frame, sizeof(frame), &pkt) == 0);
    assert(pkt.has_ipv4 == 1);
    assert(pkt.proto == PROTO_ICMP);
    assert(pkt.icmp_type == 8);
    assert(pkt.icmp_code == 0);
    assert(pkt.payload_len == 2);
    assert(pkt.payload[0] == 0xde && pkt.payload[1] == 0xad);

    printf("[PASS] test_valid_icmp\n");
}

static void test_vlan_tagged_ipv4_udp(void) {
    /* Ethernet (14) + 802.1Q VLAN (4) + IPv4 (20) + UDP (8) = 46 bytes */
    uint8_t frame[] = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0x81, 0x00,                         /* EtherType: 802.1Q VLAN */
        0x00, 0x64, 0x08, 0x00,             /* VLAN ID 100, inner EtherType IPv4 */
        /* IPv4 (20 bytes) */
        0x45, 0x00, 0x00, 0x1c,
        0x00, 0x00, 0x00, 0x00,
        0x40, 0x11, 0x00, 0x00,
        10, 1, 2, 3,
        10, 1, 2, 4,
        /* UDP (8 bytes) */
        0x04, 0xd2,                         /* src port: 1234 */
        0x16, 0x2e,                         /* dst port: 5678 */
        0x00, 0x08, 0x00, 0x00
    };

    sniff_packet_t pkt;
    assert(decode_frame(frame, sizeof(frame), &pkt) == 0);
    assert(pkt.eth_type == 0x0800);
    assert(pkt.has_ipv4 == 1);
    assert(pkt.proto == PROTO_UDP);
    assert(pkt.src_port == 1234);
    assert(pkt.dst_port == 5678);
    assert(pkt.payload_len == 0);

    printf("[PASS] test_vlan_tagged_ipv4_udp\n");
}

static void test_truncated_upper_layers(void) {
    sniff_packet_t pkt;

    /* Truncated IPv4 header (only 10 bytes after Ethernet) */
    uint8_t trunc_ip[24] = {
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x08, 0x00,
        0x45, 0x00, 0x00, 0x28, 0x00, 0x00, 0x00, 0x00, 0x40, 0x06
    };
    assert(decode_frame(trunc_ip, sizeof(trunc_ip), &pkt) == 0);
    assert(pkt.has_ipv4 == 0);

    /* IPv4 claiming IHL=15 (60 bytes) in a 34-byte frame */
    uint8_t bad_ihl[34] = {
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x08, 0x00,
        0x4f, 0x00, 0x00, 0x14, 0, 0, 0, 0, 64, 6, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8
    };
    assert(decode_frame(bad_ihl, sizeof(bad_ihl), &pkt) == 0);
    assert(pkt.has_ipv4 == 0);

    /* Valid IPv4 (TCP) + truncated TCP header (only 10 bytes) */
    uint8_t trunc_tcp[44] = {
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x08, 0x00,
        0x45, 0x00, 0x00, 0x1e, 0, 0, 0, 0, 64, 6, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8,
        0x00, 0x50, 0x01, 0xbb, 0, 0, 0, 0, 0, 0
    };
    assert(decode_frame(trunc_tcp, sizeof(trunc_tcp), &pkt) == 0);
    assert(pkt.has_ipv4 == 1);
    assert(pkt.proto == PROTO_TCP);
    assert(pkt.has_ports == 0);

    /* Valid IPv4 (UDP) + truncated UDP header (only 4 bytes) */
    uint8_t trunc_udp[38] = {
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x08, 0x00,
        0x45, 0x00, 0x00, 0x18, 0, 0, 0, 0, 64, 17, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8,
        0x00, 0x35, 0x12, 0x34
    };
    assert(decode_frame(trunc_udp, sizeof(trunc_udp), &pkt) == 0);
    assert(pkt.has_ipv4 == 1);
    assert(pkt.proto == PROTO_UDP);
    assert(pkt.has_ports == 0);

    /* Valid IPv4 (ICMP) + truncated ICMP header (only 2 bytes) */
    uint8_t trunc_icmp[36] = {
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x08, 0x00,
        0x45, 0x00, 0x00, 0x16, 0, 0, 0, 0, 64, 1, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8,
        0x08, 0x00
    };
    assert(decode_frame(trunc_icmp, sizeof(trunc_icmp), &pkt) == 0);
    assert(pkt.has_ipv4 == 1);
    assert(pkt.proto == PROTO_ICMP);
    assert(pkt.payload_len == 0);

    printf("[PASS] test_truncated_upper_layers\n");
}

int main(void) {
    test_truncated_ethernet();
    test_non_ipv4_arp();
    test_valid_tcp_with_payload();
    test_valid_udp_with_payload();
    test_valid_icmp();
    test_vlan_tagged_ipv4_udp();
    test_truncated_upper_layers();

    printf("\nAll decode tests passed!\n");
    return 0;
}
