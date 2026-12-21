/*
 * sniffed - test_pcap.c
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

#include "../src/pcap.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint16_t read_le16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0]) | ((uint16_t)p[1] << 8));
}

static uint32_t read_le32(const uint8_t *p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static void write_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8) & 0xffu);
    p[1] = (uint8_t)(v & 0xffu);
}

static void write_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xffu);
    p[1] = (uint8_t)((v >> 16) & 0xffu);
    p[2] = (uint8_t)((v >> 8) & 0xffu);
    p[3] = (uint8_t)(v & 0xffu);
}

static void write_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static void write_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static void test_invalid_args(void) {
    assert(pcap_open_write(NULL, 65535u) == NULL);
    assert(pcap_open_write("", 65535u) == NULL);

    uint8_t dummy = 0x01;
    assert(pcap_write_packet(NULL, &dummy, 1, NULL) == -1);
    pcap_close(NULL);

    pcap_reader_t r;
    assert(pcap_open_read(NULL, "/tmp/nope.pcap") == -1);
    assert(pcap_open_read(&r, NULL) == -1);
    assert(pcap_open_read(&r, "") == -1);

    size_t out_len = 0;
    assert(pcap_read_packet(NULL, &dummy, 1, &out_len, NULL) == -1);
    pcap_close_read(NULL);

    printf("[PASS] test_invalid_args\n");
}

static void test_global_header_and_records(void) {
    const char *path = "/tmp/sniffed_test_capture.pcap";
    remove(path);

    FILE *fp = pcap_open_write(path, 2048u);
    assert(fp != NULL);

    /* Packet 1: synthetic 14-byte Ethernet header + 4-byte payload */
    uint8_t pkt1[18] = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0x08, 0x00,
        't', 'e', 's', 't'
    };
    struct timespec ts1 = { .tv_sec = 1700000001, .tv_nsec = 123456789L };
    assert(pcap_write_packet(fp, pkt1, sizeof(pkt1), &ts1) == 0);

    /* Packet 2: zero-length frame with explicit timestamp */
    uint8_t dummy = 0;
    struct timespec ts2 = { .tv_sec = 1700000002, .tv_nsec = 5000L };
    assert(pcap_write_packet(fp, &dummy, 0, &ts2) == 0);

    /* Passing NULL data should fail even if file is valid */
    assert(pcap_write_packet(fp, NULL, 4, &ts2) == -1);

    pcap_close(fp);

    /* Read back entire file and verify byte-for-byte layout */
    FILE *rf = fopen(path, "rb");
    assert(rf != NULL);

    fseek(rf, 0, SEEK_END);
    long fsize = ftell(rf);
    fseek(rf, 0, SEEK_SET);

    assert(fsize == (long)(24 + 16 + sizeof(pkt1) + 16));

    uint8_t *buf = malloc((size_t)fsize);
    assert(buf != NULL);
    assert(fread(buf, 1, (size_t)fsize, rf) == (size_t)fsize);
    fclose(rf);

    assert(read_le32(buf + 0)  == 0xa1b2c3d4u);
    assert(read_le16(buf + 4)  == 2u);
    assert(read_le16(buf + 6)  == 4u);
    assert(read_le32(buf + 8)  == 0u);
    assert(read_le32(buf + 12) == 0u);
    assert(read_le32(buf + 16) == 2048u);
    assert(read_le32(buf + 20) == 1u);

    const uint8_t *r1 = buf + 24;
    assert(read_le32(r1 + 0)  == 1700000001u);
    assert(read_le32(r1 + 4)  == 123456u);
    assert(read_le32(r1 + 8)  == sizeof(pkt1));
    assert(read_le32(r1 + 12) == sizeof(pkt1));
    assert(memcmp(r1 + 16, pkt1, sizeof(pkt1)) == 0);

    const uint8_t *r2 = r1 + 16 + sizeof(pkt1);
    assert(read_le32(r2 + 0)  == 1700000002u);
    assert(read_le32(r2 + 4)  == 5u);
    assert(read_le32(r2 + 8)  == 0u);
    assert(read_le32(r2 + 12) == 0u);

    free(buf);
    remove(path);

    printf("[PASS] test_global_header_and_records\n");
}

static void test_round_trip_read(void) {
    const char *path = "/tmp/sniffed_test_roundtrip.pcap";
    remove(path);

    uint8_t pkt1[18] = {
        0xde, 0xad, 0xbe, 0xef, 0x00, 0x01,
        0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x00,
        'p', 'c', 'a', 'p'
    };
    uint8_t pkt2[6] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66 };
    struct timespec ts1 = { .tv_sec = 1700000010, .tv_nsec = 250000000L };
    struct timespec ts2 = { .tv_sec = 1700000011, .tv_nsec = 750000000L };

    FILE *wf = pcap_open_write(path, 4096u);
    assert(wf != NULL);
    assert(pcap_write_packet(wf, pkt1, sizeof(pkt1), &ts1) == 0);
    assert(pcap_write_packet(wf, pkt2, sizeof(pkt2), &ts2) == 0);
    pcap_close(wf);

    pcap_reader_t r;
    assert(pcap_open_read(&r, path) == 0);
    assert(r.swapped == 0);
    assert(r.nanosec == 0);
    assert(r.snaplen == 4096u);
    assert(r.network == 1u);

    uint8_t out[64];
    size_t out_len = 0;
    struct timespec out_ts;

    /* Read packet 1 */
    assert(pcap_read_packet(&r, out, sizeof(out), &out_len, &out_ts) == 1);
    assert(out_len == sizeof(pkt1));
    assert(memcmp(out, pkt1, sizeof(pkt1)) == 0);
    assert(out_ts.tv_sec == 1700000010);
    assert(out_ts.tv_nsec == 250000000L);

    /* Read packet 2 */
    assert(pcap_read_packet(&r, out, sizeof(out), &out_len, &out_ts) == 1);
    assert(out_len == sizeof(pkt2));
    assert(memcmp(out, pkt2, sizeof(pkt2)) == 0);
    assert(out_ts.tv_sec == 1700000011);
    assert(out_ts.tv_nsec == 750000000L);

    /* Clean EOF */
    assert(pcap_read_packet(&r, out, sizeof(out), &out_len, &out_ts) == 0);
    pcap_close_read(&r);

    /* Verify buf_cap truncation + fseek skip to next packet */
    assert(pcap_open_read(&r, path) == 0);
    uint8_t small[8];
    assert(pcap_read_packet(&r, small, sizeof(small), &out_len, &out_ts) == 1);
    assert(out_len == sizeof(small));
    assert(memcmp(small, pkt1, sizeof(small)) == 0);

    assert(pcap_read_packet(&r, small, sizeof(small), &out_len, &out_ts) == 1);
    assert(out_len == sizeof(pkt2));
    assert(memcmp(small, pkt2, sizeof(pkt2)) == 0);
    assert(pcap_read_packet(&r, small, sizeof(small), &out_len, &out_ts) == 0);
    pcap_close_read(&r);

    remove(path);
    printf("[PASS] test_round_trip_read\n");
}

static void test_swapped_endian_and_nanosec(void) {
    const char *path = "/tmp/sniffed_test_swapped.pcap";
    remove(path);

    /* Construct a big-endian (swapped on LE host) microsecond pcap file */
    uint8_t raw[24 + 16 + 4];
    memset(raw, 0, sizeof(raw));

    /* On a little-endian host, big-endian 0xa1b2c3d4 reads as 0xd4c3b2a1 */
    write_be32(raw + 0,  0xa1b2c3d4u);
    write_be16(raw + 4,  2u);
    write_be16(raw + 6,  4u);
    write_be32(raw + 16, 1500u);
    write_be32(raw + 20, 1u);

    write_be32(raw + 24, 1700000100u); /* ts_sec */
    write_be32(raw + 28, 42000u);      /* ts_usec */
    write_be32(raw + 32, 4u);          /* incl_len */
    write_be32(raw + 36, 4u);          /* orig_len */
    raw[40] = 0xca; raw[41] = 0xfe; raw[42] = 0xba; raw[43] = 0xbe;

    FILE *wf = fopen(path, "wb");
    assert(wf != NULL);
    assert(fwrite(raw, 1, sizeof(raw), wf) == sizeof(raw));
    fclose(wf);

    pcap_reader_t r;
    assert(pcap_open_read(&r, path) == 0);
    assert(r.swapped == 1);
    assert(r.nanosec == 0);
    assert(r.snaplen == 1500u);
    assert(r.network == 1u);

    uint8_t out[16];
    size_t out_len = 0;
    struct timespec ts;
    assert(pcap_read_packet(&r, out, sizeof(out), &out_len, &ts) == 1);
    assert(out_len == 4);
    assert(out[0] == 0xca && out[3] == 0xbe);
    assert(ts.tv_sec == 1700000100);
    assert(ts.tv_nsec == 42000000L);
    assert(pcap_read_packet(&r, out, sizeof(out), &out_len, &ts) == 0);
    pcap_close_read(&r);

    /* Now test native-endian nanosecond magic (0xa1b23c4d) */
    write_le32(raw + 0,  0xa1b23c4du);
    write_le16(raw + 4,  2u);
    write_le16(raw + 6,  4u);
    write_le32(raw + 16, 1500u);
    write_le32(raw + 20, 1u);
    write_le32(raw + 24, 1700000200u);
    write_le32(raw + 28, 987654321u); /* nanoseconds */
    write_le32(raw + 32, 4u);
    write_le32(raw + 36, 4u);

    wf = fopen(path, "wb");
    assert(wf != NULL);
    assert(fwrite(raw, 1, sizeof(raw), wf) == sizeof(raw));
    fclose(wf);

    assert(pcap_open_read(&r, path) == 0);
    assert(r.swapped == 0);
    assert(r.nanosec == 1);
    assert(pcap_read_packet(&r, out, sizeof(out), &out_len, &ts) == 1);
    assert(ts.tv_sec == 1700000200);
    assert(ts.tv_nsec == 987654321L);
    pcap_close_read(&r);

    remove(path);
    printf("[PASS] test_swapped_endian_and_nanosec\n");
}

static void test_truncated_and_bad_headers(void) {
    const char *path = "/tmp/sniffed_test_bad.pcap";
    pcap_reader_t r;
    uint8_t out[64];
    size_t out_len = 0;

    /* 1. Truncated global header (10 bytes < 24) */
    uint8_t short_hdr[10] = { 0 };
    FILE *wf = fopen(path, "wb");
    assert(wf && fwrite(short_hdr, 1, sizeof(short_hdr), wf) == sizeof(short_hdr));
    fclose(wf);
    assert(pcap_open_read(&r, path) == -1);

    /* 2. Bad magic number */
    uint8_t bad_hdr[24];
    memset(bad_hdr, 0, sizeof(bad_hdr));
    write_le32(bad_hdr + 0, 0xdeadbeefu);
    write_le16(bad_hdr + 4, 2u);
    write_le16(bad_hdr + 6, 4u);
    wf = fopen(path, "wb");
    assert(wf && fwrite(bad_hdr, 1, sizeof(bad_hdr), wf) == sizeof(bad_hdr));
    fclose(wf);
    assert(pcap_open_read(&r, path) == -1);

    /* 3. Valid magic, unsupported version (2.3) */
    write_le32(bad_hdr + 0, 0xa1b2c3d4u);
    write_le16(bad_hdr + 4, 2u);
    write_le16(bad_hdr + 6, 3u);
    wf = fopen(path, "wb");
    assert(wf && fwrite(bad_hdr, 1, sizeof(bad_hdr), wf) == sizeof(bad_hdr));
    fclose(wf);
    assert(pcap_open_read(&r, path) == -1);

    /* 4. Valid header + truncated record header (6 bytes < 16) */
    write_le16(bad_hdr + 6, 4u);
    uint8_t trunc_rec[6] = { 1, 2, 3, 4, 5, 6 };
    wf = fopen(path, "wb");
    assert(wf && fwrite(bad_hdr, 1, sizeof(bad_hdr), wf) == sizeof(bad_hdr));
    assert(fwrite(trunc_rec, 1, sizeof(trunc_rec), wf) == sizeof(trunc_rec));
    fclose(wf);
    assert(pcap_open_read(&r, path) == 0);
    assert(pcap_read_packet(&r, out, sizeof(out), &out_len, NULL) == -1);
    pcap_close_read(&r);

    /* 5. Valid header + record claiming 20 bytes, only 4 bytes present */
    uint8_t rec_hdr[16];
    memset(rec_hdr, 0, sizeof(rec_hdr));
    write_le32(rec_hdr + 8, 20u); /* incl_len */
    write_le32(rec_hdr + 12, 20u);
    uint8_t short_pay[4] = { 0xaa, 0xbb, 0xcc, 0xdd };
    wf = fopen(path, "wb");
    assert(wf && fwrite(bad_hdr, 1, sizeof(bad_hdr), wf) == sizeof(bad_hdr));
    assert(fwrite(rec_hdr, 1, sizeof(rec_hdr), wf) == sizeof(rec_hdr));
    assert(fwrite(short_pay, 1, sizeof(short_pay), wf) == sizeof(short_pay));
    fclose(wf);
    assert(pcap_open_read(&r, path) == 0);
    assert(pcap_read_packet(&r, out, sizeof(out), &out_len, NULL) == -1);
    pcap_close_read(&r);

    remove(path);
    printf("[PASS] test_truncated_and_bad_headers\n");
}

static void test_default_snaplen_and_null_ts(void) {
    const char *path = "/tmp/sniffed_test_defaults.pcap";
    remove(path);

    FILE *fp = pcap_open_write(path, 0u);
    assert(fp != NULL);

    uint8_t frame[4] = { 0xde, 0xad, 0xbe, 0xef };
    assert(pcap_write_packet(fp, frame, sizeof(frame), NULL) == 0);
    pcap_close(fp);

    FILE *rf = fopen(path, "rb");
    assert(rf != NULL);

    uint8_t hdr[24 + 16 + 4];
    assert(fread(hdr, 1, sizeof(hdr), rf) == sizeof(hdr));
    fclose(rf);

    assert(read_le32(hdr + 16) == 65535u);
    assert(read_le32(hdr + 24 + 0) > 0u);
    assert(memcmp(hdr + 24 + 16, frame, sizeof(frame)) == 0);

    remove(path);
    printf("[PASS] test_default_snaplen_and_null_ts\n");
}

int main(void) {
    test_invalid_args();
    test_global_header_and_records();
    test_round_trip_read();
    test_swapped_endian_and_nanosec();
    test_truncated_and_bad_headers();
    test_default_snaplen_and_null_ts();

    printf("\nAll pcap tests passed!\n");
    return 0;
}
