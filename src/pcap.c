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

#include "pcap.h"

typedef struct {
    uint32_t magic_number;   /* 0xa1b2c3d4 = little-endian, microsecond resolution */
    uint16_t version_major;  /* 2 */
    uint16_t version_minor;  /* 4 */
    int32_t  thiszone;       /* GMT offset (0) */
    uint32_t sigfigs;        /* Timestamp accuracy (0) */
    uint32_t snaplen;        /* Max bytes per captured packet */
    uint32_t network;        /* Data link type: 1 = Ethernet (DLT_EN10MB) */
} pcap_hdr_t;

typedef struct {
    uint32_t ts_sec;         /* Timestamp seconds (epoch) */
    uint32_t ts_usec;        /* Timestamp microseconds */
    uint32_t incl_len;       /* Bytes saved in file */
    uint32_t orig_len;       /* Actual frame length on wire */
} pcap_rec_hdr_t;

FILE *pcap_open_write(const char *path, uint32_t snaplen) {
    if (!path || path[0] == '\0') {
        return NULL;
    }

    FILE *fp = fopen(path, "wb");
    if (!fp) {
        return NULL;
    }

    pcap_hdr_t hdr = {
        .magic_number  = 0xa1b2c3d4u,
        .version_major = 2,
        .version_minor = 4,
        .thiszone      = 0,
        .sigfigs       = 0,
        .snaplen       = snaplen ? snaplen : 65535u,
        .network       = 1u /* DLT_EN10MB */
    };

    if (fwrite(&hdr, sizeof(hdr), 1, fp) != 1) {
        fclose(fp);
        return NULL;
    }

    return fp;
}

int pcap_write_packet(FILE *fp, const uint8_t *data, size_t len, const struct timespec *ts) {
    if (!fp || !data) {
        return -1;
    }

    struct timespec now = { 0, 0 };
    if (ts) {
        now = *ts;
    } else {
        clock_gettime(CLOCK_REALTIME, &now);
    }

    pcap_rec_hdr_t rec = {
        .ts_sec   = (uint32_t)now.tv_sec,
        .ts_usec  = (uint32_t)(now.tv_nsec / 1000L),
        .incl_len = (uint32_t)len,
        .orig_len = (uint32_t)len
    };

    if (fwrite(&rec, sizeof(rec), 1, fp) != 1) {
        return -1;
    }
    if (len > 0 && fwrite(data, len, 1, fp) != 1) {
        return -1;
    }

    return 0;
}

void pcap_close(FILE *fp) {
    if (fp) {
        fflush(fp);
        fclose(fp);
    }
}

static uint16_t bswap16(uint16_t v) {
    return (uint16_t)((v >> 8) | (v << 8));
}

static uint32_t bswap32(uint32_t v) {
    return ((v & 0x000000ffu) << 24) |
           ((v & 0x0000ff00u) << 8)  |
           ((v & 0x00ff0000u) >> 8)  |
           ((v & 0xff000000u) >> 24);
}

int pcap_open_read(pcap_reader_t *r, const char *path) {
    if (!r || !path || path[0] == '\0') {
        return -1;
    }

    r->fp      = NULL;
    r->swapped = 0;
    r->nanosec = 0;
    r->snaplen = 0;
    r->network = 0;

    FILE *fp = fopen(path, "rb");
    if (!fp) {
        return -1;
    }

    pcap_hdr_t hdr;
    if (fread(&hdr, sizeof(hdr), 1, fp) != 1) {
        fclose(fp);
        return -1;
    }

    switch (hdr.magic_number) {
    case 0xa1b2c3d4u: /* native endian, microsecond */
        r->swapped = 0; r->nanosec = 0;
        break;
    case 0xd4c3b2a1u: /* swapped endian, microsecond */
        r->swapped = 1; r->nanosec = 0;
        break;
    case 0xa1b23c4du: /* native endian, nanosecond */
        r->swapped = 0; r->nanosec = 1;
        break;
    case 0x4d3cb2a1u: /* swapped endian, nanosecond */
        r->swapped = 1; r->nanosec = 1;
        break;
    default:
        fprintf(stderr, "sniffed: %s: unrecognized pcap magic (0x%08x)\n",
                path, hdr.magic_number);
        fclose(fp);
        return -1;
    }

    uint16_t vmaj = r->swapped ? bswap16(hdr.version_major) : hdr.version_major;
    uint16_t vmin = r->swapped ? bswap16(hdr.version_minor) : hdr.version_minor;
    if (vmaj != 2 || vmin != 4) {
        fprintf(stderr, "sniffed: %s: unsupported pcap version %u.%u\n",
                path, vmaj, vmin);
        fclose(fp);
        return -1;
    }

    r->fp      = fp;
    r->snaplen = r->swapped ? bswap32(hdr.snaplen) : hdr.snaplen;
    r->network = r->swapped ? bswap32(hdr.network) : hdr.network;
    return 0;
}

int pcap_read_packet(pcap_reader_t *r, uint8_t *buf, size_t buf_cap,
                     size_t *out_len, struct timespec *out_ts) {
    if (!r || !r->fp || !buf || !out_len) {
        return -1;
    }

    pcap_rec_hdr_t rec;
    size_t got = fread(&rec, 1, sizeof(rec), r->fp);
    if (got == 0) {
        return feof(r->fp) ? 0 : -1;
    }
    if (got != sizeof(rec)) {
        return -1; /* Truncated record header */
    }

    uint32_t ts_sec   = r->swapped ? bswap32(rec.ts_sec)   : rec.ts_sec;
    uint32_t ts_frac  = r->swapped ? bswap32(rec.ts_usec)  : rec.ts_usec;
    uint32_t incl_len = r->swapped ? bswap32(rec.incl_len) : rec.incl_len;

    size_t to_read = (incl_len > buf_cap) ? buf_cap : incl_len;
    if (to_read > 0 && fread(buf, 1, to_read, r->fp) != to_read) {
        return -1; /* Truncated frame data */
    }

    /* Skip any trailing bytes if the frame exceeded buf_cap */
    if (incl_len > buf_cap) {
        if (fseek(r->fp, (long)(incl_len - buf_cap), SEEK_CUR) != 0) {
            return -1;
        }
    }

    *out_len = to_read;
    if (out_ts) {
        out_ts->tv_sec  = (time_t)ts_sec;
        out_ts->tv_nsec = r->nanosec ? (long)ts_frac : (long)ts_frac * 1000L;
    }
    return 1;
}

void pcap_close_read(pcap_reader_t *r) {
    if (r && r->fp) {
        fclose(r->fp);
        r->fp = NULL;
    }
}
