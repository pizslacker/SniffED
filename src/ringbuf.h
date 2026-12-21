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

#ifndef SNIFFED_RINGBUF_H
#define SNIFFED_RINGBUF_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>

typedef struct {
    uint64_t        id;        /* Monotonic packet number (1-based) */
    struct timespec ts;        /* Capture timestamp */
    size_t          orig_len;  /* Original frame length on wire */
    size_t          cap_len;   /* Bytes actually stored (<= snaplen) */
    const uint8_t  *data;      /* Pointer into the ring buffer arena */
} ringbuf_slot_t;

typedef struct {
    size_t          capacity;  /* Max number of packet slots */
    size_t          snaplen;   /* Max bytes stored per packet */
    size_t          head;      /* Next slot index to write */
    size_t          count;     /* Current number of valid packets (<= capacity) */
    uint64_t        next_id;   /* Monotonic packet counter */
    uint64_t        dropped;   /* Packets skipped while paused */
    int             paused;    /* Non-zero to freeze contents */
    ringbuf_slot_t *slots;     /* Metadata array [capacity] */
    uint8_t        *arena;     /* Contiguous frame data [capacity * snaplen] */
} ringbuf_t;

/* Initialize a ring buffer holding up to `capacity` frames of `snaplen` bytes each.
 * Returns 0 on success, -1 on invalid arguments or allocation failure. */
int ringbuf_init(ringbuf_t *rb, size_t capacity, size_t snaplen);

/* Free all internal allocations and reset fields to zero. */
void ringbuf_free(ringbuf_t *rb);

/* Push a raw frame into the buffer.
 * If paused, increments `dropped` and returns 0 without overwriting.
 * Returns 1 if stored, 0 if paused, or -1 on invalid arguments. */
int ringbuf_push(ringbuf_t *rb, const uint8_t *data, size_t len, const struct timespec *ts);

/* Fetch a packet by logical index: 0 = oldest retained, count - 1 = newest.
 * Returns NULL if out of range or empty. */
const ringbuf_slot_t *ringbuf_get(const ringbuf_t *rb, size_t logical_idx);

/* Clear all stored packets while preserving capacity and snaplen. */
void ringbuf_clear(ringbuf_t *rb);

/* Pause (1) or resume (0) writes. */
void ringbuf_set_paused(ringbuf_t *rb, int paused);

#endif /* SNIFFED_RINGBUF_H */
