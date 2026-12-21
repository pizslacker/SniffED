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

#include "ringbuf.h"

#include <stdlib.h>
#include <string.h>

int ringbuf_init(ringbuf_t *rb, size_t capacity, size_t snaplen) {
    if (!rb || capacity == 0 || snaplen == 0) {
        return -1;
    }

    /* Guard against size_t overflow on capacity * snaplen */
    if (capacity > SIZE_MAX / snaplen) {
        return -1;
    }

    memset(rb, 0, sizeof(*rb));

    rb->slots = calloc(capacity, sizeof(*rb->slots));
    if (!rb->slots) {
        return -1;
    }

    rb->arena = malloc(capacity * snaplen);
    if (!rb->arena) {
        free(rb->slots);
        rb->slots = NULL;
        return -1;
    }

    rb->capacity = capacity;
    rb->snaplen  = snaplen;
    rb->next_id  = 1;

    /* Pre-wire each slot's data pointer to its slice of the arena */
    for (size_t i = 0; i < capacity; i++) {
        rb->slots[i].data = rb->arena + (i * snaplen);
    }

    return 0;
}

void ringbuf_free(ringbuf_t *rb) {
    if (!rb) {
        return;
    }
    free(rb->arena);
    free(rb->slots);
    memset(rb, 0, sizeof(*rb));
}

int ringbuf_push(ringbuf_t *rb, const uint8_t *data, size_t len, const struct timespec *ts) {
    if (!rb || !rb->slots || !rb->arena || !data) {
        return -1;
    }

    if (rb->paused) {
        rb->dropped++;
        return 0;
    }

    size_t idx = rb->head;
    size_t copy_len = (len > rb->snaplen) ? rb->snaplen : len;
    uint8_t *dst = rb->arena + (idx * rb->snaplen);

    if (copy_len > 0) {
        memcpy(dst, data, copy_len);
    }

    ringbuf_slot_t *slot = &rb->slots[idx];
    slot->id       = rb->next_id++;
    slot->orig_len = len;
    slot->cap_len  = copy_len;
    slot->data     = dst;

    if (ts) {
        slot->ts = *ts;
    } else {
        slot->ts.tv_sec  = 0;
        slot->ts.tv_nsec = 0;
    }

    rb->head = (rb->head + 1) % rb->capacity;
    if (rb->count < rb->capacity) {
        rb->count++;
    }

    return 1;
}

const ringbuf_slot_t *ringbuf_get(const ringbuf_t *rb, size_t logical_idx) {
    if (!rb || !rb->slots || logical_idx >= rb->count) {
        return NULL;
    }

    size_t oldest = (rb->count < rb->capacity) ? 0 : rb->head;
    size_t phys_idx = (oldest + logical_idx) % rb->capacity;
    return &rb->slots[phys_idx];
}

void ringbuf_clear(ringbuf_t *rb) {
    if (!rb) {
        return;
    }
    rb->head    = 0;
    rb->count   = 0;
    rb->dropped = 0;
}

void ringbuf_set_paused(ringbuf_t *rb, int paused) {
    if (!rb) {
        return;
    }
    rb->paused = (paused != 0);
}