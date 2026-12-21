/*
 * sniffed - test_ringbuf.c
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

#include "../src/ringbuf.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static void test_init_and_invalid_args(void) {
    ringbuf_t rb;

    assert(ringbuf_init(NULL, 8, 64) == -1);
    assert(ringbuf_init(&rb, 0, 64) == -1);
    assert(ringbuf_init(&rb, 8, 0) == -1);
    /* Overflow guard: capacity * snaplen > SIZE_MAX */
    assert(ringbuf_init(&rb, SIZE_MAX, 2) == -1);

    assert(ringbuf_init(&rb, 4, 16) == 0);
    assert(rb.capacity == 4);
    assert(rb.snaplen == 16);
    assert(rb.count == 0);
    assert(rb.head == 0);
    assert(rb.next_id == 1);
    assert(rb.dropped == 0);
    assert(rb.paused == 0);
    assert(ringbuf_get(&rb, 0) == NULL);

    uint8_t byte = 0x42;
    assert(ringbuf_push(NULL, &byte, 1, NULL) == -1);
    assert(ringbuf_push(&rb, NULL, 1, NULL) == -1);

    ringbuf_free(&rb);
    assert(rb.slots == NULL && rb.arena == NULL && rb.capacity == 0);

    printf("[PASS] test_init_and_invalid_args\n");
}

static void test_logical_indexing_and_wraparound(void) {
    ringbuf_t rb;
    assert(ringbuf_init(&rb, 3, 8) == 0);

    struct timespec ts = { .tv_sec = 100, .tv_nsec = 500 };

    /* Push 5 packets into a 3-slot buffer: IDs 1,2 will be overwritten by 4,5 */
    for (uint8_t i = 1; i <= 5; i++) {
        uint8_t payload[4] = { i, (uint8_t)(i + 10), (uint8_t)(i + 20), (uint8_t)(i + 30) };
        ts.tv_sec = 100 + i;
        assert(ringbuf_push(&rb, payload, sizeof(payload), &ts) == 1);
    }

    assert(rb.count == 3);
    assert(rb.next_id == 6);
    assert(ringbuf_get(&rb, 3) == NULL);

    /* Oldest retained should be ID 3, newest should be ID 5 */
    const ringbuf_slot_t *s0 = ringbuf_get(&rb, 0);
    const ringbuf_slot_t *s1 = ringbuf_get(&rb, 1);
    const ringbuf_slot_t *s2 = ringbuf_get(&rb, 2);

    assert(s0 && s0->id == 3 && s0->data[0] == 3 && s0->ts.tv_sec == 103);
    assert(s1 && s1->id == 4 && s1->data[0] == 4 && s1->ts.tv_sec == 104);
    assert(s2 && s2->id == 5 && s2->data[0] == 5 && s2->ts.tv_sec == 105);

    ringbuf_free(&rb);
    printf("[PASS] test_logical_indexing_and_wraparound\n");
}

static void test_truncation_and_zero_len(void) {
    ringbuf_t rb;
    assert(ringbuf_init(&rb, 2, 8) == 0);

    uint8_t big[20];
    for (size_t i = 0; i < sizeof(big); i++) {
        big[i] = (uint8_t)(0xA0 + i);
    }

    /* Push frame larger than snaplen (20 > 8) with NULL timestamp */
    assert(ringbuf_push(&rb, big, sizeof(big), NULL) == 1);

    const ringbuf_slot_t *s0 = ringbuf_get(&rb, 0);
    assert(s0 != NULL);
    assert(s0->orig_len == 20);
    assert(s0->cap_len == 8);
    assert(memcmp(s0->data, big, 8) == 0);
    assert(s0->ts.tv_sec == 0 && s0->ts.tv_nsec == 0);

    /* Push zero-length frame */
    uint8_t dummy = 0;
    assert(ringbuf_push(&rb, &dummy, 0, NULL) == 1);

    const ringbuf_slot_t *s1 = ringbuf_get(&rb, 1);
    assert(s1 != NULL);
    assert(s1->orig_len == 0);
    assert(s1->cap_len == 0);

    ringbuf_free(&rb);
    printf("[PASS] test_truncation_and_zero_len\n");
}

static void test_pause_resume_and_clear(void) {
    ringbuf_t rb;
    assert(ringbuf_init(&rb, 4, 8) == 0);

    uint8_t p1[2] = { 0x11, 0x22 };
    uint8_t p2[2] = { 0x33, 0x44 };
    uint8_t p3[2] = { 0x55, 0x66 };

    assert(ringbuf_push(&rb, p1, sizeof(p1), NULL) == 1);
    assert(rb.count == 1 && rb.dropped == 0);

    /* Pause: incoming packets must be dropped without overwriting */
    ringbuf_set_paused(&rb, 1);
    assert(rb.paused == 1);
    assert(ringbuf_push(&rb, p2, sizeof(p2), NULL) == 0);
    assert(ringbuf_push(&rb, p2, sizeof(p2), NULL) == 0);
    assert(rb.count == 1);
    assert(rb.dropped == 2);
    assert(ringbuf_get(&rb, 0)->data[0] == 0x11);

    /* Resume: new packets are stored again */
    ringbuf_set_paused(&rb, 0);
    assert(rb.paused == 0);
    assert(ringbuf_push(&rb, p3, sizeof(p3), NULL) == 1);
    assert(rb.count == 2);
    assert(ringbuf_get(&rb, 1)->data[0] == 0x55);

    /* Clear: resets count, head, and dropped while keeping capacity/snaplen */
    ringbuf_clear(&rb);
    assert(rb.count == 0);
    assert(rb.head == 0);
    assert(rb.dropped == 0);
    assert(rb.capacity == 4);
    assert(rb.snaplen == 8);
    assert(ringbuf_get(&rb, 0) == NULL);

    ringbuf_free(&rb);
    printf("[PASS] test_pause_resume_and_clear\n");
}

int main(void) {
    test_init_and_invalid_args();
    test_logical_indexing_and_wraparound();
    test_truncation_and_zero_len();
    test_pause_resume_and_clear();

    printf("\nAll ringbuf tests passed!\n");
    return 0;
}
