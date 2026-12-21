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

#ifndef SNIFFED_TUI_H
#define SNIFFED_TUI_H

#include "ringbuf.h"

#include <stddef.h>
#include <termios.h>

typedef struct {
    int            rows;          /* Terminal height */
    int            cols;          /* Terminal width */
    size_t         selected;      /* Logical index in ringbuf (0..count-1) */
    size_t         scroll_top;    /* Logical index at top of packet list pane */
    int            follow;        /* 1 = auto-stick to newest packet */
    int            dirty;         /* 1 = screen needs redraw */
    const char    *iface;         /* Interface label for header bar */
    struct termios orig_termios;  /* Saved terminal state for clean exit */
    int            raw_enabled;   /* Track whether raw mode is active */
} tui_state_t;

/* Enter alternate screen, disable echo/canonical mode, hide cursor. */
int tui_init(tui_state_t *tui, const char *iface);

/* Restore original termios, show cursor, leave alternate screen. */
void tui_cleanup(tui_state_t *tui);

/* Refresh terminal dimensions (call on startup and after SIGWINCH). */
void tui_update_size(tui_state_t *tui);

/* Handle one chunk of raw bytes from STDIN_FILENO.
 * Returns 1 if the user requested quit ('q' or Ctrl-C), 0 otherwise. */
int tui_handle_key(tui_state_t *tui, ringbuf_t *rb, const char *seq, size_t n);

/* Redraw the entire frame into a single buffer and write() it atomically. */
void tui_render(tui_state_t *tui, const ringbuf_t *rb);

#endif /* SNIFFED_TUI_H */
