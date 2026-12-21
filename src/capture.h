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

#ifndef SNIFFED_CAPTURE_H
#define SNIFFED_CAPTURE_H

/* Open an AF_PACKET SOCK_RAW socket bound to iface (or all interfaces if NULL).
 * Returns the socket fd on success, or -1 on error. */
int sniff_open(const char *iface);
// Set promiscuous mode.
int sniff_set_promisc(int fd, const char *iface, int enable);

#endif /* SNIFFED_CAPTURE_H */
