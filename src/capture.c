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

#include <errno.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <netpacket/packet.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
#include <arpa/inet.h>

int sniff_open(const char *iface) {
    const char *label = (iface && iface[0] != '\0') ? iface : "any";
    int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (fd < 0) {
        if (errno == EPERM || errno == EACCES) {
            fprintf(stderr,
                    "sniffed: %s: You don't have permission to perform this capture on that device\n"
                    "(socket: %s)\n"
                    "Hint: Run with sudo, or grant capabilities: sudo setcap cap_net_raw+ep ./sniffed\n",
                    label, strerror(errno));
        } else {
            fprintf(stderr, "sniffed: %s: %s\n", label, strerror(errno));
        }
        return -1;
    }

    if (iface && iface[0] != '\0') {
        unsigned int ifindex = if_nametoindex(iface);
        if (ifindex == 0) {
            fprintf(stderr, "sniffed: %s: %s\n", label, strerror(errno));
            close(fd);
            return -1;
        }

        struct sockaddr_ll sll;
        memset(&sll, 0, sizeof(sll));
        sll.sll_family   = AF_PACKET;
        sll.sll_protocol = htons(ETH_P_ALL);
        sll.sll_ifindex  = (int)ifindex;

        if (bind(fd, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
            fprintf(stderr, "sniffed: %s: %s\n", label, strerror(errno));
            close(fd);
            return -1;
        }
    }

    return fd;
}

int sniff_set_promisc(int fd, const char *iface, int enable) {
    if (!iface || iface[0] == '\0') {
        fprintf(stderr, "sniff_set_promisc: interface name required\n");
        return -1;
    }

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, iface, IFNAMSIZ - 1);

    if (ioctl(fd, SIOCSIFFLAGS, &ifr) < 0) {
        if (errno == EPERM || errno == EACCES) {
            fprintf(stderr,
                    "sniffed: %s: You don't have permission to set promiscuous mode on that device\n"
                    "(SIOCSIFFLAGS: %s)\n"
                    "Hint: Run with sudo, or grant capabilities: sudo setcap cap_net_raw,cap_net_admin+ep ./sniffed\n",
                    iface, strerror(errno));
        } else {
            perror("ioctl(SIOCSIFFLAGS)");
        }
        return -1;
    }

    if (enable) {
        ifr.ifr_flags |= IFF_PROMISC;
    } else {
        ifr.ifr_flags &= ~IFF_PROMISC;
    }

    if (ioctl(fd, SIOCSIFFLAGS, &ifr) < 0) {
        perror("ioctl(SIOCSIFFLAGS)");
        return -1;
    }

    return 0;
}
