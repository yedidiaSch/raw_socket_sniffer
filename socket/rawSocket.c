/**
 * @file rawSocket.c
 * @brief Implementation of raw socket lifecycle management.
 */

#define _GNU_SOURCE
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <net/ethernet.h>
#include <linux/if_packet.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include <errno.h>

#include "rawSocket.h"

// Promiscuous mode through a socket membership (PACKET_MR_PROMISC) instead of
// toggling IFF_PROMISC with SIOCSIFFLAGS. Two bugs this avoids:
//  1. The kernel ref-counts the membership and drops it when the socket
//     closes, so the NIC leaves promiscuous mode even if we crash or get
//     SIGKILL. The old flag toggle stayed on forever in that case.
//  2. Clearing IFF_PROMISC on exit also turned promiscuous mode off for any
//     other tool (tcpdump, a bridge) that had enabled it before us.
static int set_promisc_membership(int sock_fd, int if_index, int enable) {
    struct packet_mreq mreq;
    memset(&mreq, 0, sizeof(mreq));
    mreq.mr_ifindex = if_index;
    mreq.mr_type    = PACKET_MR_PROMISC;

    int opt = enable ? PACKET_ADD_MEMBERSHIP : PACKET_DROP_MEMBERSHIP;
    if (setsockopt(sock_fd, SOL_PACKET, opt, &mreq, sizeof(mreq)) == -1) {
        perror(enable ? "[ERROR] Unable to enable promiscuous mode"
                      : "[ERROR] Unable to disable promiscuous mode");
        return -1;
    }
    return 0;
}

// Interface index of the bound socket, kept for close_raw_socket().
static int g_if_index = -1;

int create_raw_socket(const char *interface_name)
{
    // 1. Create the socket
    // Use ETH_P_ALL to capture all protocols (Ethernet level)
    int sock_fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (sock_fd == -1) {
        perror("[ERROR] Socket creation failed");
        return -1;
    }

    // 2. Get Interface Index
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, interface_name, IFNAMSIZ - 1);

    if (ioctl(sock_fd, SIOCGIFINDEX, &ifr) == -1) {
        perror("[ERROR] Interface not found");
        close(sock_fd);
        return -1;
    }
    int if_index = ifr.ifr_ifindex;

    // 3. Bind Socket to Interface
    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family   = AF_PACKET;
    sll.sll_ifindex  = if_index;
    sll.sll_protocol = htons(ETH_P_ALL);

    if (bind(sock_fd, (struct sockaddr *)&sll, sizeof(sll)) == -1) {
        perror("[ERROR] Bind failed");
        close(sock_fd);
        return -1;
    }

    // 4. Enable Promiscuous Mode (auto-reverted by the kernel on close/crash)
    if (set_promisc_membership(sock_fd, if_index, 1) == -1) {
        close(sock_fd);
        return -1;
    }
    g_if_index = if_index;

    return sock_fd;
}

void close_raw_socket(int sock_fd, const char *interface_name) {
    if (sock_fd != -1) {
        // Restore interface to normal mode (Disable Promisc)
        printf("[INFO] Disabling promiscuous mode on %s...\n", interface_name);
        if (g_if_index >= 0) {
            set_promisc_membership(sock_fd, g_if_index, 0); // close() would also drop it
            g_if_index = -1;
        }
        
        close(sock_fd);
    }
}