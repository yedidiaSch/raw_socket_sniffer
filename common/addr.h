/**
 * @file addr.h
 * @brief Binary IP address -> text, used only off the hot path.
 */
#ifndef ADDR_H
#define ADDR_H

#include <arpa/inet.h>
#include <stdint.h>
#include <string.h>

/** Writes the text form of a 4- or 16-byte address; "N/A" if not IP. */
static inline const char* addr_to_str(uint8_t ip_version, const uint8_t addr[16],
                                      char out[INET6_ADDRSTRLEN]) {
    if (ip_version == 4) return inet_ntop(AF_INET, addr, out, INET6_ADDRSTRLEN);
    if (ip_version == 6) return inet_ntop(AF_INET6, addr, out, INET6_ADDRSTRLEN);
    strcpy(out, "N/A");
    return out;
}

#endif // ADDR_H
