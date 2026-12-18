/**
 * @file networkLayer.c
 * @brief Implementation of Network Layer (IPv4/IPv6) parsing.
 */

#define _GNU_SOURCE
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <arpa/inet.h>
#include <string.h>
#include "networkLayer.h"
#include "logger.h"

/**
 * @brief Parses IPv4 header and prints source/dest IPs.
 * 
 * @param buffer Packet buffer.
 * @param size Remaining size.
 * @param header_len Output for header length.
 * @param meta Pointer to the metadata struct to fill.
 * @return uint8_t Protocol.
 */
uint8_t parse_ip(const unsigned char* buffer, int size, int* header_len, PacketMetadata* meta) {
    // Safety check
    if (size < (int)sizeof(struct iphdr)) return 0;

    // Copy the header out instead of casting the buffer: packet data is only
    // byte-aligned, and dereferencing a misaligned struct pointer is undefined
    // behavior (works on x86, can fault on ARM). memcpy compiles to plain loads.
    struct iphdr ip_copy;
    memcpy(&ip_copy, buffer, sizeof(ip_copy));
    const struct iphdr *iph = &ip_copy;

    // Validate IHL before trusting it. IHL is a 4-bit field counting 32-bit
    // words; the legal range is 5 (20-byte minimum header) to 15. A forged
    // value would otherwise yield a header length that points past the buffer
    // or lands inside the IP header, corrupting the L4 pointer downstream.
    int ip_header_len = iph->ihl * 4;
    if (iph->ihl < 5 || ip_header_len > size) {
        *header_len = 0;
        return 0;
    }

    // Fill Metadata
    meta->ip_version = 4;
    inet_ntop(AF_INET, &iph->saddr, meta->src_ip, INET6_ADDRSTRLEN);
    inet_ntop(AF_INET, &iph->daddr, meta->dest_ip, INET6_ADDRSTRLEN);
    meta->l3_protocol = iph->protocol;

    *header_len = ip_header_len;

    return iph->protocol;
}

/**
 * @brief Parses IPv6 header and prints source/dest IPs.
 * 
 * @param buffer Packet buffer.
 * @param size Remaining size.
 * @param header_len Output for header length.
 * @param meta Pointer to the metadata struct to fill.
 * @return uint8_t Next Header.
 */
uint8_t parse_ipv6(const unsigned char* buffer, int size, int* header_len, PacketMetadata* meta) {
    // Safety check
    if (size < (int)sizeof(struct ip6_hdr)) return 0;

    struct ip6_hdr ip6_copy; // see parse_ip: no misaligned casts
    memcpy(&ip6_copy, buffer, sizeof(ip6_copy));
    const struct ip6_hdr *ip6h = &ip6_copy;

    // Fill Metadata
    meta->ip_version = 6;
    inet_ntop(AF_INET6, &ip6h->ip6_src, meta->src_ip, INET6_ADDRSTRLEN);
    inet_ntop(AF_INET6, &ip6h->ip6_dst, meta->dest_ip, INET6_ADDRSTRLEN);
    meta->l3_protocol = ip6h->ip6_nxt;

    // IPv6 header is fixed 40 bytes
    *header_len = 40; 

    return ip6h->ip6_nxt;
}

/**
 * @brief Dispatches to IPv4 or IPv6 parser based on version field.
 * 
 * @param buffer Packet buffer.
 * @param size Remaining size.
 * @param header_len Output for header length.
 * @param meta Pointer to the metadata struct to fill.
 * @return uint8_t Protocol.
 */
uint8_t parse_network_layer(const unsigned char* buffer, int size, int* header_len, PacketMetadata* meta) {
    if (size < 1) return 0;

    // Check the Version field (first 4 bits)
    uint8_t version = (*buffer) >> 4;

    if (version == 4) {
        return parse_ip(buffer, size, header_len, meta);
    } else if (version == 6) {
        return parse_ipv6(buffer, size, header_len, meta);
    } else {
        return 0;
    }
}
