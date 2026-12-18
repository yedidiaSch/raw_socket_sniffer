/**
 * @file udp_sender.c
 * @brief Implementation of UDP sender with WiFi Subtype support.
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include "udp_sender.h"
#include "Types.h"
#include "addr.h"

static int sockfd = -1;
static struct sockaddr_in server_addr;

/**
 * @brief Escapes a wire-sourced string for safe embedding inside a JSON value.
 *
 * The SSID comes straight from beacon/probe frames and is fully attacker
 * controlled. Without escaping, an SSID such as  foo", "x": "  would inject
 * arbitrary keys into the dashboard JSON. We escape the JSON-significant
 * characters and drop other control bytes. Output is always NUL-terminated and
 * never exceeds out_size.
 */
static void json_escape(const char* in, char* out, size_t out_size) {
    size_t o = 0;
    if (out_size == 0) return;
    for (size_t i = 0; in[i] != '\0' && o + 2 < out_size; i++) {
        unsigned char c = (unsigned char)in[i];
        switch (c) {
            case '"':  out[o++] = '\\'; out[o++] = '"';  break;
            case '\\': out[o++] = '\\'; out[o++] = '\\'; break;
            case '\n': out[o++] = '\\'; out[o++] = 'n';  break;
            case '\r': out[o++] = '\\'; out[o++] = 'r';  break;
            case '\t': out[o++] = '\\'; out[o++] = 't';  break;
            default:
                if (c < 0x20) {
                    // Other control characters: need \uXXXX (6 bytes).
                    if (o + 6 >= out_size) goto done;
                    o += snprintf(out + o, out_size - o, "\\u%04x", c);
                } else {
                    out[o++] = (char)c;
                }
                break;
        }
    }
done:
    out[o] = '\0';
}

int init_udp_sender(const char* ip, int port) 
{
    if ((sockfd = socket(AF_INET, SOCK_DGRAM, 0)) < 0) {
        perror("UDP socket creation failed");
        return -1;
    }

    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_port = htons(port);
    
    if (inet_pton(AF_INET, ip, &server_addr.sin_addr) <= 0) {
        perror("Invalid address/ Address not supported");
        close(sockfd);
        sockfd = -1;
        return -1;
    }

    return 0;
}

void send_udp_metadata(const PacketMetadata* meta) 
{
    if (sockfd < 0){
        return;
    }

    // 1. Determine main protocol
    const char* proto_str = "Other";
    char subtype_str[20] = ""; 

    if (meta->is_monitor_mode) {
        proto_str = "802.11";
        
        // Determine Subtype based on SSID (simple heuristic based on parser output)
        if (strcmp(meta->ssid, "[BROADCAST]") == 0) {
            strcpy(subtype_str, "PROBE_REQ");
        } else if (strcmp(meta->ssid, "[Encrypted Data]") == 0) {
            strcpy(subtype_str, "DATA");
        } else if (strcmp(meta->ssid, "[HANDSHAKE]") == 0) {
            strcpy(subtype_str, "EAPOL");
        } else if (strncmp(meta->ssid, "PROBE", 5) == 0) {
             // Case where SSID is not BROADCAST but it is still PROBE (rare, but for safety)
             strcpy(subtype_str, "PROBE_REQ");
        } else {
            // Default: Beacon
            strcpy(subtype_str, "BEACON");
        }

    } else if (meta->ether_type == 0x0806) {
        proto_str = "ARP";
    } else if (meta->ether_type == 0x0800) { // IPv4
        if (meta->l3_protocol == 6) proto_str = "TCP";
        else if (meta->l3_protocol == 17) proto_str = "UDP";
        else if (meta->l3_protocol == 1) proto_str = "ICMP";
        else if (meta->l3_protocol == 2) proto_str = "IGMP";
        else proto_str = "IPv4";
    } else if (meta->ether_type == 0x86DD) { // IPv6
        if (meta->l3_protocol == 6) proto_str = "TCP";
        else if (meta->l3_protocol == 17) proto_str = "UDP";
        else if (meta->l3_protocol == 58) proto_str = "ICMPv6";
        else proto_str = "IPv6";
    }

    // 2. Construct JSON
    // Escape the attacker-controlled SSID. Worst case each byte expands to the
    // 6-char \uXXXX form, so size the buffer accordingly.
    char ssid_escaped[sizeof(meta->ssid) * 6 + 1];
    json_escape(meta->ssid, ssid_escaped, sizeof(ssid_escaped));

    // Addresses are binary in the metadata; format them here, on the logger
    // thread, and only for packets that are actually sent (sampled).
    char src_ip[INET6_ADDRSTRLEN], dest_ip[INET6_ADDRSTRLEN];
    addr_to_str(meta->ip_version, meta->src_addr, src_ip);
    addr_to_str(meta->ip_version, meta->dest_addr, dest_ip);

    char json_buffer[4096];
    snprintf(json_buffer, sizeof(json_buffer), 
        "{"
        "\"src_mac\": \"%02X:%02X:%02X:%02X:%02X:%02X\","
        "\"dest_mac\": \"%02X:%02X:%02X:%02X:%02X:%02X\","
        "\"src_ip\": \"%s\","
        "\"dest_ip\": \"%s\","
        "\"type\": \"%s\","
        "\"subtype\": \"%s\","
        "\"src_port\": %d,"
        "\"dest_port\": %d,"
        "\"tcp_flags\": %d,"
        "\"size\": %d,"
        "\"is_monitor\": %d,"
        "\"signal_dbm\": %d,"
        "\"channel\": %d,"
        "\"ssid\": \"%s\""
        "}",
        meta->src_mac[0], meta->src_mac[1], meta->src_mac[2], meta->src_mac[3], meta->src_mac[4], meta->src_mac[5],
        meta->dest_mac[0], meta->dest_mac[1], meta->dest_mac[2], meta->dest_mac[3], meta->dest_mac[4], meta->dest_mac[5],
        src_ip,
        dest_ip,
        proto_str,
        subtype_str, 
        meta->src_port,
        meta->dest_port,
        meta->tcp_flags,
        meta->packet_size,
        meta->is_monitor_mode,
        meta->signal_dbm,
        meta->channel,
        ssid_escaped
    );

    // 3. Send
    sendto(sockfd, json_buffer, strlen(json_buffer), 0, 
           (const struct sockaddr *)&server_addr, sizeof(server_addr));
}

void send_udp_json(const char* json)
{
    if (sockfd < 0 || !json) {
        return;
    }
    sendto(sockfd, json, strlen(json), 0,
           (const struct sockaddr *)&server_addr, sizeof(server_addr));
}

void close_udp_sender()
{
    if (sockfd >= 0) {
        close(sockfd);
        sockfd = -1;
    }
}