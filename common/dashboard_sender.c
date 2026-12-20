/**
 * @file dashboard_sender.c
 * @brief Datagram link to the dashboard: Unix socket (default) or UDP.
 */

#define _GNU_SOURCE
#include <errno.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/un.h>
#include "dashboard_sender.h"
#include "Types.h"
#include "addr.h"

static int sockfd = -1;
static struct sockaddr_storage dest_addr;
static socklen_t dest_len;
static int udp_port;
static char endpoint_spec[128];
static atomic_ulong send_drops;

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

int dashboard_parse_endpoint(const char* spec, void* addr_out, unsigned* addrlen, int* port_out)
{
    struct sockaddr_storage* ss = addr_out;
    memset(ss, 0, sizeof(*ss));
    *port_out = 0;
    if (!spec) return -1;

    if (strncmp(spec, "unix:", 5) == 0) {
        const char* path = spec + 5;
        struct sockaddr_un* un = (struct sockaddr_un*)ss;
        size_t n = strlen(path);
        un->sun_family = AF_UNIX;
        if (path[0] == '@') {
            // Abstract namespace: sun_path[0] = '\0', the name follows, and
            // the address length (not a terminator) marks where it ends.
            n -= 1;
            if (n == 0 || n > sizeof(un->sun_path) - 1) return -1;
            memcpy(un->sun_path + 1, path + 1, n);
            *addrlen = (unsigned)(offsetof(struct sockaddr_un, sun_path) + 1 + n);
        } else {
            if (n == 0 || n > sizeof(un->sun_path) - 1) return -1;
            memcpy(un->sun_path, path, n);
            *addrlen = (unsigned)(offsetof(struct sockaddr_un, sun_path) + n + 1);
        }
        return AF_UNIX;
    }

    if (strncmp(spec, "udp:", 4) == 0) {
        char host[64];
        const char* colon = strrchr(spec + 4, ':');
        if (!colon) return -1;
        size_t hn = (size_t)(colon - (spec + 4));
        if (hn == 0 || hn >= sizeof(host)) return -1;
        memcpy(host, spec + 4, hn);
        host[hn] = '\0';
        char* end = NULL;
        long port = strtol(colon + 1, &end, 10);
        if (*end != '\0' || port < 1 || port > 65535) return -1;

        struct sockaddr_in* in = (struct sockaddr_in*)ss;
        in->sin_family = AF_INET;
        in->sin_port = htons((uint16_t)port);
        if (inet_pton(AF_INET, host, &in->sin_addr) != 1) return -1;
        *addrlen = sizeof(*in);
        *port_out = (int)port;
        return AF_INET;
    }
    return -1;
}

int init_dashboard_sender(const char* endpoint)
{
    if (!endpoint) endpoint = DASHBOARD_DEFAULT_ENDPOINT;
    unsigned len = 0;
    int port = 0;
    int family = dashboard_parse_endpoint(endpoint, &dest_addr, &len, &port);
    if (family < 0) {
        fprintf(stderr, "[ERROR] Bad dashboard endpoint '%s' "
                        "(use unix:@NAME, unix:/PATH or udp:HOST:PORT)\n", endpoint);
        return -1;
    }
    if ((sockfd = socket(family, SOCK_DGRAM | SOCK_CLOEXEC, 0)) < 0) {
        perror("dashboard socket");
        return -1;
    }
    dest_len = len;
    udp_port = port;
    snprintf(endpoint_spec, sizeof(endpoint_spec), "%s", endpoint);
    atomic_store(&send_drops, 0);
    return 0;
}

const char* dashboard_endpoint(void) { return endpoint_spec; }

int dashboard_udp_port(void) { return udp_port; }

unsigned long dashboard_send_drops(void) { return atomic_load(&send_drops); }

/*
 * MSG_DONTWAIT matters for Unix datagram sockets: unlike UDP, a full receiver
 * queue makes a blocking sendto() wait, and the per-second summary is sent from
 * the capture thread. Without a listener, sendto() fails with ECONNREFUSED or
 * ENOENT; that is counted too and costs nothing else.
 */
static void send_raw(const char* buf, size_t len)
{
    if (sendto(sockfd, buf, len, MSG_DONTWAIT | MSG_NOSIGNAL,
               (const struct sockaddr*)&dest_addr, dest_len) < 0) {
        atomic_fetch_add_explicit(&send_drops, 1, memory_order_relaxed);
    }
}

void send_dashboard_metadata(const PacketMetadata* meta) 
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
    send_raw(json_buffer, strlen(json_buffer));
}

void send_dashboard_json(const char* json)
{
    if (sockfd < 0 || !json) {
        return;
    }
    send_raw(json, strlen(json));
}

void close_dashboard_sender(void)
{
    if (sockfd >= 0) {
        close(sockfd);
        sockfd = -1;
    }
}