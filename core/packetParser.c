/**
 * @file packetParser.c
 * @brief Implementation of the packet dispatch logic.
 */

#include <string.h>
#include <netinet/in.h>
#include "packetParser.h"
#include "monitorMode.h"
#include "managedMode.h"
#include "logger.h"
#include "dashboard_sender.h"
#include "Types.h"
#include "netStats.h"

// Flag set by main.c based on interface type
static int g_is_monitor_mode = 0;

void set_monitor_mode(int enabled) {
    g_is_monitor_mode = enabled;
}

void process_packet(NsWorker* w, const unsigned char* buffer, int caplen, int wire_len) {
    PacketMetadata meta;
    memset(&meta, 0, sizeof(PacketMetadata));
    // Report the real on-the-wire size: caplen is capped by the ring frame
    // (~2 KB), so using it would under-count bandwidth for large/GRO packets.
    meta.packet_size = wire_len;
    const int size = caplen; // parsers must only ever read caplen bytes

    // --- Dispatch Logic ---
    
    if (g_is_monitor_mode) {
        // Monitor Mode: Expect Radiotap + 802.11 frames
        parse_monitor_packet(buffer, size, &meta);
    } 
    else {
        // Managed Mode: Standard Ethernet/IP packets
        parse_managed_packet(buffer, size, &meta);
    }

    // --- Feedback-loop guard (UDP transport only) ---
    // With the default Unix-socket transport the dashboard traffic never
    // touches an interface. With udp:HOST:PORT, sniffing an interface that
    // carries it would re-capture every emitted message and amplify, so drop
    // datagrams to/from that port before they reach the stats or the logger.
    const int dash_port = dashboard_udp_port();
    if (dash_port && !g_is_monitor_mode && meta.l3_protocol == IPPROTO_UDP &&
        (meta.src_port == dash_port || meta.dest_port == dash_port)) {
        return;
    }

    // --- Final Reporting ---

    if (g_is_monitor_mode) {
        // 802.11 runs at tens of Mbps and the dashboard builds its WiFi
        // inventory and RSSI history from individual frames: keep sending all.
        log_packet(&meta);
        return;
    }

    // Managed mode: data plane / control plane split. Every packet updates
    // the C-side aggregates; only a capped, evenly spread sample is sent
    // to the dashboard for the live stream. Statistics travel in the
    // once-per-second net_summary instead of one JSON per packet.
    if (netstats_observe(w, &meta)) {
        log_packet(&meta);
    }
}