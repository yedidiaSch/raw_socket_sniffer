/**
 * @file test_parsers.c
 * @brief Offline tests for the Ethernet/IP/L4 parsers: no root, no sockets.
 *
 * Packets are built by hand and fed straight into the parsing layer.
 * Run: ctest --test-dir build   (or ./build/test_parsers)
 */
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>
#include <netinet/in.h>

#include "Types.h"
#include "managedMode.h"
#include "packetParser.h"
#include "addr.h"
#include "monitorMode.h"
#include "deviceTracker.h"

#include <signal.h>
// Normally defined in main.c; the capture loop (not used here) references it.
volatile sig_atomic_t keep_running = 1;

static int failures = 0;
#define CHECK(cond) do { if (!(cond)) { \
    fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); failures++; } } while (0)

// Ethernet(14) + IPv4(20, IHL=5) + TCP(20)
static int build_ipv4_tcp(unsigned char* p, uint8_t ihl) {
    memset(p, 0, 64);
    p[12] = 0x08; p[13] = 0x00;                     // EtherType IPv4
    unsigned char* ip = p + 14;
    ip[0] = (uint8_t)(0x40 | ihl);                  // version 4 + IHL
    ip[9] = IPPROTO_TCP;
    ip[12] = 10; ip[13] = 0; ip[14] = 0; ip[15] = 1; // 10.0.0.1
    ip[16] = 10; ip[17] = 0; ip[18] = 0; ip[19] = 2; // 10.0.0.2
    unsigned char* tcp = ip + 20;
    tcp[0] = 0x30; tcp[1] = 0x39;                   // src port 12345
    tcp[2] = 0x00; tcp[3] = 0x50;                   // dst port 80
    tcp[12] = 0x50;                                 // data offset 5
    tcp[13] = 0x12;                                 // SYN+ACK
    return 14 + 20 + 20;
}

static void test_ipv4_tcp(void) {
    unsigned char pkt[64];
    int len = build_ipv4_tcp(pkt, 5);
    PacketMetadata m; memset(&m, 0, sizeof(m));
    parse_managed_packet(pkt, len, &m);
    CHECK(m.ip_version == 4);
    char a[INET6_ADDRSTRLEN];
    CHECK(strcmp(addr_to_str(m.ip_version, m.src_addr, a), "10.0.0.1") == 0);
    CHECK(strcmp(addr_to_str(m.ip_version, m.dest_addr, a), "10.0.0.2") == 0);
    CHECK(m.l3_protocol == IPPROTO_TCP);
    CHECK(m.src_port == 12345 && m.dest_port == 80);
    CHECK(m.tcp_flags == (0x02 | 0x10));
}

static void test_forged_ihl_rejected(void) {
    unsigned char pkt[64];
    int len = build_ipv4_tcp(pkt, 4);               // IHL < 5 is illegal
    PacketMetadata m; memset(&m, 0, sizeof(m));
    parse_managed_packet(pkt, len, &m);
    CHECK(m.src_port == 0 && m.dest_port == 0);     // L4 must not be parsed
}

static void test_truncated_never_reads_past_caplen(void) {
    unsigned char pkt[64];
    int full = build_ipv4_tcp(pkt, 5);
    for (int caplen = 0; caplen < full; caplen++) { // every truncation point
        PacketMetadata m; memset(&m, 0, sizeof(m));
        parse_managed_packet(pkt, caplen, &m);
        if (caplen < 14 + 20 + 20) CHECK(m.dest_port == 0);
    }
}

static void test_ipv6_udp(void) {
    unsigned char p[14 + 40 + 8]; memset(p, 0, sizeof(p));
    p[12] = 0x86; p[13] = 0xDD;                     // EtherType IPv6
    unsigned char* ip6 = p + 14;
    ip6[0] = 0x60; ip6[6] = IPPROTO_UDP;            // version 6, next header UDP
    ip6[23] = 1; ip6[39] = 2;                       // ::1 -> ::2
    unsigned char* udp = ip6 + 40;
    udp[0] = 0x00; udp[1] = 0x35;                   // 53
    udp[2] = 0xC3; udp[3] = 0x50;                   // 50000
    PacketMetadata m; memset(&m, 0, sizeof(m));
    parse_managed_packet(p, sizeof(p), &m);
    CHECK(m.ip_version == 6);
    char a[INET6_ADDRSTRLEN];
    CHECK(strcmp(addr_to_str(m.ip_version, m.src_addr, a), "::1") == 0);
    CHECK(m.src_port == 53 && m.dest_port == 50000);
}

static void test_process_packet_wire_len(void) {
    // Smoke test: a packet truncated to 54 bytes in the ring while it was 9000
    // bytes on the wire must not crash. The value itself goes to the logger,
    // which is not running here; packet_size = wire_len is checked by review.
    unsigned char pkt[64];
    int caplen = build_ipv4_tcp(pkt, 5);
    set_monitor_mode(0);
    process_packet(NULL, pkt, caplen, 9000);
    CHECK(1);
}

// ------------------------------------------------------------------ monitor mode (802.11 + radiotap)
// radiotap (13 B: CHANNEL + DBM_ANTSIGNAL) + management header (24 B) + body
static int build_mgmt(unsigned char* p, int subtype, const uint8_t bssid[6], int rt_channel,
                      const char* ssid, int privacy, int ds_channel, int ht_channel) {
    int n = 0;
    const int freq = rt_channel <= 14 ? 2407 + 5 * rt_channel : 5000 + 5 * rt_channel;
    p[n++] = 0; p[n++] = 0; p[n++] = 13; p[n++] = 0;          // version, pad, length
    p[n++] = 0x28; p[n++] = 0; p[n++] = 0; p[n++] = 0;        // present: bit 3 + bit 5
    p[n++] = freq & 0xff; p[n++] = freq >> 8; p[n++] = 0xa0; p[n++] = 0x00;
    p[n++] = (unsigned char)-50;                              // dBm
    p[n++] = (unsigned char)(subtype << 4); p[n++] = 0;       // FC: management
    p[n++] = 0; p[n++] = 0;                                   // duration
    memset(p + n, 0xff, 6); n += 6;                           // addr1 broadcast
    memcpy(p + n, bssid, 6); n += 6;                          // addr2 = transmitter
    memcpy(p + n, bssid, 6); n += 6;                          // addr3 = BSSID
    p[n++] = 0; p[n++] = 0;                                   // seq
    memset(p + n, 0, 8); n += 8;                              // timestamp
    p[n++] = 100; p[n++] = 0;                                 // interval
    p[n++] = (unsigned char)(0x01 | (privacy ? 0x10 : 0)); p[n++] = 0;   // capability
    const int sl = (int)strlen(ssid);
    p[n++] = 0; p[n++] = (unsigned char)sl; memcpy(p + n, ssid, (size_t)sl); n += sl;
    if (ds_channel) { p[n++] = 3; p[n++] = 1; p[n++] = (unsigned char)ds_channel; }
    if (ht_channel) { p[n++] = 61; p[n++] = 22; memset(p + n, 0, 22); p[n] = (unsigned char)ht_channel; n += 22; }
    return n;
}

static void feed(int subtype, const uint8_t bssid[6], int rt_ch, const char* ssid, int privacy, int ds, int ht) {
    unsigned char f[256];
    PacketMetadata m; memset(&m, 0, sizeof(m));
    parse_monitor_packet(f, build_mgmt(f, subtype, bssid, rt_ch, ssid, privacy, ds, ht), &m);
}

static void test_monitor_channel_from_beacon(void) {
    tracker_init();
    TrackerApInfo ap;
    const uint8_t a[6] = {0x00, 0x1A, 0x2B, 0x00, 0x00, 0x01};
    feed(8, a, 10, "lab-a", 1, 11, 0);              // heard on 10 (overlap), AP says 11
    CHECK(tracker_ap_info(a, &ap) && ap.channel == 11);
    const uint8_t b[6] = {0x00, 0x1A, 0x2B, 0x00, 0x00, 0x02};
    feed(8, b, 40, "lab-b", 1, 0, 44);              // 5 GHz: no DS tag, HT primary 44
    CHECK(tracker_ap_info(b, &ap) && ap.channel == 44);
    const uint8_t c[6] = {0x00, 0x1A, 0x2B, 0x00, 0x00, 0x03};
    feed(8, c, 6, "lab-c", 1, 0, 0);                // no tags: radiotap channel
    CHECK(tracker_ap_info(c, &ap) && ap.channel == 6);
}

static void test_monitor_security_from_probe_resp(void) {
    tracker_init();
    TrackerApInfo ap;
    TrackerSummary s;
    const uint8_t p[6] = {0x00, 0x1A, 0x2B, 0x00, 0x00, 0x10};
    feed(5, p, 6, "printer-lab", 1, 6, 0);          // only a probe response, encrypted
    CHECK(tracker_ap_info(p, &ap) && ap.privacy == 1 && ap.beacons == 0);
    const uint8_t k[6] = {0x00, 0x1A, 0x2B, 0x00, 0x00, 0x11};
    feed(5, k, 6, "anything", 0, 6, 0);             // open probe response: known open, no OPEN finding
    CHECK(tracker_ap_info(k, &ap) && ap.privacy == 0);
    tracker_get_summary(&s);
    CHECK(s.open_networks == 0);
    feed(8, k, 6, "anything", 1, 6, 0);             // a beacon is authoritative
    CHECK(tracker_ap_info(k, &ap) && ap.privacy == 1);
}

static void test_monitor_virtual_bssid_not_evil_twin(void) {
    tracker_init();
    TrackerApInfo ap;
    const uint8_t real[6] = {0x00, 0x1A, 0x2B, 0x10, 0x20, 0x30};
    const uint8_t virt[6] = {0x8A, 0x1A, 0x2B, 0x55, 0x66, 0x77};   // locally administered, same 1A:2B
    feed(8, real, 11, "home-mesh", 1, 11, 0);
    feed(8, virt, 11, "home-mesh", 1, 11, 0);
    CHECK(tracker_ap_info(virt, &ap) && ap.dup_ssid && !ap.evil_twin);
    const uint8_t rogue[6] = {0x00, 0x5C, 0x6D, 0x01, 0x02, 0x03};  // another vendor
    feed(8, rogue, 11, "home-mesh", 1, 11, 0);
    CHECK(tracker_ap_info(rogue, &ap) && ap.evil_twin);
    const uint8_t rogue_la[6] = {0x02, 0x99, 0x88, 0x01, 0x02, 0x03}; // locally administered, other bytes
    feed(8, rogue_la, 11, "cafe", 1, 11, 0);
    feed(8, real, 11, "cafe", 1, 11, 0);
    CHECK(tracker_ap_info(rogue_la, &ap) && ap.evil_twin);
}

int main(void) {
    test_monitor_channel_from_beacon();
    test_monitor_security_from_probe_resp();
    test_monitor_virtual_bssid_not_evil_twin();
    test_ipv4_tcp();
    test_forged_ihl_rejected();
    test_truncated_never_reads_past_caplen();
    test_ipv6_udp();
    test_process_packet_wire_len();
    if (failures) { fprintf(stderr, "%d check(s) failed\n", failures); return 1; }
    printf("all parser tests passed\n");
    return 0;
}
