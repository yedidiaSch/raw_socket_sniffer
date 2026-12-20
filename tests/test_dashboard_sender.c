/**
 * @file test_dashboard_sender.c
 * @brief Endpoint parsing and a real round trip over an abstract Unix socket.
 *
 * No root needed. Abstract sockets live in the network namespace, so the name
 * includes the PID to stay unique when tests run in parallel.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include "dashboard_sender.h"

volatile sig_atomic_t keep_running = 1;   // referenced by the core library

static int failures = 0;
#define CHECK(cond) do { if (!(cond)) { \
    fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); failures++; } } while (0)

static void test_parse(void) {
    struct sockaddr_storage ss;
    unsigned len = 0;
    int port = -1;

    CHECK(dashboard_parse_endpoint("unix:@abc", &ss, &len, &port) == AF_UNIX);
    struct sockaddr_un* un = (struct sockaddr_un*)&ss;
    CHECK(un->sun_path[0] == '\0' && memcmp(un->sun_path + 1, "abc", 3) == 0);
    CHECK(len == offsetof(struct sockaddr_un, sun_path) + 1 + 3);   // no terminator
    CHECK(port == 0);

    CHECK(dashboard_parse_endpoint("unix:/tmp/x.sock", &ss, &len, &port) == AF_UNIX);
    CHECK(strcmp(un->sun_path, "/tmp/x.sock") == 0);

    CHECK(dashboard_parse_endpoint("udp:10.0.0.7:5005", &ss, &len, &port) == AF_INET);
    struct sockaddr_in* in = (struct sockaddr_in*)&ss;
    CHECK(port == 5005 && ntohs(in->sin_port) == 5005 && len == sizeof(*in));
    CHECK(in->sin_addr.s_addr == htonl(0x0A000007));

    // Rejected specs.
    const char* bad[] = { NULL, "", "unix:", "unix:@", "udp:1.2.3.4", "udp::5005",
                          "udp:1.2.3.4:0", "udp:1.2.3.4:70000", "udp:1.2.3.4:50x",
                          "udp:not-an-ip:5005", "tcp:1.2.3.4:5005", "/tmp/x.sock" };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
        CHECK(dashboard_parse_endpoint(bad[i], &ss, &len, &port) == -1);

    char longpath[200];
    memset(longpath, 'a', sizeof(longpath) - 1);
    longpath[sizeof(longpath) - 1] = '\0';
    memcpy(longpath, "unix:/", 6);
    CHECK(dashboard_parse_endpoint(longpath, &ss, &len, &port) == -1);   // > sun_path
}

static void test_round_trip_and_no_listener(void) {
    char name[64], spec[80];
    snprintf(name, sizeof(name), "sniffer-test-%d", (int)getpid());
    snprintf(spec, sizeof(spec), "unix:@%s", name);

    // Sending before anyone listens must not block or fail loudly: just count.
    CHECK(init_dashboard_sender(spec) == 0);
    CHECK(dashboard_udp_port() == 0);
    send_dashboard_json("{\"early\":1}");
    CHECK(dashboard_send_drops() == 1);

    // Bind the receiver (what the Python dashboard does), then send for real.
    int rx = socket(AF_UNIX, SOCK_DGRAM, 0);
    struct sockaddr_un a = { .sun_family = AF_UNIX };
    memcpy(a.sun_path + 1, name, strlen(name));
    socklen_t alen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + strlen(name));
    CHECK(bind(rx, (struct sockaddr*)&a, alen) == 0);

    send_dashboard_json("{\"msg_type\":\"net_summary\",\"pkts\":42}");
    char buf[256];
    ssize_t n = recv(rx, buf, sizeof(buf) - 1, MSG_DONTWAIT);
    CHECK(n > 0);
    if (n > 0) {
        buf[n] = '\0';
        CHECK(strcmp(buf, "{\"msg_type\":\"net_summary\",\"pkts\":42}") == 0);
    }
    CHECK(dashboard_send_drops() == 1);

    // Receiver never reads: the queue fills, and sends must still return at
    // once (MSG_DONTWAIT) and be counted, instead of stalling the capture loop.
    for (int i = 0; i < 5000; i++) send_dashboard_json("{\"x\":1}");
    CHECK(dashboard_send_drops() > 1);

    close(rx);
    close_dashboard_sender();

    CHECK(init_dashboard_sender("udp:127.0.0.1:5999") == 0);
    CHECK(dashboard_udp_port() == 5999);
    close_dashboard_sender();
    CHECK(init_dashboard_sender("nonsense") == -1);
}

int main(void) {
    test_parse();
    test_round_trip_and_no_listener();
    if (failures) { fprintf(stderr, "%d check(s) failed\n", failures); return 1; }
    printf("all dashboard-sender tests passed\n");
    return 0;
}
