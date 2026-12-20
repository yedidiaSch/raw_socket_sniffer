/**
 * @file dashboard_sender.h
 * @brief Datagram link from the C engine to the dashboard (JSON messages).
 *
 * The endpoint is a small spec string:
 *   unix:@NAME        Linux abstract Unix socket (default; no file, no cleanup)
 *   unix:/PATH        Unix socket bound to a file path
 *   udp:HOST:PORT     UDP over IPv4, for a dashboard on another machine
 *
 * Unix sockets never cross a network interface, so the sniffer cannot capture
 * its own dashboard traffic. UDP stays available for remote dashboards; in that
 * mode the parser drops datagrams to/from the configured port (feedback guard).
 *
 * Sends never block: if the dashboard is slow or absent, the message is dropped
 * and counted (see dashboard_send_drops()).
 */

#ifndef DASHBOARD_SENDER_H
#define DASHBOARD_SENDER_H

#include "Types.h"

#define DASHBOARD_DEFAULT_ENDPOINT "unix:@sniffer-dashboard"

/**
 * @brief Opens the sender for an endpoint spec (NULL means the default).
 * @return 0 on success, -1 on a bad spec or socket error (message on stderr).
 */
int init_dashboard_sender(const char* endpoint);

/** @brief The endpoint spec in use, for logging. */
const char* dashboard_endpoint(void);

/**
 * @brief UDP port of the endpoint, or 0 when the transport is not UDP.
 *        Used by the parser's feedback-loop guard.
 */
int dashboard_udp_port(void);

/** @brief Formats one packet's metadata as JSON and sends it. */
void send_dashboard_metadata(const PacketMetadata* meta);

/** @brief Sends a pre-formatted JSON document (summaries, reports). */
void send_dashboard_json(const char* json);

/** @brief Messages dropped so far (dashboard absent, slow, or send error). */
unsigned long dashboard_send_drops(void);

/** @brief Closes the socket. */
void close_dashboard_sender(void);

/**
 * @brief Parses an endpoint spec without opening anything (exposed for tests).
 * @param addr    Output: a struct sockaddr_storage.
 * @param addrlen Output: the address length to pass to sendto().
 * @param udp_port Output: the UDP port, or 0 for Unix endpoints.
 * @return The socket family (AF_UNIX or AF_INET), or -1 if the spec is invalid.
 */
int dashboard_parse_endpoint(const char* spec, void* addr, unsigned* addrlen, int* udp_port);

#endif // DASHBOARD_SENDER_H
