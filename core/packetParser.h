/**
 * @file packetParser.h
 * @brief Main entry point for packet processing.
 *
 * This module acts as a dispatcher. It analyzes the raw packet buffer
 * to determine the mode of operation (Monitor Mode vs Managed Mode)
 * and delegates processing to the appropriate module.
 */

#ifndef PACKETPARSER_H
#define PACKETPARSER_H

#include "netStats.h"

/**
 * @brief Sets the operation mode for packet parsing.
 * @param enabled 1 for Monitor Mode, 0 for Managed Mode.
 */
void set_monitor_mode(int enabled);

/**
 * @brief Analyzes a raw packet and dispatches it to the correct handler.
 *
 * If monitor mode is enabled, it calls the Monitor Mode handler.
 * Otherwise, it assumes Ethernet framing (Managed Mode) and calls the Managed Mode handler.
 *
 * @param w        The calling capture worker's statistics state (managed mode);
 *                 NULL in monitor mode or when statistics are not initialized.
 * @param buffer   Pointer to the start of the packet data (Zero-Copy safe).
 * @param caplen   Bytes actually present in `buffer` (bounded by the ring frame size).
 * @param wire_len Original length of the packet on the wire; used for statistics.
 *                 Can exceed caplen when the packet was truncated to fit the frame.
 */
void process_packet(NsWorker* w, const unsigned char* buffer, int caplen, int wire_len);

#endif // PACKETPARSER_H