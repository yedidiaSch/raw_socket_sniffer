#!/usr/bin/env python3
"""
simulate.py — feed the dashboard with synthetic sniffer messages.

Lets you test the web GUI (or the rich TUI) WITHOUT root or a WiFi adapter:
it sends the same JSON messages the C sniffer emits, to the same endpoint
(default unix:@sniffer-dashboard; override with --dashboard or $SNIFFER_DASHBOARD) —
beacons/probes (drive the inventory + RSSI chart) and a periodic
security_report with full aps[]/clients[] + findings (drive the threats panel
and authoritative badges).

Usage:
    # terminal 1
    python server.py
    # terminal 2
    python simulate.py
    # open http://127.0.0.1:8080
"""

import argparse
import json
import os
import random
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import dashboard_endpoint  # noqa: E402

sock, ADDR = None, None

# (bssid, ssid, channel, base_rssi, encrypted)
# Placeholder names and MACs: only the OUI (vendor prefix) is real, because
# vendor/randomized-MAC detection depends on it.
APS = [
    ("44:15:24:00:00:01", "HomeNet", 1, -58, True),
    ("8A:15:24:00:00:02", "HomeNet", 1, -64, True),   # dup SSID (mesh)
    ("DE:AD:BE:EF:00:11", "HomeNet", 6, -70, True),   # different OUI -> evil twin
    ("B0:1F:47:00:00:03", "ISP-Router-1CA3", 2, -80, True),
    ("40:5E:E1:33:33:33", "FreeCafeWifi", 6, -62, False),  # OPEN
    ("10:B6:76:00:00:04", "DIRECT-41-Printer", 11, -55, True),
    ("9C:A3:A9:44:44:44", "", 9, -75, True),           # hidden / karma
]
CLIENTS = [
    ("CC:47:40:00:00:05", "homenet", False),   # real MAC -> leak
    ("5E:B0:23:00:00:06", "", True),            # randomized, broadcast
    ("9C:A3:A9:00:00:07", "NVR-Camera-01", False),
]


def jitter(base):
    return max(-95, min(-30, base + random.randint(-4, 4)))


def send(obj):
    try:
        sock.sendto(json.dumps(obj).encode(), ADDR)
    except (ConnectionRefusedError, FileNotFoundError):
        pass  # dashboard not running (yet): drop, like the C engine does


def send_packets():
    for bssid, ssid, ch, base, enc in APS:
        send({"type": "802.11", "subtype": "BEACON", "src_mac": bssid,
              "dest_mac": "FF:FF:FF:FF:FF:FF",
              "ssid": ssid if ssid else "<HIDDEN>", "channel": ch,
              "signal_dbm": jitter(base), "size": 300, "is_monitor": 1})
    for mac, ssid, rand in CLIENTS:
        send({"type": "802.11", "subtype": "PROBE_REQ", "src_mac": mac,
              "dest_mac": "FF:FF:FF:FF:FF:FF",
              "ssid": ssid if ssid else "[BROADCAST]", "channel": random.randint(1, 11),
              "signal_dbm": jitter(-72), "size": 120, "is_monitor": 1})


def send_security_report(flood):
    aps = []
    for bssid, ssid, ch, base, enc in APS:
        flags = []
        if not enc:
            flags.append("OPEN")
        if ssid == "HomeNet" and bssid.startswith("DE:AD"):
            flags.append("EVIL-TWIN!")
        elif ssid == "HomeNet":
            flags.append("dup-SSID")
        if not ssid:
            flags += ["hidden", "KARMA!"]
        aps.append({"bssid": bssid, "ssid": ssid,
                    "vendor": "demo", "channel": ch,
                    "security": "ENC" if enc else "OPEN",
                    "rssi": base, "beacons": random.randint(5, 50), "flags": flags})
    clients = []
    for mac, ssid, rand in CLIENTS:
        flags = ["rand-MAC"] if rand else (["MAC-LEAK"] if ssid else [])
        clients.append({"mac": mac, "type": "Phone/Laptop", "rssi": -72,
                        "randomized": rand, "probed": [ssid] if ssid else [],
                        "flags": flags})
    findings = [
        "[ALERT] Possible EVIL TWIN: SSID 'HomeNet' on DE:AD:BE:EF:00:11",
        "[WARN]  Open (unencrypted) network 'FreeCafeWifi'",
        "[PRIV]  CC:47:40:00:00:05 leaks saved networks: homenet",
    ]
    if flood:
        findings.insert(0, "[ALERT] Deauthentication flood in progress (37 frames last window).")
    send({"msg_type": "security_report",
          "aps": len(aps), "clients": len(clients),
          "deauth_frames": 37 if flood else 0,
          "open_networks": 1, "evil_twins": 1, "mac_leaks": 1, "karma": 1,
          "deauth_sources": 1 if flood else 0, "deauth_flood": flood,
          "findings": findings,
          "ap_inventory": aps, "client_inventory": clients})


def send_net_summary(t):
    """Synthetic managed-mode summary (same schema the C engine emits)."""
    hosts = ["10.0.0.%d" % n for n in (12, 23, 34, 45, 56)]
    flows = []
    for n, h in enumerate(hosts):
        b = int((5 - n) * 2_000_000 * (1 + 0.3 * random.random()))
        flows.append({"src": h, "dst": "93.184.216.%d" % (10 + n), "sport": 40000 + n,
                      "dport": (443, 80, 53, 22, 8080)[n], "proto": "UDP" if n == 2 else "TCP",
                      "pkts": b // 900, "bytes": b})
    pkts = sum(f["pkts"] for f in flows)
    byts = sum(f["bytes"] for f in flows)
    send({"msg_type": "net_summary", "interval_s": 1.0, "pkts": pkts, "bytes": byts,
          "pps": pkts, "mbps": round(byts * 8 / 1e6, 3),
          "total_pkts": pkts * t, "total_bytes": byts * t,
          "active_flows": 1200 + random.randint(0, 50), "flow_capacity": 65536,
          "flows_untracked": 0, "workers": 4, "delta_drops": 0, "kernel_pkts": pkts, "kernel_drops": random.choice((0, 0, 0, 12)),
          "sampled": 50,
          "protocols": [["TCP", int(pkts * .8), int(byts * .85)], ["UDP", int(pkts * .18), int(byts * .14)],
                        ["ICMP", int(pkts * .02), int(byts * .01)]],
          "talkers": [{"ip": f["src"], "pkts": f["pkts"], "bytes": f["bytes"]} for f in flows],
          "flows": flows})


def main():
    global sock, ADDR
    ap = argparse.ArgumentParser(description="Feed the dashboards synthetic sniffer data")
    ap.add_argument("--dashboard", help="endpoint (default: unix:@sniffer-dashboard)")
    endpoint = dashboard_endpoint.resolve(ap.parse_args().dashboard)
    sock, ADDR = dashboard_endpoint.open_sender(endpoint)
    print(f"Simulating sniffer traffic -> {endpoint}  (Ctrl+C to stop)")
    tick = 0
    while True:
        send_packets()
        if tick % 16 == 0:                      # ~every 5s at 0.3s cadence
            send_security_report(flood=(tick % 64 == 0))  # flood pulse occasionally
        if tick % 3 == 0:                       # ~1 Hz, like the C engine
            send_net_summary(tick // 3 + 1)
        tick += 1
        time.sleep(0.3)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nstopped")
