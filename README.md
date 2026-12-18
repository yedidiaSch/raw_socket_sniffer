# Raw Socket Sniffer: Network & WiFi Analyzer

![Platform](https://img.shields.io/badge/platform-Linux-green.svg)
![Language](https://img.shields.io/badge/core-C11-blue.svg)
![License](https://img.shields.io/badge/license-MIT-blue.svg)

A Linux packet analyzer with a zero-copy capture engine written in C. It parses Ethernet/IPv4/IPv6/TCP/UDP/ICMP and raw 802.11 (Radiotap) frames, and runs a stateful WiFi security analysis. A live web dashboard (or a terminal UI) shows the results.

## Features

### Capture engine (C)
- **Zero-copy capture:** `PACKET_MMAP` RX ring (`TPACKET_V2`) shared with the kernel. Frames are handed back and forth with acquire/release ordering on `tp_status`.
- **Crash-safe promiscuous mode:** enabled as a socket membership (`PACKET_MR_PROMISC`), so the kernel reverts it even if the process is killed.
- **Bounded, allocation-free logging:** a pre-allocated node pool feeds a logger thread that ships JSON over UDP to the dashboard.

### Managed mode (Ethernet)
- Full L2 to L4 parsing: Ethernet II, IPv4 (IHL validated), IPv6, TCP flags, UDP, ICMP/ICMPv6.
- Parsers only read the captured bytes and never dereference misaligned headers. Bandwidth statistics use the real on-the-wire length.

### Monitor mode (802.11)
- Radiotap parsing: variable length, extended present words, field alignment, 2.4/5/6 GHz channels.
- Beacons, probe requests/responses, deauth frames, and EAPOL handshake detection at the exact LLC/SNAP offset.
- **Security analysis** (`analysis/deviceTracker.c`): device inventory, evil-twin and duplicate-SSID detection, open networks, hidden/karma APs, deauth floods, and clients leaking saved networks through probe requests.

### Dashboards
- **Web** (`python/web/`): FastAPI + WebSocket, with live RSSI charts, a channel map, the AP/client inventory, and threats.
- **Terminal** (`python/app.py`): a `rich` TUI.
- **No hardware needed for UI work:** `python/web/simulate.py` feeds the dashboard synthetic WiFi data.

## Quick start

```bash
sudo apt install build-essential cmake aircrack-ng python3-venv
./build_and_run.sh          # builds, picks interface/mode, launches the dashboard
```

Manual:
```bash
cmake -S . -B build && cmake --build build
sudo ./build/Sniffer <interface>                    # managed or monitor (auto-detected)
python/web/.venv/bin/python python/web/server.py    # http://127.0.0.1:8080
```

## Tests

Offline parser tests, no root needed, built with AddressSanitizer and UBSan:
```bash
cmake -S . -B build && cmake --build build && ctest --test-dir build --output-on-failure
```

## Project structure

```text
Sniffer/
├── main.c                  # Entry point: signals, mode detection, lifecycle
├── socket/rawSocket.c      # AF_PACKET socket, bind, promiscuous membership
├── core/
│   ├── mmapSniffer.c       # Zero-copy RX ring + capture loop
│   ├── packetParser.c      # Dispatch: managed vs monitor
│   ├── managedMode.c       # Ethernet → IP → L4
│   └── monitorMode.c       # Radiotap + 802.11 + EAPOL
├── layers/                 # Ethernet / network / transport parsers
├── analysis/deviceTracker.c# WiFi inventory + security findings
├── common/                 # Logger thread, UDP/JSON sender, shared types
├── python/
│   ├── app.py …            # Terminal dashboard (rich)
│   └── web/                # Web dashboard + simulator
├── tests/test_parsers.c    # Sanitized offline tests
└── docs/                   # Bug/perf review log, design document (PDF)
```

## Roadmap

The `ndr` branch takes the Ethernet path toward a **high-rate network sensor**: TPACKET_V3 and fanout across cores, a flow table, AF_XDP/XDP, and detection (port scans, SYN floods, DNS tunneling, C2 beaconing, TLS fingerprints).
Review history and fixes: [docs/BUGFIX_PLAN.md](docs/BUGFIX_PLAN.md).

## ⚠️ Disclaimer

For education, network troubleshooting and authorized security research only. Capture only traffic you are permitted to analyze. Capture files (`*.cap`, `*.pcap`) are git-ignored because they can contain real network data.

## License

MIT
