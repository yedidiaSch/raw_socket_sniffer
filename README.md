# Raw Socket Sniffer: Network & WiFi Analyzer

![Platform](https://img.shields.io/badge/platform-Linux-green.svg)
![Language](https://img.shields.io/badge/core-C11-blue.svg)
![License](https://img.shields.io/badge/license-MIT-blue.svg)

A Linux packet analyzer with a zero-copy capture engine written in C. It parses Ethernet/IPv4/IPv6/TCP/UDP/ICMP and raw 802.11 (Radiotap) frames, and runs a stateful WiFi security analysis. A live web dashboard (or a terminal UI) shows the results.

## Features

### Capture engine (C)
- **Multi-core zero-copy capture:** N worker threads, each with its own `TPACKET_V3` block ring, joined in a `PACKET_FANOUT_HASH` group so the kernel splits traffic by flow. Blocks are handed back and forth with acquire/release ordering on the block status.
- **Crash-safe promiscuous mode:** enabled as a socket membership (`PACKET_MR_PROMISC`), so the kernel reverts it even if the process is killed.
- **Bounded, allocation-free logging:** a pre-allocated node pool feeds a logger thread that ships JSON datagrams to the dashboard over a Unix socket (UDP optional, for a remote dashboard).

### Managed mode (Ethernet)
- Full L2 to L4 parsing: Ethernet II, IPv4 (IHL validated), IPv6, TCP flags, UDP, ICMP/ICMPv6.
- **Data/control split:** every packet updates its worker's own flow table (open addressing, 64-byte entries, no allocation or locks on the hot path). Workers pass flow deltas to a control thread over lock-free SPSC rings; the control thread merges them and sends a once-per-second `net_summary` (rates, protocol mix, top talkers, top flows, drop counters) plus a capped packet sample. About 32 ns per packet per thread, ~105 Mpps with 4 threads in the offline benchmark, see [docs/NDR_PLAN.md](docs/NDR_PLAN.md#results).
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
sudo apt install build-essential cmake python3-venv
./run.sh                    # builds, starts sniffer + web dashboard, opens the browser; Ctrl+C stops both
```

`run.sh` picks the interface of the default route and a free port from 8080. Options:
```bash
./run.sh wlp2s0                 # a specific interface
./run.sh wlp2s0 --workers 2     # anything after the interface goes to the sniffer
./run.sh --tui                  # terminal dashboard instead of the browser
./run.sh --port 8090 --no-browser
./run.sh --monitor              # WiFi analyzer: monitor mode + channel hopping (drops this card's connection)
./run.sh --monitor --channel 6  # stay on one channel
./run.sh --monitor --hop main   # hop 1,6,11 only; --hop 5 / all add 5 GHz; or a list: --hop 1,6,36
./run.sh --monitor --dwell 0.5  # seconds per channel while hopping (default 0.25)
```
`--monitor` needs `iw` and `airmon-ng` (aircrack-ng). Ctrl+C puts the card back in managed mode and restarts
NetworkManager. The interactive `./build_and_run.sh` still works too.

Monitor mode without a WiFi card: replay a radiotap capture (`bench/gen_pcap.py --link radiotap`, or any
monitor-mode pcap) with `./build/Sniffer --backend pcap --pcap wifi.pcap`; the file's link type selects monitor mode.

Manual:
```bash
cmake -S . -B build && cmake --build build
sudo ./build/Sniffer <interface> [--workers N]      # managed or monitor (auto-detected)
python/web/.venv/bin/python python/web/server.py    # http://127.0.0.1:8080
```

The sniffer and the dashboard talk over a Unix datagram socket (`unix:@sniffer-dashboard`), so the dashboard never shows up in the capture and needs no root. For a dashboard on another machine, use UDP on both ends:
```bash
python/web/.venv/bin/python python/web/server.py --dashboard udp:0.0.0.0:5005
sudo ./build/Sniffer <interface> --dashboard udp:<dashboard-ip>:5005
```

## Tests and benchmark

Offline tests: parsers, flow table and sweep (randomized against reference models), dashboard socket (ASan/UBSan), and workers + control thread running concurrently (ThreadSanitizer). No root needed:
```bash
cmake -S . -B build && cmake --build build && ctest --test-dir build --output-on-failure
```

Hot-path benchmark (synthetic packets through the real processing path):
```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build
./build/bench_pipeline 20000000 4096 --workers 4   # packets and flows per worker
```

### Comparing capture methods

Every capture method is a pluggable backend behind one interface (`core/captureBackend.h`) and runs the same processing loop:

| Backend | What it measures | Root |
|---|---|---|
| `mmap_v3` (default) | TPACKET_V3 block rings + PACKET_FANOUT | yes |
| `recvfrom` | baseline: one syscall and one copy per packet | yes |
| `recvmmsg` | baseline: batches of 64 packets per syscall | yes |
| `pcap` | replays a capture file from memory (mmap): analysis capacity, no kernel | no |

```bash
./build/Sniffer --list-backends
python3 bench/gen_pcap.py --packets 2000000 --flows 65536 --size imix --dist zipf --out bench/data/t.pcap
./build/Sniffer --backend pcap --pcap bench/data/t.pcap --workers 4 --loops 10 --stats-json /tmp/run.json
python3 bench/run_bench.py --mode offline-pipeline      # flows/worker 1K..1M x workers 1,2,4
python3 bench/run_bench.py --mode offline-pcap --quick  # packet sizes x flow counts from synthetic pcaps
sudo python3 bench/run_bench.py --mode live-veth --quick  # netns + veth + kernel pktgen, lossless max rate
```
Results land in `bench/results/*.json` (one schema, validated by `bench/schema.py`) and are charted on the dashboard's **Benchmarks** page (`/bench`): throughput by backend and workers, ns/packet against flow count (the memory wall), and worker scaling. Method and caveats: [docs/BENCHMARK.md](docs/BENCHMARK.md).

## Project structure

```text
Sniffer/
├── main.c                  # Entry point: signals, mode detection, lifecycle
├── socket/rawSocket.c      # AF_PACKET socket, bind, promiscuous membership
├── core/
│   ├── captureBackend.c    # Backend registry + shared control loop
│   ├── mmapSniffer.c       # Backend mmap_v3: TPACKET_V3 rings, fanout workers
│   ├── recvBackend.c       # Baselines: recvfrom / recvmmsg
│   ├── pcapBackend.c       # Offline replay of pcap files (no root)
│   ├── packetParser.c      # Dispatch: managed vs monitor
│   ├── managedMode.c       # Ethernet → IP → L4
│   └── monitorMode.c       # Radiotap + 802.11 + EAPOL
├── layers/                 # Ethernet / network / transport parsers
├── analysis/
│   ├── deviceTracker.c     # WiFi inventory + security findings
│   ├── flowTable.c         # Allocation-free open-addressing flow table
│   └── netStats.c          # Managed-mode aggregation, sampling, 1 Hz summary
├── common/                 # Logger thread, dashboard sender (Unix/UDP), SPSC ring, shared types
├── python/
│   ├── app.py …            # Terminal dashboard (rich)
│   └── web/                # Web dashboard + simulator
├── tests/                  # C tests (ASan/UBSan/TSan) + Python tests (tests/python)
├── bench/                  # Hot-path bench, pcap generator, runner, netns/pktgen scripts, results
└── docs/                   # Bug/perf review log, design document (PDF)
```

## Roadmap

The `ndr` branch takes the Ethernet path toward a **high-rate network sensor**: TPACKET_V3 and fanout across cores, a flow table, AF_XDP/XDP, and detection (port scans, SYN floods, DNS tunneling, C2 beaconing, TLS fingerprints).
Review history and fixes: [docs/BUGFIX_PLAN.md](docs/BUGFIX_PLAN.md).

## ⚠️ Disclaimer

For education, network troubleshooting and authorized security research only. Capture only traffic you are permitted to analyze. Capture files (`*.cap`, `*.pcap`) are git-ignored because they can contain real network data.

## License

MIT
