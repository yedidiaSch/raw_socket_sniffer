# NDR branch: high-rate network sensor

Goal: take the Ethernet (managed-mode) path from "sniffer" to a **network detection sensor**. It should hold line rate on multiple cores, keep per-flow state, and detect attacks. WiFi monitor mode stays as is (it runs at tens of Mbps, so the fast path does not apply there).

Each phase starts with a measurement and ends with a before/after number.

## Phase A: Measure (baseline)
- [ ] Counters: pps, Mbps, kernel drops (`PACKET_STATISTICS`), logger drops, CPU per thread
- [ ] Test bed: two netns + veth (same layout as StreamLab `tools/netns`)
- [ ] Load: `tcpreplay --topspeed`, `trafgen`/`pktgen` for small-packet rate (see "Test data")
- [ ] Result: the pps where the current pipeline starts dropping, and which stage drops first

## Phase B: Fix the hot path
- [x] Flow table in C: 5-tuple hash, binary IPs (no `inet_ntop` per packet), idle timeout (`analysis/flowTable.c`)
- [x] Dashboard gets **per-second summaries** (top flows/talkers, protocol mix) plus a sampled packet log, not one JSON per packet (old P5) (`analysis/netStats.c`)
- [x] `-O3` + LTO; optional `-march=native` (hardware CRC32 hash)
- [x] `TPACKET_V3` block-based RX (old P4) (`core/mmapSniffer.c`)
- [x] `PACKET_FANOUT_HASH` across N capture threads, flow-consistent; one flow table per thread
- [x] Control thread: summary, top-N, JSON and sending moved off the capture threads; flow deltas cross over a lock-free SPSC ring (`common/spscRing.h`)
- [x] Incremental, time-paced table sweep (deltas + expiry) instead of a once-per-second full scan

## Phase C: AF_XDP + XDP
- [ ] AF_XDP capture backend next to PACKET_MMAP
- [ ] XDP pre-filter: drop the dashboard's own UDP in the driver, blocklist map

## Phase D: Detection
| Detector | Signal |
|---|---|
| Port scan | One source → many ports/hosts in a short window |
| SYN flood | SYN vs. completed handshakes per destination |
| DNS tunneling | Query name length + entropy, TXT volume per domain |
| C2 beaconing | Periodic outbound connections (low inter-arrival jitter) |
| TLS fingerprint | ClientHello → JA4-style fingerprint |
| ARP spoofing | IP ↔ MAC binding changes |

## Phase E (later): Flight recorder
- [ ] Rolling PCAP ring on disk (io_uring) and "give me the last N minutes" on an alert

## Test data
Synthetic dashboard data (`python/web/simulate.py`) only covers the WiFi UI. It skips the C engine entirely, so it cannot test the NDR path. Use three layers:

1. **Rate (stress):** `trafgen`/kernel `pktgen` (64 B packets, millions of pps) and `tcpreplay --topspeed --loop` over veth.
2. **Labeled scenarios (ground truth per detector):** scripts that write PCAPs with known attacks (scapy): scan, SYN flood, DNS tunnel, beaconing, ARP spoof, mixed with benign background. Every detector gets a "must fire / must stay silent" test.
3. **Real-world realism:** public captures with labels, such as CIC-IDS2017 / CSE-CIC-IDS2018 (labeled attacks), CTU-13 (botnets), MAWI (anonymized backbone traces, real traffic mix), and malware-traffic-analysis.net (real C2). Captures stay out of git (`*.pcap` ignored).

This mix of rate, ground truth and realism covers what the tests need. Synthetic data on its own is not enough for detection, because it only contains the patterns you already thought of.

## Results

### Phase B: data/control split + hot-path cleanup (2026-12-19)
Measured with `bench/bench_pipeline` (offline, no root). Synthetic 64-byte IPv4/TCP packets go through `process_packet()` exactly as in the capture loop, including the every-256-packets report check. i5-13420H, single capture thread, logger running.

| | Before | After |
|---|---|---|
| Capture thread, 4,096 active flows | ~250 ns/pkt (~3.9 Mpps) | **~32 ns/pkt (~31 Mpps)** |
| Capture thread, 65,536 active flows | (not measured) | ~59 ns/pkt (~17 Mpps); the 4 MB flow table no longer fits in L2 |
| Reaching the dashboard (5 M packets) | 449 k JSON datagrams (**9%**); the rest dropped in the logger queue, so rates and talkers were wrong | 1 summary/s with **exact** counts, plus up to 50 sampled packets/s |
| Per-packet work removed | memset + 2× `inet_ntop` + mutex/cond + 150 B copy + JSON + `sendto` | binary 5-tuple + one flow-table probe (one cache line) |

What the summary contains: rate (pps/Mbps), totals, active flows, flows not tracked because the table was full, kernel ring drops (`PACKET_STATISTICS`), protocol mix, top 10 talkers and top 10 flows for the last second.

Known limit (fixed in the next step, below): the report scanned the whole flow table on the capture thread once per second.

### Phase B, part 2: multi-core engine (2026-12-20)
```
 NIC ─► kernel ─► PACKET_FANOUT_HASH (symmetric flow hash)
                    ├─► socket 0 ─► TPACKET_V3 ring ─► worker 0 ─► flow table 0 ─┐
                    ├─► socket 1 ─► TPACKET_V3 ring ─► worker 1 ─► flow table 1 ─┤ flow deltas
                    └─► ...                                                      │ (SPSC rings)
                                                                                 ▼
                     sampled packets (≤50/s) ─► logger thread      control thread: merge, top-N,
                                                      │            JSON, kernel stats, 1 Hz
                                                      └──────► Unix socket ◄──┘ ─► dashboard
```
- **Single owner.** A flow table is touched only by the worker that owns it. Fanout's symmetric hash sends both directions of a connection to the same worker, so no flow is split across tables.
- **No locks on the hot path.** Counters are cumulative and published with relaxed atomic stores (plain moves on x86); the control thread subtracts its previous snapshot. Flow deltas go through one SPSC ring per worker (release/acquire on the indices only, head and tail on separate cache lines).
- **No once-per-second pause.** Each tick (one per ring block, or per idle poll) sweeps a slice of the table sized by elapsed time, at most 2048 slots. A flow's last delta is always sent before the flow is expired.
- **Sizing.** Delta ring = 2× table capacity per worker (a full sweep fits even if the control thread is a second late). Merge table = 2× the workers' combined capacity (stays at most half full).

Measured with `bench/bench_pipeline` (same threads as the engine, no NIC), i5-13420H (4 P-cores + 4 E-cores, 12 MB L3), 64-byte packets, no logger:

| Workers | Flows per worker | ns/pkt per worker | Total Mpps | Delta drops |
|---|---|---|---|---|
| 1 | 4,096 | 32 | 31 | 0 |
| 2 | 4,096 | 32 | 60 | 0 |
| 4 | 4,096 | 35 | **~105** | 0 |
| 1 | 65,536 | 61 | 16 | 0 |
| 4 | 65,536 | 130–170 | 23–30 | 0 |

- Small working sets scale almost linearly. With 4 × 4 MB tables (16 MB) the tables no longer fit in the 12 MB L3, so every lookup goes to DRAM and per-thread speed drops: a memory-bound workload, not a locking problem. Smaller per-worker tables, prefetching a batch of packets' buckets, or a compact key would be the next levers.
- Worst single tick observed on a capture thread: 12–112 µs (it includes OS preemption noise), versus 340–850 µs for the whole-table pass the old loop did every second.
- Tests: a randomized sweep test against a model (no delta lost or doubled across expiry and backward shifts), and a ThreadSanitizer test with 4 workers and a concurrent control thread (exact packet totals in both counters and flow deltas). TSan catches a plain (non-atomic) counter write; it did **not** catch a deliberately relaxed publish in the SPSC ring, so that ordering is covered by review, not by the test.
- Not measured yet: a live multi-core run on a real NIC (needs root and a traffic source; see Phase A).

## Dashboard transport (IPC)
Was: JSON over UDP to 127.0.0.1:5005. **Now: a Linux abstract Unix datagram socket, `unix:@sniffer-dashboard`** (done 2026-12-20). After Phase B the volume is ~1 summary plus ≤50 samples per second, so IPC speed no longer matters. What matters is behavior:

| Option | Pros | Cons |
|---|---|---|
| UDP localhost (before; still available) | Simple; also works remote (Pandion `cluster.yaml`) | Silent drops; **the sniffer sees its own traffic when capturing `lo`** (needs the feedback guard); ~64 KB datagram cap |
| **Unix datagram socket** (now the default) | Not on any network interface, so it is invisible to the capture; reliable and ordered locally; no dependency | Local only |
| ZeroMQ PUB/SUB | Many subscribers, reconnects, works over TCP for a remote collector | libzmq + pyzmq dependency and an extra I/O thread; more than this volume needs |

Decision: Unix datagram socket as the default, UDP kept as `--dashboard udp:HOST:PORT` for a remote dashboard, ZeroMQ only when a sensor feeds several remote consumers.

How it is used:
- Same endpoint spec on both sides: `unix:@NAME` (abstract, no file to clean up), `unix:/PATH`, or `udp:HOST:PORT`. The sniffer takes `--dashboard`; the web server, TUI and simulator take `--dashboard` or `$SNIFFER_DASHBOARD`.
- Sends use `MSG_DONTWAIT`: a full Unix receive queue would otherwise block the capture thread (UDP just drops). Failed sends are counted and reported as `dashboard_drops` in `net_summary`.
- The feedback-loop guard in the parser is active only with the UDP transport.
- Abstract sockets are per network namespace: the sniffer and the dashboard must be in the same one (the normal case). Root can send to a socket bound by a normal user, so the dashboard does not need sudo.
