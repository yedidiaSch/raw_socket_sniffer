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
- [ ] Lock-free SPSC ring between capture and analysis threads (the mutex now runs only for the 50 sampled packets/s, so this is low priority)
- [ ] `TPACKET_V3` block-based RX (old P4)
- [ ] `PACKET_FANOUT_HASH` across N capture threads, flow-consistent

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

Known limit: the report scans the whole flow table on the capture thread once per second (~0.5 ms at 64k slots). The RX ring was raised to 32 MB to absorb that pause. With fanout (Phase B, last item), each thread will own its own table and a separate thread will merge them.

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
