# NDR branch: high-rate network sensor

Goal: take the Ethernet (managed-mode) path from "sniffer" to a **network detection sensor**. It should hold line rate on multiple cores, keep per-flow state, and detect attacks. WiFi monitor mode stays as is (it runs at tens of Mbps, so the fast path does not apply there).

Each phase starts with a measurement and ends with a before/after number.

## Phase A: Measure (baseline)
- [ ] Counters: pps, Mbps, kernel drops (`PACKET_STATISTICS`), logger drops, CPU per thread
- [ ] Test bed: two netns + veth (same layout as StreamLab `tools/netns`)
- [ ] Load: `tcpreplay --topspeed`, `trafgen`/`pktgen` for small-packet rate (see "Test data")
- [ ] Result: the pps where the current pipeline starts dropping, and which stage drops first

## Phase B: Fix the hot path
- [ ] Flow table in C: 5-tuple hash, binary IPs (no `inet_ntop` per packet), idle timeout
- [ ] Dashboard gets **per-second summaries** (top flows/talkers, protocol mix) plus a sampled packet log, not one JSON per packet (old P5)
- [ ] Lock-free SPSC ring between capture and analysis threads (replaces mutex per packet)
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
