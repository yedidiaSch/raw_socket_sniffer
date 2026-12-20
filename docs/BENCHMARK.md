# Benchmark methodology

Goal: compare every capture method on equal terms, with a design point of **very large data**: 10-100 Gbps,
tens of Mpps, up to millions of concurrent flows. Most of the hard problems at that scale are memory-system
problems (flow-table cache misses, per-packet syscalls), so the benchmark varies *flow count* as a first-class axis.

## What each mode measures

| mode | input | measures | does NOT measure |
|---|---|---|---|
| `offline-pipeline` | `bench_pipeline`: pre-built 64 B TCP packets, N worker threads + control plane | the analysis hot path (parse, flow table, stats, delta drain) in isolation: ns/pkt, Mpps/core, scaling, worst tick | capture cost (syscalls, rings, copies), NIC, kernel, packet sizes |
| `offline-pcap` | synthetic pcap (sizes x flows) replayed from memory by the `pcap` backend, workers pinned to a symmetric 5-tuple hash | hot path with realistic packet size mixes and flow distributions (uniform or zipf), CPU time per packet, Gbps | capture path, kernel drops, file I/O (file is loaded before the timed phase) |
| `offline-wifi` | synthetic 802.11 capture (radiotap, linktype 127) with a known answer, replayed by the `pcap` backend through the **monitor-mode** path, 1 worker | frame parser + WiFi tracker cost per frame as the network grows (APs + clients); every run also checks the tracker's findings against the generator's ground truth (`params.tracker_matches_truth`) | the radio, channel hopping, real RF loss; one thread only (the tracker is single-threaded) |
| `live-veth` | kernel pktgen in netns `snf-tx` -> veth -> `snf-rx`, sniffer on `vrx0` | the **full capture path** per backend (`mmap_v3` TPACKET_V3, `recvfrom`, `recvmmsg`): lossless max pps found by binary search (highest rate with 0 loss over a fixed window) | real NIC/driver/IRQ behaviour; veth is software, no DMA, no interrupt moderation |

`lossless_max_pps` is the rate pktgen really **sent** at the highest lossless step, not the rate requested from it.
When pktgen cannot reach the requested rate (it tops out well under 1 Mpps on veth on a laptop), the search stops and
the run is marked `params.generator_limited: true`: the receiver was never pushed to its limit, so the backends cannot
be ranked by throughput. Rank them by CPU cost per packet (`ns_per_pkt`) instead, which is still a fair comparison
at the same offered load. To push harder: more pktgen threads, `-m` burst, or a real NIC pair.

Only `live-veth` can rank *backends against each other*; it needs root. The offline modes are the root-free
regression signal.

## Metrics
`pps`, `gbps`, `mpps_per_core` (= pps / workers), `ns_per_pkt` (CPU time per packet, i.e. (user+sys)/pkts for
Sniffer runs, ns per packet per worker for the pipeline bench), `cycles_per_pkt` (via `perf stat -e cycles`, only
when perf works unprivileged, else `null`), `drop_pct`, `kernel_drops`, `delta_drops`, `lossless_max_pps`.
**`ns_per_pkt` has different bases per mode**: pipeline = wall time per packet per worker; pcap and live = CPU time (user+sys) per packet of the whole process. Do not compare them across modes. In `live-veth`, pps/gbps are computed over the pktgen window (not the Sniffer's full elapsed time). pcap Gbps is analysis capacity replaying from memory, not a link rate.
Unmeasured values are `null`, never guessed. `latency_us` is reserved (null).

Why **cycles/pkt and relative comparison** on a laptop: absolute pps on a thermally/DVFS-limited mobile CPU with
a noisy desktop is not portable; the ratio between backends/flow counts on the same machine, and cycles (or CPU-ns)
per packet, transfer much better. Compare result files produced on the same host, same governor, with `--repeat 3`.

## Matrix
- offline-pipeline: flows/worker {1K, 64K, 256K, 1M} x workers {1, 2, 4}; 64 B packets. Flow count per worker grows
  past L2 (and L3) so ns/pkt vs flows shows the "memory wall".
- offline-pcap: size {64, 512, 1500, imix} x flows {1K, 64K, 1M} x workers {1, 2, 4}; `--dist zipf` for heavy-hitter traffic.
- offline-wifi: stations (APs + clients) {64, 384, 768, 1.5K}, 500K frames x 5 loops; `pkt_size` is `"wifi"` (the
  scenario's mix of beacons, probes, deauths and encrypted data frames).
- live-veth: backend x workers {1,2,4} x size {64,512,1500}, flows via UDP src-port range. pktgen cannot do IMIX.
`--quick` shrinks each matrix to ~1-2 min.

## Reproduce
```
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build -j
python3 bench/run_bench.py --mode offline-pipeline --repeat 3 --label "laptop baseline"
python3 bench/run_bench.py --mode offline-pcap
python3 bench/run_bench.py --mode offline-wifi
sudo python3 bench/run_bench.py --mode live-veth        # sets up/tears down netns itself
```
Results land in `bench/results/`; every file records CPU model, threads, kernel, L3, CPU governor, git sha and a
dirty-tree flag. View/compare in the dashboard Benchmarks page (`/bench`).

## Limitations (honest)
- Single laptop (mobile i5, shared with other work): frequency scaling, SMT siblings and background load add
  noise; use `--repeat` and look at `pps_min_max` in `params`.
- Workers > physical cores share SMT siblings; scaling past 4 workers here says little about servers.
- `bench_pipeline` feeds the hot path synchronously from memory: it has no cache pollution from packet DMA, so it is
  an upper bound for the analysis stage only.
- pcap replay copies from a pre-loaded buffer; flow distribution and sizes are synthetic (uniform / zipf s=1.1), TCP/UDP
  checksums are zero, payload is zeros.
- veth live mode: pktgen and the sniffer share the same machine and CPU resources; softirq runs on the sender's CPU;
  no IRQ affinity, no NIC offloads (disabled on purpose). Loss is computed as `1 - received/sent` where sent comes
  from pktgen counters.
- No latency measurement yet. `cycles_per_pkt` is null where `perf_event_paranoid` forbids counting (as in the authoring session).
- Not covered: AF_XDP, DPDK, kernel bypass (the intended next backends); the interface makes them additive.
