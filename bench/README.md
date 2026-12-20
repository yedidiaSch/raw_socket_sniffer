# bench/ - benchmark harness

| file | purpose |
|---|---|
| `bench_pipeline.c` | in-memory hot-path benchmark (no NIC, no root); `--json` prints one `sniffer-pipeline/1` line |
| `gen_pcap.py` | synthetic pcap generator (stdlib only) |
| `run_bench.py` | runner, writes `results/<ts>_<mode>.json` (`sniffer-bench-results/1`) |
| `schema.py` | validator for result files |
| `netns.sh`, `pktgen.sh` | veth test bed + kernel pktgen for `live-veth` (**root; not run in the authoring session**) |
| `results/` | committed result files (host info + git sha only, no personal data) |
| `data/` | generated pcaps (gitignored, deleted after each cell unless `--keep-data`) |

## Quick start
```
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build -j
python3 bench/run_bench.py --mode offline-pipeline --quick            # ~1 min
python3 bench/run_bench.py --mode offline-pcap --quick                # ~1-2 min
python3 bench/run_bench.py --mode offline-wifi --quick                # monitor mode, ~10 s
sudo python3 bench/run_bench.py --mode live-veth --quick              # needs root
python3 bench/schema.py bench/results/*.json                          # validate
```
Useful flags: `--build-dir`, `--label`, `--repeat K` (median of K), `--out-dir`, `--dist zipf` (pcap mode),
`--backends`, `--flows`, `--max-pps`, `--loss-tol` (live mode).

## gen_pcap.py
`python3 bench/gen_pcap.py --packets 2000000 --flows 1000000 --size imix --dist zipf --seed 1 --out bench/data/x.pcap`
`--size 64|512|1500|imix` (imix = 7x64 : 4x594 : 1x1518 bytes), `--dist uniform|zipf` (zipf s=1.1, heavy hitters),
`--proto-mix 80:15:5` (tcp:udp:icmp). Valid IPv4 header checksum; 25% of flows are bidirectional.
~2M packets in ~4 s.

`--link radiotap` writes a WiFi (monitor-mode) scenario instead, with a known answer:
`python3 bench/gen_pcap.py --link radiotap --packets 200000 --aps 24 --clients 40 --truth wifi.truth.json --out wifi.pcap`
APs (3 open, 2 hidden, an evil-twin pair on different vendors, a karma AP), clients (half with randomized MACs,
some leaking saved networks), a 40-frame deauth flood and encrypted data frames. All MACs and SSIDs are made up.
No EAPOL frames, so replaying it never writes `captured_handshake.cap`. Replay it without a card or root:
`./build/Sniffer --backend pcap --pcap wifi.pcap --stats-json run.json` (the link type selects monitor mode;
`run.json` then has a `"wifi"` block with the tracker's counts, to compare with the truth file).

## Adding a backend
1. Implement it in `core/` and register it in `capture_backend_find` (see `core/captureBackend.h`).
2. Add its name to `BACKENDS` in `schema.py`; for live mode add it to `--backends`.
3. Offline modes need nothing (`pcap` is the only offline backend); live mode loops over `--backends`.
4. Re-run, compare result files in the web UI (`/bench`) or by diffing `metrics`.

See `docs/BENCHMARK.md` for methodology and limitations.
