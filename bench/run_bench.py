#!/usr/bin/env python3
"""Benchmark runner -> bench/results/<YYYYmmdd-HHMMSS>_<mode>.json (schema sniffer-bench-results/1).

  run_bench.py --mode offline-pipeline [--quick] [--repeat 3] [--label X]
  run_bench.py --mode offline-pcap     [--quick] [--dist zipf]
  run_bench.py --mode offline-wifi     [--quick]      (monitor mode: radiotap replay, tracker checked vs truth)
  sudo run_bench.py --mode live-veth   [--quick]      (needs root; NOT runnable without it)

Stdlib only. See bench/README.md and docs/BENCHMARK.md.
"""
import argparse, datetime, json, os, platform, re, shutil, statistics, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import gen_pcap, schema  # noqa: E402

SIZE_BYTES = {"64": 64, "512": 512, "1500": 1500, "imix": 354.0}   # imix avg frame (7:4:1 of 64/594/1518)
NULL_METRICS = {"pps": None, "mpps_per_core": None, "ns_per_pkt": None, "gbps": None, "cycles_per_pkt": None,
                "drop_pct": None, "kernel_drops": None, "delta_drops": None, "lossless_max_pps": None,
                "latency_us": None}

def log(*a): print(*a, file=sys.stderr, flush=True)

# ------------------------------------------------------------------ host / git
def host_info():
    def sh(c):
        try: return subprocess.run(c, shell=True, capture_output=True, text=True, timeout=10).stdout
        except Exception: return ""
    lscpu = sh("LC_ALL=C lscpu")
    def field(k):
        m = re.search(r"^%s:\s*(.+)$" % re.escape(k), lscpu, re.M)
        return m.group(1).strip() if m else None
    l3 = field("L3 cache")
    l3 = re.sub(r"\s*\(.*\)", "", l3) if l3 else None
    return {"cpu": field("Model name") or platform.processor() or "unknown",
            "threads": os.cpu_count() or 1, "kernel": platform.release(), "l3": l3,
            "arch": platform.machine(), "governor": (open("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor").read().strip()
                                                     if os.path.exists("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor") else None)}

def git_info():
    def g(*a):
        r = subprocess.run(["git", "-C", ROOT] + list(a), capture_output=True, text=True)
        return r.stdout.strip() if r.returncode == 0 else None
    sha = g("rev-parse", "--short", "HEAD") or "unknown"
    st = g("status", "--porcelain", "--untracked-files=no")
    return sha, bool(st)

# ------------------------------------------------------------------ perf (optional)
def perf_ok():
    if not shutil.which("perf"): return False
    with tempfile.NamedTemporaryFile() as t:
        r = subprocess.run(["perf", "stat", "-x,", "-e", "cycles", "-o", t.name, "--", "true"],
                           capture_output=True, text=True)
        if r.returncode != 0: return False
        return bool(re.search(r"^\d+,", open(t.name).read(), re.M))

def run_cmd(cmd, use_perf, cwd=None):
    """Run cmd; returns (stdout, cycles or None)."""
    cycles = None
    if use_perf:
        tf = tempfile.NamedTemporaryFile(delete=False); tf.close()
        cmd = ["perf", "stat", "-x,", "-e", "cycles", "-o", tf.name, "--"] + cmd
    r = subprocess.run(cmd, capture_output=True, text=True, cwd=cwd)
    if use_perf:
        m = re.search(r"^(\d+),,cycles", open(tf.name).read(), re.M)
        cycles = int(m.group(1)) if m else None
        os.unlink(tf.name)
    if r.returncode != 0:
        raise RuntimeError("command failed (%d): %s\n%s" % (r.returncode, " ".join(cmd), r.stderr[-800:]))
    return r.stdout, cycles

def last_json(text, schema_name):
    for line in reversed(text.strip().splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                o = json.loads(line)
                if o.get("schema") == schema_name: return o
            except ValueError: pass
    raise RuntimeError("no %s JSON line in output:\n%s" % (schema_name, text[-500:]))

# ------------------------------------------------------------------ aggregation
def median_metrics(ms):
    out = {}
    for k in NULL_METRICS:
        vals = [m[k] for m in ms if m.get(k) is not None]
        out[k] = statistics.median(vals) if vals else None
    return out

def spread(ms, key):
    vals = [m[key] for m in ms if m.get(key) is not None]
    return [min(vals), max(vals)] if len(vals) > 1 else None

def finish_run(backend, workers, size, flows, ms, params, repeat):
    params = dict(params); params["repeat"] = repeat
    sp = spread(ms, "pps")
    if sp: params["pps_min_max"] = sp
    return {"backend": backend, "workers": workers, "pkt_size": size, "flows": flows,
            "metrics": median_metrics(ms), "params": params}

# ------------------------------------------------------------------ mode: offline-pipeline
def mode_pipeline(a):
    exe = os.path.join(a.build_dir, "bench_pipeline")
    if not os.path.exists(exe): raise SystemExit("missing %s (build first)" % exe)
    if a.tiny:  fpw, wk, ppw = [256], [1, 2], 20_000
    elif a.quick: fpw, wk, ppw = [1024, 65536, 1048576], [1, 4], 2_000_000
    else:       fpw, wk, ppw = [1024, 65536, 262144, 1048576], [1, 2, 4], 20_000_000
    use_perf = perf_ok(); runs = []
    for f in fpw:
        for w in wk:
            ms = []; last = None
            for _ in range(a.repeat):
                out, cyc = run_cmd([exe, str(ppw), str(f), "--workers", str(w), "--json"], use_perf)
                j = last_json(out, "sniffer-pipeline/1"); last = j
                pkts = j["pkts"]; pps = j["mpps_total"] * 1e6
                drops = j.get("delta_drops") or 0
                ms.append({"pps": pps, "mpps_per_core": j["mpps_per_worker"], "ns_per_pkt": j["ns_per_pkt"],
                           "gbps": pps * 64 * 8 / 1e9, "cycles_per_pkt": (cyc / pkts if cyc and pkts else None),
                           "drop_pct": drops / (pkts + drops) * 100 if pkts + drops else None,
                           "kernel_drops": None, "delta_drops": drops})
            log("pipeline flows/worker=%d workers=%d -> %.2f Mpps total, %.1f ns/pkt" %
                (f, w, last["mpps_total"], last["ns_per_pkt"]))
            runs.append(finish_run("pipeline", w, "64", f * w, ms,
                {"flows_per_worker": f, "pkts_per_worker": ppw, "worst_tick_us": last.get("worst_tick_us"),
                 "full_pass_us": last.get("full_pass_us")}, a.repeat))
    return runs

# ------------------------------------------------------------------ mode: offline-pcap
def fpw_for(flows, workers):
    """flow-table capacity per worker: next power of two >= 1.5 * flows/workers (hash split is not perfectly even)."""
    need = max(1024, int(flows * 1.5 / workers)); p = 1
    while p < need: p <<= 1
    return p

def mode_pcap(a):
    exe = os.path.join(a.build_dir, "Sniffer")
    if not os.path.exists(exe): raise SystemExit("missing %s (build first)" % exe)
    if a.tiny:  sizes, flows, wk, loops = ["64"], [256], [1, 2], 1
    elif a.quick: sizes, flows, wk, loops = ["64", "imix"], [1024, 1048576], [1, 4], 2
    else:       sizes, flows, wk, loops = ["64", "512", "1500", "imix"], [1024, 65536, 1048576], [1, 2, 4], 5
    npk = {"64": 2_000_000, "512": 1_000_000, "1500": 500_000, "imix": 1_000_000}
    if a.quick: npk = {k: 500_000 for k in npk}
    if a.tiny: npk = {k: 20_000 for k in npk}
    use_perf = perf_ok(); runs = []
    ddir = os.path.join(HERE, "data"); os.makedirs(ddir, exist_ok=True)
    for s in sizes:
        for f in flows:
            path = os.path.join(ddir, "bench_%s_%s_f%d.pcap" % (s, a.dist, f))
            t0 = time.time()
            n = max(npk[s], f) if not a.tiny else npk[s]   # packets >= flows so every flow is really present
            g = gen_pcap.generate(path, n, f, s, a.dist, seed=1)
            log("generated %s in %.1fs" % (os.path.basename(path), time.time() - t0))
            try:
                for w in wk:
                    ms = []; last = None
                    for _ in range(a.repeat):
                        sj = tempfile.NamedTemporaryFile(suffix=".json", delete=False); sj.close()
                        out, cyc = run_cmd([exe, "--backend", "pcap", "--pcap", path, "--workers", str(w),
                                            "--loops", str(loops), "--flows-per-worker", str(fpw_for(f, w)),
                                            "--stats-json", sj.name], use_perf)
                        j = json.load(open(sj.name)); os.unlink(sj.name); last = j
                        pk = j["pkts"]
                        ms.append({"pps": j["pps"], "mpps_per_core": j["pps"] / 1e6 / w,
                                   "ns_per_pkt": j.get("ns_per_pkt_cpu") or None, "gbps": j["gbps"],
                                   "cycles_per_pkt": (cyc / pk if cyc and pk else None),
                                   "drop_pct": 0.0 if not (j["kernel_drops"] or j["delta_drops"]) else
                                       (j["kernel_drops"] + j["delta_drops"]) / max(1, pk) * 100,
                                   "kernel_drops": j["kernel_drops"], "delta_drops": j["delta_drops"]})
                    log("pcap size=%s flows=%d workers=%d -> %.2f Mpps %.2f Gbps" % (s, f, w, last["pps"] / 1e6, last["gbps"]))
                    runs.append(finish_run("pcap", w, s, f, ms,
                        {"dist": a.dist, "pcap_packets": n, "flows_touched": g["flows_touched"], "loops": loops, "elapsed_s": last["elapsed_s"],
                         "ns_per_pkt_basis": "cpu_time/pkts"}, a.repeat))
            finally:
                if not a.keep_data: os.unlink(path)
    return runs

# ------------------------------------------------------------------ mode: offline-wifi
def mode_wifi(a):
    """Monitor mode without a card: synthetic radiotap scenarios replayed through the WiFi tracker.
    flows = stations in the scenario (APs + clients); the tracker's answer is checked against
    the generator's ground truth on every run."""
    exe = os.path.join(a.build_dir, "Sniffer")
    if not os.path.exists(exe): raise SystemExit("missing %s (build first)" % exe)
    if a.tiny:    scales, npk, loops = [(12, 10)], 3000, 1
    elif a.quick: scales, npk, loops = [(24, 40), (256, 512)], 200_000, 3
    else:         scales, npk, loops = [(24, 40), (128, 256), (256, 512), (500, 1000)], 500_000, 5
    keys = ["aps", "clients", "open_networks", "evil_twins", "hidden", "karma", "mac_leaks", "deauth_sources", "deauth_flood"]
    use_perf = perf_ok(); runs = []
    ddir = os.path.join(HERE, "data"); os.makedirs(ddir, exist_ok=True)
    for n_aps, n_cl in scales:
        path = os.path.join(ddir, "bench_wifi_a%d_c%d.pcap" % (n_aps, n_cl))
        truth = gen_pcap.generate_wifi(path, npk, seed=1, n_aps=n_aps, n_clients=n_cl)
        try:
            ms = []; last = None; ok = True
            for _ in range(a.repeat):
                with tempfile.TemporaryDirectory() as cwd:          # the tracker writes its report file to cwd
                    sj = os.path.join(cwd, "run.json")
                    out, cyc = run_cmd([exe, "--backend", "pcap", "--pcap", path, "--loops", str(loops),
                                        "--stats-json", sj], use_perf, cwd=cwd)
                    j = json.load(open(sj)); last = j
                ok = ok and all(j["wifi"][k] == truth[k] for k in keys) and j["wifi"]["deauths"] == truth["deauths"] * loops
                pk = j["pkts"]
                ms.append({"pps": j["pps"], "mpps_per_core": j["pps"] / 1e6, "ns_per_pkt": j.get("ns_per_pkt_cpu") or None,
                           "gbps": j["gbps"], "cycles_per_pkt": (cyc / pk if cyc and pk else None), "drop_pct": 0.0,
                           "kernel_drops": None, "delta_drops": None})
            log("wifi aps=%d clients=%d -> %.2f Mpps, %.0f ns/frame, tracker %s" % (n_aps, n_cl, last["pps"] / 1e6,
                last.get("ns_per_pkt_cpu") or 0, "matches truth" if ok else "WRONG"))
            runs.append(finish_run("pcap", 1, "wifi", n_aps + n_cl, ms,
                {"aps": n_aps, "clients": n_cl, "pcap_packets": truth["packets"], "loops": loops,
                 "elapsed_s": last["elapsed_s"], "tracker_matches_truth": ok, "ns_per_pkt_basis": "cpu_time/pkts"}, a.repeat))
        finally:
            if not a.keep_data: os.unlink(path)
    return runs

# ------------------------------------------------------------------ mode: live-veth (requires root; not run in the dev session)
def mode_live(a):
    if os.geteuid() != 0:
        raise SystemExit("live-veth needs root (AF_PACKET sockets, netns, pktgen). Re-run with: sudo %s %s"
                         % (sys.executable, " ".join(sys.argv)))
    exe = os.path.abspath(os.path.join(a.build_dir, "Sniffer"))
    netns, pktgen = os.path.join(HERE, "netns.sh"), os.path.join(HERE, "pktgen.sh")
    backends = a.backends.split(",")
    if a.quick: sizes, wk, win, iters = ["64"], [1, 2], 3, 5
    else:       sizes, wk, win, iters = ["64", "512", "1500"], [1, 2, 4], 5, 8
    maxpps = a.max_pps
    subprocess.run([netns, "up"], check=True)
    runs = []
    use_perf = False   # perf stat cycles would include the namespace/exec setup; left null in live mode
    try:
        for b in backends:
            for s in sizes:
                for w in wk:
                    def trial(rate):
                        sj = tempfile.NamedTemporaryFile(suffix=".json", delete=False); sj.close()
                        rx = subprocess.Popen(["ip", "netns", "exec", "snf-rx", exe, "vrx0", "--backend", b,
                            "--workers", str(w), "--duration", str(win + 2), "--stats-json", sj.name],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                        time.sleep(1.0)
                        tx = subprocess.run(["ip", "netns", "exec", "snf-tx", pktgen, "-i", "vtx0", "-s", s,
                            "-r", str(int(rate)), "-d", str(win), "-f", str(a.flows), "-t", str(min(w, 2)),
                            "-m", "auto"], capture_output=True, text=True)
                        try:
                            rx.wait(timeout=win + 30)
                        except subprocess.TimeoutExpired:
                            rx.kill(); rx.wait()
                            raise SystemExit("live-veth: Sniffer (%s, workers=%d) did not exit within %ds" % (b, w, win + 30))
                        m = re.search(r"PKTGEN_SENT=(\d+)", tx.stdout)
                        sent = int(m.group(1)) if m else 0
                        if not os.path.exists(sj.name) or os.path.getsize(sj.name) == 0:
                            raise SystemExit("live-veth: no stats JSON from Sniffer (%s): it probably failed to start "
                                             "(run it by hand inside 'ip netns exec snf-rx' to see why)" % b)
                        j = json.load(open(sj.name)); os.unlink(sj.name)
                        j["pps"] = j["pkts"] / win               # window basis: elapsed_s covers win+2 s incl. idle ramp
                        j["gbps"] = j["bytes"] * 8 / win / 1e9
                        lost = max(0, sent - j["pkts"])
                        drop = (lost / sent * 100) if sent else None
                        return j, sent, drop
                    # Binary search on the requested rate. What gets recorded is the rate pktgen really
                    # SENT (sent / window): on veth the generator often cannot reach the request, and a
                    # lossless trial at a rate that was never offered proves nothing.
                    lo, hi, best, limited = 0, maxpps, None, False
                    for _ in range(iters):
                        mid = (lo + hi) / 2 if lo else hi / 4
                        j, sent, drop = trial(mid)
                        offered = sent / win
                        log("live %s size=%s w=%d request=%.0f sent=%.0f pps -> drop %.3f%%"
                            % (b, s, w, mid, offered, drop if drop is not None else -1))
                        if drop is not None and drop <= a.loss_tol:
                            lo, best = mid, (j, sent, drop)
                            if offered < 0.9 * mid:   # generator saturated: asking for more changes nothing
                                limited = True
                                break
                        else: hi = mid
                    # final reading at the lossless rate (or the lowest tried)
                    j, sent, drop = best if best else trial(max(1000, hi / 2))
                    pps = j["pps"]
                    runs.append({"backend": b, "workers": w, "pkt_size": s, "flows": a.flows,
                        "metrics": {"pps": pps, "mpps_per_core": pps / 1e6 / w, "ns_per_pkt": j.get("ns_per_pkt_cpu") or None,
                                    "gbps": j["gbps"], "cycles_per_pkt": None, "drop_pct": drop,
                                    "kernel_drops": j["kernel_drops"], "delta_drops": j["delta_drops"],
                                    "lossless_max_pps": (sent / win) if best else None, "latency_us": None},
                        "params": {"window_s": win, "iterations": iters, "loss_tolerance_pct": a.loss_tol,
                                   "lossless_basis": "achieved", "requested_pps": lo if best else None,
                                   "generator_limited": limited,
                                   "pktgen_threads": min(w, 2), "pps_gbps_basis": "pkts,bytes over the pktgen window", "ns_per_pkt_basis": "cpu_time/pkts", "repeat": 1}})
    finally:
        subprocess.run([netns, "down"])
    return runs

# ------------------------------------------------------------------ main
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--mode", required=True, choices=["offline-pipeline", "offline-pcap", "offline-wifi", "live-veth"])
    ap.add_argument("--quick", action="store_true", help="small matrix (~1-2 min)")
    ap.add_argument("--tiny", action="store_true", help=argparse.SUPPRESS)  # ~3 s matrix for unit tests
    ap.add_argument("--build-dir", default=os.path.join(ROOT, "build"))
    ap.add_argument("--label", default="")
    ap.add_argument("--repeat", type=int, default=1, help="runs per cell; median is reported")
    ap.add_argument("--out-dir", default=os.path.join(HERE, "results"))
    ap.add_argument("--dist", default="uniform", choices=["uniform", "zipf"], help="offline-pcap flow distribution")
    ap.add_argument("--keep-data", action="store_true", help="keep generated pcaps in bench/data")
    ap.add_argument("--backends", default="mmap_v3,recvfrom,recvmmsg", help="live-veth backends")
    ap.add_argument("--flows", type=int, default=1024, help="live-veth distinct flows (src/dst port ranges)")
    ap.add_argument("--max-pps", type=float, default=14_880_000, help="live-veth binary-search upper bound")
    ap.add_argument("--loss-tol", type=float, default=0.0, help="live-veth: max drop_pct counted as lossless")
    a = ap.parse_args()
    a.build_dir = os.path.abspath(a.build_dir)
    runs = {"offline-pipeline": mode_pipeline, "offline-pcap": mode_pcap, "offline-wifi": mode_wifi, "live-veth": mode_live}[a.mode](a)
    sha, dirty = git_info()
    now = datetime.datetime.now()
    res = {"schema": "sniffer-bench-results/1", "created": now.strftime("%Y-%m-%dT%H:%M:%S"),
           "label": a.label or ("%s%s" % (a.mode, "-quick" if a.quick else "")), "mode": a.mode,
           "git_sha": sha, "git_dirty": dirty, "host": host_info(), "runs": runs}
    errs = schema.validate(res)
    if errs: raise SystemExit("internal error: result invalid: %s" % errs[:5])
    os.makedirs(a.out_dir, exist_ok=True)
    path = os.path.join(a.out_dir, "%s_%s.json" % (now.strftime("%Y%m%d-%H%M%S"), a.mode))
    with open(path, "w") as fh: json.dump(res, fh, indent=1)
    print(path)

if __name__ == "__main__":
    main()
