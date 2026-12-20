#!/usr/bin/env python3
"""Validator for sniffer-bench-results/1 files.

  python3 bench/schema.py FILE [FILE...]     exit 0 if all valid, 1 otherwise
  from schema import validate; errors = validate(obj)   # [] when valid
"""
import json, re, sys

MODES = {"offline-pipeline", "offline-pcap", "offline-wifi", "live-veth"}
BACKENDS = {"pipeline", "pcap", "mmap_v3", "recvfrom", "recvmmsg"}
SIZES = {"64", "512", "1500", "imix", "wifi"}   # wifi: 802.11 scenario mix (offline-wifi)
METRICS = ["pps", "mpps_per_core", "ns_per_pkt", "gbps", "cycles_per_pkt", "drop_pct",
           "kernel_drops", "delta_drops", "lossless_max_pps", "latency_us"]
CREATED = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d")

def _num(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool) and v == v and abs(v) != float("inf")

def validate(o):
    e = []
    if not isinstance(o, dict): return ["top level is not an object"]
    if o.get("schema") != "sniffer-bench-results/1": e.append("schema must be 'sniffer-bench-results/1'")
    if not isinstance(o.get("created"), str) or not CREATED.match(o["created"]): e.append("created must be ISO-8601 string")
    if not isinstance(o.get("label"), str): e.append("label must be a string")
    if o.get("mode") not in MODES: e.append("mode must be one of %s" % sorted(MODES))
    if not isinstance(o.get("git_sha"), str): e.append("git_sha must be a string")
    if not isinstance(o.get("git_dirty"), bool): e.append("git_dirty must be bool")
    h = o.get("host")
    if not isinstance(h, dict): e.append("host must be an object")
    else:
        for k in ("cpu", "kernel"):
            if not isinstance(h.get(k), str): e.append("host.%s must be a string" % k)
        if not isinstance(h.get("threads"), int): e.append("host.threads must be int")
    runs = o.get("runs")
    if not isinstance(runs, list): return e + ["runs must be a list"]
    for i, r in enumerate(runs):
        p = "runs[%d]" % i
        if not isinstance(r, dict): e.append(p + " not an object"); continue
        if r.get("backend") not in BACKENDS: e.append(p + ".backend invalid: %r" % r.get("backend"))
        if not (isinstance(r.get("workers"), int) and r["workers"] >= 1): e.append(p + ".workers must be int >= 1")
        if str(r.get("pkt_size")) not in SIZES: e.append(p + ".pkt_size invalid: %r" % r.get("pkt_size"))
        if not (isinstance(r.get("flows"), int) and r["flows"] >= 1): e.append(p + ".flows must be int >= 1")
        if not isinstance(r.get("params"), dict): e.append(p + ".params must be an object")
        m = r.get("metrics")
        if not isinstance(m, dict): e.append(p + ".metrics must be an object"); continue
        for k in METRICS:
            if k not in m: e.append("%s.metrics.%s missing (use null)" % (p, k))
            elif m[k] is not None and not _num(m[k]): e.append("%s.metrics.%s must be a finite number or null" % (p, k))
        for k in m:
            if k not in METRICS: e.append("%s.metrics.%s unknown" % (p, k))
    return e

def main(argv):
    if not argv: print(__doc__); return 2
    bad = 0
    for f in argv:
        try:
            with open(f) as fh: errs = validate(json.load(fh))
        except Exception as ex:
            errs = ["cannot read/parse: %s" % ex]
        print("%s: %s" % (f, "OK" if not errs else "INVALID"))
        for x in errs[:20]: print("  - " + x)
        bad |= bool(errs)
    return 1 if bad else 0

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
