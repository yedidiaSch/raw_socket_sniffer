#!/usr/bin/env python3
"""Synthetic libpcap generator (stdlib only). Output: classic pcap, usec, linktype 1.

  gen_pcap.py --packets 1000000 --flows 65536 --size imix --dist zipf --seed 1 --out bench/data/x.pcap

--size   64|512|1500|imix   Ethernet frame length without FCS.  imix = 7:4:1 of 64/594/1518
                            (the classic "simple IMIX", avg ~354 B).
--dist   uniform|zipf       how packets pick flows. zipf: P(rank r) ~ 1/r^s, s=1.1 (heavy hitters).
--proto-mix tcp:udp:icmp    default 80:15:5 (weights).
Flow f has a deterministic 5-tuple, all distinct for f < 2^24 (TCP/UDP). 25% of flows are
bidirectional (each packet of such a flow goes in either direction with p=0.5).
IPv4 header checksum is valid. TCP/UDP checksums are left 0 (UDP: legal "none"; TCP: not
verified by the sniffer). Payload is zeros.
"""
import argparse, bisect, itertools, os, random, struct, sys

IMIX = [(64, 7), (594, 4), (1518, 1)]
SIZES = {"64": 64, "512": 512, "1500": 1500}
ETH = b"\x02\x00\x00\x00\x00\x01" + b"\x02\x00\x00\x00\x00\x02" + b"\x08\x00"
ETH_R = b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01" + b"\x08\x00"
DPORTS = (443, 80, 53, 8080, 22, 25, 3306, 123)

def fold(s):
    s = (s & 0xFFFF) + (s >> 16)
    s = (s & 0xFFFF) + (s >> 16)
    return s

def parse_mix(txt):
    w = [float(x) for x in txt.split(":")]
    if len(w) != 3 or sum(w) <= 0: raise SystemExit("--proto-mix must be tcp:udp:icmp weights")
    return w

def generate(path, packets, flows, size="imix", dist="uniform", proto_mix="80:15:5", seed=1,
             zipf_s=1.1, bidir_pct=25):
    rng = random.Random(seed)
    w = parse_mix(proto_mix); tot = sum(w)
    c_tcp, c_udp = w[0] / tot, (w[0] + w[1]) / tot
    # flow -> proto class by hashing f (stable across runs, independent of packet order)
    def proto_of(f):
        x = ((f * 2654435761) & 0xFFFFFFFF) / 4294967296.0
        return 6 if x < c_tcp else (17 if x < c_udp else 1)
    # flow selection
    if dist == "zipf":
        cum = list(itertools.accumulate(1.0 / (r ** zipf_s) for r in range(1, flows + 1)))
        picks = rng.choices(range(flows), cum_weights=cum, k=packets)
        # shuffle rank->flow id so heavy hitters are not the low ids
        perm = list(range(flows)); rng.shuffle(perm)
        picks = [perm[p] for p in picks]
    elif dist == "uniform":
        # cover every flow once (random order) before repeating, so --flows is the true distinct count
        # whenever packets >= flows; the remainder is drawn uniformly at random
        perm = list(range(flows)); rng.shuffle(perm)
        picks = perm[:packets]
        r = rng.random
        picks += [int(r() * flows) for _ in range(packets - len(picks))]
        rng.shuffle(picks)
    else:
        raise SystemExit("bad --dist")
    # frame sizes
    if size == "imix":
        sizes = rng.choices([s for s, _ in IMIX], weights=[x for _, x in IMIX], k=packets)
    else:
        sizes = [SIZES[size]] * packets
    zeros = bytes(1600)
    pk = struct.Struct("<IIII").pack
    ip_pk = struct.Struct(">BBHHHBBH4s4s").pack
    tcp_pk = struct.Struct(">HHIIBBHHH").pack
    udp_pk = struct.Struct(">HHHH").pack
    out = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    ts = 1700000000 * 1000000
    fcache = {}
    for i in range(packets):
        f = picks[i]; L = sizes[i]
        e = fcache.get(f)
        if e is None:
            pr = proto_of(f)
            src = struct.pack(">I", 0x0A000000 + (f >> 12))
            dst = struct.pack(">I", 0xC0A80000 + (f % 251) + 1)
            sp = 1024 + (f & 0xFFF)
            dp = DPORTS[(f >> 3) % len(DPORTS)]
            bidir = (f % 100) < bidir_pct
            e = (pr, src, dst, sp, dp, bidir)
            if len(fcache) < 2000000: fcache[f] = e
        pr, src, dst, sp, dp, bidir = e
        rev = bidir and (rng.random() < 0.5)
        if rev: a, b, ps, pd, eth = dst, src, dp, sp, ETH_R
        else:   a, b, ps, pd, eth = src, dst, sp, dp, ETH
        iplen = L - 14
        hdr = ip_pk(0x45, 0, iplen, i & 0xFFFF, 0x4000, 64, pr, 0, a, b)
        s = sum(struct.unpack(">10H", hdr))
        csum = (~fold(s)) & 0xFFFF
        hdr = hdr[:10] + struct.pack(">H", csum) + hdr[12:]
        if pr == 6:
            l4 = tcp_pk(ps, pd, i & 0xFFFFFFFF, 0, 0x50, 0x10, 65535, 0, 0)
        elif pr == 17:
            l4 = udp_pk(ps, pd, iplen - 20, 0)
        else:
            l4 = struct.pack(">BBHHH", 8, 0, 0, f & 0xFFFF, i & 0xFFFF)
        pad = L - 14 - 20 - len(l4)
        out += pk(ts // 1000000, ts % 1000000, L, L)
        out += eth; out += hdr; out += l4; out += zeros[:pad]
        ts += 1
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "wb") as fh: fh.write(out)
    return {"packets": packets, "flows": flows, "flows_touched": len(set(picks)), "bytes_file": len(out)}

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--packets", type=int, default=1000000)
    ap.add_argument("--flows", type=int, default=65536)
    ap.add_argument("--size", default="imix", choices=["64", "512", "1500", "imix"])
    ap.add_argument("--dist", default="uniform", choices=["uniform", "zipf"])
    ap.add_argument("--proto-mix", default="80:15:5")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--out", default=None)
    a = ap.parse_args()
    out = a.out or os.path.join(os.path.dirname(os.path.abspath(__file__)), "data",
                                "syn_%s_%s_f%d_p%d.pcap" % (a.size, a.dist, a.flows, a.packets))
    r = generate(out, a.packets, a.flows, a.size, a.dist, a.proto_mix, a.seed)
    print("wrote %s (%d pkts, %d flows requested, %d touched, %.1f MB)" % (out, r["packets"], r["flows"], r["flows_touched"], r["bytes_file"] / 1e6))

if __name__ == "__main__":
    main()
