#!/usr/bin/env python3
"""Synthetic libpcap generator (stdlib only). Output: classic pcap, usec, linktype 1 (Ethernet)
or, with --link radiotap, linktype 127 (802.11 + radiotap: what a monitor-mode capture looks like).

  gen_pcap.py --packets 1000000 --flows 65536 --size imix --dist zipf --seed 1 --out bench/data/x.pcap
  gen_pcap.py --link radiotap --packets 200000 --truth bench/data/wifi.truth.json --out bench/data/wifi.pcap

--link radiotap writes a WiFi scenario with a known answer (--truth): access points (some open,
some hidden, one evil-twin pair on different vendors, one karma AP answering many SSIDs, a mesh pair
with a locally-administered sibling BSSID that must NOT count as an evil twin, one AP heard only through
a probe response; beacons are often heard from the neighbouring 2.4 GHz channel), client
stations (half with randomized MACs, some leaking saved networks in probe requests), a deauth
flood from one AP, and encrypted data frames. All MACs are made up. No EAPOL frames (the sniffer
would save them to captured_handshake.cap).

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

# ------------------------------------------------------------------ WiFi (radiotap) scenario
RT_LEN = 13   # radiotap: version, pad, len, present(CHANNEL|DBM_ANTSIGNAL), freq, chan flags, dBm

def _freq(ch):
    return 2407 + 5 * ch if ch <= 14 else 5000 + 5 * ch

def _radiotap(ch, dbm):
    return struct.pack("<BBHIHHb", 0, 0, RT_LEN, (1 << 3) | (1 << 5), _freq(ch), 0x00a0 if ch <= 14 else 0x0140, dbm)

def _mgmt(subtype, a1, a2, a3, seq, body):
    fc = struct.pack("<H", subtype << 4)          # type 0 (management)
    return fc + b"\x00\x00" + a1 + a2 + a3 + struct.pack("<H", (seq & 0xFFF) << 4) + body

def _ies(ssid, ch):
    s = ssid.encode()
    return bytes([0, len(s)]) + s + b"\x01\x08\x82\x84\x8b\x96\x0c\x12\x18\x24" + bytes([3, 1, ch])

def _beacon_body(ssid, ch, privacy):
    cap = 0x0001 | (0x0010 if privacy else 0)     # ESS (+ Privacy)
    return struct.pack("<QHH", 0, 100, cap) + _ies(ssid, ch)

def _mac(oui, n):
    return bytes(oui) + struct.pack(">I", n)[1:]

BCAST = b"\xff" * 6

def generate_wifi(path, packets, seed=1, n_aps=24, n_clients=40, deauths=40):
    """Writes the scenario; returns the ground truth in the run record's "wifi" keys."""
    if n_aps < 12: raise SystemExit("--aps must be >= 12 (the scenario needs open, hidden, twin, karma, mesh APs)")
    rng = random.Random(seed)
    chans = [1, 6, 11, 36, 44, 149]
    OUI_A, OUI_B, OUI_C = (0x00, 0x1A, 0x2B), (0x00, 0x5C, 0x6D), (0x00, 0x3C, 0x4D)  # made up, global
    aps = []   # (bssid, ssid, ch, privacy)
    for i in range(n_aps):
        aps.append([_mac(OUI_A, 0x100 + i), "net-%02d" % i, chans[i % len(chans)], 1])
    for i in range(3): aps[i][3] = 0                               # open networks
    aps[3][1] = aps[4][1] = ""                                     # hidden SSIDs
    aps[5][1] = "cafe-guest"; aps[6][1] = "cafe-guest"             # evil twin...
    aps[6][0] = _mac(OUI_B, 0x200)                                 # ...on another vendor
    aps[7][1] = "karma-ap"                                         # answers probes for anything
    deauth_src = aps[8][0]
    aps[9][1] = aps[10][1] = "home-mesh"                           # one vendor's extra network: NOT an evil twin
    aps[10][0] = bytes([0x8A]) + aps[9][0][1:3] + b"\x77\x66\x55"  # locally administered sibling BSSID
    probe_only = aps[11]; probe_only[1] = "printer-direct"         # never beacons; seen via probe response only
    beaconing = [a for a in aps if a is not probe_only]

    clients = []   # (mac, leaks)
    for i in range(n_clients):
        if i % 2: mac = bytes([0x02 | (rng.randrange(256) & 0xFC)]) + bytes(rng.randrange(256) for _ in range(5))
        else:     mac = _mac(OUI_C, 0x300 + i)
        clients.append((mac, i % 2 == 0 and i % 6 == 0))           # every third real-MAC client leaks
    saved = ["home-wifi", "office", "airport-free", "hotel-lobby", "parents"]

    frames = []
    def emit(ch, dbm, frame): frames.append(_radiotap(ch, dbm) + frame)
    seq = itertools.count()
    # every AP beacons, every client probes (broadcast; leakers also by name), karma AP answers 5 SSIDs
    def heard_on(ch):   # 2.4 GHz channels overlap: the radio often hears an AP from the next channel
        return min(13, max(1, ch + rng.choice((-1, 0, 1)))) if ch <= 13 else ch
    for b, ssid, ch, prv in beaconing:
        emit(heard_on(ch), -40 - rng.randrange(50), _mgmt(8, BCAST, b, b, next(seq), _beacon_body(ssid, ch, prv)))
    pb, pssid, pch, _ = probe_only
    emit(pch, -60, _mgmt(5, clients[0][0], pb, pb, next(seq), _beacon_body(pssid, pch, 1)))
    for mac, leaks in clients:
        emit(6, -50 - rng.randrange(40), _mgmt(4, BCAST, mac, BCAST, next(seq), _ies("", 6)))
        if leaks:
            emit(6, -50 - rng.randrange(40), _mgmt(4, BCAST, mac, BCAST, next(seq), _ies(rng.choice(saved), 6)))
    kb, _, kch, _ = aps[7]
    for i, name in enumerate(saved):
        emit(kch, -45, _mgmt(5, clients[i][0], kb, kb, next(seq), _beacon_body(name, kch, 0)))
    for _ in range(deauths):                                       # deauth flood (reason 7)
        emit(6, -42, _mgmt(12, BCAST, deauth_src, deauth_src, next(seq), b"\x07\x00"))
    # fill with traffic that does not change the answer: beacons, broadcast probes, encrypted data
    while len(frames) < packets:
        r = rng.random()
        if r < 0.25:
            b, ssid, ch, prv = rng.choice(beaconing)
            emit(heard_on(ch), -40 - rng.randrange(50), _mgmt(8, BCAST, b, b, next(seq), _beacon_body(ssid, ch, prv)))
        elif r < 0.33:
            mac, _ = rng.choice(clients)
            emit(6, -50 - rng.randrange(40), _mgmt(4, BCAST, mac, BCAST, next(seq), _ies("", 6)))
        else:
            b, _, ch, _ = rng.choice(aps); mac, _ = rng.choice(clients)
            fc = struct.pack("<BB", 0x08, 0x41)                   # data, ToDS, Protected
            body = bytes(rng.choice((60, 120, 600, 1400)))
            emit(ch, -45 - rng.randrange(40), fc + b"\x00\x00" + b + mac + b + struct.pack("<H", (next(seq) & 0xFFF) << 4) + body)

    out = bytearray(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 127))
    for i, f in enumerate(frames):
        out += struct.pack("<IIII", i // 1000000, i % 1000000, len(f), len(f)) + f
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "wb") as fh: fh.write(out)
    return {"aps": n_aps, "clients": n_clients, "open_networks": 3, "evil_twins": 2, "hidden": 2, "karma": 1,
            "mac_leaks": sum(1 for _, l in clients if l), "deauth_sources": 1, "deauths": deauths,
            "deauth_flood": deauths >= 20, "packets": len(frames), "bytes_file": len(out)}

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--packets", type=int, default=1000000)
    ap.add_argument("--flows", type=int, default=65536)
    ap.add_argument("--size", default="imix", choices=["64", "512", "1500", "imix"])
    ap.add_argument("--dist", default="uniform", choices=["uniform", "zipf"])
    ap.add_argument("--proto-mix", default="80:15:5")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--out", default=None)
    ap.add_argument("--link", default="ethernet", choices=["ethernet", "radiotap"])
    ap.add_argument("--aps", type=int, default=24, help="radiotap: access points in the scenario")
    ap.add_argument("--clients", type=int, default=40, help="radiotap: client stations in the scenario")
    ap.add_argument("--truth", default=None, help="radiotap: write the expected tracker counts here (JSON)")
    a = ap.parse_args()
    if a.link == "radiotap":
        import json
        out = a.out or os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "wifi_p%d.pcap" % a.packets)
        t = generate_wifi(out, a.packets, a.seed, a.aps, a.clients)
        if a.truth:
            with open(a.truth, "w") as fh: json.dump({k: v for k, v in t.items() if k not in ("packets", "bytes_file")}, fh, indent=1)
        print("wrote %s (%d frames, radiotap, %d APs, %d clients, %.1f MB)" % (out, t["packets"], t["aps"], t["clients"], t["bytes_file"] / 1e6))
        return
    out = a.out or os.path.join(os.path.dirname(os.path.abspath(__file__)), "data",
                                "syn_%s_%s_f%d_p%d.pcap" % (a.size, a.dist, a.flows, a.packets))
    r = generate(out, a.packets, a.flows, a.size, a.dist, a.proto_mix, a.seed)
    print("wrote %s (%d pkts, %d flows requested, %d touched, %.1f MB)" % (out, r["packets"], r["flows"], r["flows_touched"], r["bytes_file"] / 1e6))

if __name__ == "__main__":
    main()
