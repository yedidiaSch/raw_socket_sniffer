"""Independent tiny pcap reader for tests (does not share code with bench/gen_pcap.py)."""
import struct

def read_pcap(path):
    """Return (linktype, [(ts_sec, ts_frac, caplen, origlen, bytes)])."""
    with open(path, "rb") as fh: data = fh.read()
    magic = data[:4]
    if magic == b"\xd4\xc3\xb2\xa1": e = "<"
    elif magic == b"\xa1\xb2\xc3\xd4": e = ">"
    elif magic == b"\x4d\x3c\xb2\xa1": e = "<"
    else: raise ValueError("bad magic %r" % magic)
    _, vmaj, vmin, _, _, snap, link = struct.unpack(e + "4sHHiIII", data[:24])
    assert (vmaj, vmin) == (2, 4)
    off, recs = 24, []
    while off < len(data):
        if off + 16 > len(data): raise ValueError("truncated record header")
        s, f, cl, ol = struct.unpack(e + "IIII", data[off:off + 16]); off += 16
        if off + cl > len(data): raise ValueError("truncated record data")
        recs.append((s, f, cl, ol, data[off:off + cl])); off += cl
    return link, recs

def ip_checksum_ok(hdr):
    s = sum(struct.unpack(">%dH" % (len(hdr) // 2), hdr))
    while s >> 16: s = (s & 0xFFFF) + (s >> 16)
    return s == 0xFFFF

def parse_frame(fr):
    """-> dict(proto, src, dst, sport, dport, ip_ok, iplen) for an Ethernet/IPv4 frame."""
    assert fr[12:14] == b"\x08\x00"
    ip = fr[14:]
    ihl = (ip[0] & 15) * 4
    proto = ip[9]
    sp = dp = 0
    if proto in (6, 17): sp, dp = struct.unpack(">HH", ip[ihl:ihl + 4])
    return dict(proto=proto, src=ip[12:16], dst=ip[16:20], sport=sp, dport=dp,
                ip_ok=ip_checksum_ok(ip[:ihl]), iplen=struct.unpack(">H", ip[2:4])[0], ver=ip[0] >> 4)

def canon_flow(p):
    a, b = (p["src"], p["sport"]), (p["dst"], p["dport"])
    return (p["proto"],) + (a + b if a <= b else b + a)
