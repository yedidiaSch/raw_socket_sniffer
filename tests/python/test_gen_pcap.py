import os, sys, warnings, tempfile, unittest, collections
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE); sys.path.insert(0, os.path.join(ROOT, "bench"))
from pcapread import read_pcap, parse_frame, canon_flow
import gen_pcap

warnings.simplefilter("ignore", ResourceWarning)

class GenPcap(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
    def gen(self, name="a.pcap", **kw):
        p = os.path.join(self.tmp.name, name)
        args = dict(packets=3000, flows=100, size="imix", dist="uniform", seed=7); args.update(kw)
        gen_pcap.generate(p, **args)
        return p

    def test_roundtrip_counts_and_flows(self):
        p = self.gen(packets=20000, flows=500)
        link, recs = read_pcap(p)
        self.assertEqual(link, 1)
        self.assertEqual(len(recs), 20000)
        flows = {canon_flow(parse_frame(r[4])) for r in recs}
        self.assertEqual(len(flows), 500)

    def test_fixed_sizes(self):
        for sz in (64, 512, 1500):
            _, recs = read_pcap(self.gen("s%d.pcap" % sz, size=str(sz), packets=300))
            self.assertEqual({r[2] for r in recs}, {sz})
            self.assertTrue(all(r[2] == r[3] for r in recs))

    def test_imix_distribution(self):
        _, recs = read_pcap(self.gen(size="imix", packets=12000))
        c = collections.Counter(r[2] for r in recs)
        self.assertEqual(set(c), {64, 594, 1518})
        n = len(recs)
        for size, share in ((64, 7 / 12), (594, 4 / 12), (1518, 1 / 12)):
            self.assertAlmostEqual(c[size] / n, share, delta=0.03)

    def test_ip_headers_valid(self):
        _, recs = read_pcap(self.gen(packets=2000))
        for r in recs:
            p = parse_frame(r[4])
            self.assertTrue(p["ip_ok"]); self.assertEqual(p["ver"], 4)
            self.assertEqual(p["iplen"], r[2] - 14)
            self.assertIn(p["proto"], (1, 6, 17))

    def test_proto_mix(self):
        _, recs = read_pcap(self.gen(packets=20000, flows=2000, proto_mix="100:0:0"))
        self.assertEqual({parse_frame(r[4])["proto"] for r in recs}, {6})
        _, recs = read_pcap(self.gen("u.pcap", packets=5000, flows=500, proto_mix="0:1:0"))
        self.assertEqual({parse_frame(r[4])["proto"] for r in recs}, {17})

    def test_seed_reproducible(self):
        rd = lambda p: open(p, "rb").read()
        a = rd(self.gen("a.pcap", seed=3)); b = rd(self.gen("b.pcap", seed=3)); c = rd(self.gen("c.pcap", seed=4))
        self.assertEqual(a, b); self.assertNotEqual(a, c)

    def test_zipf_is_skewed(self):
        _, recs = read_pcap(self.gen(dist="zipf", packets=20000, flows=1000))
        c = collections.Counter(canon_flow(parse_frame(r[4])) for r in recs)
        top = c.most_common(1)[0][1]
        _, recs2 = read_pcap(self.gen("u.pcap", dist="uniform", packets=20000, flows=1000))
        c2 = collections.Counter(canon_flow(parse_frame(r[4])) for r in recs2)
        self.assertGreater(top, 5 * c2.most_common(1)[0][1])

    def test_some_flows_bidirectional(self):
        _, recs = read_pcap(self.gen(packets=20000, flows=200))
        dirs = collections.defaultdict(set)
        for r in recs:
            p = parse_frame(r[4]); dirs[canon_flow(p)].add((p["src"], p["sport"]))
        bidir = sum(1 for v in dirs.values() if len(v) == 2)
        self.assertGreater(bidir, 10)
        self.assertLess(bidir, len(dirs))

    def test_cli(self):
        import subprocess
        out = os.path.join(self.tmp.name, "cli.pcap")
        r = subprocess.run([sys.executable, os.path.join(ROOT, "bench", "gen_pcap.py"), "--packets", "100",
                            "--flows", "10", "--size", "64", "--seed", "1", "--out", out],
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(len(read_pcap(out)[1]), 100)

if __name__ == "__main__":
    unittest.main()
