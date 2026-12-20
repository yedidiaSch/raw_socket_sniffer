"""CLI tests for the Sniffer binary (pcap backend + --stats-json). Needs $SNIFFER_BIN (set by ctest)."""
import json, os, subprocess, sys, tempfile, unittest, warnings
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "bench"))
import gen_pcap
BIN = os.environ.get("SNIFFER_BIN")
RUN_KEYS = ["schema", "backend", "workers", "elapsed_s", "pkts", "bytes", "kernel_pkts", "kernel_drops",
            "delta_drops", "pps", "gbps", "cpu_user_s", "cpu_sys_s", "ns_per_pkt_cpu"]

@unittest.skipUnless(BIN and os.path.exists(BIN), "SNIFFER_BIN not set")
class Cli(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.pcap = os.path.join(cls.tmp.name, "t.pcap")
        gen_pcap.generate(cls.pcap, packets=5000, flows=200, size="512", seed=2)   # 5000 * 512 bytes
    @classmethod
    def tearDownClass(cls): cls.tmp.cleanup()

    def run_bin(self, *args, timeout=60):
        return subprocess.run([BIN, *args], capture_output=True, text=True, timeout=timeout)

    def stats(self, *args):
        out = os.path.join(self.tmp.name, "o%d.json" % len(os.listdir(self.tmp.name)))
        r = self.run_bin("--backend", "pcap", "--pcap", self.pcap, *args, "--stats-json", out)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(out) as f: return json.load(f)

    def test_list_backends(self):
        r = self.run_bin("--list-backends")
        self.assertEqual(r.returncode, 0)
        for n in ("mmap_v3", "recvfrom", "recvmmsg", "pcap"): self.assertIn(n, r.stdout)

    def check_record(self, j, workers, loops):
        for k in RUN_KEYS: self.assertIn(k, j)
        self.assertEqual(j["schema"], "sniffer-run/1")
        self.assertEqual(j["backend"], "pcap"); self.assertEqual(j["workers"], workers)
        self.assertEqual(j["pkts"], 5000 * loops); self.assertEqual(j["bytes"], 5000 * 512 * loops)
        self.assertEqual((j["kernel_pkts"], j["kernel_drops"]), (0, 0))
        self.assertGreater(j["elapsed_s"], 0)
        self.assertAlmostEqual(j["pps"], j["pkts"] / j["elapsed_s"], delta=j["pps"] * 0.01 + 1)
        self.assertAlmostEqual(j["gbps"], j["bytes"] * 8 / j["elapsed_s"] / 1e9, delta=j["gbps"] * 0.01 + 1e-6)
        self.assertAlmostEqual(j["ns_per_pkt_cpu"], (j["cpu_user_s"] + j["cpu_sys_s"]) / j["pkts"] * 1e9,
                               delta=j["ns_per_pkt_cpu"] * 0.01 + 1)

    def test_stats_json(self):
        j = self.stats()                      # default worker count is whatever the CLI picks
        self.assertGreaterEqual(j["workers"], 1)
        self.check_record(j, j["workers"], 1)
        self.check_record(self.stats("--workers", "1"), 1, 1)

    def test_stats_json_workers_loops(self):
        self.check_record(self.stats("--workers", "3", "--loops", "4"), 3, 4)

    def test_bad_args(self):
        cases = [
            (["--backend", "bogus", "--pcap", self.pcap], "unknown backend"),
            (["--backend", "pcap", "--pcap", self.pcap, "--workers", "0"], "workers 0"),
            (["--backend", "pcap", "--pcap", self.pcap, "--workers", "abc"], "workers abc"),
            (["--backend", "pcap"], "missing --pcap"),
            (["--backend", "pcap", "--pcap", "/nonexistent/x.pcap"], "missing file"),
            (["--backend", "pcap", "--pcap", self.pcap, "--loops", "0"], "loops 0"),
        ]
        for args, why in cases:
            with self.subTest(why):
                r = self.run_bin(*args)
                self.assertNotEqual(r.returncode, 0, why)
                self.assertTrue((r.stderr + r.stdout).strip(), "no message for: " + why)
                self.assertNotIn("Segmentation", r.stderr)
                self.assertGreater(r.returncode, 0, "killed by signal? " + why)

    def test_sigint_writes_record(self):
        import signal, time
        out = os.path.join(self.tmp.name, "sigint.json")
        pr = subprocess.Popen([BIN, "--backend", "pcap", "--pcap", self.pcap, "--workers", "2", "--loops", "1000000",
                               "--stats-json", out], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(1.0)
        pr.send_signal(signal.SIGINT)
        try: rc = pr.wait(20)
        except subprocess.TimeoutExpired:
            pr.kill(); self.fail("Sniffer did not exit on SIGINT")
        self.assertEqual(rc, 0)
        with open(out) as f: j = json.load(f)
        self.assertEqual(j["schema"], "sniffer-run/1")
        self.assertGreater(j["pkts"], 5000)
        self.assertEqual(j["bytes"], j["pkts"] * 512)
        self.assertLess(j["elapsed_s"], 15)

    def test_duration_stops_replay(self):
        out = os.path.join(self.tmp.name, "dur.json")
        r = self.run_bin("--backend", "pcap", "--pcap", self.pcap, "--loops", "1000000", "--duration", "1",
                         "--stats-json", out)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(out) as f: j = json.load(f)
        self.assertGreater(j["pkts"], 5000); self.assertLess(j["elapsed_s"], 5)

    def test_garbage_pcap(self):
        p = os.path.join(self.tmp.name, "junk.pcap")
        open(p, "wb").write(b"this is not a pcap file at all" * 10)
        out = os.path.join(self.tmp.name, "junk.json")
        r = self.run_bin("--backend", "pcap", "--pcap", p, "--stats-json", out)
        self.assertGreater(r.returncode, 0)
        self.assertTrue(r.stderr.strip())

if __name__ == "__main__":
    warnings.simplefilter("ignore", ResourceWarning)
    unittest.main()
