"""run_bench.py offline modes with --tiny: schema-valid output in a temp dir. Needs $BUILD_DIR (set by ctest)."""
import glob, json, os, subprocess, sys, tempfile, unittest
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "bench"))
import schema
BUILD = os.environ.get("BUILD_DIR")

def have(exe): return bool(BUILD) and os.path.exists(os.path.join(BUILD, exe))

class RunBench(unittest.TestCase):
    def run_mode(self, mode, extra=()):
        with tempfile.TemporaryDirectory() as out:
            before = set(glob.glob(os.path.join(ROOT, "bench", "data", "*")))
            r = subprocess.run([sys.executable, os.path.join(ROOT, "bench", "run_bench.py"), "--mode", mode, "--tiny",
                                "--build-dir", BUILD, "--out-dir", out, "--label", "unit-test", *extra],
                               capture_output=True, text=True, timeout=120)
            self.assertEqual(r.returncode, 0, r.stderr[-2000:])
            files = glob.glob(os.path.join(out, "*.json"))
            self.assertEqual(len(files), 1, files)
            self.assertIn(mode, os.path.basename(files[0]))
            doc = json.load(open(files[0]))
            self.assertEqual(schema.validate(doc), [])
            self.assertEqual(doc["mode"], mode); self.assertEqual(doc["label"], "unit-test")
            self.assertEqual(set(glob.glob(os.path.join(ROOT, "bench", "data", "*"))), before, "leftover generated data")
            return doc

    @unittest.skipUnless(have("bench_pipeline"), "bench_pipeline not built")
    def test_offline_pipeline(self):
        doc = self.run_mode("offline-pipeline")
        self.assertEqual(len(doc["runs"]), 2)               # tiny: 1 flows value x workers {1,2}
        for r in doc["runs"]:
            self.assertEqual(r["backend"], "pipeline")
            m = r["metrics"]
            self.assertGreater(m["pps"], 0); self.assertGreater(m["ns_per_pkt"], 0)
            self.assertIsNone(m["lossless_max_pps"]); self.assertIsNone(m["latency_us"])
            self.assertEqual(r["flows"], r["params"]["flows_per_worker"] * r["workers"])

    @unittest.skipUnless(have("bench_pipeline"), "bench_pipeline not built")
    def test_bench_pipeline_json(self):
        r = subprocess.run([os.path.join(BUILD, "bench_pipeline"), "20000", "256", "--workers", "2", "--json"],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        lines = [l for l in r.stdout.splitlines() if l.startswith("{")]
        self.assertEqual(len(lines), 1)
        j = json.loads(lines[0])
        for k in ("schema", "workers", "flows_per_worker", "pkts", "elapsed_s", "mpps_total", "mpps_per_worker",
                  "ns_per_pkt", "delta_drops", "worst_tick_us", "full_pass_us"):
            self.assertIn(k, j)
        self.assertEqual(j["schema"], "sniffer-pipeline/1")
        self.assertEqual((j["workers"], j["flows_per_worker"]), (2, 256))
        self.assertGreater(j["pkts"], 0); self.assertGreater(j["mpps_total"], 0)
        self.assertAlmostEqual(j["mpps_total"], j["pkts"] / j["elapsed_s"] / 1e6, delta=j["mpps_total"] * 0.02 + 0.01)
        self.assertAlmostEqual(j["mpps_per_worker"] * j["ns_per_pkt"], 1000.0, delta=20)   # per-worker rate is 1/ns_per_pkt
        self.assertGreater(j["ns_per_pkt"], 0)

    @unittest.skipUnless(have("Sniffer"), "Sniffer not built")
    def test_offline_pcap(self):
        doc = self.run_mode("offline-pcap")
        self.assertEqual(len(doc["runs"]), 2)
        for r in doc["runs"]:
            self.assertEqual(r["backend"], "pcap")
            m = r["metrics"]
            self.assertGreater(m["pps"], 0); self.assertGreater(m["gbps"], 0)
            # pcap replay of 64 B frames: gbps == pps*64*8/1e9
            self.assertAlmostEqual(m["gbps"], m["pps"] * 64 * 8 / 1e9, delta=m["gbps"] * 0.02 + 1e-6)
            self.assertEqual(m["kernel_drops"], 0)
            self.assertIsNone(m["lossless_max_pps"])

    def test_live_requires_root(self):
        if os.geteuid() == 0: self.skipTest("root")
        r = subprocess.run([sys.executable, os.path.join(ROOT, "bench", "run_bench.py"), "--mode", "live-veth", "--tiny",
                            "--build-dir", BUILD or ROOT], capture_output=True, text=True, timeout=60)
        self.assertNotEqual(r.returncode, 0)
        self.assertTrue(r.stderr.strip() or r.stdout.strip())

if __name__ == "__main__":
    unittest.main()
