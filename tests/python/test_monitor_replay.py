"""Monitor mode without a WiFi card: replay a synthetic radiotap (802.11) capture through the
pcap backend and check that the WiFi tracker finds exactly what the generator planted.
Needs $SNIFFER_BIN (set by ctest)."""
import json, os, subprocess, sys, tempfile, unittest
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "bench"))
import gen_pcap
BIN = os.environ.get("SNIFFER_BIN")
WIFI_KEYS = ["aps", "clients", "open_networks", "evil_twins", "hidden", "karma", "mac_leaks",
             "deauth_sources", "deauths", "deauth_flood"]

@unittest.skipUnless(BIN and os.path.exists(BIN), "SNIFFER_BIN not set")
class MonitorReplay(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()   # also the cwd: the tracker writes its report file there
    def tearDown(self): self.tmp.cleanup()

    def replay(self, pcap, *args):
        out = os.path.join(self.tmp.name, "run.json")
        r = subprocess.run([BIN, "--backend", "pcap", "--pcap", pcap, *args, "--stats-json", out],
                           capture_output=True, text=True, timeout=60, cwd=self.tmp.name)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        with open(out) as f: return json.load(f), r

    def scenario(self, **kw):
        p = os.path.join(self.tmp.name, "wifi.pcap")
        return p, gen_pcap.generate_wifi(p, **kw)

    def check(self, j, truth, loops=1):
        self.assertEqual(j["link"], "radiotap")
        self.assertEqual(j["workers"], 1)                     # the WiFi tracker is single-threaded
        self.assertEqual(j["pkts"], truth["packets"] * loops)
        self.assertIn("wifi", j)
        want = {k: truth[k] for k in WIFI_KEYS}
        want["deauths"] = truth["deauths"] * loops            # the only counter a second pass adds to
        self.assertEqual({k: j["wifi"][k] for k in WIFI_KEYS}, want)

    def test_default_scenario_exact(self):
        p, t = self.scenario(packets=20000, seed=1)
        j, _ = self.replay(p)
        self.check(j, t)

    def test_other_seed_and_sizes(self):
        p, t = self.scenario(packets=5000, seed=7, n_aps=60, n_clients=150, deauths=25)
        j, _ = self.replay(p)
        self.check(j, t)

    def test_below_flood_threshold(self):
        p, t = self.scenario(packets=3000, seed=3, deauths=5)
        j, _ = self.replay(p)
        self.check(j, t)
        self.assertFalse(j["wifi"]["deauth_flood"])

    def test_loops_and_workers_forced_to_one(self):
        p, t = self.scenario(packets=4000, seed=4)
        j, _ = self.replay(p, "--loops", "3", "--workers", "4")
        self.check(j, t, loops=3)

    def test_report_file_written_in_cwd(self):
        p, _ = self.scenario(packets=2000, seed=5)
        self.replay(p)
        with open(os.path.join(self.tmp.name, "wifi_security_report.txt")) as f:
            self.assertIn("evil", f.read().lower())
        self.assertFalse(os.path.exists(os.path.join(self.tmp.name, "captured_handshake.cap")))  # no EAPOL planted

    def test_ethernet_capture_has_no_wifi_block(self):
        p = os.path.join(self.tmp.name, "eth.pcap")
        gen_pcap.generate(p, packets=2000, flows=100, size="64", seed=1)
        j, _ = self.replay(p, "--workers", "2")
        self.assertEqual(j["link"], "ethernet")
        self.assertEqual(j["workers"], 2)
        self.assertNotIn("wifi", j)

    def test_generator_cli_truth_file(self):
        p, tr = os.path.join(self.tmp.name, "c.pcap"), os.path.join(self.tmp.name, "c.json")
        r = subprocess.run([sys.executable, os.path.join(ROOT, "bench", "gen_pcap.py"), "--link", "radiotap",
                            "--packets", "3000", "--out", p, "--truth", tr], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(tr) as f: truth = json.load(f)
        j, _ = self.replay(p)
        self.assertEqual({k: j["wifi"][k] for k in WIFI_KEYS}, {k: truth[k] for k in WIFI_KEYS})

if __name__ == "__main__":
    unittest.main(verbosity=2)
