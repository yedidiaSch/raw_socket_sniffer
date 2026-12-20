import copy, json, os, subprocess, sys, tempfile, unittest
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "bench"))
import schema

def good():
    return {"schema": "sniffer-bench-results/1", "created": "2026-12-20T22:50:00", "label": "t",
            "mode": "offline-pcap", "git_sha": "abc1234", "git_dirty": True,
            "host": {"cpu": "x", "threads": 12, "kernel": "7.0", "l3": "12 MiB"},
            "runs": [{"backend": "pcap", "workers": 2, "pkt_size": "imix", "flows": 1000,
                      "metrics": {"pps": 1e6, "mpps_per_core": 0.5, "ns_per_pkt": 900.0, "gbps": 3.2,
                                  "cycles_per_pkt": None, "drop_pct": 0, "kernel_drops": 0,
                                  "delta_drops": 0, "lossless_max_pps": None, "latency_us": None},
                      "params": {"loops": 1}}]}

class Schema(unittest.TestCase):
    def bad(self, mutate, why=None):
        o = good(); mutate(o)
        errs = schema.validate(o)
        self.assertTrue(errs, "mutation accepted: %s" % why)
        return errs

    def test_good(self):
        self.assertEqual(schema.validate(good()), [])
        o = good(); o["runs"] = []
        self.assertEqual(schema.validate(o), [])          # empty run list is legal
        o = good(); o["runs"][0]["pkt_size"] = 64          # int size tolerated
        self.assertEqual(schema.validate(o), [])
        for m in ("offline-pipeline", "offline-pcap", "live-veth"):
            o = good(); o["mode"] = m; self.assertEqual(schema.validate(o), [])
        for b in ("pipeline", "pcap", "mmap_v3", "recvfrom", "recvmmsg"):
            o = good(); o["runs"][0]["backend"] = b; self.assertEqual(schema.validate(o), [])

    def test_missing_top_keys(self):
        for k in ("schema", "created", "label", "mode", "git_sha", "git_dirty", "host", "runs"):
            self.bad(lambda o, k=k: o.pop(k), "missing " + k)

    def test_missing_run_keys(self):
        for k in ("backend", "workers", "pkt_size", "flows", "metrics", "params"):
            self.bad(lambda o, k=k: o["runs"][0].pop(k), "missing run." + k)

    def test_missing_metric(self):
        from_schema = schema.METRICS
        self.assertGreaterEqual(len(from_schema), 10)
        for k in from_schema:
            self.bad(lambda o, k=k: o["runs"][0]["metrics"].pop(k), "missing metric " + k)

    def test_wrong_types_and_values(self):
        cases = {
            "schema ver": lambda o: o.update(schema="sniffer-bench-results/2"),
            "mode": lambda o: o.update(mode="fast"),
            "created": lambda o: o.update(created="yesterday"),
            "created int": lambda o: o.update(created=12345),
            "dirty str": lambda o: o.update(git_dirty="yes"),
            "label int": lambda o: o.update(label=3),
            "host list": lambda o: o.update(host=[]),
            "threads str": lambda o: o["host"].update(threads="12"),
            "runs dict": lambda o: o.update(runs={}),
            "run str": lambda o: o["runs"].__setitem__(0, "x"),
            "backend": lambda o: o["runs"][0].update(backend="dpdk"),
            "workers 0": lambda o: o["runs"][0].update(workers=0),
            "workers str": lambda o: o["runs"][0].update(workers="4"),
            "workers float": lambda o: o["runs"][0].update(workers=1.5),
            "flows 0": lambda o: o["runs"][0].update(flows=0),
            "pkt_size": lambda o: o["runs"][0].update(pkt_size="9000"),
            "params list": lambda o: o["runs"][0].update(params=[]),
            "metric str": lambda o: o["runs"][0]["metrics"].update(pps="fast"),
            "metric bool": lambda o: o["runs"][0]["metrics"].update(pps=True),
            "metric nan": lambda o: o["runs"][0]["metrics"].update(gbps=float("nan")),
            "metric inf": lambda o: o["runs"][0]["metrics"].update(gbps=float("inf")),
            "metric obj": lambda o: o["runs"][0]["metrics"].update(latency_us={"p99": 3}),
            "metrics list": lambda o: o["runs"][0].update(metrics=[]),
            "unknown metric": lambda o: o["runs"][0]["metrics"].update(invented=1),
        }
        for why, f in cases.items():
            with self.subTest(why): self.bad(f, why)

    def test_top_level_not_object(self):
        for v in ([], "s", 1, None):
            self.assertTrue(schema.validate(v))

    def test_cli(self):
        with tempfile.TemporaryDirectory() as d:
            g = os.path.join(d, "g.json"); b = os.path.join(d, "b.json"); j = os.path.join(d, "j.json")
            json.dump(good(), open(g, "w"))
            o = good(); o["mode"] = "x"; json.dump(o, open(b, "w"))
            open(j, "w").write("{not json")
            run = lambda *a: subprocess.run([sys.executable, os.path.join(ROOT, "bench", "schema.py"), *a],
                                            capture_output=True, text=True).returncode
            self.assertEqual(run(g), 0)
            self.assertEqual(run(b), 1)
            self.assertEqual(run(j), 1)
            self.assertEqual(run(g, b), 1)
            self.assertEqual(run(os.path.join(d, "nofile.json")), 1)

if __name__ == "__main__":
    unittest.main()
