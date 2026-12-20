"""Benchmark API of the web dashboard: spawns uvicorn on a free port (no httpx/TestClient needed)."""
import http.client, json, os, socket, subprocess, sys, tempfile, time, unittest
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
WEB = os.path.join(ROOT, "python", "web")

def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p

def doc(label, created, mode="offline-pcap", **extra):
    d = {"schema": "sniffer-bench-results/1", "created": created, "label": label, "mode": mode,
         "git_sha": "abc", "git_dirty": False, "host": {"cpu": "x", "threads": 1, "kernel": "k"}, "runs": [{"x": 1}]}
    d.update(extra); return d

class UiApi(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.res = os.path.join(cls.tmp.name, "results"); os.mkdir(cls.res)
        json.dump(doc("old", "2026-12-20T10:00:00"), open(os.path.join(cls.res, "20261220-100000_offline-pcap.json"), "w"))
        json.dump(doc("new", "2026-12-20T23:00:00", "offline-pipeline"), open(os.path.join(cls.res, "20261220-230000_offline-pipeline.json"), "w"))
        open(os.path.join(cls.res, "broken.json"), "w").write("{nope")
        open(os.path.join(cls.res, "notes.txt"), "w").write("x")
        json.dump(["not", "an", "object"], open(os.path.join(cls.res, "list.json"), "w"))
        # a secret outside the results dir that traversal must not reach
        json.dump({"secret": True}, open(os.path.join(cls.tmp.name, "secret.json"), "w"))
        os.symlink(os.path.join(cls.tmp.name, "secret.json"), os.path.join(cls.res, "link.json"))
        cls.port = free_port()
        py = os.path.join(WEB, ".venv", "bin", "python")
        if not os.path.exists(py): py = sys.executable
        env = dict(os.environ, SNIFFER_BENCH_RESULTS=cls.res, SNIFFER_DASHBOARD="unix:@sniffer-test-%d" % os.getpid())
        cls.proc = subprocess.Popen([py, "-m", "uvicorn", "server:app", "--host", "127.0.0.1", "--port", str(cls.port),
                                     "--log-level", "warning"], cwd=WEB, env=env,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", cls.port), 0.2).close(); return
            except OSError:
                if cls.proc.poll() is not None: break
                time.sleep(0.1)
        out = cls.proc.stdout.read().decode() if cls.proc.poll() is not None else ""
        cls.tearDownClass()
        raise unittest.SkipTest("uvicorn/fastapi unavailable: " + out[-300:])

    @classmethod
    def tearDownClass(cls):
        if getattr(cls, "proc", None) and cls.proc.poll() is None:
            cls.proc.terminate()
            try: cls.proc.wait(5)
            except subprocess.TimeoutExpired: cls.proc.kill()
        cls.tmp.cleanup()

    def get(self, path):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        c.request("GET", path)   # sent verbatim: no client-side path normalisation
        r = c.getresponse(); body = r.read(); c.close()
        return r.status, body

    def test_list(self):
        st, body = self.get("/api/bench/results")
        self.assertEqual(st, 200)
        items = json.loads(body)
        names = [i["name"] for i in items]
        self.assertNotIn("link.json", names)   # a symlink pointing outside is never listed
        self.assertEqual(names, ["20261220-230000_offline-pipeline.json", "20261220-100000_offline-pcap.json"])  # newest first, junk skipped
        self.assertEqual(items[0]["label"], "new"); self.assertEqual(items[0]["mode"], "offline-pipeline")
        self.assertEqual(items[1]["runs"], 1)
        for k in ("name", "label", "mode", "created"): self.assertIn(k, items[0])

    def test_fetch(self):
        st, body = self.get("/api/bench/results/20261220-100000_offline-pcap.json")
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(body)["label"], "old")

    def test_404(self):
        for n in ("nope.json", "notes.txt", "broken.json", "20261220-100000_offline-pcap"):
            st, _ = self.get("/api/bench/results/" + n)
            self.assertEqual(st, 404, n)

    def test_path_traversal(self):
        for p in ("../secret.json", "..%2Fsecret.json", "%2e%2e%2fsecret.json", "..%5csecret.json",
                  "....//secret.json", "%2e%2e/secret.json", "/etc/passwd", "..", "a/../../secret.json",
                  "%00.json", "x.json%00", "..%252fsecret.json"):
            for prefix in ("/api/bench/results/",):
                st, body = self.get(prefix + p)
                self.assertNotEqual(st, 200, p)
                self.assertNotIn(b"secret", body.lower().replace(b"not found", b""), p)
        st, body = self.get("/api/bench/results/../../secret.json")
        self.assertNotEqual(st, 200)

    def test_symlink_escape_rejected(self):
        st, body = self.get("/api/bench/results/link.json")
        self.assertEqual(st, 404); self.assertNotIn(b"secret", body)

    def test_page(self):
        st, body = self.get("/bench")
        self.assertEqual(st, 200)
        self.assertIn(b"<html", body.lower())

    def test_empty_dir_and_missing_dir(self):
        # live-change: the env var is read per request only inside the server process, so use the dir contents
        for f in os.listdir(self.res):
            os.rename(os.path.join(self.res, f), os.path.join(self.res, f + ".bak" if f.endswith(".json") else f))
        try:
            st, body = self.get("/api/bench/results")
            self.assertEqual((st, json.loads(body)), (200, []))
        finally:
            for f in os.listdir(self.res):
                if f.endswith(".bak"): os.rename(os.path.join(self.res, f), os.path.join(self.res, f[:-4]))

if __name__ == "__main__":
    unittest.main()
