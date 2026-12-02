"""Web setup: access rules and config writing (local HTTP server, no adapter)."""
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import monitor  # noqa: E402


class FakeRuntime:
    def __init__(self):
        self.cfg = dict(monitor.DEFAULT_CONFIG)
        self.backend = None
        self.setup_token = "secret-token"
        self.started = []
        self.server = None

    @property
    def configured(self):
        return self.backend is not None

    def start(self, cfg):
        self.started.append(cfg)
        self.cfg, self.backend = cfg, object()

    def _attach(self):
        pass


class SetupHttp(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rt = FakeRuntime()
        cls.srv = monitor.ThreadingServer(("127.0.0.1", 0), monitor.Handler)
        cls.srv.cfg, cls.srv.devcache, cls.srv.runtime = cls.rt.cfg, None, cls.rt
        cls.srv.backend_cls = monitor.backend_class("avm")
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls._arp = monitor._arp_neighbors
        monitor._arp_neighbors = lambda: ["192.0.2.5"]

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        monitor._arp_neighbors = cls._arp

    def post(self, path, body=None, headers=None, ctype="application/json"):
        req = urllib.request.Request(self.base + path, data=json.dumps(body or {}).encode(),
                                     headers={"Content-Type": ctype, **(headers or {})})
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")

    def test_local_client_may_call_setup(self):
        self.assertEqual(self.post("/api/setup/neighbors")[0], 200)

    def test_proxied_request_needs_the_token(self):
        self.assertEqual(self.post("/api/setup/neighbors", headers={"X-Forwarded-For": "203.0.113.9"})[0], 403)
        self.assertEqual(self.post("/api/setup/neighbors", headers={"X-Forwarded-For": "203.0.113.9",
                                                                     "X-Setup-Token": "secret-token"})[0], 200)

    def test_non_json_is_refused(self):
        self.assertEqual(self.post("/api/setup/neighbors", ctype="text/plain")[0], 415)

    def test_unconfigured_dashboard_redirects_to_setup(self):
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None
        opener = urllib.request.build_opener(NoRedirect)
        try:
            opener.open(self.base + "/", timeout=5)
            code, loc = 200, None
        except urllib.error.HTTPError as e:
            code, loc = e.code, e.headers.get("Location")
        if self.rt.configured:
            self.skipTest("runtime already configured by another test")
        self.assertEqual((code, loc), (302, "/setup"))

    def test_state_has_no_secrets(self):
        with urllib.request.urlopen(self.base + "/api/setup/state", timeout=5) as r:
            st = json.loads(r.read())
        self.assertNotIn("password", json.dumps(st["current"]))
        self.assertIn("backends", st)


class Discover(unittest.TestCase):
    def test_merges_sources_dedupes_and_ranks_powerline_first(self):
        saved = (monitor._discover_avm, monitor._discover_devolo, monitor._discover_l2)
        monitor._discover_avm = lambda: [{"backend": "avm", "host": "192.0.2.1", "label": "FRITZ!Box 7590", "kind": "other"},
                                         {"backend": "avm", "host": "192.0.2.30", "label": "FRITZ!Powerline 540E", "kind": "powerline"}]
        monitor._discover_devolo = lambda: []
        monitor._discover_l2 = lambda name: ([{"backend": name, "iface": "eth0", "mac": "AA:00:00:00:00:09",
                                               "label": f"{name} adapter", "kind": "powerline"}])
        try:
            r = monitor.setup_discover()
        finally:
            monitor._discover_avm, monitor._discover_devolo, monitor._discover_l2 = saved
        backends = [f["backend"] for f in r["found"]]
        self.assertEqual(backends[0], "avm")               # FRITZ!Powerline first
        self.assertEqual(r["found"][0]["label"], "FRITZ!Powerline 540E")
        self.assertIn("qca", backends)
        self.assertNotIn("homeplug", backends)             # same MAC as the qca hit
        self.assertEqual(r["found"][-1]["kind"], "other")  # router last


class Autostart(unittest.TestCase):
    def test_no_second_launcher_under_a_service_manager(self):
        import autostart
        old = os.environ.get("INVOCATION_ID")
        os.environ["INVOCATION_ID"] = "abc"
        try:
            st = autostart.status()
            self.assertEqual((st["enabled"], st["external"]), (True, "systemd"))
            self.assertEqual(autostart.enable("monitor.py", "."), st)   # no file written
            with self.assertRaises(RuntimeError):
                autostart.disable()
        finally:
            if old is None:
                os.environ.pop("INVOCATION_ID", None)
            else:
                os.environ["INVOCATION_ID"] = old


class LocationBeforeSetup(unittest.TestCase):
    def test_no_stub_config_is_written_before_setup(self):
        with tempfile.TemporaryDirectory() as d:
            old = monitor.CONFIG_PATH
            monitor.CONFIG_PATH = os.path.join(d, "config.json")
            try:
                cfg = {}
                monitor.save_location(cfg, 48.14, 11.58)
                self.assertFalse(os.path.exists(monitor.CONFIG_PATH))
                self.assertEqual(cfg["latitude"], 48.14)
            finally:
                monitor.CONFIG_PATH = old


class DeviceLock(unittest.TestCase):
    def test_collector_reads_only_while_holding_the_device_lock(self):
        lock, stop, seen = threading.Lock(), threading.Event(), []

        class B:
            def discover(self):
                seen.append(("discover", lock.locked()))
            def read(self):
                seen.append(("read", lock.locked()))
                stop.set()
                return {"rx_phy": 1, "tx_phy": 1, "spectrum": None, "raw_avm": None}
            def reset(self):
                pass

        old = monitor.DB_PATH
        with tempfile.TemporaryDirectory() as d:
            monitor.DB_PATH = os.path.join(d, "t.db")
            try:
                monitor.collector_loop(dict(monitor.DEFAULT_CONFIG, poll_seconds=0.1), B(), monitor.Broadcaster(),
                                       stop, lock)
            finally:
                monitor.DB_PATH = old
        self.assertEqual(seen, [("discover", True), ("read", True)])


class SetupSave(unittest.TestCase):
    def test_save_encrypts_password_and_starts_collecting(self):
        with tempfile.TemporaryDirectory() as d:
            old = (monitor.CONFIG_PATH, monitor.SECRET_PATH)
            monitor.CONFIG_PATH, monitor.SECRET_PATH = os.path.join(d, "config.json"), os.path.join(d, ".secret")
            try:
                rt = FakeRuntime()
                monitor.setup_save({"backend": "avm", "host": "192.0.2.20", "password": "pw",
                                    "local_mac": "AA:00:00:00:00:01", "remote_mac": "AA:00:00:00:00:02",
                                    "latitude": "48.137", "longitude": "11.576", "language": "de"}, rt)
                with open(monitor.CONFIG_PATH) as f:
                    raw = json.load(f)
                self.assertNotIn("password", raw)
                self.assertTrue(raw["password_enc"])
                self.assertEqual((raw["latitude"], raw["longitude"]), (48.14, 11.58))
                self.assertEqual(rt.started[-1]["password"], "pw")   # decrypted again by load_config
                with self.assertRaises(ValueError):
                    monitor.setup_save({"backend": "avm", "host": "x"}, FakeRuntime())
            finally:
                monitor.CONFIG_PATH, monitor.SECRET_PATH = old


if __name__ == "__main__":
    unittest.main()
