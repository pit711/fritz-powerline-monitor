"""Weather cache and location handling (no network)."""
import json
import os
import sqlite3
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import monitor  # noqa: E402
import weather  # noqa: E402


def db():
    conn = sqlite3.connect(":memory:", isolation_level=None)
    conn.executescript(monitor.SCHEMA)
    conn.executescript(weather.SCHEMA)
    return conn


class WeatherCache(unittest.TestCase):
    def test_location_is_rounded_to_about_one_km(self):
        self.assertEqual(weather.location({"latitude": 48.137154, "longitude": 11.575382}), (48.14, 11.58))
        self.assertIsNone(weather.location({"latitude": None, "longitude": 11}))
        self.assertIsNone(weather.location({"latitude": 91, "longitude": 0}))

    def test_refresh_fetches_once_and_then_uses_the_cache(self):
        calls = []

        base = int(time.time()) // 3600 * 3600 - 48 * 3600   # recent: older rows are pruned

        def fake(lat, lon):
            calls.append((lat, lon))
            return [(base + i * 3600, 5.0 + i, 100.0 * i, 50.0) for i in range(48)]

        conn, cfg = db(), {"latitude": 48.137, "longitude": 11.576}
        r = weather.weather_range(conn, cfg, base, base + 47 * 3600, fetch=fake, log=lambda *a: None)
        self.assertTrue(r["available"])
        self.assertEqual(len(r["hourly"]), 48)
        self.assertEqual(calls, [(48.14, 11.58)])
        weather.weather_range(conn, cfg, base, base + 100, fetch=fake, log=lambda *a: None)
        self.assertEqual(len(calls), 1)  # still cached

    def test_fetch_error_is_logged_not_raised(self):
        def broken(lat, lon):
            raise RuntimeError("offline")
        logs = []
        r = weather.weather_range(db(), {"latitude": 1, "longitude": 2}, 0, 10, fetch=broken,
                                  log=lambda *a: logs.append(a))
        self.assertFalse(r["available"])
        self.assertTrue(logs)

    def test_no_location_means_no_request(self):
        r = weather.weather_range(db(), {}, 0, 10, fetch=lambda *a: self.fail("must not fetch"))
        self.assertFalse(r["available"])


class SaveLocation(unittest.TestCase):
    def test_writes_rounded_values_and_keeps_other_keys(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "config.json")
            with open(path, "w") as f:
                json.dump({"host": "x", "password_enc": "secret"}, f)
            old = monitor.CONFIG_PATH
            monitor.CONFIG_PATH = path
            try:
                cfg = {}
                self.assertEqual(monitor.save_location(cfg, "48.13715", 11.5754), (48.14, 11.58))
                with open(path) as f:
                    raw = json.load(f)
                self.assertEqual(raw, {"host": "x", "password_enc": "secret", "latitude": 48.14, "longitude": 11.58})
                self.assertEqual(cfg["latitude"], 48.14)
                with self.assertRaises(ValueError):
                    monitor.save_location(cfg, 100, 0)
                self.assertEqual(monitor.save_location(cfg, "", ""), (None, None))
            finally:
                monitor.CONFIG_PATH = old


if __name__ == "__main__":
    unittest.main()
