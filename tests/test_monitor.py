"""Regression tests for slot-mask scaling in rollup() and fetch_range().

Run: python -m unittest discover -s tests
"""
import os
import sqlite3
import sys
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import monitor  # noqa: E402

N = 4
G = 4


def raw_mean_for(db, mask):
    """Raw 'mean' value the chip reports for a given dB at a given slot mask."""
    return round(db * G * monitor.popcount(mask) * 4)


def blob(db, mask):
    v = raw_mean_for(db, mask)
    layers = {"rx_mean": [v] * N, "tx_mean": [v] * N,
              "rx_min": [db * G * 4] * N, "rx_max": [db * G * 4] * N,
              "tx_min": [db * G * 4] * N, "tx_max": [db * G * 4] * N}
    return monitor.pack_spectrum(layers, N)


def new_db():
    conn = sqlite3.connect(":memory:", isolation_level=None)
    conn.executescript(monitor.SCHEMA)
    monitor._migrate(conn)
    return conn


def insert_live(conn, ts, db, mask):
    conn.execute(
        "INSERT INTO samples_live (ts, rx_phy, tx_phy, granularity, carrier_count, "
        "rx_slot_mask, tx_slot_mask, spectrum, ping_ms) VALUES (?,?,?,?,?,?,?,?,?)",
        (ts, 100, 100, G, N, mask, mask, blob(db, mask), None))


class SlotMaskScaling(unittest.TestCase):
    def test_fetch_range_scales_each_row_with_its_own_mask(self):
        conn = new_db()
        t = 1_700_000_000
        insert_live(conn, t, 10.0, 0x3F)        # popcount 6
        insert_live(conn, t + 600, 10.0, 0x1B)  # popcount 4
        r = monitor.fetch_range(conn, t - 1, t + 1200, max_buckets=400)
        values = [row[0] for row in r["rx_heat"] if row]
        self.assertEqual(len(values), 2)
        for v in values:
            self.assertAlmostEqual(v, 10.0, places=1)

    def test_fetch_range_weights_archive_buckets_by_sample_count(self):
        conn = new_db()
        t = 1_700_000_000
        conn.execute(
            "INSERT INTO samples_arch (ts, bucket_seconds, n_samples, rx_phy_avg, granularity, "
            "carrier_count, rx_slot_mask, tx_slot_mask, spectrum) VALUES (?,?,?,?,?,?,?,?,?)",
            (t, 300, 99, 100, G, N, 0x3F, 0x3F, blob(10.0, 0x3F)))
        insert_live(conn, t + 10, 20.0, 0x3F)
        r = monitor.fetch_range(conn, t - 1, t + 290, max_buckets=1)
        self.assertAlmostEqual(r["rx_heat"][0][0], 10.1, places=1)

    def test_rollup_normalises_mixed_masks_into_full_mask(self):
        conn = new_db()
        t0 = (int(time.time()) - 3 * 86400) // 300 * 300
        insert_live(conn, t0, 10.0, 0x3F)
        insert_live(conn, t0 + 3, 10.0, 0x1F)
        insert_live(conn, t0 + 6, 10.0, 0x1B)   # last sample has the odd mask
        cfg = dict(monitor.DEFAULT_CONFIG, live_retention_hours=1)
        monitor.rollup(conn, cfg)
        rx_mask, = conn.execute("SELECT rx_slot_mask FROM samples_arch").fetchone()
        self.assertEqual(rx_mask, monitor.FULL_SLOT_MASK)
        r = monitor.fetch_range(conn, t0 - 1, t0 + 300, max_buckets=10)
        self.assertAlmostEqual(r["rx_heat"][0][0], 10.0, places=1)

    def test_old_archive_masks_are_normalised_once(self):
        conn = new_db()  # migration already ran on the empty table
        conn.execute("DELETE FROM meta WHERE key='arch_mask_normalized'")
        conn.execute("INSERT INTO samples_arch (ts, rx_slot_mask, tx_slot_mask) VALUES (1, 27, 31)")
        monitor._migrate(conn)
        self.assertEqual(conn.execute("SELECT rx_slot_mask, tx_slot_mask FROM samples_arch").fetchone(),
                         (0x3F, 0x3F))
        conn.execute("UPDATE samples_arch SET rx_slot_mask=27")
        monitor._migrate(conn)  # second run must not touch data again
        self.assertEqual(conn.execute("SELECT rx_slot_mask FROM samples_arch").fetchone()[0], 27)


if __name__ == "__main__":
    unittest.main()
