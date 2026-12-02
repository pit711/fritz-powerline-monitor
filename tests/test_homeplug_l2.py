"""HomePlug AV raw-Ethernet backend with a fake socket (no network, any OS).

Run: python -m unittest tests.test_homeplug_l2 -v
"""
import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from backends import homeplug_l2 as hp  # noqa: E402
from backends import l2  # noqa: E402
from backends.base import BackendError  # noqa: E402

LOCAL = bytes.fromhex("0013d7000001")
REMOTE = bytes.fromhex("0013d7000002")
OTHER = bytes.fromhex("0013d7000003")


def std_cnf(stations):
    body = bytes([len(stations)]) + b"".join(m + struct.pack("<HH", tx, rx) for m, tx, rx in stations)
    return struct.pack("<BHH", 1, hp.CM_NW_STATS_CNF, 0) + body


def bcm_cnf(stations):
    body = bytes([len(stations)]) + b"".join(m + struct.pack("<HH", tx, rx) for m, tx, rx in stations)
    return hp.BCM_STATS_CNF + body


class FakeSocket:
    """Answers each sent request with the canned frames registered for its ethertype."""

    def __init__(self, ethertype, replies):
        self.ethertype, self.replies, self.sent, self.closed = ethertype, replies, [], False

    def send(self, dst, payload):
        self.sent.append((dst, payload))

    def recv_all(self, match, timeout=1.0):
        return [(s, p) for s, p in self.replies.get(self.sent[-1][1][:3], []) if match(s, p)]

    def recv_one(self, match, timeout=1.0):
        got = self.recv_all(match, timeout)
        return got[0] if got else None

    def close(self):
        self.closed = True


def factory(table):
    """table: {ethertype: {request_header(3 bytes): [(src, payload), ...]}}"""
    socks = {}

    def open_socket(iface, ethertype):
        socks[ethertype] = FakeSocket(ethertype, table.get(ethertype, {}))
        return socks[ethertype]
    return open_socket, socks


STD_REQ = hp.std_request(hp.CM_NW_STATS_REQ)[:3]
BCM_REQ = hp.BCM_STATS_REQ[:3]


class ParserTest(unittest.TestCase):
    def test_std_stats(self):
        got = hp.parse_std_stats(std_cnf([(REMOTE, 1201, 980)]))
        self.assertEqual(got, {"00:13:D7:00:00:02": (1201, 980)})

    def test_bcm_masks_11_bits(self):
        got = hp.parse_bcm_stats(bcm_cnf([(REMOTE, 0xF8C8, 0x0123)]))
        self.assertEqual(got, {"00:13:D7:00:00:02": (0x0C8, 0x123)})

    def test_bcm_discover(self):
        payload = hp.BCM_DISCOVER_CNF + b"\x02\x00Kitchen\x00\x00"
        self.assertEqual(hp.parse_bcm_discover(payload), {"local": False, "name": "Kitchen"})

    def test_other_message_ignored(self):
        self.assertIsNone(hp.parse_std_stats(b"\x01\x39\x60\x00\x00\x01"))
        self.assertIsNone(hp.parse_bcm_stats(std_cnf([])))

    def test_request_layout(self):
        self.assertEqual(hp.std_request(hp.CM_NW_STATS_REQ), b"\x01\x48\x60\x00\x00")


class BackendTest(unittest.TestCase):
    def test_standard_discover_and_read(self):
        open_socket, socks = factory({l2.ETH_P_HOMEPLUG: {STD_REQ: [
            (LOCAL, std_cnf([(REMOTE, 1201, 980), (OTHER, 0, 0)]))]}})
        cfg = {"iface": "eth0"}
        b = hp.HomePlugBackend(cfg, open_socket=open_socket)
        adapters = b.discover()
        self.assertEqual(cfg["local_mac"], "00:13:D7:00:00:01")
        self.assertEqual(cfg["remote_mac"], "00:13:D7:00:00:02")
        self.assertEqual([a["local"] for a in adapters], [True, False, False])
        s = b.read()
        self.assertEqual((s["rx_phy"], s["tx_phy"], s["spectrum"]), (980, 1201, None))
        # after discovery requests go unicast to the local adapter
        self.assertEqual(socks[l2.ETH_P_HOMEPLUG].sent[-1][0], LOCAL)

    def test_falls_back_to_broadcom(self):
        disc = hp.BCM_DISCOVER_CNF + b"\x00\x00LAN adapter\x00"
        open_socket, socks = factory({l2.ETH_P_MEDIAXTREAM: {
            BCM_REQ: [(LOCAL, bcm_cnf([(REMOTE, 700, 650)]))],
            hp.BCM_DISCOVER_REQ[:3]: [(LOCAL, disc)]}})
        cfg = {"iface": "eth0"}
        b = hp.HomePlugBackend(cfg, open_socket=open_socket)
        adapters = b.discover()
        self.assertEqual(adapters[0]["name"], "LAN adapter")
        s = b.read()
        self.assertEqual((s["rx_phy"], s["tx_phy"]), (650, 700))
        self.assertEqual(b._mode, hp.MODE_BROADCOM)
        b.reset()
        self.assertTrue(all(x.closed for x in socks.values()))

    def test_replies_from_other_adapters_ignored(self):
        open_socket, _ = factory({l2.ETH_P_HOMEPLUG: {STD_REQ: [
            (OTHER, std_cnf([(REMOTE, 1, 1)])), (LOCAL, std_cnf([(REMOTE, 500, 400)]))]}})
        cfg = {"iface": "eth0", "local_mac": "00:13:D7:00:00:01", "remote_mac": "00:13:d7:00:00:02"}
        s = hp.HomePlugBackend(cfg, open_socket=open_socket).read()
        self.assertEqual((s["rx_phy"], s["tx_phy"]), (400, 500))

    def test_no_answer(self):
        open_socket, _ = factory({})
        b = hp.HomePlugBackend({"iface": "eth0"}, open_socket=open_socket)
        with self.assertRaisesRegex(BackendError, "no HomePlug AV adapter answered"):
            b.discover()

    def test_unknown_remote(self):
        open_socket, _ = factory({l2.ETH_P_HOMEPLUG: {STD_REQ: [(LOCAL, std_cnf([(REMOTE, 5, 5)]))]}})
        cfg = {"iface": "eth0", "local_mac": "00:13:D7:00:00:01", "remote_mac": "00:13:D7:00:00:09"}
        with self.assertRaisesRegex(BackendError, "no link to"):
            hp.HomePlugBackend(cfg, open_socket=open_socket).read()


if __name__ == "__main__":
    unittest.main()
