"""devolo backend: protobuf decoding, mDNS parsing and HTTP flow without network.

Run: python -m unittest tests.test_devolo -v
"""
import os
import socket
import struct
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from backends import devolo  # noqa: E402
from backends.base import BackendError  # noqa: E402


# --- tiny protobuf encoder, only for building test input ---

def varint(n):
    out = b""
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out += bytes([b | 0x80])
        else:
            return out + bytes([b])


def f_bytes(field, data):
    if isinstance(data, str):
        data = data.encode()
    return varint(field << 3 | 2) + varint(len(data)) + data


def f_varint(field, n):
    return varint(field << 3) + varint(n)


def f_double(field, x):
    return varint(field << 3 | 1) + struct.pack("<d", x)


def device(mac, name, topology, product="Magic 2 LAN"):
    return f_bytes(1, product) + f_bytes(5, name) + f_bytes(7, mac) + f_varint(8, topology) \
        + f_varint(9, 7)


def rate(src, dst, tx, rx):
    return f_bytes(1, src) + f_bytes(2, dst) + f_double(3, tx) + f_double(4, rx)


LOCAL, REMOTE = "AABBCCDDEEFF", "112233445566"
OVERVIEW = f_bytes(1, f_bytes(1, device(LOCAL, "Office", 1))
                   + f_bytes(1, device(REMOTE, "Living room", 2))
                   + f_bytes(2, rate(LOCAL, REMOTE, 812.5, 640.25)))


# --- tiny DNS encoder for an mDNS answer ---

def dname(name):
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"


def rr(name, rtype, rdata):
    return dname(name) + struct.pack("!HHIH", rtype, 0x8001, 120, len(rdata)) + rdata


def mdns_answer(ip="192.0.2.7", port=80):
    inst = "devolo-123._dvl-plcnetapi._tcp.local"
    txt = b"".join(bytes([len(s)]) + s for s in
                   (b"Path=1234567890abcdef", b"Version=v0", b"PlcMacAddress=AABBCCDDEEFF"))
    # PTR target uses a compression pointer back to the question name (offset 12)
    ptr_rdata = bytes([10]) + b"devolo-123" + b"\xc0\x0c"
    records = [
        rr("_dvl-plcnetapi._tcp.local", devolo.T_PTR, ptr_rdata),
        rr(inst, devolo.T_SRV, struct.pack("!HHH", 0, 0, port) + dname("devolo-123.local")),
        rr(inst, devolo.T_TXT, txt),
        rr("devolo-123.local", devolo.T_A, socket.inet_aton(ip)),
    ]
    question = dname("_dvl-plcnetapi._tcp.local") + struct.pack("!HH", 12, 1)
    return struct.pack("!HHHHHH", 0, 0x8400, 1, 1, 0, 3) + question + b"".join(records)


class ProtobufTest(unittest.TestCase):
    def test_overview_parsed(self):
        ov = devolo.parse_network_overview(OVERVIEW)
        self.assertEqual([d["mac"] for d in ov["devices"]], ["AA:BB:CC:DD:EE:FF", "11:22:33:44:55:66"])
        self.assertEqual(ov["devices"][0]["topology"], 1)
        self.assertEqual(ov["devices"][1]["name"], "Living room")
        self.assertEqual(ov["rates"], [{"from": "AA:BB:CC:DD:EE:FF", "to": "11:22:33:44:55:66",
                                        "tx": 812.5, "rx": 640.25}])

    def test_unknown_fields_skipped(self):
        extra = f_varint(15, 300) + varint(14 << 3 | 5) + b"\x00\x00\x80\x3f"
        ov = devolo.parse_network_overview(extra + OVERVIEW)
        self.assertEqual(len(ov["devices"]), 2)

    def test_truncated_raises(self):
        with self.assertRaises(BackendError):
            devolo.pb_fields(b"\x0a\x05ab")

    def test_multibyte_varint(self):
        self.assertEqual(devolo.pb_fields(f_varint(1, 150)), {1: [150]})


class MdnsTest(unittest.TestCase):
    def test_answer_to_service(self):
        records = devolo.parse_mdns(mdns_answer())
        svc = devolo.services_from_records(records, "192.0.2.99")
        self.assertEqual(svc, [{"ip": "192.0.2.7", "port": 80, "path": "1234567890abcdef",
                                "version": "v0", "mac": "AA:BB:CC:DD:EE:FF",
                                "instance": "devolo-123._dvl-plcnetapi._tcp.local"}])

    def test_garbage_is_ignored(self):
        self.assertEqual(devolo.parse_mdns(b"\x00\x01\x02"), [])

    def test_query_format(self):
        q = devolo.build_query(devolo.SERVICE)
        self.assertEqual(q[4:6], b"\x00\x01")  # one question
        self.assertTrue(q.endswith(b"\x05local\x00\x00\x0c\x00\x01"))


class BackendTest(unittest.TestCase):
    def setUp(self):
        self.urls = []
        svc = devolo.services_from_records(devolo.parse_mdns(mdns_answer()))

        def fetch(url, password):
            self.urls.append((url, password))
            return OVERVIEW
        self.fetch = fetch
        self.mdns = lambda host=None: svc

    def test_discover_fills_macs_and_read(self):
        cfg = {"password": "secret"}
        b = devolo.DevoloBackend(cfg, fetch=self.fetch, mdns=self.mdns)
        adapters = b.discover()
        self.assertEqual(cfg["local_mac"], "AA:BB:CC:DD:EE:FF")
        self.assertEqual(cfg["remote_mac"], "11:22:33:44:55:66")
        self.assertTrue(adapters[0]["local"] and adapters[1]["active"])
        s = b.read()
        self.assertEqual((s["rx_phy"], s["tx_phy"]), (640.25, 812.5))
        self.assertEqual(self.urls[0], ("http://192.0.2.7:80/1234567890abcdef/v0/GetNetworkOverview",
                                        "secret"))

    def test_reverse_direction_swaps(self):
        cfg = {"local_mac": "11:22:33:44:55:66", "remote_mac": "aa-bb-cc-dd-ee-ff"}
        s = devolo.DevoloBackend(cfg, fetch=self.fetch, mdns=self.mdns).read()
        self.assertEqual((s["rx_phy"], s["tx_phy"]), (812.5, 640.25))

    def test_no_mdns_answer(self):
        b = devolo.DevoloBackend({"host": "192.0.2.1"}, fetch=self.fetch, mdns=lambda host=None: [])
        with self.assertRaisesRegex(BackendError, "mDNS"):
            b.discover()

    def test_unknown_pair(self):
        cfg = {"local_mac": LOCAL, "remote_mac": "02:00:00:00:00:01"}
        with self.assertRaisesRegex(BackendError, "no data rate"):
            devolo.DevoloBackend(cfg, fetch=self.fetch, mdns=self.mdns).read()


class HostPinning(unittest.TestCase):
    """A configured host must never be swapped for another mDNS announcement
    (the password would be sent there)."""

    def _backend(self, services, host):
        from backends.devolo import DevoloBackend
        return DevoloBackend({"host": host, "password": "secret"},
                             fetch=lambda *a, **k: self.fail("must not fetch"),
                             mdns=lambda host=None: services)

    def test_other_announcer_is_not_used_when_host_is_set(self):
        evil = {"ip": "192.0.2.66", "port": 80, "path": "abc", "version": "v0", "mac": "AABBCCDDEEFF"}
        from backends.base import BackendError
        with self.assertRaises(BackendError):
            self._backend([evil], "192.0.2.10")._service()

    def test_malformed_announcements_are_ignored(self):
        bad = {"ip": "192.0.2.10", "port": 80, "path": "../../x", "version": "v0", "mac": "AABBCCDDEEFF"}
        from backends.base import BackendError
        with self.assertRaises(BackendError):
            self._backend([bad], None)._service()


if __name__ == "__main__":
    unittest.main()
