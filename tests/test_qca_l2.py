"""Tests for the Qualcomm MME backend with synthetic frames and a fake socket.

Frames are built byte by byte from the open-plc-utils layouts cited in
backends/qca_l2.py. Run: python -m unittest tests.test_qca_l2 -v
"""
import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from backends import qca_l2  # noqa: E402
from backends.base import BackendError  # noqa: E402
from backends.qca_l2 import QcaBackend  # noqa: E402

HOST = bytes.fromhex("020000000001")
LOCAL = bytes.fromhex("A0F3C1000001")
REMOTE = bytes.fromhex("A0F3C1000002")
OTHER = bytes.fromhex("A0F3C1000003")
OUI = b"\x00\xb0\x52"


def hdr0(mmtype):
    return struct.pack("<BH", 0, mmtype) + OUI


def hdr1(mmtype, fmid=0):
    return struct.pack("<BHBB", 1, mmtype, 0, fmid) + OUI


def sw_ver_cnf(dev_class=0x30, version=b"MAC-QCA7500-2.10.0.0032-00-20200101-CS", strap=0x001D4C0F):
    mversion = bytearray(254)
    mversion[:len(version)] = version
    struct.pack_into("<I", mversion, 65, strap)       # chipinfo: RESVD(1) STRAP(4) at MVERSION[64]
    return hdr0(0xA001) + bytes((0, dev_class, len(version))) + bytes(mversion) + b"\x00" * 36


def station(mac, tx, rx, tei=2):
    return (mac + bytes((tei,)) + b"\x00" * 3 + b"\x00" * 6
            + struct.pack("<H", tx) + b"\x00\x00" + struct.pack("<H", rx) + b"\x00\x00")


def nw_info_cnf(stations):
    network = (b"\x11" * 7 + b"\x00\x00" + bytes((3, 1)) + b"\x00" * 4 + bytes((2,))
               + LOCAL + bytes((1,)) + b"\x00" * 3 + bytes((len(stations),)) + b"\x00" * 5)
    assert len(network) == 32
    data = bytes((0, 1)) + network + b"".join(stations)
    return hdr1(0xA039) + bytes((1, 0)) + struct.pack("<H", len(data)) + data


def pack_mods(mods):
    if len(mods) % 2:
        mods = mods + [0]
    return bytes(mods[i] | (mods[i + 1] << 4) for i in range(0, len(mods), 2))


def tone_frames(mmtype, mods, slot, numtms, frag_size=None, status=0):
    """Tone map confirm, optionally split into first frame + homeplug_fmi fragments."""
    carriers = pack_mods(mods)
    if mmtype == 0xA090:
        sub = (bytes((1, 0)) + REMOTE + bytes((slot, 0, numtms, 0))
               + struct.pack("<H", sum(1 for m in mods if m)) + b"\x00" * 4 + bytes((0x10, 0, 0x20, 0)))
    else:
        sub = (bytes((1, 0)) + REMOTE + bytes((slot, 0, numtms, 0))
               + struct.pack("<H", sum(1 for m in mods if m)) + b"\x00\x00"
               + struct.pack("<H", len(mods)) + b"\x00\x00" + b"\x00" * 4)
    head = hdr1(mmtype | 1) + bytes((status, 0)) + struct.pack("<H", len(sub) + len(carriers)) + sub
    if frag_size is None:
        return [head + carriers]
    frames = [head + carriers[:frag_size]]
    rest, n = carriers[frag_size:], 1
    while rest:
        frames.append(struct.pack("<BHBB", 1, mmtype | 1, 0, n) + rest[:frag_size])
        rest, n = rest[frag_size:], n + 1
    return frames


class FakeSocket:
    """Stands in for l2.L2Socket: replies come from responder(dst, payload)."""

    def __init__(self, responder):
        self.mac, self.responder = HOST, responder
        self.sent, self.queue, self.closed = [], [], False

    def send(self, dst, payload):
        self.sent.append((dst, payload))
        self.queue.extend(self.responder(dst, payload))

    def recv_all(self, match, timeout=1.0):
        frames, self.queue = self.queue, []
        return [(s, p) for s, p in frames if match(s, p)]

    def close(self):
        self.closed = True


def mmtype_of(payload):
    return struct.unpack_from("<H", payload, 1)[0]


# 40 carriers: two notched carriers (0) at index 4/5, otherwise slot-dependent modulation.
def slot_mods(slot):
    m = [5] * 40
    m[4] = m[5] = 0
    m[0] = 8 if slot == 0 else 2           # 36 dB vs 4 dB → min/max differ across slots
    return m


def make_responder(numtms=6, frag_size=None, tx_status=0, stations=None):
    stations = stations if stations is not None else [station(REMOTE, 600, 550), station(OTHER, 0, 0, 3)]

    def respond(dst, payload):
        t = mmtype_of(payload)
        if t == 0xA000:
            if dst == qca_l2.LOCALCAST:
                return [(LOCAL, sw_ver_cnf())]
            if dst == REMOTE:
                return [(REMOTE, sw_ver_cnf(0x20, b"MAC-QCA7420-1.5", 0x001CFCFC))]
            return []
        if t == 0xA038 and dst == LOCAL:
            return [(LOCAL, nw_info_cnf(stations))]
        if t in (0xA090, 0xA070) and dst == LOCAL:
            slot = payload[18]
            st = tx_status if t == 0xA070 else 0
            return [(LOCAL, f) for f in tone_frames(t, slot_mods(slot), slot, numtms, frag_size, st)]
        return []
    return respond


def backend(responder, **cfg):
    base = {"iface": "eth0", "local_mac": None, "remote_mac": None, "granularity": 4}
    base.update(cfg)
    return QcaBackend(base, sock=FakeSocket(responder))


class RequestLayout(unittest.TestCase):
    def test_tone_map_request_bytes(self):
        p = qca_l2.tone_map_request(0xA090, REMOTE, 3)
        self.assertEqual(p[:8], bytes((1, 0x90, 0xA0, 0, 0)) + OUI)
        self.assertEqual(p[8:12], b"\x00" * 4)
        self.assertEqual(p[12:18], REMOTE)
        self.assertEqual(p[18:20], bytes((3, 0)))

    def test_sw_ver_request_is_mmv0(self):
        self.assertEqual(qca_l2.qca_header(0xA000, mmv=0), bytes((0, 0x00, 0xA0)) + OUI)


class Discover(unittest.TestCase):
    def test_finds_local_and_stations_and_sets_cfg(self):
        b = backend(make_responder())
        found = b.discover()
        self.assertEqual(found[0], {"mac": "A0:F3:C1:00:00:01", "name": "MAC-QCA7500-2.10.0.0032-00-20200101-CS",
                                    "model": "QCA7500", "local": True, "active": True})
        remote = next(a for a in found if a["mac"] == "A0:F3:C1:00:00:02")
        self.assertEqual((remote["model"], remote["local"], remote["active"]), ("QCA7420", False, True))
        other = next(a for a in found if a["mac"] == "A0:F3:C1:00:00:03")
        self.assertFalse(other["active"])
        self.assertEqual(b.cfg["local_mac"], "A0:F3:C1:00:00:01")
        self.assertEqual(b.cfg["remote_mac"], "A0:F3:C1:00:00:02")
        self.assertEqual(b.sock.sent[0][0], qca_l2.LOCALCAST)

    def test_keeps_configured_macs(self):
        b = backend(make_responder(), local_mac="A0:F3:C1:00:00:01", remote_mac="A0:F3:C1:00:00:03")
        b.discover()
        self.assertEqual(b.cfg["remote_mac"], "A0:F3:C1:00:00:03")

    def test_no_adapter_raises(self):
        with self.assertRaisesRegex(BackendError, "no Qualcomm powerline adapter"):
            backend(lambda d, p: []).discover()

    def test_no_station_raises(self):
        with self.assertRaisesRegex(BackendError, "no remote station"):
            backend(make_responder(stations=[])).discover()


class Read(unittest.TestCase):
    def check_spectrum(self, sample, slots):
        self.assertEqual((sample["rx_phy"], sample["tx_phy"]), (550, 600))
        spec = sample["spectrum"]
        self.assertEqual(spec["granularity"], 4)
        layers = spec["layers"]
        for name in ("rx_mean", "rx_min", "rx_max", "tx_mean", "tx_min", "tx_max"):
            self.assertEqual(len(layers[name]), 10, name)        # 40 carriers / g=4
        # bin 0 = carriers 74..77: carrier 0 is 36 dB in slot 0, 4 dB elsewhere, then 16 dB.
        mean0 = (36 + 4 * (slots - 1)) / slots
        self.assertAlmostEqual(layers["rx_mean"][0], round((mean0 + 16 * 3) / 4, 2))
        self.assertEqual(layers["rx_max"][0], 21.0)              # (36+16+16+16)/4
        self.assertEqual(layers["rx_min"][0], 13.0)              # (4+16+16+16)/4
        # bin 1 = carriers 78..81: two notched, two at 16 dB → mean of active carriers only.
        self.assertEqual(layers["rx_mean"][1], 16.0)
        self.assertEqual(layers["tx_mean"][2:], [16.0] * 8)

    def test_rates_and_tone_maps_50hz(self):
        b = backend(make_responder(numtms=6))
        s = b.read()
        self.check_spectrum(s, 6)
        rx_reqs = [p for d, p in b.sock.sent if mmtype_of(p) == 0xA090]
        self.assertEqual([p[18] for p in rx_reqs], [0, 1, 2, 3, 4, 5])
        self.assertTrue(all(p[12:18] == REMOTE for p in rx_reqs))

    def test_60hz_five_slots(self):
        b = backend(make_responder(numtms=5), mains_hz=60)
        self.check_spectrum(b.read(), 5)
        self.assertEqual(sum(1 for d, p in b.sock.sent if mmtype_of(p) == 0xA070), 5)

    def test_fragmented_tone_map(self):
        b = backend(make_responder(frag_size=7))
        self.check_spectrum(b.read(), 6)

    def test_notched_carrier_is_zero(self):
        mods = [0] * 8 + [5] * 8
        self.assertEqual(qca_l2.bin_carriers(qca_l2.mods_to_db(mods), 4), [0, 0, 16.0, 16.0])
        self.assertEqual(qca_l2.unpack_nibbles(bytes((0x51, 0x08)), 3), [1, 5, 8])

    def test_no_tone_map_yet(self):
        s = backend(make_responder(numtms=0)).read()
        self.assertEqual(s["rx_phy"], 550)
        self.assertIsNone(s["spectrum"])

    def test_tx_refused_keeps_rx(self):
        b = backend(make_responder(tx_status=0x01))
        s = b.read()
        self.assertIsNone(s["spectrum"]["layers"]["tx_mean"])
        self.assertEqual(len(s["spectrum"]["layers"]["rx_mean"]), 10)
        self.assertIn("TX tone map unavailable", b.warnings[0])

    def test_remote_missing_raises(self):
        b = backend(make_responder(), local_mac="A0:F3:C1:00:00:01", remote_mac="A0:F3:C1:00:00:09")
        with self.assertRaisesRegex(BackendError, "not in the network"):
            b.read()


class Errors(unittest.TestCase):
    def setUp(self):
        self._timeout = qca_l2.REPLY_TIMEOUT
        qca_l2.REPLY_TIMEOUT = 0.1

    def tearDown(self):
        qca_l2.REPLY_TIMEOUT = self._timeout

    def test_timeout(self):
        b = backend(lambda d, p: [], local_mac="A0:F3:C1:00:00:01", remote_mac="A0:F3:C1:00:00:02")
        with self.assertRaisesRegex(BackendError, "no answer to VS_NW_INFO"):
            b.read()

    def test_garbage_nw_info(self):
        def respond(dst, payload):
            if mmtype_of(payload) == 0xA038:
                return [(LOCAL, nw_info_cnf([station(REMOTE, 1, 1)])[:40])]    # cut in station
            return []
        b = backend(respond, local_mac="A0:F3:C1:00:00:01", remote_mac="A0:F3:C1:00:00:02")
        with self.assertRaisesRegex(BackendError, "truncated"):
            b.read()

    def test_garbage_tone_map_length(self):
        base = make_responder()

        def respond(dst, payload):
            if mmtype_of(payload) == 0xA090:
                f = bytearray(tone_frames(0xA090, [5] * 8, 0, 6)[0])
                struct.pack_into("<H", f, 10, 0xFFFF)        # absurd MME_LEN
                return [(LOCAL, bytes(f))]
            return base(dst, payload)
        b = backend(respond, local_mac="A0:F3:C1:00:00:01", remote_mac="A0:F3:C1:00:00:02")
        with self.assertRaisesRegex(BackendError, "implausible length"):
            b.read()

    def test_missing_fragment(self):
        base = make_responder(frag_size=7)

        def respond(dst, payload):
            frames = base(dst, payload)
            return frames[:-1] if mmtype_of(payload) == 0xA090 else frames
        b = backend(respond, local_mac="A0:F3:C1:00:00:01", remote_mac="A0:F3:C1:00:00:02")
        with self.assertRaisesRegex(BackendError, "incomplete"):
            b.read()

    def test_unrelated_frames_ignored(self):
        base = make_responder()

        def respond(dst, payload):
            noise = [(OTHER, hdr1(0xA039) + b"\x00" * 50), (LOCAL, b"\x01\x02")]
            return noise + base(dst, payload)
        b = backend(respond, local_mac="A0:F3:C1:00:00:01", remote_mac="A0:F3:C1:00:00:02")
        self.assertEqual(b.read()["rx_phy"], 550)

    def test_reset_closes_own_socket_only(self):
        b = backend(make_responder())
        b.reset()
        self.assertFalse(b.sock.closed)        # injected socket stays with its owner
        b._own_sock = True
        sock = b.sock
        b.reset()
        self.assertTrue(sock.closed)
        self.assertIsNone(b.sock)


class TxAlignment(unittest.TestCase):
    """Regression for the real QCA7420 (FRITZ!Powerline 510E): TX map 12
    carriers shorter than RX and starting 12 carriers later; one short slot
    must not truncate the spectrum."""

    def test_offset_from_length_difference(self):
        from backends.qca_l2 import tx_offset, TX_CARRIER_OFFSET
        self.assertEqual(tx_offset([[0] * 2690], [[0] * 2678]), 12)
        self.assertEqual(tx_offset([], [[0] * 2678]), TX_CARRIER_OFFSET)
        self.assertEqual(tx_offset([[0] * 100], [[0] * 400]), TX_CARRIER_OFFSET)  # implausible: fall back

    def test_tx_lines_up_with_rx_on_the_carrier_axis(self):
        from backends.qca_l2 import QcaBackend, tx_offset
        rx = [[0] * 16 + [4] * 8 + [0] * 2666]            # active carriers 16..23
        tx = [[0] * 4 + [4] * 8 + [0] * 2666]             # same carriers, 12 earlier in the TX map
        off = tx_offset(rx, tx)
        tx_aligned = [[0] * off + m for m in tx]
        r = QcaBackend._layers("rx", rx, 4)["rx_mean"]
        t = QcaBackend._layers("tx", tx_aligned, 4)["tx_mean"]
        self.assertEqual([i for i, v in enumerate(r) if v], [i for i, v in enumerate(t) if v])

    def test_short_slot_is_padded_not_truncating(self):
        from backends.qca_l2 import QcaBackend
        maps = [[4] * 2690, [4] * 908]
        layers = QcaBackend._layers("tx", maps, 4)
        self.assertEqual(len(layers["tx_mean"]), 673)


if __name__ == "__main__":
    unittest.main()
