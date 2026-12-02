"""HomePlug AV adapters over raw Ethernet — PHY rates only, no spectrum.

Two message families are tried, the first one that answers is kept:

1. Standard HomePlug AV ``CM_NW_STATS`` (HomePlug AV Specification 1.1,
   §11.5 "Station - Station / H1 MMEs"; MMTYPE 0x6048 = .REQ, 0x6049 = .CNF,
   ethertype 0x88E1). Frame payload after the Ethernet header::

       MMV(1)=0x01  MMTYPE(2, little endian)  FMI(2)          -- §11.1 MME header
       .CNF: NumSTAs(1), then per station:
             DA(6)  AvgPHYDR_TX(2, LE, Mbit/s)  AvgPHYDR_RX(2, LE, Mbit/s)

   TX is "from the answering (local) station to DA", RX the opposite.

2. Broadcom/Gigle vendor MMEs, as used by the GPL-3.0 tool
   https://github.com/serock/pla-util (protocol learned from
   ``pla/src/messages-constructors.adb``, ``power_line_adapters-get_network_stats.adb``
   and ``power_line_adapters-network.adb``; no code taken). These use
   ethertype 0x8912 (MediaXtream) because their MMTYPE is in the vendor range
   0xA000–0xBFFF (``messages.adb`` picks 0x8912 when MMTYPE high byte = 0xA0)::

       MMV(1)  MMTYPE(2, LE)  FMI(2)=00 00  OUI(3)=00 1F 84  sub(1)  ...

   * discover  .REQ 01 70 A0 00 00 00 1F 84 01 + 16 fixed bytes, to broadcast;
                .CNF 02 71 A0 00 00 00 1F 84 01, [9]=interface (0/1 = MII,
                i.e. the Ethernet-attached local adapter; 2/3 = PLC; 4 = SDR),
                HFID (adapter name) from [11].
   * network stats .REQ 02 2C A0 00 00 00 1F 84 02 00 + 7 bytes
                (B0 F2 E6 95 66 6B 03 = NID of the default "HomePlugAV" key;
                pla-util always sends it, the adapter seems to ignore it);
                .CNF 02 2D A0 00 00 00 1F 84 02, [9]=count, then per station
                MAC(6), rate to dest(2, LE, low 11 bits), rate from dest(2, LE,
                low 11 bits), Mbit/s.

Raw sockets need Linux and root/CAP_NET_RAW (see l2.py).
"""
import struct

from . import l2
from .base import Backend, BackendError, make_sample

CM_NW_STATS_REQ, CM_NW_STATS_CNF = 0x6048, 0x6049

BCM_HEAD = b"\x00\x00\x00\x1f\x84"          # FMI 00 00 + Broadcom OUI 00:1F:84
BCM_DISCOVER_REQ = (b"\x01\x70\xa0" + BCM_HEAD + b"\x01"
                    + bytes.fromhex("a397a25553bef1fcf9796b521413e9e2"))
BCM_DISCOVER_CNF = b"\x02\x71\xa0" + BCM_HEAD + b"\x01"
BCM_STATS_REQ = b"\x02\x2c\xa0" + BCM_HEAD + b"\x02\x00" + bytes.fromhex("b0f2e695666b03")
BCM_STATS_CNF = b"\x02\x2d\xa0" + BCM_HEAD + b"\x02"

MODE_STANDARD, MODE_BROADCOM = "standard", "broadcom"
TIMEOUT = 1.0


def std_request(mmtype):
    """MMV=1 MME header with FMI 0 (single fragment) and no body."""
    return struct.pack("<BHH", 1, mmtype, 0)


def parse_std_stats(payload):
    """CM_NW_STATS.CNF payload → {MAC: (tx_mbit, rx_mbit)} or None if not that message.

    Accepts MMV 0 (HomePlug 1.0 style, no FMI) and MMV>=1 (with 2-byte FMI).
    """
    if len(payload) < 4 or struct.unpack("<H", payload[1:3])[0] != CM_NW_STATS_CNF:
        return None
    pos = 3 if payload[0] == 0 else 5
    if len(payload) <= pos:
        return None
    count, pos, out = payload[pos], pos + 1, {}
    for _ in range(count):
        entry = payload[pos:pos + 10]
        if len(entry) < 10:
            break  # truncated answer: keep what arrived
        tx, rx = struct.unpack("<HH", entry[6:10])
        out[l2.mac_str(entry[:6])] = (tx, rx)
        pos += 10
    return out


def parse_bcm_stats(payload):
    """Broadcom network-stats .CNF payload → {MAC: (tx_mbit, rx_mbit)} or None."""
    if not payload.startswith(BCM_STATS_CNF) or len(payload) < 10:
        return None
    count, pos, out = payload[9], 10, {}
    for _ in range(count):
        entry = payload[pos:pos + 10]
        if len(entry) < 10:
            break
        to_dest = entry[6] | (entry[7] & 0x07) << 8
        from_dest = entry[8] | (entry[9] & 0x07) << 8
        out[l2.mac_str(entry[:6])] = (to_dest, from_dest)
        pos += 10
    return out


def parse_bcm_discover(payload):
    """Broadcom discover .CNF → {"local": bool, "name": str} or None."""
    if not payload.startswith(BCM_DISCOVER_CNF) or len(payload) < 11:
        return None
    name = payload[11:].split(b"\x00", 1)[0].decode("ascii", "replace").strip()
    return {"local": payload[9] in (0, 1), "name": name}


def _open_l2(iface, ethertype):
    return l2.L2Socket(iface, ethertype)


class HomePlugBackend(Backend):
    name = "homeplug"
    label = "HomePlug AV (Broadcom & others, rates only)"
    has_spectrum = False
    needs_root = True

    def __init__(self, cfg, open_socket=_open_l2):
        super().__init__(cfg)
        self._open = open_socket
        self._socks = {}
        self._mode = None  # detected on the first answer, then kept

    def _sock(self, ethertype):
        if ethertype not in self._socks:
            iface = self.cfg.get("iface") or l2.default_iface()
            self._socks[ethertype] = self._open(iface, ethertype)
        return self._socks[ethertype]

    def _dest(self):
        mac = self.cfg.get("local_mac")
        return l2.mac_bytes(mac) if mac else l2.BROADCAST

    def _from_local(self, src):
        mac = self.cfg.get("local_mac")
        return not mac or src == l2.mac_bytes(mac)

    def _stats(self, mode, collect=False):
        """Send one stats request; return [(src_bytes, {MAC: (tx, rx)}), ...]."""
        if mode == MODE_STANDARD:
            sock, req, parse = self._sock(l2.ETH_P_HOMEPLUG), std_request(CM_NW_STATS_REQ), parse_std_stats
        else:
            sock, req, parse = self._sock(l2.ETH_P_MEDIAXTREAM), BCM_STATS_REQ, parse_bcm_stats
        sock.send(self._dest(), req)

        def match(src, payload):
            return self._from_local(src) and parse(payload) is not None
        if collect:
            got = sock.recv_all(match, timeout=TIMEOUT)
        else:
            one = sock.recv_one(match, timeout=TIMEOUT)
            got = [one] if one else []
        return [(src, parse(p)) for src, p in got]

    def _stats_auto(self, collect=False):
        modes = [self._mode] if self._mode else [MODE_STANDARD, MODE_BROADCOM]
        for mode in modes:
            got = self._stats(mode, collect)
            if got:
                self._mode = mode
                return got
        iface = self.cfg.get("iface") or l2.default_iface()
        raise BackendError(
            f"no HomePlug AV adapter answered on {iface!r} (tried "
            f"{' and '.join(modes)} network-stats requests) — check \"iface\" is the NIC "
            "cabled to the powerline adapter and local_mac matches that adapter")

    def _bcm_names(self):
        """Broadcom discover: {MAC: {"local", "name"}}; {} if not a Broadcom network."""
        sock = self._sock(l2.ETH_P_MEDIAXTREAM)
        sock.send(l2.BROADCAST, BCM_DISCOVER_REQ)
        got = sock.recv_all(lambda s, p: parse_bcm_discover(p) is not None, timeout=TIMEOUT)
        return {l2.mac_str(src): parse_bcm_discover(p) for src, p in got}

    def discover(self):
        replies = self._stats_auto(collect=True)
        names = self._bcm_names() if self._mode == MODE_BROADCOM else {}
        adapters, seen = [], set()
        for src, stations in replies:
            local = l2.mac_str(src)
            if local not in seen:
                seen.add(local)
                adapters.append({"mac": local, "name": names.get(local, {}).get("name", ""),
                                 "model": "", "local": True, "active": True})
            for mac, (tx, rx) in stations.items():
                if mac in seen:
                    continue
                seen.add(mac)
                adapters.append({"mac": mac, "name": names.get(mac, {}).get("name", ""),
                                 "model": "", "local": False, "active": bool(tx or rx)})
        if not self.cfg.get("local_mac"):
            self.cfg["local_mac"] = adapters[0]["mac"]
        if not self.cfg.get("remote_mac"):
            remote = next((a["mac"] for a in adapters if not a["local"] and a["active"]), None) \
                or next((a["mac"] for a in adapters if not a["local"]), None)
            if not remote:
                raise BackendError("the local HomePlug adapter sees no remote station — "
                                   "check the second adapter is plugged in and paired")
            self.cfg["remote_mac"] = remote
        return adapters

    def read(self):
        if not self.cfg.get("remote_mac"):
            self.discover()
        remote = l2.mac_str(l2.mac_bytes(self.cfg["remote_mac"]))
        _, stations = self._stats_auto()[0]
        if remote not in stations:
            raise BackendError(f"local adapter reports no link to {remote} — check remote_mac "
                               f"(seen: {', '.join(stations) or 'none'})")
        tx, rx = stations[remote]
        return make_sample(rx_phy=rx, tx_phy=tx)

    def reset(self):
        for s in self._socks.values():
            s.close()
        self._socks = {}
