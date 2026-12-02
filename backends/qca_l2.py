"""Qualcomm Atheros HomePlug AV/AV2 backend (vendor MMEs on raw Ethernet).

Covers adapters with QCA chips from the AR7400 generation on (QCA7420,
QCA7450, QCA7500, ...): TP-Link, Netgear, devolo dLAN, many others. Older
INT6x00 chips only speak MMV=0 variants of these messages and are not
supported here.

Message layouts are ported from open-plc-utils (Qualcomm Atheros, BSD-3-Clause,
https://github.com/qca/open-plc-utils, checked at commit 5e02957):
    mme/mme.h, mme/qualcomm.h        header structs, MMTYPE constants
    mme/QualcommHeader.c / ...1.c    MMV=0 / MMV=1 vendor headers, OUI 00:B0:52
    mme/UnwantedMessage.c            reply filter, fragment numbering
    plc/LocalDevices.c, plc/Devices.c  VS_SW_VER to the "localcast" address
    plc/VersionInfo2.c, plc/chipset.c  VS_SW_VER.CNF layout, chip names
    plc/NetInfo2.c, plc/PhyRates2.c  VS_NW_INFO v1 (station list, PHY rates)
    plc/SignalToNoise2.c             VS_RX_TONE_MAP_CHAR v1 (amptone -s)
    plc/ToneMaps2.c                  VS_TONE_MAP_CHAR v1 (amptone default, TX)

Every MME starts after the Ethernet header (ethertype 0x88E1) with
    MMV(1) MMTYPE(2, little endian) [FMSN(1) FMID(1) if MMV=1] OUI(3)
MMTYPE low two bits: 0 = .REQ, 1 = .CNF (mme/homeplug.h).
"""
import struct

from .base import Backend, BackendError, make_sample
from .l2 import L2Socket, default_iface, mac_bytes, mac_str

# mme/qualcomm.h
VS_SW_VER = 0xA000
VS_NW_INFO = 0xA038
VS_TONE_MAP_CHAR = 0xA070
VS_RX_TONE_MAP_CHAR = 0xA090
MMTYPE_REQ, MMTYPE_CNF = 0, 1
QCA_OUI = b"\x00\xb0\x52"
# plc/Devices.c "localcast": every QCA adapter on the Ethernet segment answers
# vendor MMEs sent here, adapters behind the powerline do not (plcfind/int6kid).
LOCALCAST = b"\x00\xb0\x52\x00\x00\x01"

# plc/plc.h: PLC_SLOTS 6, AMP_CARRIERS 2880, AMP_BITS 9
MAX_SLOTS = 6
MAX_CARRIERS = 2880
# plc/SignalToNoise2.c mod2bits[] / mod2db[]: modulation code per carrier
# (0 = off, 1 BPSK, 2 QPSK, 3 8-QAM, 4 16-QAM, 5 64-QAM, 6 256-QAM, 7 1024-QAM,
# 8 4096-QAM) -> bits, and -> the SNR in dB Qualcomm uses as the threshold for
# that modulation (amptone -s prints its SNR column from this table).
MOD_BITS = (0, 1, 2, 3, 4, 6, 8, 10, 12)
MOD_DB = (0, 2, 4, 7, 10, 16, 22, 28, 36)

# plc/chipset.c: MDEVICE_CLASS -> chip family, refined by the STRAP word.
DEVICE_CLASS = {0x01: "INT6000", 0x02: "INT6300", 0x03: "INT6400", 0x04: "AR7400",
                0x05: "AR6405", 0x20: "QCA7420/QCA7450", 0x21: "QCA6410/QCA7006",
                0x22: "QCA7000/QCA7005", 0x30: "QCA7500"}
STRAP_NAME = {0x0F001D1A: "QCA7450", 0x0E001D1A: "QCA7451", 0x001CFC00: "QCA7420",
              0x001CFCFC: "QCA7420", 0x001B58EC: "QCA6410", 0x001B58BC: "QCA6411",
              0x001B58AC: "QCA7006AQ", 0x001B589C: "QCA7000", 0x001B58DC: "QCA7000",
              0x001B587C: "QCA7005", 0x001D4C00: "QCA7500", 0x001D4C0F: "QCA7500"}

FIRST_CARRIER = 74          # base.py convention: index 0 = carrier 74 (1.8 MHz)
DISCOVER_WAIT = 1.0         # s to collect localcast answers from several adapters
REPLY_TIMEOUT = 1.0         # s per unicast request


def qca_header(mmtype, mmv=1):
    """Vendor MME header (mme/QualcommHeader.c, QualcommHeader1.c)."""
    if mmv == 0:
        return struct.pack("<BH", 0, mmtype) + QCA_OUI
    return struct.pack("<BHBB", 1, mmtype, 0, 0) + QCA_OUI


def tone_map_request(mmtype, peer_mac, slot, coupling=0):
    """VS_(RX_)TONE_MAP_CHAR.REQ v1, identical for both (SignalToNoise2.c, ToneMaps2.c):
    MME_SUBVER(1)=0 Reserved(3) MACADDRESS(6) TMSLOT(1) COUPLING(1)."""
    return qca_header(mmtype | MMTYPE_REQ) + b"\x00" * 4 + peer_mac + bytes((slot, coupling))


def parse_sw_ver(payload):
    """VS_SW_VER.CNF (MMV=0), plc/VersionInfo2.c + plc/chipset.c:
    hdr(6) MSTATUS(1) MDEVICE_CLASS(1) MVERLENGTH(1) MVERSION(254) ...
    with chip info RESVD(1) STRAP(4, LE) at MVERSION[64].
    Returns (model, firmware) or raises BackendError."""
    if len(payload) < 9:
        raise BackendError("VS_SW_VER answer too short — not a Qualcomm adapter?")
    status, dev_class, ver_len = payload[6], payload[7], payload[8]
    if status:
        raise BackendError(f"adapter refused VS_SW_VER (status 0x{status:02X})")
    version = payload[9:9 + ver_len].split(b"\x00")[0].decode("ascii", "replace")
    model = DEVICE_CLASS.get(dev_class, f"class 0x{dev_class:02X}")
    strap_at = 9 + 64 + 1
    if dev_class >= 0x20 and len(payload) >= strap_at + 4:
        strap = struct.unpack_from("<I", payload, strap_at)[0]
        model = STRAP_NAME.get(strap, model)
    return model, version


def parse_nw_info(payload):
    """VS_NW_INFO.CNF v1 (MMV=1), plc/NetInfo2.c:
    hdr(8) SUB_VERSION(1) Reserved(1) DATA_LEN(2)
    DATA: Reserved(1) NUMAVLNS(1) then per network (32 bytes):
        NID(7) Res(2) SNID(1) TEI(1) Res(4) ROLE(1) CCO_MAC(6) CCO_TEI(1) Res(3)
        NUMSTAS(1) Res(5)
      followed by NUMSTAS stations (24 bytes each):
        MAC(6) TEI(1) Res(3) BDA(6) AVGTX(2) COUPLING(1) Res(1) AVGRX(2) Res(2)
    AVGTX/AVGRX: average PHY rate in Mbit/s from the answering adapter to / from
    that station (PhyRates2.c prints them as "TX"/"RX" of the queried device).
    Returns [{mac, tei, tx, rx}] or raises BackendError on truncation."""
    pos = 12
    if len(payload) < pos + 2:
        raise BackendError("VS_NW_INFO answer too short — adapter firmware too old (INT6x00)?")
    n_networks = payload[pos + 1]
    pos += 2
    stations = []
    for _ in range(n_networks):
        if len(payload) < pos + 32:
            raise BackendError("VS_NW_INFO answer truncated in network record")
        n_stations = payload[pos + 26]
        pos += 32
        for _ in range(n_stations):
            if len(payload) < pos + 24:
                raise BackendError("VS_NW_INFO answer truncated in station record")
            mac = payload[pos:pos + 6]
            tx, = struct.unpack_from("<H", payload, pos + 16)
            rx, = struct.unpack_from("<H", payload, pos + 20)
            if mac != b"\xff" * 6:      # PhyRates2.c skips broadcast entries too
                stations.append({"mac": mac_str(mac), "tei": payload[pos + 6], "tx": tx, "rx": rx})
            pos += 24
    return stations


# Tone map confirm layouts after hdr(8) MSTATUS(1) Res(1) MME_LEN(2); MME_LEN
# counts the sub-header plus the carrier bytes.
#   RX (SignalToNoise2.c), sub-header 22 bytes:
#     MME_SUBVER Res MACADDR(6) TMSLOT COUPLING NUMTMS Res TMNUMACTCARRIERS(2)
#     Res(4) GIL Res AGC Res
#   TX (ToneMaps2.c), sub-header 24 bytes:
#     MME_SUBVER Res MACADDRESS(6) TMSLOT COUPLING NUMTMS Res TMNUMACTCARRIERS(2)
#     Res(2) NUMCARRIERS(2) Res(2) Res(4)
TONE_SUBHDR = {VS_RX_TONE_MAP_CHAR: 22, VS_TONE_MAP_CHAR: 24}

# The TX tone map (0xA070) starts later on the carrier axis than the RX map
# (0xA090) and ends on the same last carrier: on a QCA7420 (FRITZ!Powerline
# 510E, FW MAC-QCA7420-1.5.0.26) it had 2678 vs 2690 carriers, and only a
# shift of 12 carriers matched the same link measured independently through
# the AVM web API (r = 0.999; RX matched unshifted, r = 1.000). The shift is
# taken from the length difference when both maps are available.
TX_CARRIER_OFFSET = 12


def parse_tone_map_first(mmtype, payload):
    """First frame of a tone map confirm -> (info dict, carrier bytes in this frame)."""
    sub = TONE_SUBHDR[mmtype]
    if len(payload) < 12 + sub:
        raise BackendError(f"tone map answer 0x{mmtype | 1:04X} too short ({len(payload)} bytes)")
    status = payload[8]
    if status:
        raise BackendError(f"adapter refused tone map request 0x{mmtype:04X} (status 0x{status:02X}) "
                           "— firmware may not support MME version 1")
    mme_len, = struct.unpack_from("<H", payload, 10)
    extent = mme_len - sub
    if extent < 0 or extent > MAX_CARRIERS // 2:
        raise BackendError(f"tone map answer has implausible length {mme_len}")
    info = {"slot": payload[20], "slots": payload[22],
            "active": struct.unpack_from("<H", payload, 24)[0], "extent": extent,
            "carriers": None}
    if mmtype == VS_TONE_MAP_CHAR:
        info["carriers"] = struct.unpack_from("<H", payload, 28)[0] or None
    return info, payload[12 + sub:12 + sub + extent]


def unpack_nibbles(data, count):
    """Two carriers per byte, even carrier in the low nibble (SignalToNoise2.c)."""
    out = []
    for b in data:
        out.append(b & 0x0F)
        out.append(b >> 4)
    return out[:count]


def mods_to_db(mods):
    """Modulation codes -> dB via MOD_DB; codes > 8 are invalid and count as 0."""
    return [MOD_DB[m] if m < len(MOD_DB) else 0 for m in mods]


def bin_carriers(values, g):
    """Average g neighbouring carriers per bin (base.py convention: bin i covers
    carriers 74 + i*g ...). Only active carriers are averaged so a band edge or a
    partly notched bin does not look like an SNR drop; all-off bins stay 0."""
    out = []
    for i in range(0, len(values), g):
        on = [v for v in values[i:i + g] if v > 0]
        out.append(round(sum(on) / len(on), 2) if on else 0)
    return out


def tx_offset(rx_maps, tx_maps):
    """Carriers to prepend to the TX tone map so it lines up with the RX map."""
    if rx_maps and tx_maps:
        diff = max(len(m) for m in rx_maps) - max(len(m) for m in tx_maps)
        if 0 <= diff <= 64:
            return diff
    return TX_CARRIER_OFFSET


class QcaBackend(Backend):
    """Qualcomm Atheros HomePlug AV/AV2 adapters via vendor MMEs (Linux, root).

    cfg keys: iface, local_mac, remote_mac (None -> discover), granularity (4),
    mains_hz (50). ``sock`` may be any object with ``mac``, ``send(dst, payload)``,
    ``recv_all(match, timeout)`` and ``close()`` (see l2.L2Socket); tests pass a fake.
    """

    name = "qca"
    label = "Qualcomm (TP-Link, Netgear, devolo dLAN, …)"
    has_spectrum = True
    needs_root = True

    def __init__(self, cfg, sock=None):
        super().__init__(cfg)
        self.sock = sock
        self._own_sock = sock is None
        self.warnings = []          # non-fatal problems of the last read()

    # ---- transport ---------------------------------------------------------

    def _socket(self):
        if self.sock is None:
            self.sock = L2Socket(self.cfg.get("iface") or default_iface())
        return self.sock

    def _collect(self, dst, payload, mmv, mmtype, done, timeout, what):
        """Send one request and gather matching replies until done(replies) or timeout.

        Uses short recv_all windows and collects inside the match callback,
        because L2Socket.recv_one returns only the first frame of a window and
        would drop the following fragments of a tone map.
        """
        sock = self._socket()
        try:
            sock.send(dst, payload)
        except OSError as e:
            raise BackendError(f"cannot send {what}: {e} — check that {self.cfg.get('iface')!r} is up")
        want = mmtype | MMTYPE_CNF
        got = []

        def match(src, p):
            if len(p) >= 3 and p[0] == mmv and struct.unpack_from("<H", p, 1)[0] == want \
                    and (dst in (LOCALCAST, b"\xff" * 6) or src == dst):
                got.append((src, p))
            return False

        waited = 0.0
        while waited < timeout and not done(got):
            sock.recv_all(match, timeout=0.05)
            waited += 0.05
        return got

    def _request(self, dst, payload, mmtype, what, mmv=1):
        got = self._collect(dst, payload, mmv, mmtype, lambda g: bool(g), REPLY_TIMEOUT, what)
        if not got:
            raise BackendError(f"no answer to {what} from {mac_str(dst)} — check that the adapter "
                               "is plugged in, paired and connected to this NIC")
        return got[0][1]

    # ---- MMEs ----------------------------------------------------------------

    def _local_adapters(self):
        got = self._collect(LOCALCAST, qca_header(VS_SW_VER, mmv=0), 0, VS_SW_VER,
                            lambda g: False, DISCOVER_WAIT, "VS_SW_VER.REQ")
        out = {}
        for src, payload in got:
            try:
                out[mac_str(src)] = parse_sw_ver(payload)
            except BackendError:
                continue
        return out

    def _sw_ver(self, mac):
        """Model/firmware of one adapter (remote ones answer through the powerline)."""
        try:
            got = self._collect(mac_bytes(mac), qca_header(VS_SW_VER, mmv=0), 0, VS_SW_VER,
                                lambda g: bool(g), REPLY_TIMEOUT, "VS_SW_VER.REQ")
            return parse_sw_ver(got[0][1]) if got else (None, None)
        except BackendError:
            return None, None

    def _stations(self, local_mac):
        payload = self._request(mac_bytes(local_mac), qca_header(VS_NW_INFO), VS_NW_INFO,
                                "VS_NW_INFO.REQ")
        return parse_nw_info(payload)

    def _tone_map(self, mmtype, local_mac, peer_mac):
        """All tone map slots of one direction -> list of per-slot modulation lists.

        RX: VS_RX_TONE_MAP_CHAR to the local adapter, MACADDRESS = remote, i.e.
        what the local adapter receives from the remote (amptone -s).
        TX: VS_TONE_MAP_CHAR to the local adapter, MACADDRESS = remote, i.e.
        what the local adapter sends to the remote (amptone default, man page
        amptone.1: "The transmit direction is from device to peer").
        Returns [] when the adapter has no tone map yet (NUMTMS = 0, no traffic).
        """
        dst, peer = mac_bytes(local_mac), mac_bytes(peer_mac)
        what = f"tone map 0x{mmtype:04X}.REQ"
        maps, slots, slot = [], 1, 0
        while slot < slots:
            state = {}

            def complete(frames, state=state):
                return self._assemble(mmtype, frames, state)

            frames = self._collect(dst, tone_map_request(mmtype, peer, slot), 1, mmtype,
                                   complete, REPLY_TIMEOUT, what)
            if not frames:
                raise BackendError(f"no answer to {what} slot {slot} from {local_mac} — check "
                                   "remote_mac and that the link carries traffic")
            if "data" not in state:
                raise BackendError(f"{what} slot {slot}: tone map incomplete "
                                   f"({len(state.get('parts', b''))} of {state.get('extent')} bytes)")
            info = state["info"]
            if slot == 0:
                slots = self._slot_count(info["slots"])
                if slots == 0:
                    return []
            count = info["carriers"] or 2 * info["extent"]
            maps.append(unpack_nibbles(state["data"], min(count, 2 * info["extent"])))
            slot += 1
        return maps

    @staticmethod
    def _assemble(mmtype, frames, state):
        """Stitch first frame + fragments (homeplug_fmi header, 5 bytes, no OUI —
        SignalToNoise2.c vs_rx_tonemap_char_fragment). Returns True when complete."""
        if not frames:
            return False
        if "info" not in state:
            info, data = parse_tone_map_first(mmtype, frames[0][1])
            state.update(info=info, extent=info["extent"], parts=data, used=1)
        while len(state["parts"]) < state["extent"] and state["used"] < len(frames):
            frag = frames[state["used"]][1]
            state["parts"] += frag[5:5 + state["extent"] - len(state["parts"])]
            state["used"] += 1
        if len(state["parts"]) >= state["extent"]:
            state["data"] = state["parts"][:state["extent"]]
            return True
        return False

    def _slot_count(self, numtms):
        """Slots as reported in NUMTMS. AV divides the mains half cycle into tone
        map regions; Qualcomm reports up to 6 at 50 Hz, 5 at 60 Hz (PLC_SLOTS = 6
        in plc/plc.h). The reported value wins; mains_hz only replaces values
        above that maximum, which would be a firmware/parsing error."""
        if numtms <= MAX_SLOTS:
            return numtms
        return MAX_SLOTS if int(self.cfg.get("mains_hz", 50)) == 50 else 5

    # ---- Backend interface -------------------------------------------------

    def discover(self):
        locals_ = self._local_adapters()
        if not locals_:
            raise BackendError("no Qualcomm powerline adapter answered on "
                               f"{self.cfg.get('iface')!r} — check cable, NIC and that the adapter "
                               "uses a Qualcomm chip (AVM/Broadcom use other backends)")
        out, best = [], None
        for local_mac, (model, fw) in locals_.items():
            out.append({"mac": local_mac, "name": fw, "model": model, "local": True, "active": True})
            try:
                stations = self._stations(local_mac)
            except BackendError:
                continue
            for st in stations:
                r_model, r_fw = self._sw_ver(st["mac"])
                active = bool(st["tx"] or st["rx"])
                out.append({"mac": st["mac"], "name": r_fw, "model": r_model,
                            "local": False, "active": active})
                score = st["tx"] + st["rx"]
                if best is None or score > best[0]:
                    best = (score, local_mac, st["mac"])
        if not self.cfg.get("local_mac"):
            self.cfg["local_mac"] = best[1] if best else next(iter(locals_))
        if not self.cfg.get("remote_mac"):
            if best is None:
                raise BackendError("local adapter found but no remote station in its "
                                   "powerline network — check pairing (same network key)")
            self.cfg["remote_mac"] = best[2]
        return out

    def read(self):
        if not self.cfg.get("local_mac") or not self.cfg.get("remote_mac"):
            self.discover()
        local, remote = self.cfg["local_mac"], self.cfg["remote_mac"]
        self.warnings = []
        station = next((s for s in self._stations(local) if s["mac"] == mac_str(mac_bytes(remote))), None)
        if station is None:
            raise BackendError(f"remote adapter {remote} is not in the network of {local} — "
                               "check remote_mac and pairing, or clear it to rediscover")
        g = max(1, int(self.cfg.get("granularity") or 4))
        layers = {k: None for k in ("rx_min", "rx_max", "rx_mean", "tx_min", "tx_max", "tx_mean")}
        rx_maps = self._tone_map(VS_RX_TONE_MAP_CHAR, local, remote)
        layers.update(self._layers("rx", rx_maps, g))
        try:
            tx_maps = self._tone_map(VS_TONE_MAP_CHAR, local, remote)
            offset = tx_offset(rx_maps, tx_maps)
            tx_maps = [[0] * offset + m for m in tx_maps]
            layers.update(self._layers("tx", tx_maps, g))
        except BackendError as e:
            # TX is optional: older firmware may refuse MME version 1 of 0xA070.
            self.warnings.append(f"TX tone map unavailable: {e}")
        spectrum = None
        if any(v is not None for v in layers.values()):
            spectrum = {"granularity": g, "layers": layers}
        return make_sample(rx_phy=station["rx"], tx_phy=station["tx"], spectrum=spectrum)

    @staticmethod
    def _layers(prefix, maps, g):
        if not maps:
            return {}
        # Pad short slots instead of truncating all to the shortest: one short
        # slot used to cut the whole spectrum (seen as 227 instead of ~670 bins).
        n = max(len(m) for m in maps)
        per_slot = [mods_to_db(m + [0] * (n - len(m))) for m in maps]
        cols = list(zip(*per_slot))
        mean = [sum(c) / len(c) for c in cols]
        return {f"{prefix}_mean": bin_carriers(mean, g),
                f"{prefix}_min": bin_carriers([min(c) for c in cols], g),
                f"{prefix}_max": bin_carriers([max(c) for c in cols], g)}

    def reset(self):
        if self.sock is not None and self._own_sock:
            self.sock.close()
            self.sock = None
