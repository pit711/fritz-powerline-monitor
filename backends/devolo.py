"""devolo powerline adapters (Magic G.hn, dLAN HomePlug AV) via the plcnet API.

Protocol facts were learned from the GPL-3.0 project
https://github.com/2Fake/devolo_plc_api (no code taken from it):

* Every adapter announces the mDNS/DNS-SD service ``_dvl-plcnetapi._tcp.local``
  (``devolo_plc_api/plcnet_api/__init__.py``, SERVICE_TYPE). Its TXT record
  carries ``Path`` (opaque per-device token), ``Version`` (e.g. ``v0``) and
  ``PlcMacAddress`` (PLC MAC of the announcing adapter, ``AABBCCDDEEFF``);
  the SRV record carries the HTTP port (80 in the project's test data,
  ``tests/test_data.json``).
* The API base URL is ``http://<ip>:<port>/<Path>/<Version>/``
  (``devolo_plc_api/clients/protobuf.py``). ``GET .../GetNetworkOverview``
  returns a protobuf ``plcnet.api.GetNetworkOverview`` message
  (``plcnet_api/plcnetapi.py``).
* Authentication is HTTP digest with user ``devolo``; if the device answers
  401 the client retries once with the SHA-256 hex digest of the password
  (newer firmware stores the hash) — ``clients/protobuf.py``.

Field numbers of GetNetworkOverview (from the serialized descriptor in
``plcnet_api/getnetworkoverview_pb2.py``):

    GetNetworkOverview { LogicalNetwork network = 1; }
    LogicalNetwork     { repeated Device devices = 1; repeated DataRate data_rates = 2; }
    Device   { string product_name = 1; string product_id = 2; ...
               string user_device_name = 5; string mac_address = 7;
               enum topology = 8 (0 unknown, 1 LOCAL, 2 REMOTE);
               enum technology = 9; string ipv4_address = 11; ... }
    DataRate { string mac_address_from = 1; string mac_address_to = 2;
               double tx_rate = 3; double rx_rate = 4; }   // Mbit/s

Only the stdlib is used: a minimal protobuf wire-format reader and a minimal
mDNS client (RFC 6762 / RFC 6763) instead of the protobuf/zeroconf packages.
"""
import hashlib
import ipaddress
import re
import socket
import struct
import time
import urllib.error
import urllib.request

from .base import Backend, BackendError, make_sample

SERVICE = "_dvl-plcnetapi._tcp.local"
MDNS_GROUP, MDNS_PORT = "224.0.0.251", 5353
API_USER = "devolo"
HTTP_TIMEOUT = 10.0
TOPOLOGY_LOCAL, TOPOLOGY_REMOTE = 1, 2


# --- protobuf wire format (https://protobuf.dev/programming-guides/encoding/) ---

def _varint(buf, pos):
    result = shift = 0
    while True:
        if pos >= len(buf):
            raise BackendError("truncated protobuf varint in devolo answer — firmware "
                               "may speak a different API version")
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, pos
        shift += 7


def pb_fields(buf):
    """Decode one protobuf message into {field_number: [value, ...]}.

    Values: int for varint, bytes for length-delimited, 8/4 raw bytes for
    fixed64/fixed32 (interpretation depends on the schema, see pb_double).
    Raises BackendError on malformed input.
    """
    out, pos = {}, 0
    while pos < len(buf):
        key, pos = _varint(buf, pos)
        field, wire = key >> 3, key & 7
        if wire == 0:
            value, pos = _varint(buf, pos)
        elif wire == 1:
            value, pos = buf[pos:pos + 8], pos + 8
        elif wire == 2:
            n, pos = _varint(buf, pos)
            value, pos = buf[pos:pos + n], pos + n
        elif wire == 5:
            value, pos = buf[pos:pos + 4], pos + 4
        else:  # 3/4 = deprecated groups, never used by proto3 messages
            raise BackendError(f"unsupported protobuf wire type {wire} in devolo answer")
        if pos > len(buf):
            raise BackendError("truncated protobuf field in devolo answer")
        out.setdefault(field, []).append(value)
    return out


def _first(fields, n, default=None):
    v = fields.get(n)
    return v[-1] if v else default  # proto3: last occurrence wins


def _text(fields, n):
    return _first(fields, n, b"").decode("utf-8", "replace")


def pb_double(raw):
    return struct.unpack("<d", raw)[0] if raw and len(raw) == 8 else 0.0


def norm_mac(mac):
    """'aabbccddeeff' / 'AA-BB-…' → 'AA:BB:CC:DD:EE:FF' ('' if not a MAC)."""
    h = "".join(c for c in (mac or "") if c in "0123456789abcdefABCDEF").upper()
    return ":".join(h[i:i + 2] for i in range(0, 12, 2)) if len(h) == 12 else ""


def parse_network_overview(data):
    """GetNetworkOverview bytes → {"devices": [...], "rates": [...]}.

    devices: {"mac", "name", "product", "topology", "ip"}
    rates:   {"from", "to", "tx", "rx"} with MACs normalized, rates in Mbit/s.
    """
    network = pb_fields(_first(pb_fields(data), 1, b""))
    devices = []
    for raw in network.get(1, []):
        d = pb_fields(raw)
        devices.append({
            "mac": norm_mac(_text(d, 7)),
            "name": _text(d, 5),
            "product": _text(d, 1),
            "topology": _first(d, 8, 0),
            "ip": _text(d, 11),
        })
    rates = []
    for raw in network.get(2, []):
        r = pb_fields(raw)
        rates.append({
            "from": norm_mac(_text(r, 1)),
            "to": norm_mac(_text(r, 2)),
            "tx": pb_double(_first(r, 3)),
            "rx": pb_double(_first(r, 4)),
        })
    return {"devices": devices, "rates": rates}


# --- mDNS (RFC 1035 message format, RFC 6762 multicast DNS) ---

T_A, T_PTR, T_TXT, T_SRV = 1, 12, 16, 33


def build_query(name, qtype=T_PTR, qid=0):
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.rstrip(".").split(".")) + b"\x00"
    return struct.pack("!HHHHHH", qid, 0, 1, 0, 0, 0) + q + struct.pack("!HH", qtype, 1)


def _name(buf, pos):
    labels, jumped, end, hops = [], False, pos, 0
    while True:
        if pos >= len(buf) or hops > 64:
            raise ValueError("bad DNS name")
        n = buf[pos]
        if n & 0xC0 == 0xC0:  # compression pointer, RFC 1035 §4.1.4
            if not jumped:
                end = pos + 2
            pos, jumped, hops = ((n & 0x3F) << 8) | buf[pos + 1], True, hops + 1
            continue
        pos += 1
        if n == 0:
            return ".".join(labels), (end if jumped else pos)
        labels.append(buf[pos:pos + n].decode("utf-8", "replace"))
        pos += n


def parse_mdns(buf):
    """All resource records of a DNS message → list of (name, type, data).

    data: str for PTR, (port, target) for SRV, dict for TXT, dotted IP for A.
    Malformed packets give [] (mDNS traffic from other devices is not ours to fail on).
    """
    try:
        _, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", buf[:12])
        pos = 12
        for _ in range(qd):
            _, pos = _name(buf, pos)
            pos += 4
        records = []
        for _ in range(an + ns + ar):
            name, pos = _name(buf, pos)
            rtype, _, _, rdlen = struct.unpack("!HHIH", buf[pos:pos + 10])
            pos += 10
            rdata = buf[pos:pos + rdlen]
            if rtype == T_PTR:
                records.append((name, rtype, _name(buf, pos)[0]))
            elif rtype == T_SRV:
                _, _, port = struct.unpack("!HHH", rdata[:6])
                records.append((name, rtype, (port, _name(buf, pos + 6)[0])))
            elif rtype == T_TXT:
                txt, i = {}, 0
                while i < len(rdata):  # RFC 6763 §6: length-prefixed key=value strings
                    s = rdata[i + 1:i + 1 + rdata[i]].decode("utf-8", "replace")
                    i += 1 + rdata[i]
                    k, _, v = s.partition("=")
                    txt[k] = v
                records.append((name, rtype, txt))
            elif rtype == T_A and rdlen == 4:
                records.append((name, rtype, socket.inet_ntoa(rdata)))
            pos += rdlen
        return records
    except (ValueError, struct.error, IndexError):
        return []


def services_from_records(records, src_ip=None):
    """Combine PTR/SRV/TXT/A records → list of service dicts
    {"ip", "port", "path", "version", "mac", "instance"} (incomplete ones skipped)."""
    srv = {n.lower(): d for n, t, d in records if t == T_SRV}
    txt = {n.lower(): d for n, t, d in records if t == T_TXT}
    addr = {n.lower(): d for n, t, d in records if t == T_A}
    instances = {d.lower() for n, t, d in records if t == T_PTR and n.lower().rstrip(".") == SERVICE}
    instances |= {n for n in srv if n.endswith(SERVICE)}
    out = []
    for inst in sorted(instances):
        s, t = srv.get(inst.lower()), txt.get(inst.lower(), {})
        if not s or "Path" not in t:
            continue
        ip = addr.get(s[1].lower()) or src_ip
        if not ip:
            continue
        out.append({"ip": ip, "port": s[0], "path": t["Path"], "version": t.get("Version", "v0"),
                    "mac": norm_mac(t.get("PlcMacAddress", "")), "instance": inst})
    return out


def mdns_query(host=None, timeout=1.5):
    """Ask for _dvl-plcnetapi._tcp.local and return the service dicts found.

    The query is sent from an ephemeral port, so responders reply by unicast
    ("legacy unicast", RFC 6762 §6.7) and no port-5353 bind is needed. It goes
    to the multicast group and, if ``host`` is set, directly to host:5353 so a
    configured adapter in another subnet is still found.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
        sock.bind(("", 0))
        packet = build_query(SERVICE, T_PTR, qid=0x4456)
        targets = [(MDNS_GROUP, MDNS_PORT)] + ([(host, MDNS_PORT)] if host else [])
        for t in targets:
            try:
                sock.sendto(packet, t)
            except OSError:
                pass  # e.g. no multicast route; the unicast target may still work
        found, end = {}, time.monotonic() + timeout
        while True:
            left = end - time.monotonic()
            if left <= 0:
                break
            sock.settimeout(left)
            try:
                data, (ip, _) = sock.recvfrom(9000)
            except socket.timeout:
                break
            for svc in services_from_records(parse_mdns(data), ip):
                found[(svc["ip"], svc["port"], svc["path"])] = svc
        return list(found.values())
    finally:
        sock.close()


# --- HTTP ---

def http_fetch(url, password, timeout=HTTP_TIMEOUT):
    """GET url with digest auth (user 'devolo'); retry once with sha256(password).

    Returns the body bytes. Raises BackendError.
    """
    candidates = [password or ""]
    if password:
        candidates.append(hashlib.sha256(password.encode("utf-8")).hexdigest())
    last = None
    for pw in candidates:
        mgr = urllib.request.HTTPPasswordMgrWithDefaultRealm()
        mgr.add_password(None, url, API_USER, pw)
        opener = urllib.request.build_opener(urllib.request.HTTPDigestAuthHandler(mgr))
        try:
            with opener.open(url, timeout=timeout) as resp:
                return resp.read()
        except urllib.error.HTTPError as e:
            last = e
            if e.code != 401:
                raise BackendError(f"devolo API {url} answered HTTP {e.code} — check the "
                                   "firmware is current and the adapter supports the plcnet API")
        except (urllib.error.URLError, OSError) as e:
            raise BackendError(f"devolo adapter not reachable at {url}: {e} — check host/IP "
                               "and that the adapter is powered")
    raise BackendError("devolo adapter rejected the password (HTTP 401) — set \"password\" "
                       f"in config.json to the adapter's web password ({last})")


_SAFE_TOKEN = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


def _valid_service(s):
    """Reject announcements that would build odd URLs (path traversal, bad port)."""
    try:
        ipaddress.ip_address(s["ip"])
        port = int(s["port"])
    except (KeyError, TypeError, ValueError):
        return False
    return (0 < port < 65536 and bool(_SAFE_TOKEN.match(str(s.get("path", ""))))
            and bool(_SAFE_TOKEN.match(str(s.get("version", "")))))


class DevoloBackend(Backend):
    name = "devolo"
    label = "devolo (Magic G.hn, dLAN)"
    has_spectrum = False
    needs_root = False

    def __init__(self, cfg, fetch=http_fetch, mdns=mdns_query):
        super().__init__(cfg)
        self._fetch, self._mdns = fetch, mdns
        self._svc = None

    def _service(self):
        if self._svc:
            return self._svc
        host = self.cfg.get("host")
        # mDNS answers are unauthenticated: anyone on the LAN can announce a
        # service. Only well-formed entries are used, and with a configured host
        # nothing else is ever contacted (the password would go to it).
        services = [s for s in self._mdns(host=host) if _valid_service(s)]
        if host:
            services = [s for s in services if s["ip"] == host]
            if not services:
                raise BackendError(
                    f"no devolo API announced by {host} via mDNS (_dvl-plcnetapi._tcp.local) — "
                    "check the IP, or that UDP 5353 is not blocked")
        if not services:
            raise BackendError(
                "no devolo adapter found via mDNS (_dvl-plcnetapi._tcp.local) — check the "
                "adapter is on this LAN, UDP 5353 is not blocked, or set \"host\" to its IP")
        local = norm_mac(self.cfg.get("local_mac", ""))
        self._svc = next((s for s in services if local and s["mac"] == local), services[0])
        return self._svc

    def _overview(self):
        s = self._service()
        url = f"http://{s['ip']}:{s['port']}/{s['path']}/{s['version']}/GetNetworkOverview"
        return parse_network_overview(self._fetch(url, self.cfg.get("password")))

    def discover(self):
        ov = self._overview()
        if not ov["devices"]:
            raise BackendError("devolo adapter reports no powerline devices — pair the "
                               "adapters first (devolo Home Network app)")
        svc_mac = self._svc["mac"]
        adapters = []
        for d in ov["devices"]:
            is_local = d["topology"] == TOPOLOGY_LOCAL or (svc_mac and d["mac"] == svc_mac)
            active = any(r["from"] == d["mac"] or r["to"] == d["mac"] for r in ov["rates"])
            adapters.append({"mac": d["mac"], "name": d["name"] or d["product"],
                             "model": d["product"], "local": bool(is_local), "active": active})
        local = next((a["mac"] for a in adapters if a["local"]), svc_mac)
        if not self.cfg.get("local_mac") and local:
            self.cfg["local_mac"] = local
        if not self.cfg.get("remote_mac"):
            lm = norm_mac(self.cfg.get("local_mac", ""))
            remote = next((a["mac"] for a in adapters if not a["local"] and a["active"]), None) \
                or next((a["mac"] for a in adapters if a["mac"] != lm), None)
            if remote:
                self.cfg["remote_mac"] = remote
        return adapters

    def read(self):
        local = norm_mac(self.cfg.get("local_mac", ""))
        remote = norm_mac(self.cfg.get("remote_mac", ""))
        if not local or not remote:
            self.discover()
            local = norm_mac(self.cfg.get("local_mac", ""))
            remote = norm_mac(self.cfg.get("remote_mac", ""))
        ov = self._overview()
        for r in ov["rates"]:
            # devolo lists each pair once; tx_rate is the from→to direction.
            if r["from"] == local and r["to"] == remote:
                return make_sample(rx_phy=r["rx"], tx_phy=r["tx"])
            if r["from"] == remote and r["to"] == local:
                return make_sample(rx_phy=r["tx"], tx_phy=r["rx"])
        raise BackendError(f"devolo reports no data rate for {local} ↔ {remote} — check "
                           "local_mac/remote_mac and that both adapters are in one network")

    def reset(self):
        self._svc = None
