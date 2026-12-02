"""AVM FRITZ!Powerline backend: hidden web API /net/plc_json.lua.

Protocol (observed on FRITZ!OS 07.15, 540E/510E): MD5 challenge-response
login on /login_sid.lua?version=2 (UTF-16LE), then JSON-RPC style commands
ListAdapters → RequestDataHandle → RequestData. See CLAUDE.md for the data
semantics (ProcFunction codes, SNR scaling, granularity).
"""
import hashlib
import json
import re
import threading
import time
import urllib.parse
import urllib.request

from .base import Backend, BackendError, log, make_sample

# ProcFunction codes in RequestData answers: 1=min, 2=max, 4=mean.
_PROC = {"min": 1, "max": 2, "mean": 4}


class FritzPlc:
    """Thin client for the FRITZ!Powerline web API (one request at a time)."""

    def __init__(self, host, password):
        self.host, self.password = host, password
        self.sid = None
        self._lock = threading.Lock()  # serialize calls (device dislikes concurrency)

    def _get(self, path):
        with urllib.request.urlopen(f"http://{self.host}{path}", timeout=15) as r:
            return r.read().decode()

    def _post(self, path, params):
        body = urllib.parse.urlencode(params).encode()
        req = urllib.request.Request(f"http://{self.host}{path}", data=body)
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.read().decode()

    def login(self):
        xml = self._get("/login_sid.lua?version=2")
        ch = re.search(r"<Challenge>([^<]+)", xml).group(1)
        block = int(re.search(r"<BlockTime>(\d+)", xml).group(1))
        if block:
            log("auth", f"BlockTime={block}s, waiting…")
            time.sleep(block + 1)
            xml = self._get("/login_sid.lua?version=2")
            ch = re.search(r"<Challenge>([^<]+)", xml).group(1)
        h = hashlib.md5((ch + "-" + self.password).encode("utf-16le")).hexdigest()
        xml = self._get(f"/login_sid.lua?version=2&response={ch}-{h}")
        sid = re.search(r"<SID>([^<]+)", xml).group(1)
        if sid == "0000000000000000":
            raise RuntimeError("login failed — wrong password?")
        self.sid = sid
        log("auth", f"logged in, sid={sid}")

    def cmd(self, params, retry=True):
        with self._lock:
            if not self.sid:
                self.login()
            params = dict(params, sid=self.sid)
            body = self._post("/net/plc_json.lua", params)
            if not body.strip():
                if retry:
                    self.sid = None
                    self.login()
                    params["sid"] = self.sid
                    body = self._post("/net/plc_json.lua", params)
                if not body.strip():
                    return None
            return json.loads(body)

    def list_adapters(self):
        return self.cmd({"Cmd": "ListAdapters"})

    def get_handle(self, local, remote):
        return self.cmd({
            "Cmd": "RequestDataHandle",
            "AdapterFrom": local, "AdapterTo": remote, "Coupling": "0",
        })

    def get_data(self, handle, granularity=4):
        return self.cmd({
            "Cmd": "RequestData",
            "HandleId": str(handle["HandleId"]),
            "ProcFunction": "7",
            "RxSlotMask": str(handle["RxSlotMask"]),
            "TxSlotMask": str(handle["TxSlotMask"]),
            "CarrierStart": "0",
            "CarrierCount": str(handle["CarrierCount"]),
            "Granularity": str(granularity),
            "UID": "1234",
            "Coupling": "0",
        })


def _by_proc(carrier_data, proc):
    for s in carrier_data or []:
        if s.get("ProcFunction") == proc:
            return s["Carriers"]
    return None


class AvmBackend(Backend):
    name = "avm"
    label = "AVM FRITZ!Powerline"
    has_spectrum = True

    def __init__(self, cfg, client=None):
        super().__init__(cfg)
        self.client = client or FritzPlc(cfg["host"], cfg.get("password", ""))

    def discover(self):
        try:
            res = self.client.list_adapters()
        except Exception as e:
            raise BackendError(f"ListAdapters on {self.cfg.get('host')} failed: {e} — "
                               "check host and password")
        if not res or "Adapters" not in res:
            raise BackendError("ListAdapters returned no data — is this a FRITZ!Powerline "
                               "adapter (not the FRITZ!Box)?")
        out = [{"mac": a.get("mac"), "name": a.get("usr") or a.get("name"),
                "model": a.get("usr"), "local": bool(a.get("isLocal")),
                "active": bool(a.get("active")), "raw": a} for a in res["Adapters"]]
        local = next((a for a in out if a["local"] and a["active"]), None)
        remote = next((a for a in out if not a["local"] and a["active"]), None)
        if not local or not remote:
            raise BackendError(f"need 1 local + 1 remote active adapter; got: {res['Adapters']}")
        self.cfg.setdefault("local_mac", None)
        self.cfg.setdefault("remote_mac", None)
        if not self.cfg["local_mac"]:
            self.cfg["local_mac"] = local["mac"]
        if not self.cfg["remote_mac"]:
            self.cfg["remote_mac"] = remote["mac"]
        log("disco", f"local={self.cfg['local_mac']} remote={self.cfg['remote_mac']} "
                     f"({remote.get('model') or '?'})")
        return out

    def read(self):
        if not self.cfg.get("local_mac") or not self.cfg.get("remote_mac"):
            self.discover()
        handle = self.client.get_handle(self.cfg["local_mac"], self.cfg["remote_mac"])
        if not handle or handle.get("Status") != 0:
            raise BackendError(f"RequestDataHandle failed: {handle}")
        data = self.client.get_data(handle, granularity=int(self.cfg.get("granularity", 4)))
        if not data or data.get("Status") != 0:
            raise BackendError(f"RequestData failed: {data}")
        rx, tx = data.get("RxCarrierData") or [], data.get("TxCarrierData") or []
        layers = {f"{d}_{k}": _by_proc(src, p)
                  for d, src in (("rx", rx), ("tx", tx)) for k, p in _PROC.items()}
        raw = {"granularity": data.get("Granularity"),
               "rx_slot_mask": data.get("RxSlotMask"), "tx_slot_mask": data.get("TxSlotMask"),
               "layers": layers}
        return make_sample(rx_phy=data.get("RxPhyRate"), tx_phy=data.get("TxPhyRate"), raw_avm=raw)

    def reset(self):
        self.client.sid = None

    def adapters(self):
        res = self.client.list_adapters()
        return (res or {}).get("Adapters", [])
