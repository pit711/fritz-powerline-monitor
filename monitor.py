#!/usr/bin/env python3
"""FRITZ!Powerline spectrum monitor — live mode + tiered archive.

Tiers:
  samples_live  — full resolution (default 3 s), kept ~25 h
  samples_arch  — 5-min buckets (min/avg/max), kept 30 d
Daily rollup (default 03:00) compresses live → arch and prunes both.

Usage:
  python3 monitor.py                  # collector + HTTP + SSE (auto-runs the
                                      # setup wizard if config.json is missing)
  python3 monitor.py --setup          # (re-)run the interactive setup wizard
  python3 monitor.py --once           # single fetch, print, exit
  python3 monitor.py --rollup         # run rollup once, exit

No external dependencies — Python 3.7+ stdlib + the system `ping` binary only.
"""
import argparse
import base64
import hashlib
import hmac
import json
import os
import platform
import queue
import secrets
import re
import socket
import sqlite3
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
import zlib
from array import array
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn

from backends import BACKENDS, BackendError, backend_class, make_backend
from backends.avm import FritzPlc
import autostart
import weather

# When frozen by PyInstaller, read-only resources (dashboard.html) live inside
# the bundle (sys._MEIPASS) while user data lives next to the executable. When
# running as a normal script, everything shares one directory.
if getattr(sys, "frozen", False):
    BUNDLE_DIR = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(sys.executable)))
    HERE = os.path.dirname(os.path.abspath(sys.executable))
else:
    BUNDLE_DIR = HERE = os.path.dirname(os.path.abspath(__file__))

CONFIG_PATH = os.path.join(HERE, "config.json")
SECRET_PATH = os.path.join(HERE, ".secret")
DB_PATH = os.path.join(HERE, "data.db")
DASHBOARD_HTML = os.path.join(BUNDLE_DIR, "dashboard.html")
DETECT_JS = os.path.join(BUNDLE_DIR, "detect.js")
SETUP_HTML = os.path.join(BUNDLE_DIR, "setup.html")

_SYSTEM = platform.system()  # "Linux" | "Darwin" | "Windows"

PASSWORD_SCHEME = "scrypt-hmac-sha256-v1"

DEFAULT_CONFIG = {
    "backend": "avm",                    # avm | qca | homeplug | devolo (see backends/)
    "host": "fritz.powerline",          # IP/hostname for HTTP backends (avm, devolo)
    "iface": None,                       # NIC facing the adapter, raw-Ethernet backends (qca, homeplug)
    "mains_hz": 50,                      # 50 (EU) or 60 (US): number of tone-map slots per half-cycle
    "password_enc": None,                # encrypted via setup wizard (see PASSWORD_SCHEME)
    "password_scheme": None,
    "local_mac": None,                   # auto-discovered if null
    "remote_mac": None,                  # auto-discovered if null
    "poll_seconds": 3,                   # FRITZ refreshes spectrum data every ~3 s
    "http_port": 8089,
    "bind_addr": "0.0.0.0",
    "live_retention_hours": 25,
    "arch_retention_days": 30,
    "arch_bucket_seconds": 300,          # 5-minute buckets in the archive tier
    "rollup_hour": 3,                    # daily rollup at 03:00 local time
    "granularity": 4,                    # carrier downsampling factor (matches AVM webui)
    "ping_target": None,                 # IP for periodic ICMP ping; null disables
    "ping_timeout_seconds": 2,
    "language": "en",                    # setup wizard + config-error language ("en" or "de")
    "latitude": None,                    # optional: location for sun times + weather context
    "longitude": None,                   #   (rounded to ~1 km before calling Open-Meteo)
}


# ============================================================================
# Setup wizard localisation
# ============================================================================

_LANG = "en"

_TEXTS = {
    "required":       {"de": "(Pflichtfeld)", "en": "(required)"},
    "invalid":        {"de": "(ungültig)", "en": "(invalid)"},
    "pick_prompt":    {"de": "Auswahl [1-{n}, Enter={d}]", "en": "Choice [1-{n}, Enter={d}]"},
    "no_tty":         {"de": "{path} nicht gefunden und kein TTY — bitte python3 monitor.py --setup auf einer interaktiven Shell aufrufen.",
                       "en": "{path} not found and no TTY — please run python3 monitor.py --setup in an interactive shell."},
    "overwrite":      {"de": "  Bestehende Konfiguration in {path} wird überschrieben.",
                       "en": "  Existing config at {path} will be overwritten."},
    "continue_q":     {"de": "Fortfahren? (yes/no)", "en": "Continue? (yes/no)"},
    "aborted":        {"de": "abgebrochen.", "en": "aborted."},
    "step_1":         {"de": " 1) FRITZ!Powerline-Gerät festlegen",
                       "en": " 1) Pick FRITZ!Powerline device"},
    "step_1_scan":    {"de": "    [1] Netzwerk scannen (findet alle FRITZ-Geräte im lokalen /24)",
                       "en": "    [1] Scan network (finds all FRITZ devices on the local /24)"},
    "step_1_manual":  {"de": "    [2] IP / Hostname manuell eingeben",
                       "en": "    [2] Enter IP / hostname manually"},
    "step_1_choice":  {"de": "Auswahl [1-2, Enter=1]", "en": "Choice [1-2, Enter=1]"},
    "host_ip":        {"de": "Host/IP", "en": "Host/IP"},
    "scan_subnet":    {"de": "    … scanne {n} Hosts ({cidr} + Hostnames) parallel",
                       "en": "    … scanning {n} hosts ({cidr} + hostnames) in parallel"},
    "scan_nosubnet":  {"de": "    … scanne {n} Hosts parallel (kein Subnetz erkannt)",
                       "en": "    … scanning {n} hosts in parallel (subnet not detected)"},
    "found_fritz":    {"de": "Gefundene FRITZ-Geräte", "en": "Found FRITZ devices"},
    "step_0":         {"de": " 0) Adapter-Typ", "en": " 0) Adapter type"},
    "step_0_hint":    {"de": "    Spektrum (Wasserfall, Geräte-Erkennung) gibt es nur bei AVM und Qualcomm-Chips;\n"
                             "    die anderen liefern nur Datenraten.",
                       "en": "    Spectrum (waterfall, device detection) is only available for AVM and Qualcomm chips;\n"
                             "    the others provide PHY rates only."},
    "backend_q":      {"de": "Welcher Adapter?", "en": "Which adapter?"},
    "root_note":      {"de": "    Hinweis: braucht Linux und root bzw. CAP_NET_RAW (rohe Ethernet-Frames).",
                       "en": "    Note: needs Linux and root or CAP_NET_RAW (raw Ethernet frames)."},
    "iface_prompt":   {"de": "Netzwerkkarte zum Powerline-Adapter", "en": "Network interface facing the adapter"},
    "devolo_host":    {"de": "IP/Hostname des devolo-Adapters", "en": "IP/hostname of the devolo adapter"},
    "devolo_pw":      {"de": "Geräte-Kennwort (leer = keins)", "en": "Device password (empty = none)"},
    "mains_q":        {"de": "Netzfrequenz: 50 Hz (Europa) oder 60 Hz (USA)?", "en": "Mains frequency: 50 Hz (Europe) or 60 Hz (US)?"},
    "discover_fail":  {"de": "    ✗ Keine Adapter gefunden: {err}", "en": "    ✗ No adapters found: {err}"},
    "sum_backend":    {"de": "Adapter-Typ", "en": "Adapter type"},
    "use_other":      {"de": "Anderen Host/IP verwenden? (leer = übernehmen)",
                       "en": "Use a different host/IP? (blank = keep)"},
    "nothing_found":  {"de": "  ⚠ nichts automatisch gefunden — bitte manuell eingeben.",
                       "en": "  ⚠ nothing found automatically — please enter manually."},
    "hint_box":       {"de": "    (Tipp: im FRITZ!Box-Webui unter 'Heimnetz → Netzwerk' nach dem\n           Powerline-Gerät + dessen IP schauen)",
                       "en": "    (hint: in the FRITZ!Box webui under 'Home Network → Network' look\n           for the powerline device and its IP)"},
    "step_2":         {"de": " 2) Passwort + Login", "en": " 2) Password + login"},
    "step_2_hint":    {"de": "    Hinweis: Passwort wird im Klartext angezeigt — Tippfehler sofort sichtbar.\n    Gespeichert wird nur verschlüsselt.",
                       "en": "    Note: password is shown in plaintext while typing — typos visible immediately.\n    Stored encrypted only."},
    "password":       {"de": "FRITZ!Powerline Passwort", "en": "FRITZ!Powerline password"},
    "connecting":     {"de": "    Verbinde mit {host} …", "en": "    Connecting to {host} …"},
    "login_failed":   {"de": "    ✗ Login fehlgeschlagen: {err}", "en": "    ✗ Login failed: {err}"},
    "retry_q":        {"de": "Nochmal versuchen? (yes/no)", "en": "Try again? (yes/no)"},
    "login_ok":       {"de": "    ✓ Login OK", "en": "    ✓ Login OK"},
    "step_3":         {"de": " 3) Adapter erkennen", "en": " 3) Detect adapters"},
    "listadapters_failed": {"de": "    ✗ ListAdapters fehlgeschlagen: {err}",
                            "en": "    ✗ ListAdapters failed: {err}"},
    "no_local":       {"de": "    ✗ kein aktiver lokaler Adapter gefunden.",
                       "en": "    ✗ no active local adapter found."},
    "local_label":    {"de": "  Lokal:", "en": "  Local:"},
    "local_adapters": {"de": "Lokale Adapter", "en": "Local adapters"},
    "remote_label":   {"de": "  Remote:", "en": "  Remote:"},
    "remote_adapters":{"de": "Remote-Adapter", "en": "Remote adapters"},
    "no_remote":      {"de": "  ⚠ kein aktiver Remote-Adapter — Spektrum bleibt leer, bis du\n    einen zweiten FRITZ!Powerline per Pairing-Taste koppelst.",
                       "en": "  ⚠ no active remote adapter — spectrum will stay empty until you\n    pair a second FRITZ!Powerline with the pairing button."},
    "inactive":       {"de": "  (ignoriert: {n} inaktive Adapter)",
                       "en": "  (ignored: {n} inactive adapters)"},
    "step_4":         {"de": " 4) Optionale Einstellungen (Enter = Standard)",
                       "en": " 4) Optional settings (Enter = default)"},
    "port_prompt":    {"de": "HTTP-Port für das Dashboard", "en": "HTTP port for the dashboard"},
    "ping_hint":      {"de": "  Ping-Ziel (IP hinter dem Remote-Adapter, misst die Powerline-Latenz).",
                       "en": "  Ping target (IP behind the remote adapter — measures powerline latency)."},
    "arp_neighbors":  {"de": "  ARP-Nachbarn auf diesem Host:",
                       "en": "  ARP neighbors on this host:"},
    "ping_prompt":    {"de": "Ping-Ziel (leer = deaktiviert)",
                       "en": "Ping target (blank = disabled)"},
    "step_5":         {"de": " 5) Zusammenfassung", "en": " 5) Summary"},
    "sum_host":       {"de": "Host",        "en": "Host"},
    "sum_password":   {"de": "Passwort",    "en": "Password"},
    "sum_password_note": {"de": "← wird gleich verschlüsselt",
                          "en": "← will be encrypted in a moment"},
    "sum_local":      {"de": "Lokal-MAC",   "en": "Local MAC"},
    "sum_remote":     {"de": "Remote-MAC",  "en": "Remote MAC"},
    "sum_port":       {"de": "HTTP-Port",   "en": "HTTP port"},
    "sum_ping":       {"de": "Ping-Ziel",   "en": "Ping target"},
    "save_q":         {"de": "Speichern? (yes/no)", "en": "Save? (yes/no)"},
    "saved_config":   {"de": "  ✓ {path} gespeichert (chmod 600, Passwort verschlüsselt)",
                       "en": "  ✓ {path} saved (chmod 600, password encrypted)"},
    "saved_secret":   {"de": "  ✓ {path} enthält den Maschinen-Salt (chmod 600, niemals in Git committen)",
                       "en": "  ✓ {path} holds the machine salt (chmod 600, never commit to git)"},
    "next_steps":     {"de": " Nächste Schritte:", "en": " Next steps:"},
    "next_test":      {"de": "    • Test im Vordergrund:          python3 monitor.py",
                       "en": "    • Test in foreground:           python3 monitor.py"},
    "next_service":   {"de": "    • Als Dienst installieren:      siehe README.md  →  systemd",
                       "en": "    • Install as a service:         see README.md  →  systemd"},
    "next_dashboard": {"de": "    • Dashboard öffnen:             http://<dieser-host>:{port}/",
                       "en": "    • Open dashboard:               http://<this-host>:{port}/"},
    "err_legacy_pw":  {"de": "config: Klartext-Feld 'password' wird nicht mehr unterstützt — bitte python3 monitor.py --setup neu ausführen (hard cutover zu 'password_enc').",
                       "en": "config: legacy plaintext 'password' field is no longer supported — please re-run python3 monitor.py --setup (hard cutover to 'password_enc')."},
    "err_no_pw":      {"de": "config: 'password_enc' fehlt — bitte python3 monitor.py --setup ausführen.",
                       "en": "config: 'password_enc' missing — please run python3 monitor.py --setup."},
    "err_decrypt":    {"de": "config: Passwort konnte nicht entschlüsselt werden ({err}) — ggf. .secret verloren? Dann python3 monitor.py --setup erneut ausführen.",
                       "en": "config: could not decrypt password ({err}) — .secret lost? Re-run python3 monitor.py --setup."},
}


def T(key, **kw):
    d = _TEXTS.get(key)
    if d is None:
        return key
    s = d.get(_LANG) or d.get("en") or next(iter(d.values()))
    return s.format(**kw) if kw else s


def _pick_language():
    """Set the module-global _LANG. Prompt is bilingual since we don't know yet."""
    global _LANG
    default = "2" if _LANG == "en" else "1"
    print()
    print("  Language / Sprache:")
    print("    [1] Deutsch")
    print("    [2] English")
    while True:
        val = input(f"  Choice / Auswahl [1-2, Enter={default}]: ").strip() or default
        if val == "1":
            _LANG = "de"
            return
        if val == "2":
            _LANG = "en"
            return
        print("    (invalid / ungültig)")


# ============================================================================
# Password encryption — stdlib-only (scrypt KDF + HMAC-SHA256 stream & tag)
# ============================================================================
# Key is bound to this machine via /etc/machine-id plus a per-install random
# salt (.secret, chmod 600). Leaking config.json without either machine-id or
# .secret does not reveal the password.

def _machine_id():
    for p in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        try:
            with open(p) as f:
                v = f.read().strip()
                if v:
                    return v
        except OSError:
            pass
    return socket.gethostname() or "fritz-powerline-monitor"


def _install_salt():
    if os.path.exists(SECRET_PATH):
        with open(SECRET_PATH, "rb") as f:
            data = f.read()
        if len(data) >= 16:
            return data
    salt = os.urandom(32)
    tmp = SECRET_PATH + ".tmp"
    with open(tmp, "wb") as f:
        f.write(salt)
    os.chmod(tmp, 0o600)
    os.rename(tmp, SECRET_PATH)
    return salt


def _derive_key():
    return hashlib.scrypt(
        _machine_id().encode("utf-8"),
        salt=_install_salt(),
        n=2 ** 14, r=8, p=1, dklen=32,
    )


def _keystream(key, nonce, length):
    out = bytearray()
    ctr = 0
    while len(out) < length:
        out += hmac.new(key, nonce + ctr.to_bytes(8, "big"), hashlib.sha256).digest()
        ctr += 1
    return bytes(out[:length])


def encrypt_password(plaintext):
    pt = plaintext.encode("utf-8")
    key = _derive_key()
    nonce = os.urandom(16)
    ct = bytes(a ^ b for a, b in zip(pt, _keystream(key, nonce, len(pt))))
    tag = hmac.new(key, nonce + ct, hashlib.sha256).digest()
    return base64.b64encode(nonce + ct + tag).decode("ascii")


def decrypt_password(token):
    raw = base64.b64decode(token)
    if len(raw) < 16 + 32:
        raise ValueError("ciphertext too short")
    nonce, ct, tag = raw[:16], raw[16:-32], raw[-32:]
    key = _derive_key()
    if not hmac.compare_digest(tag, hmac.new(key, nonce + ct, hashlib.sha256).digest()):
        raise ValueError("authentication failed — machine-id or .secret changed?")
    pt = bytes(a ^ b for a, b in zip(ct, _keystream(key, nonce, len(ct))))
    return pt.decode("utf-8")


_PING_RE = re.compile(r"time[=<]([\d.]+)\s*ms")

def _ping_cmd(target, timeout):
    """Per-OS one-shot ping arguments. Output parsed by _PING_RE (`time=X ms`)."""
    t = int(timeout)
    if _SYSTEM == "Windows":
        return ["ping", "-n", "1", "-w", str(t * 1000), target]
    if _SYSTEM == "Darwin":
        # BSD ping: -W is milliseconds
        return ["ping", "-c", "1", "-W", str(t * 1000), "-n", target]
    # Linux / other
    return ["ping", "-c", "1", "-W", str(t), "-n", target]


def ping_once(target, timeout=2):
    if not target:
        return None
    try:
        r = subprocess.run(
            _ping_cmd(target, timeout),
            capture_output=True, timeout=timeout + 1, text=True,
        )
        if r.returncode != 0:
            return None
        m = _PING_RE.search(r.stdout)
        return float(m.group(1)) if m else None
    except Exception:
        return None


def log(tag, msg):
    print(f"{time.strftime('%H:%M:%S')} [{tag}] {msg}", flush=True)


SERVICE_START_TS = int(time.time())
APP_VERSION = "0.2.0-beta"  # keep in sync with the git tag and CHANGELOG.md

# Amateur bands inside HomePlug 1.8–68 MHz (informational, mirrored in JS).
HAM_BANDS = [
    ("160m", 1.810, 2.000),
    ("80m",  3.500, 3.800),
    ("60m",  5.351, 5.366),
    ("40m",  7.000, 7.200),
    ("30m", 10.100, 10.150),
    ("20m", 14.000, 14.350),
    ("17m", 18.068, 18.168),
    ("15m", 21.000, 21.450),
    ("12m", 24.890, 24.990),
    ("10m", 28.000, 29.700),
    ("6m",  50.000, 52.000),
]


# ============================================================================
# Schema + spectrum codec
# ============================================================================

SCHEMA = """
CREATE TABLE IF NOT EXISTS samples_live (
    ts INTEGER PRIMARY KEY,
    rx_phy INTEGER, tx_phy INTEGER,
    granularity INTEGER, carrier_count INTEGER,
    rx_slot_mask INTEGER, tx_slot_mask INTEGER,
    spectrum BLOB,
    ping_ms REAL
);
CREATE INDEX IF NOT EXISTS idx_live_ts ON samples_live(ts);

CREATE TABLE IF NOT EXISTS samples_arch (
    ts INTEGER PRIMARY KEY,
    bucket_seconds INTEGER,
    n_samples INTEGER,
    rx_phy_avg REAL, rx_phy_min INTEGER, rx_phy_max INTEGER,
    tx_phy_avg REAL, tx_phy_min INTEGER, tx_phy_max INTEGER,
    granularity INTEGER, carrier_count INTEGER,
    rx_slot_mask INTEGER, tx_slot_mask INTEGER,
    spectrum BLOB,
    ping_ms_avg REAL, ping_ms_min REAL, ping_ms_max REAL
);
CREATE INDEX IF NOT EXISTS idx_arch_ts ON samples_arch(ts);

CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
"""

# Columns added in later versions — applied by _migrate() if missing.
_MIGRATIONS = [
    ("samples_live", "ping_ms",     "REAL"),
    ("samples_arch", "ping_ms_avg", "REAL"),
    ("samples_arch", "ping_ms_min", "REAL"),
    ("samples_arch", "ping_ms_max", "REAL"),
]


def _migrate(conn):
    for table, col, typ in _MIGRATIONS:
        cols = {r[1] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()}
        if col not in cols:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {typ}")
            log("db", f"migrated: added {table}.{col}")
    _normalize_arch_masks(conn)


# The "mean" layer is a sum over the active time slots, so its scale depends
# on popcount(slot_mask) of that very sample. Archive buckets therefore store
# the mean normalised to all 6 slots and FULL_SLOT_MASK as their mask.
FULL_SLOT_MASK = 0x3F
FULL_SLOTS = 6


def _normalize_arch_masks(conn):
    """One-off repair of buckets written before rollup normalised the mean layer.

    Those buckets summed samples with different slot masks and stored the mask
    of the last sample, which mis-scaled them by up to 6/popcount (values up to
    ~160 dB). The original per-sample masks are gone; most samples use the full
    mask (~87 % in field data), so treating every old bucket as full-mask is the
    closest available approximation.
    """
    done = conn.execute("SELECT value FROM meta WHERE key='arch_mask_normalized'").fetchone()
    if done:
        return
    n = conn.execute(
        "UPDATE samples_arch SET rx_slot_mask=?, tx_slot_mask=? "
        "WHERE rx_slot_mask IS NOT ? OR tx_slot_mask IS NOT ?",
        (FULL_SLOT_MASK, FULL_SLOT_MASK, FULL_SLOT_MASK, FULL_SLOT_MASK),
    ).rowcount
    conn.execute("INSERT OR REPLACE INTO meta(key,value) VALUES('arch_mask_normalized', ?)",
                 (str(int(time.time())),))
    if n:
        log("db", f"migrated: normalised slot mask of {n} archive buckets")

# Spectrum BLOB = zlib( 6 layers × N carriers × uint16 LE )
# Layer order: rx_min, rx_max, rx_mean, tx_min, tx_max, tx_mean
LAYERS = ("rx_min", "rx_max", "rx_mean", "tx_min", "tx_max", "tx_mean")


def pack_spectrum(layers_dict, n):
    parts = []
    for name in LAYERS:
        arr = layers_dict.get(name)
        if arr is None:
            parts.append(b"\x00" * (n * 2))
        else:
            a = array("H", (max(0, min(65535, int(v))) for v in arr))
            if len(a) < n:
                a.extend([0] * (n - len(a)))
            parts.append(a[:n].tobytes())
    return zlib.compress(b"".join(parts), 6)


def unpack_spectrum(blob, n):
    raw = zlib.decompress(blob)
    out = {}
    for i, name in enumerate(LAYERS):
        a = array("H")
        a.frombytes(raw[i * n * 2:(i + 1) * n * 2])
        out[name] = list(a)
    return out


def db_connect():
    conn = sqlite3.connect(DB_PATH, isolation_level=None, check_same_thread=False)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.executescript(SCHEMA)
    conn.executescript(weather.SCHEMA)
    _migrate(conn)
    return conn


def sample_to_raw(sample):
    """Backend sample → (granularity, rx_mask, tx_mask, raw layers) in the AVM
    integer convention the DB and dashboard use (see CLAUDE.md "SNR scaling").

    AVM samples keep the device's raw arrays untouched. dB spectra from other
    backends are encoded as if all 6 slots were active: mean = dB·g·4·6 with
    mask 0x3F, min/max = dB·g·4. Returns (None, None, None, None) without spectrum.
    """
    if sample.get("raw_avm"):
        r = sample["raw_avm"]
        return r["granularity"], r["rx_slot_mask"], r["tx_slot_mask"], r["layers"]
    spec = sample.get("spectrum")
    if not spec:
        return None, None, None, None
    g = int(spec.get("granularity") or 4)
    layers = {}
    for name in LAYERS:
        arr = (spec.get("layers") or {}).get(name)
        factor = g * 4 * (FULL_SLOTS if name.endswith("_mean") else 1)
        layers[name] = None if arr is None else [round(max(0.0, v or 0.0) * factor) for v in arr]
    return g, FULL_SLOT_MASK, FULL_SLOT_MASK, layers


def store_live(conn, ts, sample, ping_ms=None):
    """Write one backend sample to samples_live. Returns (n_carriers, raw layers)."""
    g, rx_mask, tx_mask, layers = sample_to_raw(sample)
    # Array length is the meaningful "carrier bins shown" (CarrierCount / Granularity).
    n = max((len(v) for v in (layers or {}).values() if v), default=0)
    spec_blob = pack_spectrum(layers, n) if n else None
    conn.execute(
        "INSERT OR REPLACE INTO samples_live "
        "(ts, rx_phy, tx_phy, granularity, carrier_count, "
        "rx_slot_mask, tx_slot_mask, spectrum, ping_ms) "
        "VALUES (?,?,?,?,?,?,?,?,?)",
        (ts, sample.get("rx_phy"), sample.get("tx_phy"), g, n,
         rx_mask, tx_mask, spec_blob, ping_ms),
    )
    return n, (layers or {k: None for k in LAYERS})


# ============================================================================
# Live broadcaster (SSE)
# ============================================================================

class Broadcaster:
    def __init__(self):
        self._lock = threading.Lock()
        self._subs = []

    def subscribe(self):
        q = queue.Queue(maxsize=4)
        with self._lock:
            self._subs.append(q)
        return q

    def unsubscribe(self, q):
        with self._lock:
            try:
                self._subs.remove(q)
            except ValueError:
                pass

    def publish(self, msg):
        with self._lock:
            subs = list(self._subs)
        for q in subs:
            try:
                q.put_nowait(msg)
            except queue.Full:
                pass

    def count(self):
        with self._lock:
            return len(self._subs)


# ============================================================================
# Collector
# ============================================================================

def collector_loop(cfg, backend, broadcaster, stop=None, device_lock=None):
    """Poll the backend every poll_seconds until stop is set.

    device_lock serializes all requests to the adapter (collector, setup
    test/search, a collector that is being replaced): the FRITZ handles only
    one client at a time (see CLAUDE.md).
    """
    stop = stop or threading.Event()
    device_lock = device_lock or threading.Lock()
    conn = db_connect()
    try:
        with device_lock:
            backend.discover()
    except Exception as e:
        log("disco", f"error: {e} — will retry")

    interval = float(cfg.get("poll_seconds", 3))
    ping_target = cfg.get("ping_target")
    ping_timeout = int(cfg.get("ping_timeout_seconds", 2))

    while not stop.is_set():
        t0 = time.time()
        ping_ms = None
        try:
            with device_lock:
                if stop.is_set():
                    break
                sample = backend.read()
            if ping_target:
                ping_ms = ping_once(ping_target, timeout=ping_timeout)
            ts = int(time.time())
            n, layers = store_live(conn, ts, sample, ping_ms=ping_ms)
            g, rx_mask, tx_mask, _ = sample_to_raw(sample)

            # Push to SSE subscribers (small message — JSON arrays).
            if broadcaster.count() > 0:
                broadcaster.publish({
                    "type": "sample",
                    "ts": ts,
                    "rx_phy": sample.get("rx_phy"),
                    "tx_phy": sample.get("tx_phy"),
                    "ping_ms": ping_ms,
                    "granularity": g,
                    "carrier_count": n,
                    "rx_slot_mask": rx_mask,
                    "tx_slot_mask": tx_mask,
                    **layers,
                })
        except Exception as e:
            log("poll", f"error: {e}")
            backend.reset()
        elapsed = time.time() - t0
        stop.wait(max(0.5, interval - elapsed))
    backend.reset()
    conn.close()
    log("poll", "collector stopped")


# ============================================================================
# Daily rollup: compress samples_live > 24h into 5-min buckets in samples_arch
# ============================================================================

def rollup(conn, cfg):
    bucket = int(cfg.get("arch_bucket_seconds", 300))
    live_retention_s = int(cfg.get("live_retention_hours", 25)) * 3600
    arch_retention_s = int(cfg.get("arch_retention_days", 30)) * 86400
    now = int(time.time())
    cutoff_live = now - live_retention_s

    # Group live samples older than retention into buckets
    rows = conn.execute(
        "SELECT ts, rx_phy, tx_phy, granularity, carrier_count, rx_slot_mask, tx_slot_mask, "
        "spectrum, ping_ms "
        "FROM samples_live WHERE ts < ? ORDER BY ts",
        (cutoff_live,),
    ).fetchall()

    if not rows:
        log("rollup", "no live samples to compress")
    else:
        buckets = {}
        for row in rows:
            bts = (row[0] // bucket) * bucket
            buckets.setdefault(bts, []).append(row)

        log("rollup", f"compressing {len(rows)} live samples into {len(buckets)} buckets")

        for bts, items in sorted(buckets.items()):
            # phy stats
            rx_vals = [r[1] for r in items if r[1] is not None]
            tx_vals = [r[2] for r in items if r[2] is not None]
            ping_vals = [r[8] for r in items if r[8] is not None]
            if not rx_vals and not tx_vals:
                continue
            rx_avg = sum(rx_vals) / len(rx_vals) if rx_vals else None
            tx_avg = sum(tx_vals) / len(tx_vals) if tx_vals else None
            ping_avg = sum(ping_vals) / len(ping_vals) if ping_vals else None
            ping_min = min(ping_vals) if ping_vals else None
            ping_max = max(ping_vals) if ping_vals else None

            # carrier aggregation
            n = items[-1][4] or 0
            granularity = items[-1][3]
            rx_mask = tx_mask = FULL_SLOT_MASK  # mean layer is normalised below
            agg = {k: None for k in LAYERS}
            if n:
                rx_min_acc = [65535] * n
                rx_max_acc = [0] * n
                rx_sum = [0] * n; rx_cnt = 0
                tx_min_acc = [65535] * n
                tx_max_acc = [0] * n
                tx_sum = [0] * n; tx_cnt = 0
                for row in items:
                    if not row[7]:
                        continue
                    L = unpack_spectrum(row[7], n)
                    for i, v in enumerate(L["rx_min"]):
                        if v < rx_min_acc[i]: rx_min_acc[i] = v
                    for i, v in enumerate(L["rx_max"]):
                        if v > rx_max_acc[i]: rx_max_acc[i] = v
                    rx_norm = FULL_SLOTS / popcount(row[5] or FULL_SLOT_MASK)
                    for i, v in enumerate(L["rx_mean"]):
                        rx_sum[i] += v * rx_norm
                    rx_cnt += 1
                    for i, v in enumerate(L["tx_min"]):
                        if v < tx_min_acc[i]: tx_min_acc[i] = v
                    for i, v in enumerate(L["tx_max"]):
                        if v > tx_max_acc[i]: tx_max_acc[i] = v
                    tx_norm = FULL_SLOTS / popcount(row[6] or FULL_SLOT_MASK)
                    for i, v in enumerate(L["tx_mean"]):
                        tx_sum[i] += v * tx_norm
                    tx_cnt += 1
                agg["rx_min"] = rx_min_acc
                agg["rx_max"] = rx_max_acc
                agg["rx_mean"] = [round(s / max(1, rx_cnt)) for s in rx_sum]
                agg["tx_min"] = tx_min_acc
                agg["tx_max"] = tx_max_acc
                agg["tx_mean"] = [round(s / max(1, tx_cnt)) for s in tx_sum]

            spec_blob = pack_spectrum(agg, n)
            conn.execute(
                "INSERT OR REPLACE INTO samples_arch "
                "(ts, bucket_seconds, n_samples, "
                "rx_phy_avg, rx_phy_min, rx_phy_max, "
                "tx_phy_avg, tx_phy_min, tx_phy_max, "
                "granularity, carrier_count, rx_slot_mask, tx_slot_mask, spectrum, "
                "ping_ms_avg, ping_ms_min, ping_ms_max) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    bts, bucket, len(items),
                    rx_avg, min(rx_vals) if rx_vals else None, max(rx_vals) if rx_vals else None,
                    tx_avg, min(tx_vals) if tx_vals else None, max(tx_vals) if tx_vals else None,
                    granularity, n, rx_mask, tx_mask, spec_blob,
                    ping_avg, ping_min, ping_max,
                ),
            )

        conn.execute("DELETE FROM samples_live WHERE ts < ?", (cutoff_live,))
        conn.execute("VACUUM")

    # Prune archive
    cutoff_arch = now - arch_retention_s
    deleted = conn.execute("DELETE FROM samples_arch WHERE ts < ?", (cutoff_arch,)).rowcount
    if deleted:
        log("rollup", f"pruned {deleted} arch buckets older than {cfg.get('arch_retention_days')} d")

    conn.execute("INSERT OR REPLACE INTO meta(key,value) VALUES('last_rollup', ?)", (str(now),))


def rollup_scheduler(cfg):
    conn = db_connect()
    target_hour = int(cfg.get("rollup_hour", 3))
    while True:
        now = datetime.now()
        next_run = now.replace(hour=target_hour, minute=0, second=0, microsecond=0)
        if next_run <= now:
            next_run += timedelta(days=1)
        sleep_s = (next_run - now).total_seconds()
        log("rollup", f"next run at {next_run.isoformat(timespec='seconds')} (in {int(sleep_s)}s)")
        time.sleep(sleep_s)
        try:
            rollup(conn, cfg)
        except Exception as e:
            log("rollup", f"error: {e}")


# ============================================================================
# HTTP / SSE server
# ============================================================================

# Display scaling matches AVM webui:  display_value = raw / Granularity / divider / 4  (dB)
#   divider = popcount(slot_mask) for mean; 1 for min/max
def popcount(n): return bin(n & 0xFFFFFFFF).count("1") or 1

def to_dB(raw, granularity, divider):
    return raw / float(granularity * divider * 4)


def fetch_range(conn, t_from, t_to, max_buckets=600, include_spectrum=True):
    """Combine arch + live for [t_from, t_to], bucketed to ≤max_buckets cols.
    Returns dict suitable for JSON: phy series + spectrum heatmap (rx_mean, tx_mean).
    include_spectrum=False skips reading and decoding the spectrum BLOBs (the
    expensive part: a 24 h range holds ~28 000 of them) and omits the heatmaps."""
    spec_col = "spectrum" if include_spectrum else "NULL"
    span = max(1, t_to - t_from)
    target_bucket = max(int(span // max_buckets), 3)

    # 1) Pull arch in range
    arch_rows = conn.execute(
        "SELECT ts, bucket_seconds, n_samples, rx_phy_avg, rx_phy_min, rx_phy_max, "
        "tx_phy_avg, tx_phy_min, tx_phy_max, granularity, carrier_count, "
        f"rx_slot_mask, tx_slot_mask, {spec_col}, "
        "ping_ms_avg, ping_ms_min, ping_ms_max "
        "FROM samples_arch WHERE ts >= ? AND ts < ? ORDER BY ts",
        (t_from, t_to),
    ).fetchall()

    # 2) Pull live in range
    live_rows = conn.execute(
        "SELECT ts, rx_phy, tx_phy, granularity, carrier_count, rx_slot_mask, tx_slot_mask, "
        f"{spec_col}, ping_ms "
        "FROM samples_live WHERE ts >= ? AND ts < ? ORDER BY ts",
        (t_from, t_to),
    ).fetchall()

    # Determine N (carrier count) and granularity from any row
    n, granularity = 0, 4
    for r in arch_rows:
        n = r[10] or 0; granularity = r[9] or 4
        break
    for r in live_rows:
        if not n:
            n = r[4] or 0; granularity = r[3] or 4
        break
    # n == 0: rate-only backend (no spectrum) — phy/ping series still valid

    # Build per-bucket aggregator
    class Acc:
        __slots__ = ("rx_avg_n", "rx_avg_s", "rx_min", "rx_max",
                     "tx_avg_n", "tx_avg_s", "tx_min", "tx_max",
                     "ping_avg_n", "ping_avg_s", "ping_min", "ping_max",
                     "rx_mean_n", "rx_mean_s", "tx_mean_n", "tx_mean_s")
        def __init__(self):
            self.rx_avg_n = 0; self.rx_avg_s = 0.0
            self.rx_min = None; self.rx_max = None
            self.tx_avg_n = 0; self.tx_avg_s = 0.0
            self.tx_min = None; self.tx_max = None
            self.ping_avg_n = 0; self.ping_avg_s = 0.0
            self.ping_min = None; self.ping_max = None
            self.rx_mean_n = 0; self.rx_mean_s = None
            self.tx_mean_n = 0; self.tx_mean_s = None

    bk = {}

    def add_phy(b, rx, tx, w=1, rx_min=None, rx_max=None, tx_min=None, tx_max=None):
        a = bk.setdefault(b, Acc())
        if rx is not None:
            a.rx_avg_s += rx * w; a.rx_avg_n += w
            rmn = rx if rx_min is None else rx_min
            rmx = rx if rx_max is None else rx_max
            if a.rx_min is None or rmn < a.rx_min: a.rx_min = rmn
            if a.rx_max is None or rmx > a.rx_max: a.rx_max = rmx
        if tx is not None:
            a.tx_avg_s += tx * w; a.tx_avg_n += w
            tmn = tx if tx_min is None else tx_min
            tmx = tx if tx_max is None else tx_max
            if a.tx_min is None or tmn < a.tx_min: a.tx_min = tmn
            if a.tx_max is None or tmx > a.tx_max: a.tx_max = tmx

    def add_ping(b, p, w=1, pmin=None, pmax=None):
        if p is None:
            return
        a = bk.setdefault(b, Acc())
        a.ping_avg_s += p * w; a.ping_avg_n += w
        lo = p if pmin is None else pmin
        hi = p if pmax is None else pmax
        if a.ping_min is None or lo < a.ping_min: a.ping_min = lo
        if a.ping_max is None or hi > a.ping_max: a.ping_max = hi

    def add_spec(b, blob, n, g, rx_mask, tx_mask, w=1):
        # Scale to dB per row: the divider depends on that row's slot mask,
        # which the chip changes over time (see CLAUDE.md "SNR scaling").
        if not blob:
            return
        L = unpack_spectrum(blob, n)
        a = bk.setdefault(b, Acc())
        # w = samples behind this row (archive buckets aggregate many), same
        # weighting as the phy series
        sf_rx = w / ((g or 4) * popcount(rx_mask or FULL_SLOT_MASK) * 4)
        sf_tx = w / ((g or 4) * popcount(tx_mask or FULL_SLOT_MASK) * 4)
        if a.rx_mean_s is None:
            a.rx_mean_s = [v * sf_rx for v in L["rx_mean"]]
            a.rx_mean_n = w
        else:
            for i, v in enumerate(L["rx_mean"]):
                a.rx_mean_s[i] += v * sf_rx
            a.rx_mean_n += w
        if a.tx_mean_s is None:
            a.tx_mean_s = [v * sf_tx for v in L["tx_mean"]]
            a.tx_mean_n = w
        else:
            for i, v in enumerate(L["tx_mean"]):
                a.tx_mean_s[i] += v * sf_tx
            a.tx_mean_n += w

    # ingest arch
    for r in arch_rows:
        (ts, bs, ns, rxa, rxn, rxm, txa, txn, txm, _g, _n, _rm, _tm, blob,
         pa, pn, pm) = r
        b = (ts // target_bucket) * target_bucket
        # weight by n_samples so re-aggregation across larger buckets stays accurate
        w = max(1, ns or 1)
        add_phy(b, rxa, txa, w=w, rx_min=rxn, rx_max=rxm, tx_min=txn, tx_max=txm)
        add_spec(b, blob, _n, _g, _rm, _tm, w=w)
        add_ping(b, pa, w=w, pmin=pn, pmax=pm)

    # ingest live (give precedence to live where overlap exists by adding regardless)
    # Spectra: decoding is the expensive part (~47 000 live samples per day).
    # For wide buckets a time-spread subsample of about SPEC_PER_BUCKET samples
    # per bucket gives the same mean within noise; each kept sample stands for
    # the skipped ones via its weight. Rates/ping still use every sample.
    SPEC_PER_BUCKET = 8
    spacing = target_bucket / SPEC_PER_BUCKET
    last_kept, kept, total = {}, [], {}
    for r in live_rows:
        ts, rx, tx, _g, _n, _rm, _tm, blob, ping = r
        b = (ts // target_bucket) * target_bucket
        add_phy(b, rx, tx, w=1)
        add_ping(b, ping, w=1)
        if blob is None:
            continue
        total[b] = total.get(b, 0) + 1
        prev = last_kept.get(b)
        if prev is None or ts - prev >= spacing:
            last_kept[b] = ts
            kept.append((b, r))
    n_kept = {}
    for b, _ in kept:
        n_kept[b] = n_kept.get(b, 0) + 1
    for b, r in kept:
        _ts, _rx, _tx, _g, _n, _rm, _tm, blob, _p = r
        add_spec(b, blob, _n, _g, _rm, _tm, w=total[b] / n_kept[b])

    if not bk:
        return None

    timestamps = sorted(bk.keys())
    phy = []
    rx_heat = []
    tx_heat = []
    for t in timestamps:
        a = bk[t]
        phy.append({
            "ts": t,
            "rx_avg": (a.rx_avg_s / a.rx_avg_n) if a.rx_avg_n else None,
            "rx_min": a.rx_min, "rx_max": a.rx_max,
            "tx_avg": (a.tx_avg_s / a.tx_avg_n) if a.tx_avg_n else None,
            "tx_min": a.tx_min, "tx_max": a.tx_max,
            "ping_avg": (a.ping_avg_s / a.ping_avg_n) if a.ping_avg_n else None,
            "ping_min": a.ping_min, "ping_max": a.ping_max,
        })
        if a.rx_mean_s:
            rx_heat.append([round(v / a.rx_mean_n, 2) for v in a.rx_mean_s])
        else:
            rx_heat.append(None)
        if a.tx_mean_s:
            tx_heat.append([round(v / a.tx_mean_n, 2) for v in a.tx_mean_s])
        else:
            tx_heat.append(None)

    out = {
        "from": t_from, "to": t_to,
        "bucket_seconds": target_bucket,
        "carrier_count": n,
        "granularity": granularity,
        "freq_min_mhz": (0 * granularity + 74) / 40.96 if n else None,
        "freq_max_mhz": ((n - 1) * granularity + 74) / 40.96 if n else None,
        "phy": phy,
        "rx_heat": rx_heat,
        "tx_heat": tx_heat,
    }
    if not include_spectrum:
        del out["rx_heat"], out["tx_heat"]
    return out


class DeviceInfoCache:
    """Caches the (slow) adapter listing of the backend."""
    def __init__(self, backend):
        self.backend = backend
        self._data = None
        self._at = 0
        self._lock = threading.Lock()

    def get(self, ttl=300):
        with self._lock:
            if self._data and time.time() - self._at < ttl:
                return self._data
            try:
                d = self.backend.adapters()
                if d:
                    self._data = d
                    self._at = time.time()
            except Exception as e:
                log("devinfo", f"refresh error: {e}")
            return self._data or []


def _stats(vals):
    if not vals:
        return {"avg": None, "min": None, "max": None, "n": 0}
    return {
        "avg": round(sum(vals) / len(vals), 2),
        "min": round(min(vals), 2),
        "max": round(max(vals), 2),
        "n": len(vals),
    }


def _window_stats(conn, since_ts):
    """Combined live + arch stats since a timestamp; returns rx, tx, ping dicts."""
    rx_vals, tx_vals, ping_vals = [], [], []
    for r in conn.execute(
        "SELECT rx_phy, tx_phy, ping_ms FROM samples_live WHERE ts >= ?", (since_ts,)
    ):
        if r[0] is not None: rx_vals.append(r[0])
        if r[1] is not None: tx_vals.append(r[1])
        if r[2] is not None: ping_vals.append(r[2])
    for r in conn.execute(
        "SELECT rx_phy_avg, tx_phy_avg, ping_ms_avg FROM samples_arch WHERE ts >= ?", (since_ts,)
    ):
        if r[0] is not None: rx_vals.append(r[0])
        if r[1] is not None: tx_vals.append(r[1])
        if r[2] is not None: ping_vals.append(r[2])
    return {"rx": _stats(rx_vals), "tx": _stats(tx_vals), "ping": _stats(ping_vals)}


def compute_insights(conn, cfg, devcache):
    now = int(time.time())

    # ---- Service ----
    last_rollup = conn.execute(
        "SELECT value FROM meta WHERE key='last_rollup'").fetchone()
    service = {
        "start_ts": SERVICE_START_TS,
        "uptime_seconds": now - SERVICE_START_TS,
        "version": APP_VERSION,
        "last_rollup_ts": int(last_rollup[0]) if last_rollup else None,
        "rollup_hour": cfg.get("rollup_hour"),
        "poll_seconds": cfg.get("poll_seconds"),
    }

    # ---- DB / storage ----
    live_n = conn.execute("SELECT COUNT(*), MIN(ts), MAX(ts) FROM samples_live").fetchone()
    arch_n = conn.execute("SELECT COUNT(*), MIN(ts), MAX(ts) FROM samples_arch").fetchone()
    db = {
        "size_bytes": os.path.getsize(DB_PATH) if os.path.exists(DB_PATH) else 0,
        "live_count": live_n[0], "live_from": live_n[1], "live_to": live_n[2],
        "arch_count": arch_n[0], "arch_from": arch_n[1], "arch_to": arch_n[2],
        "live_retention_hours": cfg.get("live_retention_hours"),
        "arch_retention_days": cfg.get("arch_retention_days"),
        "arch_bucket_seconds": cfg.get("arch_bucket_seconds"),
    }

    # ---- Device ----
    adapters = devcache.get() if devcache else []
    device = {
        "host": cfg.get("host"),
        "local_mac": cfg.get("local_mac"),
        "remote_mac": cfg.get("remote_mac"),
        "ping_target": cfg.get("ping_target"),
        "adapters": [
            {
                "mac": a.get("mac"),
                "model": a.get("usr") or a.get("model"),
                "is_local": a.get("isLocal", a.get("local")),
                "status": a.get("status"),
                "coupling": a.get("couplingClass"),
                "remote_adapters": a.get("remoteAdapters"),
                "active": a.get("active"),
            } for a in adapters
        ],
    }

    # ---- Latest spectrum + computed signal stats ----
    spectrum = None
    notches = []
    row = conn.execute(
        "SELECT ts, rx_phy, tx_phy, granularity, carrier_count, "
        "rx_slot_mask, tx_slot_mask, spectrum, ping_ms "
        "FROM samples_live ORDER BY ts DESC LIMIT 1").fetchone()
    if row:
        ts, rx_phy, tx_phy, g, n, rxm, txm, blob, ping_ms = row
        L = unpack_spectrum(blob, n) if blob else None
        if L and n:
            rx_div = popcount(rxm or 1)
            tx_div = popcount(txm or 1)
            sf_minmax = 1.0 / (g * 4)
            sf_rx_mean = 1.0 / (g * rx_div * 4)
            sf_tx_mean = 1.0 / (g * tx_div * 4)

            rx_max = L["rx_max"]; rx_mean = L["rx_mean"]
            tx_max = L["tx_max"]; tx_mean = L["tx_mean"]

            def freq(i): return (i * g + 74) / 40.96

            active_rx_idx = [i for i in range(n) if rx_max[i] > 0]
            active_tx_idx = [i for i in range(n) if tx_max[i] > 0]
            notched_rx_idx = [i for i in range(n) if rx_max[i] == 0]

            rx_mean_db = [rx_mean[i] * sf_rx_mean for i in active_rx_idx]
            tx_mean_db = [tx_mean[i] * sf_tx_mean for i in active_tx_idx]

            best_rx = max(active_rx_idx, key=lambda i: rx_mean[i]) if active_rx_idx else None
            worst_rx = min(active_rx_idx, key=lambda i: rx_mean[i]) if active_rx_idx else None

            def pct(arr, p):
                if not arr: return None
                arr = sorted(arr)
                return arr[min(len(arr) - 1, int(p / 100 * len(arr)))]

            spectrum = {
                "ts": ts,
                "rx_phy": rx_phy, "tx_phy": tx_phy, "ping_ms": ping_ms,
                "carrier_count": n,
                "freq_min_mhz": round(freq(0), 2),
                "freq_max_mhz": round(freq(n - 1), 2),
                "carrier_step_khz": round(g * 1000 / 40.96, 2),
                "rx_slot_mask": rxm, "tx_slot_mask": txm,
                "rx_slots_active": popcount(rxm or 0),
                "tx_slots_active": popcount(txm or 0),
                "active_carriers_rx": len(active_rx_idx),
                "active_carriers_tx": len(active_tx_idx),
                "notched_carriers_rx": len(notched_rx_idx),
                "rx_mean_snr_db": round(sum(rx_mean_db) / len(rx_mean_db), 2) if rx_mean_db else None,
                "rx_p50_snr_db": round(pct(rx_mean_db, 50), 2) if rx_mean_db else None,
                "rx_p95_snr_db": round(pct(rx_mean_db, 95), 2) if rx_mean_db else None,
                "tx_mean_snr_db": round(sum(tx_mean_db) / len(tx_mean_db), 2) if tx_mean_db else None,
                "best_rx_carrier": {
                    "freq_mhz": round(freq(best_rx), 2),
                    "snr_db": round(rx_mean[best_rx] * sf_rx_mean, 2),
                } if best_rx is not None else None,
                "worst_rx_carrier": {
                    "freq_mhz": round(freq(worst_rx), 2),
                    "snr_db": round(rx_mean[worst_rx] * sf_rx_mean, 2),
                } if worst_rx is not None else None,
                "spectral_efficiency_mbps_per_mhz":
                    round(rx_phy / max(0.1, freq(n - 1) - freq(0)), 2)
                    if rx_phy is not None else None,
            }

            # Notch detection per amateur band
            for name, lo, hi in HAM_BANDS:
                idxs = [i for i in range(n) if lo <= freq(i) <= hi]
                if not idxs:
                    continue
                rx_zero = sum(1 for i in idxs if rx_max[i] == 0)
                tx_zero = sum(1 for i in idxs if tx_max[i] == 0)
                notches.append({
                    "band": name, "lo_mhz": lo, "hi_mhz": hi,
                    "carriers_in_band": len(idxs),
                    "rx_notched_pct": round(100 * rx_zero / len(idxs), 1),
                    "tx_notched_pct": round(100 * tx_zero / len(idxs), 1),
                })

    # ---- Time-window stats ----
    windows = {
        "5m": now - 5 * 60,
        "1h": now - 3600,
        "24h": now - 86400,
        "7d": now - 7 * 86400,
        "30d": now - 30 * 86400,
    }
    window_stats = {label: _window_stats(conn, since) for label, since in windows.items()}

    return {
        "service": service,
        "device": device,
        "spectrum": spectrum,
        "notches": notches,
        "rates": {k: v["rx"] for k, v in window_stats.items()},
        "tx_rates": {k: v["tx"] for k, v in window_stats.items()},
        "ping": {k: v["ping"] for k, v in window_stats.items()},
        "db": db,
    }


def fetch_snapshot(conn, ts):
    """Get nearest live (or arch) sample to ts; return min/avg/max layers."""
    row = conn.execute(
        "SELECT ts, rx_phy, tx_phy, granularity, carrier_count, "
        "rx_slot_mask, tx_slot_mask, spectrum, ping_ms FROM samples_live "
        "ORDER BY ABS(ts - ?) LIMIT 1", (ts,),
    ).fetchone()
    src = "live"
    if not row:
        row = conn.execute(
            "SELECT ts, rx_phy_avg, tx_phy_avg, granularity, carrier_count, "
            "rx_slot_mask, tx_slot_mask, spectrum, ping_ms_avg FROM samples_arch "
            "ORDER BY ABS(ts - ?) LIMIT 1", (ts,),
        ).fetchone()
        src = "arch"
    if not row:
        return None
    ts_, rx_phy, tx_phy, g, n, rxm, txm, blob, ping_ms = row
    L = unpack_spectrum(blob, n) if blob else {k: None for k in LAYERS}
    return {
        "source": src, "ts": ts_,
        "rx_phy": rx_phy, "tx_phy": tx_phy, "ping_ms": ping_ms,
        "granularity": g, "carrier_count": n,
        "rx_slot_mask": rxm, "tx_slot_mask": txm,
        **L,
    }


class Handler(BaseHTTPRequestHandler):
    server_version = f"PowerlineMonitor/{APP_VERSION}"

    def log_message(self, *a, **k): pass

    def _send(self, code, body, ctype="application/json; charset=utf-8", extra=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
        elif isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if extra:
            for k, v in extra.items(): self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _setup_allowed(self):
        """Setup calls change config and passwords: allowed from this machine,
        or from elsewhere with the token printed at startup."""
        rt = getattr(self.server, "runtime", None)
        if not rt:
            return False
        if self._is_local_client():
            return True
        return secrets.compare_digest(self.headers.get("X-Setup-Token") or "", rt.setup_token)

    _PROXY_HEADERS = ("X-Forwarded-For", "X-Real-IP", "Forwarded", "CF-Connecting-IP")

    def _is_local_client(self):
        # A reverse proxy or tunnel on this host also connects from 127.0.0.1;
        # requests carrying proxy headers therefore always need the token.
        if any(self.headers.get(h) for h in self._PROXY_HEADERS):
            return False
        return self.client_address[0] in ("127.0.0.1", "::1")

    def do_POST(self):
        u = urllib.parse.urlparse(self.path)
        try:
            if u.path.startswith("/api/setup/"):
                return self._setup_post(u.path)
            if u.path != "/api/location":
                return self._send(404, {"error": "not found"})
            # JSON only: a cross-site form cannot send application/json without a
            # CORS preflight, which this server never answers — so other web pages
            # in the user's browser cannot change the setting.
            if not (self.headers.get("Content-Type") or "").startswith("application/json"):
                return self._send(415, {"error": "send application/json"})
            n = int(self.headers.get("Content-Length") or 0)
            if n > 1000:
                return self._send(413, {"error": "request too large"})
            body = json.loads(self.rfile.read(n) or b"{}")
            lat, lon = save_location(self.server.cfg, body.get("lat"), body.get("lon"))
            return self._send(200, {"ok": True, "lat": lat, "lon": lon})
        except ValueError as e:
            return self._send(400, {"error": str(e)})
        except Exception as e:
            log("http", f"POST {u.path} error: {e}")
            return self._send(500, {"error": str(e)})

    def _setup_post(self, path):
        if not (self.headers.get("Content-Type") or "").startswith("application/json"):
            return self._send(415, {"error": "send application/json"})
        if not self._setup_allowed():
            return self._send(403, {"error": "setup code missing or wrong — see the program window / log"})
        n = int(self.headers.get("Content-Length") or 0)
        if n > 10000:
            return self._send(413, {"error": "request too large"})
        body = json.loads(self.rfile.read(n) or b"{}")
        rt = self.server.runtime
        try:
            # searches and connection tests talk to the adapter: never in
            # parallel with the collector's polls
            if path == "/api/setup/discover":
                with rt.device_lock:
                    return self._send(200, setup_discover())
            if path == "/api/setup/scan":
                with rt.device_lock:
                    return self._send(200, setup_scan(body))
            if path == "/api/setup/test":
                with rt.device_lock:
                    return self._send(200, setup_test(body, rt))
            if path == "/api/setup/save":
                return self._send(200, setup_save(body, rt))
            if path == "/api/setup/autostart":
                st = autostart.enable(__file__, HERE) if body.get("enable") else autostart.disable()
                return self._send(200, st)
            if path == "/api/setup/neighbors":
                return self._send(200, {"neighbors": _arp_neighbors()[:30]})
        except (BackendError, RuntimeError, ValueError) as e:
            return self._send(400, {"error": str(e)})
        return self._send(404, {"error": "not found"})

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)

        try:
            rt = getattr(self.server, "runtime", None)
            if u.path in ("/", "/index.html") and rt and not rt.configured:
                return self._send(302, b"", extra={"Location": "/setup" + (f"?{u.query}" if u.query else "")})
            if u.path in ("/setup", "/setup.html"):
                with open(SETUP_HTML, "rb") as f:
                    return self._send(200, f.read(), "text/html; charset=utf-8")
            if u.path == "/api/setup/state":
                if not rt:
                    return self._send(404, {"error": "setup not available"})
                st = setup_state(rt)
                st["needs_token"] = not self._is_local_client()
                return self._send(200, st)
            if u.path in ("/", "/index.html"):
                with open(DASHBOARD_HTML, "rb") as f:
                    return self._send(200, f.read(), "text/html; charset=utf-8")

            if u.path == "/detect.js":
                with open(DETECT_JS, "rb") as f:
                    return self._send(200, f.read(), "text/javascript; charset=utf-8")

            if u.path == "/api/info":
                cfg = self.server.cfg
                bcls = self.server.backend_cls
                return self._send(200, {
                    "backend": bcls.name, "backend_label": bcls.label,
                    "has_spectrum": bcls.has_spectrum,
                    "latitude": cfg.get("latitude"), "longitude": cfg.get("longitude"),
                    "host": cfg.get("host"),
                    "local_mac": cfg.get("local_mac"),
                    "remote_mac": cfg.get("remote_mac"),
                    "poll_seconds": cfg.get("poll_seconds"),
                    "live_retention_hours": cfg.get("live_retention_hours"),
                    "arch_retention_days": cfg.get("arch_retention_days"),
                    "arch_bucket_seconds": cfg.get("arch_bucket_seconds"),
                    "rollup_hour": cfg.get("rollup_hour"),
                    "ping_target": cfg.get("ping_target"),
                })

            if u.path == "/api/latest":
                conn = db_connect()
                cur = conn.execute(
                    "SELECT ts, rx_phy, tx_phy, granularity, carrier_count, "
                    "rx_slot_mask, tx_slot_mask, spectrum, ping_ms "
                    "FROM samples_live ORDER BY ts DESC LIMIT 1")
                row = cur.fetchone()
                if not row:
                    return self._send(200, {"error": "Noch keine Messung."})
                ts, rx_phy, tx_phy, g, n, rxm, txm, blob, ping_ms = row
                L = unpack_spectrum(blob, n) if blob else {k: None for k in LAYERS}
                return self._send(200, {
                    "ts": ts, "rx_phy": rx_phy, "tx_phy": tx_phy, "ping_ms": ping_ms,
                    "granularity": g, "carrier_count": n,
                    "rx_slot_mask": rxm, "tx_slot_mask": txm,
                    **L,
                })

            if u.path == "/api/range":
                t_to = int(q.get("to", [int(time.time())])[0])
                t_from = int(q.get("from", [t_to - 3600])[0])
                max_b = int(q.get("max_buckets", [600])[0])
                max_b = max(20, min(max_b, 2000))
                include_spectrum = q.get("include_spectrum", ["1"])[0] != "0"
                conn = db_connect()
                res = fetch_range(conn, t_from, t_to, max_buckets=max_b,
                                  include_spectrum=include_spectrum)
                if not res:
                    return self._send(200, {"empty": True, "from": t_from, "to": t_to})
                return self._send(200, res)

            if u.path == "/api/weather":
                t_to = int(q.get("to", [int(time.time())])[0])
                t_from = int(q.get("from", [t_to - 7 * 86400])[0])
                conn = db_connect()
                return self._send(200, weather.weather_range(conn, self.server.cfg, t_from, t_to, log=log))

            if u.path == "/api/snapshot":
                ts = int(q.get("ts", [int(time.time())])[0])
                conn = db_connect()
                res = fetch_snapshot(conn, ts)
                if not res:
                    return self._send(404, {"error": "no data"})
                return self._send(200, res)

            if u.path == "/api/insights":
                conn = db_connect()
                return self._send(200, compute_insights(
                    conn, self.server.cfg, self.server.devcache))

            if u.path == "/api/stats":
                conn = db_connect()
                live_n = conn.execute("SELECT COUNT(*), MIN(ts), MAX(ts) FROM samples_live").fetchone()
                arch_n = conn.execute("SELECT COUNT(*), MIN(ts), MAX(ts) FROM samples_arch").fetchone()
                size = os.path.getsize(DB_PATH) if os.path.exists(DB_PATH) else 0
                last_rollup = conn.execute(
                    "SELECT value FROM meta WHERE key='last_rollup'").fetchone()
                return self._send(200, {
                    "live": {"count": live_n[0], "from": live_n[1], "to": live_n[2]},
                    "arch": {"count": arch_n[0], "from": arch_n[1], "to": arch_n[2]},
                    "db_size_bytes": size,
                    "last_rollup_ts": int(last_rollup[0]) if last_rollup else None,
                    "sse_subs": self.server.broadcaster.count(),
                })

            if u.path == "/api/live":
                # SSE stream
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache, no-store")
                self.send_header("X-Accel-Buffering", "no")
                self.send_header("Connection", "keep-alive")
                self.end_headers()
                bc = self.server.broadcaster
                qsub = bc.subscribe()
                # send a hello + the most recent sample so the client paints immediately
                try:
                    self.wfile.write(b": connected\n\n")
                    self.wfile.flush()
                    # initial latest
                    conn = db_connect()
                    cur = conn.execute(
                        "SELECT ts, rx_phy, tx_phy, granularity, carrier_count, "
                        "rx_slot_mask, tx_slot_mask, spectrum, ping_ms "
                        "FROM samples_live ORDER BY ts DESC LIMIT 1")
                    row = cur.fetchone()
                    if row:
                        ts, rx_phy, tx_phy, g, n, rxm, txm, blob, ping_ms = row
                        L = unpack_spectrum(blob, n) if blob else {k: None for k in LAYERS}
                        init = {"type": "sample", "ts": ts, "rx_phy": rx_phy, "tx_phy": tx_phy,
                                "ping_ms": ping_ms,
                                "granularity": g, "carrier_count": n,
                                "rx_slot_mask": rxm, "tx_slot_mask": txm, **L}
                        self.wfile.write(b"data: " + json.dumps(init).encode() + b"\n\n")
                        self.wfile.flush()
                    while True:
                        try:
                            msg = qsub.get(timeout=20)
                            self.wfile.write(b"data: " + json.dumps(msg).encode() + b"\n\n")
                            self.wfile.flush()
                        except queue.Empty:
                            self.wfile.write(b": ping\n\n")
                            self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass
                finally:
                    bc.unsubscribe(qsub)
                return

            return self._send(404, {"error": "not found"})

        except Exception as e:
            log("http", f"500 on {u.path}: {e}")
            return self._send(500, {"error": str(e)})


class ThreadingServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class Runtime:
    """Running config, backend and collector thread.

    The web setup calls start() with a new config; the old collector is
    stopped and a new one started, so no process restart is needed. Without a
    config the server runs in setup mode (dashboard redirects to /setup).
    """

    def __init__(self, broadcaster):
        self.broadcaster = broadcaster
        self.cfg = dict(DEFAULT_CONFIG)
        self.backend = None
        self.devcache = None
        self.server = None
        self.setup_token = secrets.token_urlsafe(12)  # required for setup calls from other hosts
        self.device_lock = threading.Lock()  # one request to the adapter at a time, across restarts
        self._stop = None
        self._thread = None
        self._lock = threading.Lock()

    @property
    def configured(self):
        return self.backend is not None

    def start(self, cfg):
        """(Re)start collection with cfg. Raises BackendError for an unusable backend."""
        with self._lock:
            backend = make_backend(cfg)
            if self._stop:
                self._stop.set()
                self._thread.join(timeout=20)
                if self._thread.is_alive():
                    log("main", "previous collector still finishing a request — the device lock keeps them apart")
            self.cfg, self.backend = cfg, backend
            self.devcache = DeviceInfoCache(backend)
            self._stop = threading.Event()
            self._thread = threading.Thread(target=collector_loop, daemon=True,
                                            args=(cfg, backend, self.broadcaster, self._stop, self.device_lock))
            self._thread.start()
            self._attach()
            log("main", f"collecting with backend {type(backend).name}")

    def _attach(self):
        if self.server:
            self.server.cfg = self.cfg
            self.server.devcache = self.devcache
            self.server.backend_cls = type(self.backend) if self.backend else backend_class("avm")


def setup_state(runtime):
    """Everything the setup page needs to render, without secrets."""
    cfg = runtime.cfg
    backends = []
    for name in BACKENDS:
        try:
            c = backend_class(name)
            backends.append({"name": name, "label": c.label, "has_spectrum": c.has_spectrum,
                             "needs_root": c.needs_root, "available": True})
        except Exception as e:
            backends.append({"name": name, "label": name, "available": False, "reason": str(e)})
    ifaces = []
    if os.path.isdir("/sys/class/net"):
        ifaces = sorted(n for n in os.listdir("/sys/class/net") if n != "lo")
    keys = ("backend", "host", "iface", "mains_hz", "latitude", "longitude", "ping_target",
            "local_mac", "remote_mac", "language", "http_port")
    return {
        "configured": runtime.configured,
        "current": {k: cfg.get(k) for k in keys},
        "has_password": bool(cfg.get("password_enc")),
        "backends": backends,
        "is_root": bool(hasattr(os, "geteuid") and os.geteuid() == 0),
        "platform": _SYSTEM,
        "ifaces": ifaces,
        "autostart": autostart.status(),
        "version": APP_VERSION,
    }


def _setup_cfg(body, base):
    """Config dict from a setup request on top of an existing config."""
    name = body.get("backend") or "avm"
    backend_class(name)  # raises BackendError for unknown names
    cfg = dict(base)
    cfg.update({
        "backend": name,
        "host": (body.get("host") or "").strip() or None,
        "iface": (body.get("iface") or "").strip() or None,
        "mains_hz": 60 if str(body.get("mains_hz")) == "60" else 50,
    })
    pw = body.get("password")
    if pw:
        cfg["password"] = pw
    elif cfg.get("password_enc") and base.get("backend", "avm") == name and base.get("host") == cfg["host"]:
        cfg["password"] = base.get("password")  # unchanged adapter: keep the stored password
    else:
        cfg["password"] = None
    return cfg


def _discover_avm():
    found, ips = [], {}
    for h in _scan_fritz_hosts():
        host, label = h["host"], h.get("label") or "FRITZ!"
        try:
            ip = socket.gethostbyname(host)
        except OSError:
            ip = host
        if ip in ips:  # fritz.powerline and its IP are the same device
            continue
        ips[ip] = True
        kind = "powerline" if "powerline" in label.lower() else "other"
        found.append({"backend": "avm", "host": ip, "label": label, "kind": kind})
    return found


def _discover_devolo():
    from backends.devolo import mdns_query
    return [{"backend": "devolo", "host": s["ip"], "mac": s.get("mac"), "kind": "powerline",
             "label": "devolo (" + (s.get("mac") or s["ip"]) + ")"} for s in mdns_query(timeout=2.0)]


def _discover_l2(name):
    """Raw-Ethernet discovery on every interface that is up (Linux + root only)."""
    if not (_SYSTEM == "Linux" and hasattr(os, "geteuid") and os.geteuid() == 0):
        return []
    from backends.l2 import default_iface  # noqa: F401  (import check: Linux-only module parts)
    out = []
    for iface in sorted(os.listdir("/sys/class/net")):
        if iface == "lo":
            continue
        try:
            with open(f"/sys/class/net/{iface}/operstate") as f:
                if f.read().strip() != "up":
                    continue
            cfg = dict(DEFAULT_CONFIG, backend=name, iface=iface, local_mac=None, remote_mac=None)
            for a in backend_class(name)(cfg).discover():
                if a.get("local"):
                    out.append({"backend": name, "iface": iface, "mac": a.get("mac"), "kind": "powerline",
                                "label": f"{a.get('model') or a.get('name') or name} ({a.get('mac')}) via {iface}"})
        except Exception as e:  # no adapter on this NIC is the normal case
            log("setup", f"{name} discovery on {iface}: {e}")
    return out


def setup_discover():
    """Look for powerline adapters with every method at once.

    AVM web UI probe of the local subnet, devolo mDNS and — on Linux as root —
    Qualcomm/HomePlug management messages on each interface. Returns
    {"found": [{backend, host|iface, label, kind}], "errors": [...]}; kind is
    "powerline" or "other" (e.g. a FRITZ!Box router, shown but not preselected).
    """
    from concurrent.futures import ThreadPoolExecutor
    jobs = {"avm": _discover_avm, "devolo": _discover_devolo,
            "qca": lambda: _discover_l2("qca"), "homeplug": lambda: _discover_l2("homeplug")}
    found, errors = [], []
    with ThreadPoolExecutor(max_workers=len(jobs)) as ex:
        futs = {name: ex.submit(fn) for name, fn in jobs.items()}
        for name, fut in futs.items():
            try:
                found.extend(fut.result(timeout=90))
            except Exception as e:
                errors.append(f"{name}: {e}")
    # the same Qualcomm adapter answers both qca and homeplug: keep the richer one
    qca_macs = {f.get("mac") for f in found if f["backend"] == "qca"}
    found = [f for f in found if not (f["backend"] == "homeplug" and f.get("mac") in qca_macs)]
    found.sort(key=lambda f: (f["kind"] != "powerline", f["backend"] != "avm", f["label"]))
    return {"found": found, "errors": errors}


def setup_scan(body):
    """Find candidate adapters for the chosen backend."""
    name = body.get("backend") or "avm"
    if name == "avm":
        return {"hosts": _scan_fritz_hosts()}
    if name == "devolo":
        from backends.devolo import mdns_query
        return {"hosts": [{"host": s["ip"], "label": f"devolo {s.get('mac', '')}"} for s in mdns_query()]}
    cfg = _setup_cfg(body, DEFAULT_CONFIG)
    return {"adapters": backend_class(name)(cfg).discover()}


def setup_test(body, runtime):
    """Connect with the given settings and list the adapters (login check for AVM)."""
    cfg = _setup_cfg(body, runtime.cfg)
    cfg["local_mac"] = cfg["remote_mac"] = None
    b = backend_class(cfg["backend"])(cfg)
    adapters = b.discover()
    for a in adapters:
        a.pop("raw", None)
    return {"adapters": adapters, "local_mac": cfg.get("local_mac"), "remote_mac": cfg.get("remote_mac")}


def setup_save(body, runtime):
    """Write config.json from the setup page and (re)start collecting."""
    base = runtime.cfg if runtime.configured else dict(DEFAULT_CONFIG)
    cfg = _setup_cfg(body, base)
    for k in ("local_mac", "remote_mac", "ping_target"):
        cfg[k] = (body.get(k) or "").strip() or None
    if body.get("language") in ("de", "en"):
        cfg["language"] = body["language"]
    lat, lon = body.get("latitude"), body.get("longitude")
    if lat not in (None, "") and lon not in (None, ""):
        lat, lon = round(float(lat), 2), round(float(lon), 2)
        if not (-90 <= lat <= 90 and -180 <= lon <= 180):
            raise ValueError("latitude must be within ±90 and longitude within ±180")
        cfg["latitude"], cfg["longitude"] = lat, lon
    else:
        cfg["latitude"] = cfg["longitude"] = None
    if cfg["backend"] == "avm" and not cfg.get("password"):
        raise ValueError("the FRITZ!Powerline adapter needs its password")
    # Validate before touching config.json, so a failing backend leaves the
    # running setup and the file consistent.
    make_backend(dict(cfg)).reset()
    raw = {k: v for k, v in cfg.items() if k != "password"}
    raw["password_enc"] = encrypt_password(cfg["password"]) if cfg.get("password") else None
    raw["password_scheme"] = PASSWORD_SCHEME if cfg.get("password") else None
    tmp = CONFIG_PATH + ".tmp"
    with open(tmp, "w") as f:
        json.dump(raw, f, indent=2)
    os.chmod(tmp, 0o600)
    os.replace(tmp, CONFIG_PATH)
    log("setup", f"config saved (backend {cfg['backend']})")
    try:
        new_cfg = load_config()
    except SystemExit as e:  # load_config exits on unreadable config — not in a request thread
        raise ValueError(str(e))
    runtime.start(new_cfg)
    return {"ok": True}


def serve(cfg, broadcaster, devcache, backend_cls=None, runtime=None):
    addr = (cfg.get("bind_addr", "0.0.0.0"), int(cfg.get("http_port", 8089)))
    srv = ThreadingServer(addr, Handler)
    srv.cfg = cfg
    srv.broadcaster = broadcaster
    srv.devcache = devcache
    srv.backend_cls = backend_cls or backend_class(cfg.get("backend") or "avm")
    srv.runtime = runtime
    if runtime:
        runtime.server = srv
        runtime._attach()
    log("http", f"listening on http://{addr[0]}:{addr[1]}/")
    srv.serve_forever()


# ============================================================================
# Setup wizard + config loading
# ============================================================================

def _prompt(label, default=None, allow_empty=False):
    suffix = f" [{default}]" if default not in (None, "") else ""
    while True:
        val = input(f"  {label}{suffix}: ").strip()
        if not val and default is not None:
            return default
        if val or allow_empty:
            return val
        print(f"    {T('required')}")


def _yes(val):
    return val.strip().lower() in ("y", "yes", "j", "ja", "")


_FRITZ_TITLE_RE = re.compile(r"<title>([^<]*FRITZ[^<]*)</title>", re.IGNORECASE)
# Matches "FRITZ!Powerline 540E", "FRITZ!Box 7590", "FRITZ!Box 5530 Fiber", …
_FRITZ_MODEL_RE = re.compile(r"FRITZ![A-Za-z!]+\s+\d+[A-Za-z]*(?:\s+[A-Za-z]+)?")


def _probe_fritz(host, tcp_timeout=0.6, http_timeout=1.5):
    """Probe one host for an AVM web UI. Returns a label string, or None."""
    try:
        with socket.create_connection((host, 80), timeout=tcp_timeout):
            pass
    except Exception:
        return None
    try:
        with urllib.request.urlopen(
            f"http://{host}/login_sid.lua?version=2", timeout=http_timeout) as r:
            body = r.read(2048).decode("utf-8", "ignore")
        if "<Challenge>" not in body or "<BlockTime>" not in body:
            return None
    except Exception:
        return None
    # Confirmed AVM device — try to extract a concrete model name.
    # Login title often lacks the model number ("FRITZ!Powerline"), so prefer
    # the first model-like pattern in the HTML body, falling back to the title.
    try:
        with urllib.request.urlopen(f"http://{host}/", timeout=http_timeout) as r:
            html = r.read(32768).decode("utf-8", "ignore")
        m = _FRITZ_MODEL_RE.search(html)
        if m:
            return " ".join(m.group(0).split())
        t = _FRITZ_TITLE_RE.search(html)
        if t:
            return " ".join(t.group(1).split())
    except Exception:
        pass
    return "FRITZ-Gerät"


_IPV4_RE = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b")


def _arp_neighbors():
    """IPv4 neighbors from `ip neigh` (Linux) or `arp -a` (Windows/macOS)."""
    for cmd in (["ip", "-4", "neigh"], ["arp", "-a"]):
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=3)
        except (FileNotFoundError, subprocess.SubprocessError):
            continue
        if r.returncode != 0 or not r.stdout.strip():
            continue
        out = set()
        for line in r.stdout.splitlines():
            if "FAILED" in line or "INCOMPLETE" in line:
                continue
            m = _IPV4_RE.search(line)
            if m:
                out.add(m.group(1))
        if out:
            return sorted(out)
    return []


def _local_ip():
    """Own outbound IPv4 address — cross-platform via UDP-connect trick."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("8.8.8.8", 53))  # no packet is actually sent
            return s.getsockname()[0]
        finally:
            s.close()
    except Exception:
        return None


def _default_subnet_cidr():
    """CIDR of the local /24 around our own IP. Cross-platform, no `ip` tool needed."""
    import ipaddress
    ip = _local_ip()
    if not ip or ip.startswith("127."):
        return None
    try:
        return str(ipaddress.ip_interface(f"{ip}/24").network)
    except Exception:
        return None


def _subnet_hosts(cidr):
    import ipaddress
    return [str(h) for h in ipaddress.ip_network(cidr, strict=False).hosts()]


def _scan_fritz_hosts():
    """Parallel scan: hostnames + ARP neighbors + local /24 subnet."""
    from concurrent.futures import ThreadPoolExecutor, as_completed
    candidates = set(["fritz.powerline", "fritz.box"])
    candidates.update(_arp_neighbors())
    cidr = _default_subnet_cidr()
    if cidr:
        candidates.update(_subnet_hosts(cidr))
        print(T("scan_subnet", n=len(candidates), cidr=cidr))
    else:
        print(T("scan_nosubnet", n=len(candidates)))

    hits = []
    with ThreadPoolExecutor(max_workers=48) as ex:
        futures = {ex.submit(_probe_fritz, h): h for h in candidates}
        for fut in as_completed(futures):
            host = futures[fut]
            label = fut.result()
            if label:
                hits.append({"host": host, "label": label})
                print(f"      ✓ {host:<18}  {label}")

    def sort_key(h):
        host = h["host"]
        is_powerline = "Powerline" in (h.get("label") or "")
        parts = host.split(".")
        is_ip = len(parts) == 4 and all(p.isdigit() for p in parts)
        ip_tuple = tuple(int(p) for p in parts) if is_ip else (0, 0, 0, 0)
        # Powerline first, then hostnames, then IPs in numeric order
        return (0 if is_powerline else 1, 0 if not is_ip else 1, ip_tuple, host)
    hits.sort(key=sort_key)
    return hits


def _pick(label, items, fmt, default_idx=0):
    """Numbered picker; single-item lists return immediately."""
    if len(items) == 1:
        print(f"    → {fmt(items[0])}")
        return items[0]
    print(f"  {label}:")
    for i, it in enumerate(items, 1):
        marker = "→" if i - 1 == default_idx else " "
        print(f"    {marker} [{i}] {fmt(it)}")
    prompt = T("pick_prompt", n=len(items), d=default_idx + 1)
    while True:
        val = input(f"  {prompt}: ").strip()
        if not val:
            return items[default_idx]
        try:
            idx = int(val) - 1
            if 0 <= idx < len(items):
                return items[idx]
        except ValueError:
            pass
        print(f"    {T('invalid')}")


def setup_wizard():
    """Interactive first-run setup. Validates against the device, then writes config.json."""
    global _LANG
    if not sys.stdin.isatty():
        sys.exit(T("no_tty", path=CONFIG_PATH))

    # Seed language default from an existing config, if present.
    if os.path.exists(CONFIG_PATH):
        try:
            with open(CONFIG_PATH) as f:
                lang = json.load(f).get("language")
            if lang in ("de", "en"):
                _LANG = lang
        except Exception:
            pass

    print()
    print("==============================================================")
    print(" FRITZ!Powerline Monitor — Setup")
    print("==============================================================")

    _pick_language()

    print()
    if os.path.exists(CONFIG_PATH):
        print(T("overwrite", path=CONFIG_PATH))
        if not _yes(_prompt(T("continue_q"), default="no")):
            sys.exit(T("aborted"))
        print()

    # ---- 0) Backend ----
    print(T("step_0"))
    print(T("step_0_hint"))
    classes = []
    for n in BACKENDS:
        try:
            classes.append(backend_class(n))
        except Exception as e:  # e.g. a backend module that fails to import
            log("setup", f"backend {n} unavailable: {e}")
    spec_lbl = ("Spektrum", "nur Raten") if _LANG == "de" else ("spectrum", "rates only")
    bcls = _pick(T("backend_q"), classes,
                 lambda c: f"{c.label:<48} {spec_lbl[0] if c.has_spectrum else spec_lbl[1]}")
    print()
    if bcls.name != "avm":
        host, password, local, remote, extra = _setup_non_avm(bcls)
        return _setup_finish(bcls, host, password, local, remote, extra)

    # ---- 1) Host discovery ----
    print(T("step_1"))
    print(T("step_1_scan"))
    print(T("step_1_manual"))
    mode = _prompt(T("step_1_choice"), default="1", allow_empty=True) or "1"
    print()
    if mode.strip() == "2":
        host = _prompt(T("host_ip"), default="fritz.powerline")
    else:
        hits = _scan_fritz_hosts()
        print()
        if hits:
            host_obj = _pick(T("found_fritz"),
                             hits, lambda h: f"{h['host']:<18}  {h['label']}")
            host = host_obj["host"]
            override = _prompt(T("use_other"), default="", allow_empty=True)
            if override:
                host = override
        else:
            print(T("nothing_found"))
            print(T("hint_box"))
            host = _prompt(T("host_ip"), default="fritz.powerline")
    print()

    # ---- 2) Password + login (retry on failure) ----
    print(T("step_2"))
    print(T("step_2_hint"))
    while True:
        password = _prompt(T("password"))
        print(T("connecting", host=host))
        fritz = FritzPlc(host, password)
        try:
            fritz.login()
            break
        except Exception as e:
            print(T("login_failed", err=e))
            if not _yes(_prompt(T("retry_q"), default="yes")):
                sys.exit(T("aborted"))
    print(T("login_ok"))
    print()

    # ---- 3) Adapter picker ----
    print(T("step_3"))
    try:
        adapters = (fritz.list_adapters() or {}).get("Adapters", [])
    except Exception as e:
        sys.exit(T("listadapters_failed", err=e))

    locals_ = [a for a in adapters if a.get("isLocal") and a.get("active")]
    remotes = [a for a in adapters if not a.get("isLocal") and a.get("active")]
    inactive = [a for a in adapters if not a.get("active")]
    if not locals_:
        sys.exit(T("no_local"))

    def fmt_adapter(a):
        return (f"{a.get('mac')}  {(a.get('usr') or '?'):<14}  "
                f"status={a.get('status','?')}  coupling={a.get('couplingClass','?')}")

    print()
    print(T("local_label"))
    local = _pick(T("local_adapters"), locals_, fmt_adapter)
    print()
    if remotes:
        print(T("remote_label"))
        remote = _pick(T("remote_adapters"), remotes, fmt_adapter)
    else:
        remote = None
        print(T("no_remote"))
    if inactive:
        print(T("inactive", n=len(inactive)))
    print()

    local = {"mac": local.get("mac")}
    remote = {"mac": remote.get("mac")} if remote else None
    return _setup_finish(bcls, host, password, local, remote, {})


def _setup_non_avm(bcls):
    """Wizard steps for backends other than AVM: connection settings, then the
    backend's own discovery to pick local/remote adapter."""
    cfg = dict(DEFAULT_CONFIG, backend=bcls.name, local_mac=None, remote_mac=None)
    password = None
    if bcls.needs_root:
        print(T("root_note"))
        from backends.l2 import default_iface
        cfg["iface"] = _prompt(T("iface_prompt"), default=default_iface() or "eth0")
    else:
        cfg["host"] = _prompt(T("devolo_host"), default="", allow_empty=True) or None
        password = _prompt(T("devolo_pw"), default="", allow_empty=True) or None
        cfg["password"] = password
    hz = _prompt(T("mains_q"), default="50")
    cfg["mains_hz"] = 60 if hz.strip().startswith("6") else 50
    print()
    print(T("step_3"))
    while True:
        try:
            adapters = bcls(cfg).discover()
            break
        except Exception as e:
            print(T("discover_fail", err=e))
            if not _yes(_prompt(T("retry_q"), default="yes")):
                sys.exit(T("aborted"))
    fmt = lambda a: f"{a.get('mac')}  {(a.get('model') or a.get('name') or '?'):<20}"
    locals_ = [a for a in adapters if a.get("local")] or adapters
    local = _pick(T("local_adapters"), locals_, fmt)
    remotes = [a for a in adapters if a is not local and not a.get("local")]
    remote = _pick(T("remote_adapters"), remotes, fmt) if remotes else None
    if not remotes:
        print(T("no_remote"))
    print()
    extra = {"iface": cfg.get("iface"), "mains_hz": cfg["mains_hz"]}
    return cfg.get("host"), password, local, remote, extra


def _setup_finish(bcls, host, password, local, remote, extra):
    """Shared last wizard steps: port, ping target, summary, write config.json."""
    # ---- 4) Optional settings ----
    print(T("step_4"))
    port = _prompt(T("port_prompt"), default="8089")
    print()

    print(T("ping_hint"))
    neighbors = _arp_neighbors()
    if neighbors:
        print(T("arp_neighbors"))
        for n in neighbors[:12]:
            print(f"    • {n}")
    ping_target = _prompt(T("ping_prompt"), default="", allow_empty=True) or None
    print()

    # ---- 5) Summary + confirm ----
    print(T("step_5"))
    print(f"    {T('sum_backend'):<13} {bcls.label}")
    if host:
        print(f"    {T('sum_host'):<13} {host}")
    if extra.get("iface"):
        print(f"    {'iface':<13} {extra['iface']}")
    if password:
        print(f"    {T('sum_password'):<13} {password}   {T('sum_password_note')}")
    print(f"    {T('sum_local'):<13} {local.get('mac')}")
    print(f"    {T('sum_remote'):<13} {remote.get('mac') if remote else '—'}")
    print(f"    {T('sum_port'):<13} {port}")
    print(f"    {T('sum_ping'):<13} {ping_target or '—'}")
    print()
    if not _yes(_prompt(T("save_q"), default="yes")):
        sys.exit(T("aborted"))

    cfg = dict(DEFAULT_CONFIG)
    cfg.update(extra)
    cfg.update({
        "backend": bcls.name,
        "host": host,
        "password_enc": encrypt_password(password) if password else None,
        "password_scheme": PASSWORD_SCHEME if password else None,
        "http_port": int(port),
        "ping_target": ping_target,
        "local_mac": local.get("mac"),
        "remote_mac": remote.get("mac") if remote else None,
        "language": _LANG,
    })

    tmp = CONFIG_PATH + ".tmp"
    with open(tmp, "w") as f:
        json.dump(cfg, f, indent=2)
    os.chmod(tmp, 0o600)
    os.rename(tmp, CONFIG_PATH)

    print()
    print(T("saved_config", path=CONFIG_PATH))
    if password:
        print(T("saved_secret", path=SECRET_PATH))
    print()
    print(T("next_steps"))
    print(T("next_test"))
    print(T("next_service"))
    print(T("next_dashboard", port=port))
    print()


def save_location(cfg, lat, lon):
    """Store an approximate location (rounded to ~1 km) in cfg and config.json.

    lat/lon may be None/"" to clear it. Returns the stored (lat, lon).
    Raises ValueError for values outside the valid ranges.
    """
    if lat in (None, "") and lon in (None, ""):
        lat = lon = None
    else:
        try:
            lat, lon = round(float(lat), 2), round(float(lon), 2)
        except (TypeError, ValueError):
            raise ValueError("latitude and longitude must be numbers, e.g. 48.14 and 11.58")
        if not (-90 <= lat <= 90 and -180 <= lon <= 180):
            raise ValueError("latitude must be within ±90 and longitude within ±180")
    cfg["latitude"], cfg["longitude"] = lat, lon
    if not os.path.exists(CONFIG_PATH):
        # setup not done yet: keep it in memory; the setup page saves it with the rest
        return lat, lon
    with open(CONFIG_PATH) as f:
        raw = json.load(f)
    raw["latitude"], raw["longitude"] = lat, lon
    tmp = CONFIG_PATH + ".tmp"
    with open(tmp, "w") as f:
        json.dump(raw, f, indent=2)
    os.chmod(tmp, 0o600)
    os.replace(tmp, CONFIG_PATH)
    log("config", f"location set to {lat},{lon}")
    return lat, lon


def load_config():
    global _LANG
    with open(CONFIG_PATH) as f:
        raw = json.load(f)
    cfg = {**DEFAULT_CONFIG, **raw}
    if cfg.get("language") in ("de", "en"):
        _LANG = cfg["language"]
    if "password" in raw:
        sys.exit(T("err_legacy_pw"))
    enc = cfg.get("password_enc")
    if not enc:
        # only the AVM web API always needs a login; devolo is optional, L2 has none
        if cfg.get("backend", "avm") == "avm":
            sys.exit(T("err_no_pw"))
        cfg["password"] = None
        return cfg
    try:
        cfg["password"] = decrypt_password(enc)
    except Exception as e:
        sys.exit(T("err_decrypt", err=e))
    return cfg


# ============================================================================
# main
# ============================================================================

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--setup",  action="store_true", help="(re-)run interactive setup wizard")
    ap.add_argument("--once",   action="store_true", help="single fetch, print, exit")
    ap.add_argument("--rollup", action="store_true", help="run rollup once, exit")
    args = ap.parse_args()

    if args.setup:
        setup_wizard()  # terminal wizard, kept for headless installs
        return

    if args.rollup or args.once:
        if not os.path.exists(CONFIG_PATH):
            sys.exit("no config.json yet — start the program without options and use the web setup")
        cfg = load_config()
        if args.rollup:
            rollup(db_connect(), cfg)
            return
        backend = make_backend(cfg)
        print(json.dumps(backend.discover(), indent=2, default=str))
        smp = backend.read()
        g, _, _, layers = sample_to_raw(smp)
        n = max((len(v) for v in (layers or {}).values() if v), default=0)
        print(f"[{backend.label}] PhyRate Rx={smp.get('rx_phy')} Tx={smp.get('tx_phy')} carriers={n} g={g}")
        return

    db_connect()  # ensure schema
    broadcaster = Broadcaster()
    runtime = Runtime(broadcaster)
    if os.path.exists(CONFIG_PATH):
        try:
            runtime.start(load_config())
        except (SystemExit, BackendError) as e:
            log("main", f"config.json not usable ({e}) — starting the web setup instead")
    cfg = runtime.cfg
    port = int(cfg.get("http_port", 8089))
    setup_url = f"http://127.0.0.1:{port}/setup"
    if not runtime.configured:
        log("setup", f"no configuration yet — open {setup_url} on this machine")
        log("setup", f"from another device: http://{_local_ip() or '<this-host>'}:{port}/setup "
                     f"with setup code {runtime.setup_token}")
        _open_browser(setup_url)
    else:
        log("setup", f"settings: {setup_url} (from another device use setup code {runtime.setup_token})")
    threading.Thread(target=rollup_scheduler, args=(cfg,), daemon=True).start()
    try:
        serve(cfg, broadcaster, runtime.devcache, type(runtime.backend) if runtime.backend else None, runtime)
    except KeyboardInterrupt:
        log("main", "shutting down")


def _open_browser(url):
    """Open the setup page if this machine has a desktop (not on servers)."""
    if _SYSTEM == "Linux" and not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return
    import webbrowser
    threading.Timer(1.0, lambda: webbrowser.open(url)).start()


if __name__ == "__main__":
    main()
