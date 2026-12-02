"""Common interface for all powerline backends.

A backend talks to one kind of adapter (AVM web API, Qualcomm MME, devolo
HTTP, ...) and turns its answers into one ``Sample`` per poll. The collector
in monitor.py only uses this interface.

Spectrum convention (shared by DB, dashboard and detector):
    index i of every carrier array is HomePlug AV carrier ``74 + i*g``,
    i.e. frequency ``(i*g + 74) / 40.96`` MHz (24.414 kHz carrier spacing,
    first usable carrier 1.8 MHz), ``g`` = granularity (carriers averaged
    per bin). Values are SNR-like dB per carrier, 0 = carrier off/notched.
"""


import time


def log(tag, msg):
    """Same line format as monitor.log (journalctl-friendly)."""
    print(f"{time.strftime('%H:%M:%S')} [{tag}] {msg}", flush=True)


class BackendError(RuntimeError):
    """Raised with a message that says what failed and what to check."""


def make_sample(rx_phy=None, tx_phy=None, spectrum=None, raw_avm=None):
    """Build the dict every ``Backend.read()`` returns.

    rx_phy / tx_phy: PHY rate in Mbit/s (None if unknown).
    spectrum: None, or {"granularity": g, "layers": {name: [dB, ...]}} with
        names rx_min, rx_max, rx_mean, tx_min, tx_max, tx_mean (missing = None).
    raw_avm: AVM only — the device's raw integer arrays plus slot masks, kept
        so existing AVM data stays bit-identical:
        {"granularity", "rx_slot_mask", "tx_slot_mask", "layers": {name: [int]}}
    """
    return {"rx_phy": rx_phy, "tx_phy": tx_phy, "spectrum": spectrum, "raw_avm": raw_avm}


class Backend:
    """Base class. Subclasses set the class attributes and implement the methods."""

    name = "base"          # config value of "backend"
    label = "Base"         # shown in the dashboard / wizard
    has_spectrum = False   # True if read() can deliver per-carrier data
    needs_root = False     # True for raw-Ethernet backends (Linux CAP_NET_RAW)

    def __init__(self, cfg):
        self.cfg = cfg

    def discover(self):
        """Return the adapters seen by this backend.

        List of dicts: {"mac", "name", "model", "local": bool, "active": bool}.
        Must also fill cfg["local_mac"] / cfg["remote_mac"] when they are unset.
        Raises BackendError if nothing usable is found.
        """
        raise NotImplementedError

    def read(self):
        """Poll the link once and return ``make_sample(...)``. Raises BackendError."""
        raise NotImplementedError

    def reset(self):
        """Drop sessions/sockets after an error; the next read() starts fresh."""

    def adapters(self):
        """Adapter list for the Info tab (may be cached by the caller)."""
        return self.discover()
