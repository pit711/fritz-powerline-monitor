"""Raw-Ethernet transport for HomePlug management messages (MMEs).

HomePlug AV adapters answer management messages on ethertype 0x88E1
(HomePlug AV 1.1/2.0 spec, also used by Qualcomm vendor MMEs; Broadcom
additionally uses 0x8912). Python's stdlib can send raw Ethernet frames only
on Linux (AF_PACKET), which needs root or CAP_NET_RAW.
"""
import os
import select
import socket
import struct
import sys
import time

from .base import BackendError

ETH_P_HOMEPLUG = 0x88E1
ETH_P_MEDIAXTREAM = 0x8912   # Broadcom/Gigle
BROADCAST = b"\xff" * 6


def mac_bytes(mac):
    """'AA:BB:CC:DD:EE:FF' (or '-' separated) → 6 bytes. Raises BackendError."""
    try:
        b = bytes.fromhex(mac.replace(":", "").replace("-", ""))
    except (AttributeError, ValueError):
        b = b""
    if len(b) != 6:
        raise BackendError(f"invalid MAC address {mac!r} — expected AA:BB:CC:DD:EE:FF")
    return b


def mac_str(b):
    return ":".join(f"{x:02X}" for x in b)


class L2Socket:
    """One raw socket bound to a network interface, filtered to one ethertype."""

    def __init__(self, iface, ethertype=ETH_P_HOMEPLUG):
        if not sys.platform.startswith("linux"):
            raise BackendError(
                "raw-Ethernet backends need Linux (AF_PACKET); on this system use an "
                "HTTP backend (avm, devolo) or run the monitor on a Linux host")
        if not iface:
            raise BackendError("no network interface set — add \"iface\": \"eth0\" (the NIC "
                               "connected to the powerline adapter) to config.json")
        self.iface, self.ethertype = iface, ethertype
        try:
            self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ethertype))
            self.sock.bind((iface, 0))
        except PermissionError:
            raise BackendError("raw sockets need root or CAP_NET_RAW — run as root or "
                               "`sudo setcap cap_net_raw+ep $(readlink -f $(which python3))`")
        except OSError as e:
            raise BackendError(f"cannot open raw socket on {iface!r}: {e}")
        self.mac = self.sock.getsockname()[4][:6]

    def send(self, dst, payload):
        """Send one frame: dst(6) src(6) ethertype(2) payload, padded to 60 bytes."""
        frame = dst + self.mac + struct.pack("!H", self.ethertype) + payload
        if len(frame) < 60:
            frame += b"\x00" * (60 - len(frame))
        self.sock.send(frame)

    def recv_all(self, match, timeout=1.0):
        """Collect frames for ``timeout`` seconds; return payloads where match(src, payload)."""
        out, end = [], time.monotonic() + timeout
        while True:
            left = end - time.monotonic()
            if left <= 0:
                return out
            r, _, _ = select.select([self.sock], [], [], left)
            if not r:
                return out
            frame = self.sock.recv(65535)
            if len(frame) < 14 or struct.unpack("!H", frame[12:14])[0] != self.ethertype:
                continue
            src, payload = frame[6:12], frame[14:]
            if match(src, payload):
                out.append((src, payload))

    def recv_one(self, match, timeout=1.0):
        """First matching (src, payload) within timeout, else None."""
        end = time.monotonic() + timeout
        while True:
            left = end - time.monotonic()
            if left <= 0:
                return None
            got = self.recv_all(match, timeout=min(left, 0.2))
            if got:
                return got[0]

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def default_iface():
    """First non-loopback interface that is up, or None (Linux only)."""
    try:
        for name in sorted(os.listdir("/sys/class/net")):
            if name == "lo":
                continue
            with open(f"/sys/class/net/{name}/operstate") as f:
                if f.read().strip() == "up":
                    return name
    except OSError:
        pass
    return None
