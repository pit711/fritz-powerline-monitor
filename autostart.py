"""Start the monitor automatically at boot / login — one function per OS.

Used by the web setup ("Start automatically"). Each variant only writes a
small launcher file in the place the OS reads at startup, so it is easy to
inspect and to remove again:

- Linux:   systemd unit (system-wide as root, otherwise a user unit)
- Windows: .cmd file in the user's Startup folder
- macOS:   LaunchAgent plist in ~/Library/LaunchAgents
"""
import os
import platform
import shlex
import subprocess
import sys

NAME = "fritz-powerline-monitor"
LABEL = "io.github.pit711.fritz-powerline-monitor"


def command(script_path):
    """Command line that starts this program (frozen binary or python + script)."""
    if getattr(sys, "frozen", False):
        return [sys.executable]
    return [sys.executable, os.path.abspath(script_path)]


def _paths():
    system = platform.system()
    if system == "Linux":
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            return system, f"/etc/systemd/system/{NAME}.service", False
        return system, os.path.expanduser(f"~/.config/systemd/user/{NAME}.service"), True
    if system == "Windows":
        startup = os.path.join(os.environ.get("APPDATA", ""), r"Microsoft\Windows\Start Menu\Programs\Startup")
        return system, os.path.join(startup, f"{NAME}.cmd"), True
    if system == "Darwin":
        return system, os.path.expanduser(f"~/Library/LaunchAgents/{LABEL}.plist"), True
    return system, None, True


def external_manager():
    """Name of the service manager that already started this process, or None.

    systemd sets INVOCATION_ID for every unit it starts, launchd sets
    XPC_SERVICE_NAME. Installing our own launcher then would start a second
    monitor (two clients on the adapter, port clash).
    """
    if os.environ.get("INVOCATION_ID"):
        return "systemd"
    if os.environ.get("XPC_SERVICE_NAME", "0") not in ("", "0"):
        return "launchd"
    return None


def status():
    """{"supported", "enabled", "path", "user_level", "external"} for the setup page."""
    system, path, user = _paths()
    ext = external_manager()
    if ext:
        return {"supported": True, "enabled": True, "external": ext, "path": None,
                "user_level": user, "system": system}
    return {"supported": path is not None, "enabled": bool(path and os.path.exists(path)),
            "path": path, "user_level": user, "system": system, "external": None}


def _run(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    if r.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)} failed: {(r.stderr or r.stdout).strip()}")


def enable(script_path, workdir):
    """Install the launcher. Returns status(). Raises RuntimeError with a hint."""
    if external_manager():
        return status()  # already started by a service manager: nothing to add
    system, path, user = _paths()
    if not path:
        raise RuntimeError(f"autostart is not supported on {system} — start the program manually")
    cmd = command(script_path)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if system == "Linux":
        unit = (
            "[Unit]\nDescription=Powerline spectrum monitor + dashboard\n"
            "After=network-online.target\nWants=network-online.target\n\n"
            f"[Service]\nType=simple\nWorkingDirectory={workdir}\n"
            f"ExecStart={' '.join(shlex.quote(c) for c in cmd)}\n"
            "Restart=on-failure\nRestartSec=10\nKillSignal=SIGINT\n\n"
            f"[Install]\nWantedBy={'default.target' if user else 'multi-user.target'}\n")
        with open(path, "w") as f:
            f.write(unit)
        ctl = ["systemctl", "--user"] if user else ["systemctl"]
        _run(ctl + ["daemon-reload"])
        _run(ctl + ["enable", f"{NAME}.service"])
    elif system == "Windows":
        # pythonw.exe runs without a console window; the frozen .exe keeps its own
        exe = cmd[0]
        if not getattr(sys, "frozen", False) and exe.lower().endswith("python.exe"):
            pyw = exe[:-10] + "pythonw.exe"
            if os.path.exists(pyw):
                cmd = [pyw] + cmd[1:]
        quoted = " ".join(f'"{c}"' for c in cmd)
        with open(path, "w") as f:
            f.write(f'@echo off\r\ncd /d "{workdir}"\r\nstart "" /min {quoted}\r\n')
    elif system == "Darwin":
        args = "".join(f"<string>{c}</string>" for c in cmd)
        with open(path, "w") as f:
            f.write(
                '<?xml version="1.0" encoding="UTF-8"?>\n'
                '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
                f'<plist version="1.0"><dict><key>Label</key><string>{LABEL}</string>'
                f'<key>ProgramArguments</key><array>{args}</array>'
                f'<key>WorkingDirectory</key><string>{workdir}</string>'
                '<key>RunAtLoad</key><true/><key>KeepAlive</key><true/></dict></plist>\n')
        _run(["launchctl", "load", "-w", path])
    return status()


def disable():
    """Remove the launcher again. Returns status()."""
    ext = external_manager()
    if ext:
        raise RuntimeError(f"this monitor is started by {ext}; disable that service instead "
                           "(e.g. systemctl disable fritz-powerline)")
    system, path, user = _paths()
    if not path or not os.path.exists(path):
        return status()
    if system == "Linux":
        ctl = ["systemctl", "--user"] if user else ["systemctl"]
        subprocess.run(ctl + ["disable", f"{NAME}.service"], capture_output=True, timeout=30)
    elif system == "Darwin":
        subprocess.run(["launchctl", "unload", "-w", path], capture_output=True, timeout=30)
    os.remove(path)
    return status()
