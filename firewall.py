"""One-click blocking through the built-in Windows Defender Firewall (netsh advfirewall).

Every rule Bloodshot creates is named "Bloodshot block: ..." so it can be listed and removed,
and so you can also find it yourself in "Windows Defender Firewall with Advanced Security".
"""
from __future__ import annotations

import subprocess
import sys
import time

PREFIX = "Bloodshot block"


def supported() -> tuple[bool, str]:
    if sys.platform != "win32":
        return False, "Blocking uses Windows Firewall, so it only works on Windows."
    try:
        import ctypes
        if not ctypes.windll.shell32.IsUserAnAdmin():
            return False, "Blocking needs Administrator rights. Restart Bloodshot as Administrator."
    except Exception:  # noqa: BLE001
        pass
    return True, ""


def _netsh(*args) -> tuple[bool, str]:
    try:
        p = subprocess.run(["netsh", "advfirewall", "firewall", *args], capture_output=True, text=True,
                           timeout=20, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return p.returncode == 0, (p.stdout + p.stderr).strip()
    except Exception as e:  # noqa: BLE001
        return False, str(e)


def _clean(label: str) -> str:
    return "".join(c for c in label if c not in '"\r\n')[:80]


def block_program(exe: str, label: str) -> tuple[bool, str, dict | None]:
    ok, why = supported()
    if not ok:
        return False, why, None
    if not exe:
        return False, "Windows didn't tell us where this program lives, so it can't be blocked by program.", None
    name = f"{PREFIX}: {_clean(label)}"
    for d in ("out", "in"):
        ok, out = _netsh("add", "rule", f"name={name}", f"dir={d}", "action=block", f"program={exe}", "enable=yes",
                         "profile=any")
        if not ok:
            _netsh("delete", "rule", f"name={name}")
            return False, out or "netsh failed", None
    return True, "", dict(name=name, kind="app", target=exe, label=label, ts=time.time())


def block_address(ip: str, label: str) -> tuple[bool, str, dict | None]:
    ok, why = supported()
    if not ok:
        return False, why, None
    name = f"{PREFIX}: {_clean(label)} ({ip})"
    for d in ("out", "in"):
        ok, out = _netsh("add", "rule", f"name={name}", f"dir={d}", "action=block", f"remoteip={ip}", "enable=yes",
                         "profile=any")
        if not ok:
            _netsh("delete", "rule", f"name={name}")
            return False, out or "netsh failed", None
    return True, "", dict(name=name, kind="ip", target=ip, label=label, ts=time.time())


def unblock(rule: dict) -> tuple[bool, str]:
    ok, why = supported()
    if not ok:
        return False, why
    ok, out = _netsh("delete", "rule", f"name={rule['name']}")
    if not ok and "no rules match" in out.lower():
        return True, ""                       # already gone (removed by hand): fine
    return ok, out


def exists(rule: dict) -> bool:
    ok, _ = _netsh("show", "rule", f"name={rule['name']}")
    return ok


def gateway() -> str:
    """The router's address: never block it, or the whole internet goes down."""
    try:
        from scapy.all import conf
        return conf.route.route("0.0.0.0")[2]
    except Exception:  # noqa: BLE001
        return ""


def remove_all() -> tuple[bool, str]:
    """Delete every rule Bloodshot ever made (used by the uninstaller)."""
    if sys.platform != "win32":
        return True, ""
    try:
        p = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                            f"Get-NetFirewallRule -DisplayName '{PREFIX}*' -ErrorAction SilentlyContinue | "
                            "Remove-NetFirewallRule"], capture_output=True, text=True, timeout=60,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return p.returncode == 0, (p.stdout + p.stderr).strip()
    except Exception as e:  # noqa: BLE001
        return False, str(e)
