"""Start Bloodshot (hidden in the tray) when you log in to Windows.

Uses a Task Scheduler task with "Run with highest privileges", so it starts as Administrator
without a UAC prompt every time you log in. Turn it off from the tray menu or with --autostart off.
"""
from __future__ import annotations

import os
import subprocess
import sys

TASK = "Bloodshot"


def _ps(script: str) -> tuple[bool, str]:
    try:
        p = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                            "-Command", script], capture_output=True, text=True, timeout=60,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return p.returncode == 0, (p.stdout + p.stderr).strip()
    except Exception as e:  # noqa: BLE001
        return False, str(e)


def _q(s: str) -> str:
    return "'" + s.replace("'", "''") + "'"


def command() -> tuple[str, str, str]:
    """(program, arguments, working folder) that starts Bloodshot hidden in the tray."""
    if getattr(sys, "frozen", False):
        return sys.executable, "--tray", os.path.dirname(sys.executable)
    exe = sys.executable
    w = os.path.join(os.path.dirname(exe), "pythonw.exe")      # no console window
    if os.path.exists(w):
        exe = w
    script = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "capture_app.py"))
    return exe, f'"{script}" --tray --no-elevate', os.path.dirname(script)


def enable() -> tuple[bool, str]:
    if sys.platform != "win32":
        return False, "Start with Windows is only available on Windows."
    exe, args, cwd = command()
    script = (
        f"$a = New-ScheduledTaskAction -Execute {_q(exe)} -Argument {_q(args)} -WorkingDirectory {_q(cwd)}; "
        "$u = \"$env:USERDOMAIN\\$env:USERNAME\"; "
        "$t = New-ScheduledTaskTrigger -AtLogOn -User $u; "
        "$p = New-ScheduledTaskPrincipal -UserId $u -LogonType Interactive -RunLevel Highest; "
        "$s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries "
        "-ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew; "
        f"Register-ScheduledTask -TaskName {_q(TASK)} -Action $a -Trigger $t -Principal $p -Settings $s "
        "-Description 'Bloodshot network monitor (tray)' -Force | Out-Null")
    return _ps(script)


def disable() -> tuple[bool, str]:
    if sys.platform != "win32":
        return True, ""
    ok, out = _ps(f"Unregister-ScheduledTask -TaskName {_q(TASK)} -Confirm:$false")
    return (True, "") if ok or "No MSFT_ScheduledTask" in out else (False, out)


def enabled() -> bool:
    if sys.platform != "win32":
        return False
    try:
        p = subprocess.run(["schtasks", "/Query", "/TN", TASK], capture_output=True, timeout=15,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return p.returncode == 0
    except Exception:  # noqa: BLE001
        return False
