from __future__ import annotations

import os
import sys
import threading

try:
    import psutil
except ImportError:
    psutil = None

KNOWN = {
    "chrome.exe": "Google Chrome", "msedge.exe": "Microsoft Edge", "firefox.exe": "Firefox", "opera.exe": "Opera",
    "brave.exe": "Brave", "discord.exe": "Discord", "steam.exe": "Steam", "steamwebhelper.exe": "Steam",
    "spotify.exe": "Spotify", "code.exe": "Visual Studio Code", "onedrive.exe": "OneDrive", "teams.exe": "Teams",
    "ms-teams.exe": "Teams", "slack.exe": "Slack", "zoom.exe": "Zoom", "epicgameslauncher.exe": "Epic Games",
    "python.exe": "Python", "pythonw.exe": "Python", "svchost.exe": "Windows services", "system": "Windows (System)",
    "lsass.exe": "Windows security", "explorer.exe": "Windows Explorer", "searchhost.exe": "Windows Search",
    "msmpeng.exe": "Microsoft Defender", "wuauclt.exe": "Windows Update", "dropbox.exe": "Dropbox",
    "googledrivefs.exe": "Google Drive", "telegram.exe": "Telegram", "whatsapp.exe": "WhatsApp",
    "obs64.exe": "OBS Studio", "nvcontainer.exe": "NVIDIA", "riotclientservices.exe": "Riot Client",
    "battle.net.exe": "Battle.net", "eadesktop.exe": "EA app", "robloxplayerbeta.exe": "Roblox",
    "medal.exe": "Medal",
}
BROWSERS = {"chrome.exe", "msedge.exe", "firefox.exe", "opera.exe", "brave.exe", "vivaldi.exe", "steamwebhelper.exe",
            "msedgewebview2.exe", "svchost.exe", "system"}
UPLOADERS = {"onedrive.exe", "dropbox.exe", "googledrivefs.exe", "obs64.exe", "discord.exe", "zoom.exe", "teams.exe",
             "ms-teams.exe", "steam.exe", "backblaze.exe", "icloudservices.exe", "medal.exe",
             "medalencoder.exe", "nvidia share.exe", "nvcontainer.exe", "streamlabs obs.exe", "parsecd.exe",
             "msedgewebview2.exe", "brave.exe", "chrome.exe", "msedge.exe", "firefox.exe", "opera.exe"}
PROTECTED = {"system", "svchost.exe", "lsass.exe", "services.exe", "wininit.exe", "csrss.exe", "smss.exe",
             "idle", "system idle process", "dns.exe", "dashost.exe"}
ODD_PLACES = ("\\appdata\\local\\temp\\", "\\windows\\temp\\", "\\downloads\\", "\\$recycle.bin\\",
              "\\users\\public\\", "/tmp/")


def file_description(path: str) -> str | None:
    if sys.platform != "win32" or not path:
        return None
    try:
        import ctypes
        from ctypes import wintypes
        ver = ctypes.windll.version
        size = ver.GetFileVersionInfoSizeW(path, None)
        if not size:
            return None
        buf = ctypes.create_string_buffer(size)
        if not ver.GetFileVersionInfoW(path, 0, size, buf):
            return None
        ptr, ln = ctypes.c_void_p(), wintypes.UINT()
        if not ver.VerQueryValueW(buf, "\\VarFileInfo\\Translation", ctypes.byref(ptr), ctypes.byref(ln)) or ln.value < 4:
            return None
        lang, cp = ctypes.cast(ptr, ctypes.POINTER(ctypes.c_uint16 * 2)).contents
        key = f"\\StringFileInfo\\{lang:04x}{cp:04x}\\FileDescription"
        if not ver.VerQueryValueW(buf, key, ctypes.byref(ptr), ctypes.byref(ln)) or ln.value <= 1:
            return None
        text = ctypes.wstring_at(ptr, ln.value - 1).strip()
        return text if 1 < len(text) < 60 else None
    except Exception:
        return None


class AppInfo:
    __slots__ = ("key", "name", "exe", "image")

    def __init__(self, image: str, exe: str = "", name: str = ""):
        self.image = image
        self.exe = exe
        self.name = name or KNOWN.get(image.lower()) or os.path.splitext(image)[0]
        self.key = (exe or image).lower()

    @property
    def is_browser(self):
        return self.image.lower() in BROWSERS

    @property
    def is_uploader(self):
        return self.image.lower() in UPLOADERS

    @property
    def protected(self):
        return self.image.lower() in PROTECTED

    @property
    def odd_place(self):
        p = self.exe.lower()
        return next((pl.strip("\\/") for pl in ODD_PLACES if pl in p), "")


class ProcessTracker:

    def __init__(self, interval=0.5):
        self.interval = interval
        self.ports: dict[tuple[str, int], int] = {}
        self.local_ips: set[str] = set()
        self._procs: dict[int, AppInfo] = {}
        self._services: dict[int, str] = {}
        self._stop = threading.Event()
        self.error = "" if psutil else "psutil is not installed (pip install psutil)"

    def start(self):
        if psutil:
            self._poll()
            threading.Thread(target=self._loop, daemon=True).start()
        return self

    def stop(self):
        self._stop.set()

    def _loop(self):
        n = 0
        while not self._stop.wait(self.interval):
            self._poll()
            n += 1
            if n % 120 == 0:
                alive = set(psutil.pids())
                self._procs = {p: a for p, a in self._procs.items() if p in alive}

    def _poll(self):
        try:
            conns = psutil.net_connections(kind="inet")
        except Exception as e:
            self.error = f"can't read connections: {e}"
            return
        ports = dict(self.ports) if len(self.ports) < 20000 else {}
        for c in conns:
            if c.laddr and c.pid:
                proto = "TCP" if c.type == 1 else "UDP"
                ports[(proto, c.laddr.port)] = c.pid
        self.ports = ports
        for pid in set(ports.values()) - set(self._procs):
            self._info(pid)
        try:
            ips = set()
            for addrs in psutil.net_if_addrs().values():
                for a in addrs:
                    if a.family.name in ("AF_INET", "AF_INET6"):
                        ips.add(a.address.split("%")[0])
            self.local_ips = ips
        except Exception:
            pass

    def _info(self, pid: int) -> AppInfo:
        a = self._procs.get(pid)
        if a is None:
            try:
                p = psutil.Process(pid)
                image = p.name() or f"pid {pid}"
                try:
                    exe = p.exe()
                except Exception:
                    exe = ""
            except Exception:
                if pid == 4:
                    image, exe = "System", ""
                else:
                    a = AppInfo("unknown", "", "Short-lived programs (closed too quickly to identify)")
                    a.key = "unknown"
                    return a
            a = AppInfo(image, exe, file_description(exe) or "")
            if image.lower() == "svchost.exe":
                svc = self.service_of(pid)
                if svc:
                    a.name = f"Windows service ({svc})"
                    a.key = f"svchost:{svc}".lower()
            self._procs[pid] = a
        return a

    def service_of(self, pid: int) -> str:
        if sys.platform != "win32":
            return ""
        if not self._services:
            try:
                for s in psutil.win_service_iter():
                    try:
                        d = s.as_dict()
                        if d.get("pid"):
                            self._services[d["pid"]] = d.get("display_name") or d.get("name") or ""
                    except Exception:
                        continue
            except Exception:
                pass
        return self._services.get(pid, "")

    def lookup(self, proto: str, local_port: int) -> AppInfo | None:
        pid = self.ports.get((proto, local_port))
        return self._info(pid) if pid else None

    def is_local(self, ip: str) -> bool:
        return ip in self.local_ips


class DemoResolver:

    def __init__(self, ports: dict, local_ips: set):
        self.ports, self.local_ips, self.error = ports, local_ips, ""

    def lookup(self, proto: str, local_port: int) -> AppInfo | None:
        return self.ports.get((proto, local_port))

    def is_local(self, ip: str) -> bool:
        return ip in self.local_ips

    def stop(self):
        pass


def open_location(exe: str):
    if not exe:
        return
    if sys.platform == "win32":
        import subprocess
        subprocess.Popen(["explorer", "/select,", exe])
    else:
        import subprocess
        subprocess.Popen(["xdg-open", os.path.dirname(exe)])
