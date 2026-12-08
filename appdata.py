from __future__ import annotations

import json
import os
import sys


def data_dir() -> str:
    d = os.environ.get("BLOODSHOT_DATA")
    if not d:
        if sys.platform == "win32":
            d = os.path.join(os.environ.get("LOCALAPPDATA") or os.path.expanduser("~"), "Bloodshot")
        else:
            d = os.path.join(os.path.expanduser("~"), ".local", "share", "bloodshot")
    os.makedirs(d, exist_ok=True)
    return d


def resource(name: str) -> str:
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, name)


DEFAULTS = {
    "profile": "Balanced",
    "trusted": [],
    "ignored_kinds": [],
    "blocked": [],
    "close_to_tray": True,
    "tray_hint_shown": False,
    "last_summary_day": "",
    "last_seen": 0.0,
}


class Settings(dict):
    def __init__(self, path: str | None = None):
        super().__init__(DEFAULTS)
        self.path = path or os.path.join(data_dir(), "settings.json")
        try:
            with open(self.path, encoding="utf-8") as f:
                self.update(json.load(f))
        except (OSError, ValueError):
            pass

    def save(self):
        tmp = self.path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(dict(self), f, indent=1)
            os.replace(tmp, self.path)
        except OSError:
            pass
