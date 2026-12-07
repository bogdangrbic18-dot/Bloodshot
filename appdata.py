"""Where Bloodshot keeps its files, plus the small settings file (JSON)."""
from __future__ import annotations

import json
import os
import sys


def data_dir() -> str:
    """%LOCALAPPDATA%\\Bloodshot on Windows, ~/.local/share/bloodshot elsewhere (BLOODSHOT_DATA overrides)."""
    d = os.environ.get("BLOODSHOT_DATA")
    if not d:
        if sys.platform == "win32":
            d = os.path.join(os.environ.get("LOCALAPPDATA") or os.path.expanduser("~"), "Bloodshot")
        else:
            d = os.path.join(os.path.expanduser("~"), ".local", "share", "bloodshot")
    os.makedirs(d, exist_ok=True)
    return d


def resource(name: str) -> str:
    """A file shipped with the app (works from source and from the PyInstaller build)."""
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, name)


DEFAULTS = {
    "profile": "Balanced",          # which findings pop up: Quiet / Balanced / Paranoid
    "trusted": [],                  # MACs / IPs / app names the user trusts
    "ignored_kinds": [],            # finding types the user switched off
    "blocked": [],                  # firewall rules Bloodshot created: {name, kind, target, label, ts}
    "close_to_tray": True,          # the X button hides to the tray instead of quitting
    "tray_hint_shown": False,
    "last_summary_day": "",         # the day the morning summary was last shown
    "last_seen": 0.0,               # last time the user had the window open (for "while you were away")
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
