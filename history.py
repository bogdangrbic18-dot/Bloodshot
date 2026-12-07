"""Long-term memory: what every app did, minute by minute, stored in a small SQLite file.

Powers the History page, the morning summary and "while you were away".
"""
from __future__ import annotations

import os
import sqlite3
import time
from collections import defaultdict

from appdata import data_dir

SCHEMA = """
CREATE TABLE IF NOT EXISTS traffic  (minute INTEGER, app TEXT, bytes_in INTEGER, bytes_out INTEGER,
                                     PRIMARY KEY (minute, app));
CREATE TABLE IF NOT EXISTS apps     (app TEXT PRIMARY KEY, name TEXT, exe TEXT, first_seen REAL, last_seen REAL);
CREATE TABLE IF NOT EXISTS remotes  (day TEXT, app TEXT, ip TEXT, host TEXT, cc TEXT, bytes INTEGER, last REAL,
                                     PRIMARY KEY (day, app, ip));
CREATE TABLE IF NOT EXISTS countries(app TEXT, cc TEXT, first_seen REAL, PRIMARY KEY (app, cc));
CREATE TABLE IF NOT EXISTS findings (key TEXT PRIMARY KEY, first REAL, last REAL, kind TEXT, severity TEXT,
                                     subject TEXT, title TEXT, count INTEGER, status TEXT);
CREATE INDEX IF NOT EXISTS traffic_minute ON traffic(minute);
CREATE INDEX IF NOT EXISTS findings_last ON findings(last);
"""


def day_of(ts: float) -> str:
    return time.strftime("%Y-%m-%d", time.localtime(ts))


def day_bounds(day: str) -> tuple[float, float]:
    t0 = time.mktime(time.strptime(day, "%Y-%m-%d"))
    t1 = time.mktime(time.strptime(day_of(t0 + 26 * 3600), "%Y-%m-%d"))   # next local midnight (DST-safe)
    return t0, t1


class History:
    def __init__(self, name="history.sqlite"):
        self.path = os.path.join(data_dir(), name)
        self.db = sqlite3.connect(self.path)
        self.db.executescript(SCHEMA)
        self.session = f"{int(time.time())}"
        self._traffic = defaultdict(lambda: [0, 0])         # (minute, app) -> [in, out]
        self._remotes = defaultdict(lambda: [0, 0.0, "", ""])  # (day, app, ip) -> [bytes, last, host, cc]
        self._apps: dict[str, tuple] = {}                    # app -> (name, exe, first, last)
        self._countries: dict[tuple, float] = {}
        self.known_apps = {r[0] for r in self.db.execute("SELECT app FROM apps")}
        self.known_countries = {(a, c) for a, c in self.db.execute("SELECT app, cc FROM countries")}

    # ------------------------------------------------------------------ recording (called per packet)
    def note(self, ts: float, app_key: str, name: str, exe: str, inbound: int, outbound: int,
             ip: str, host: str, cc: str):
        t = self._traffic[(int(ts // 60), app_key)]
        t[0] += inbound
        t[1] += outbound
        r = self._remotes[(day_of(ts), app_key, ip)]
        r[0] += inbound + outbound
        r[1] = ts
        if host:
            r[2] = host
        r[3] = cc
        old = self._apps.get(app_key)
        self._apps[app_key] = (name, exe, old[2] if old else ts, ts)
        if cc and cc != "LAN" and (app_key, cc) not in self.known_countries:
            self.known_countries.add((app_key, cc))
            self._countries[(app_key, cc)] = ts

    def finding(self, inc):
        self.db.execute("INSERT INTO findings VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(key) DO UPDATE SET "
                        "last=excluded.last, severity=excluded.severity, count=excluded.count, status=excluded.status",
                        (f"{self.session}:{inc.id}", inc.wall_first, inc.wall_last, inc.kind, inc.severity,
                         inc.subject, inc.title, inc.count, inc.status))

    def flush(self):
        db = self.db
        db.executemany("INSERT INTO traffic VALUES (?,?,?,?) ON CONFLICT(minute, app) DO UPDATE SET "
                       "bytes_in = bytes_in + excluded.bytes_in, bytes_out = bytes_out + excluded.bytes_out",
                       [(m, a, v[0], v[1]) for (m, a), v in self._traffic.items()])
        db.executemany("INSERT INTO remotes VALUES (?,?,?,?,?,?,?) ON CONFLICT(day, app, ip) DO UPDATE SET "
                       "bytes = bytes + excluded.bytes, last = excluded.last, "
                       "host = CASE WHEN excluded.host != '' THEN excluded.host ELSE host END, cc = excluded.cc",
                       [(d, a, ip, v[2], v[3], v[0], v[1]) for (d, a, ip), v in self._remotes.items()])
        db.executemany("INSERT INTO apps VALUES (?,?,?,?,?) ON CONFLICT(app) DO UPDATE SET "
                       "name = excluded.name, exe = excluded.exe, last_seen = excluded.last_seen",
                       [(k, n, e, f, la) for k, (n, e, f, la) in self._apps.items()])
        db.executemany("INSERT OR IGNORE INTO countries VALUES (?,?,?)",
                       [(a, c, t) for (a, c), t in self._countries.items()])
        db.commit()
        self.known_apps |= set(self._apps)
        self._traffic.clear()
        self._remotes.clear()
        self._apps.clear()
        self._countries.clear()

    def prune(self, keep_days=90):
        cut = time.time() - keep_days * 86400
        self.db.execute("DELETE FROM traffic WHERE minute < ?", (int(cut // 60),))
        self.db.execute("DELETE FROM remotes WHERE day < ?", (day_of(cut),))
        self.db.execute("DELETE FROM findings WHERE last < ?", (cut,))
        self.db.commit()

    # ------------------------------------------------------------------ reading
    def summary(self, t0: float, t1: float) -> dict:
        """Everything the History page and the summaries need for the period [t0, t1)."""
        db = self.db
        m0, m1 = int(t0 // 60), int(t1 // 60)
        apps = db.execute(
            "SELECT t.app, COALESCE(a.name, t.app), COALESCE(a.exe, ''), SUM(bytes_in), SUM(bytes_out) "
            "FROM traffic t LEFT JOIN apps a ON a.app = t.app WHERE minute >= ? AND minute < ? "
            "GROUP BY t.app ORDER BY SUM(bytes_in) + SUM(bytes_out) DESC", (m0, m1)).fetchall()
        hours = [[0, 0] for _ in range(24)]
        for minute, bi, bo in db.execute("SELECT minute, SUM(bytes_in), SUM(bytes_out) FROM traffic "
                                         "WHERE minute >= ? AND minute < ? GROUP BY minute", (m0, m1)):
            h = time.localtime(minute * 60).tm_hour
            hours[h][0] += bi
            hours[h][1] += bo
        findings = db.execute("SELECT first, last, kind, severity, subject, title, count, status FROM findings "
                              "WHERE last >= ? AND first < ? ORDER BY last DESC", (t0, t1)).fetchall()
        new_apps = db.execute("SELECT app, name, exe, first_seen FROM apps WHERE first_seen >= ? AND first_seen < ? "
                              "ORDER BY first_seen", (t0, t1)).fetchall()
        new_countries = db.execute("SELECT c.app, COALESCE(a.name, c.app), c.cc, c.first_seen FROM countries c "
                                   "LEFT JOIN apps a ON a.app = c.app WHERE c.first_seen >= ? AND c.first_seen < ? "
                                   "AND c.first_seen - COALESCE(a.first_seen, 0) > 300 "   # not an app's 1st country
                                   "ORDER BY c.first_seen", (t0, t1)).fetchall()
        days = sorted({day_of(t0), day_of(max(t0, t1 - 1))})
        q = ",".join("?" * len(days))
        countries = db.execute(f"SELECT cc, SUM(bytes) FROM remotes WHERE day IN ({q}) AND cc NOT IN ('', 'LAN') "
                               f"AND last >= ? GROUP BY cc ORDER BY SUM(bytes) DESC", (*days, t0)).fetchall()
        total_in = sum(a[3] for a in apps)
        total_out = sum(a[4] for a in apps)
        active = db.execute("SELECT COUNT(DISTINCT minute) FROM traffic WHERE minute >= ? AND minute < ?",
                            (m0, m1)).fetchone()[0]
        return dict(t0=t0, t1=t1, apps=apps, hours=hours, findings=findings, new_apps=new_apps,
                    new_countries=new_countries, countries=countries, total_in=total_in, total_out=total_out,
                    active_minutes=active)

    def app_servers(self, day: str, app: str, limit=200):
        return self.db.execute("SELECT ip, host, cc, bytes, last FROM remotes WHERE day = ? AND app = ? "
                               "ORDER BY bytes DESC LIMIT ?", (day, app, limit)).fetchall()

    def first_day(self) -> str | None:
        r = self.db.execute("SELECT MIN(minute) FROM traffic").fetchone()[0]
        return day_of(r * 60) if r else None


def human(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def one_liner(s: dict) -> str:
    """'↓ 1.2 GB  ↑ 230 MB · 14 apps · busiest: Chrome (800 MB) · 2 findings'"""
    if not s["apps"]:
        return "No internet activity recorded."
    top = s["apps"][0]
    bits = [f"↓ {human(s['total_in'])}  ↑ {human(s['total_out'])}",
            f"{len(s['apps'])} app{'s' if len(s['apps']) != 1 else ''} online",
            f"busiest: {top[1]} ({human(top[3] + top[4])})"]
    if s["new_apps"]:
        bits.append(f"{len(s['new_apps'])} new app{'s' if len(s['new_apps']) != 1 else ''}")
    serious = [f for f in s["findings"] if f[3] in ("HIGH", "MED")]
    bits.append(f"{len(serious)} finding{'s' if len(serious) != 1 else ''} worth a look" if serious else "nothing alarming")
    return "  ·  ".join(bits)
