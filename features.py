"""Bloodshot Capture - the "daily driver" features, mixed into MainWindow:

    AppsPage     which program talks to whom, with block / allow
    HistoryPage  day-by-day history, morning summary, "while you were away"
    BlockedPage  everything Bloodshot blocked in Windows Firewall
    TrayMode     lives in the system tray, red eye on alerts, start with Windows
"""
from __future__ import annotations

import ipaddress
import time

from PySide6.QtCore import Qt
from PySide6.QtGui import QAction, QActionGroup, QColor, QCursor
from PySide6.QtWidgets import (QApplication, QButtonGroup, QFrame, QGridLayout, QHBoxLayout, QLabel, QMenu,
                               QMessageBox, QPushButton, QSplitter, QStackedWidget, QSystemTrayIcon, QToolButton,
                               QVBoxLayout, QWidget)

import autostart
import firewall
import geoip
from app_icon import tray_icon
from apps import open_location
from history import day_bounds, day_of, human, one_liner
from ui_widgets import (APP, ASH, CRIMSON, GOOD, SEV_COLOR, HourBars, ShareBar, Tile, ago, body, fill, h1, h2,
                        make_table, muted, page_header, panel, pill, search_box)

PAGES = ["Overview", "Apps", "Findings", "History", "Packets", "Devices", "Conversations", "DNS & Web",
         "Protocols", "Blocked"]
ICONS = ["◉", "▣", "⚠", "◷", "≡", "⌂", "⇄", "◌", "▤", "⛔"]
(P_OVERVIEW, P_APPS, P_FINDINGS, P_HISTORY, P_PACKETS, P_DEVICES, P_CONVS, P_DNS, P_PROTO,
 P_BLOCKED) = range(len(PAGES))


def where(a) -> str:
    top = a.countries.most_common(2)
    if not top:
        return "local network" if a.remotes else "—"
    txt = ", ".join(geoip.name(cc) for cc, _ in top)
    more = len(a.countries) - len(top)
    return txt + (f"  +{more}" if more > 0 else "")


def is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


# ============================================================================ blocking actions (shared)

class Blocking:
    def sync_blocked(self):
        rules = self.settings["blocked"]
        self.an.blocked_apps = {r["target"].lower() for r in rules if r["kind"] == "app"}
        self.an.blocked_ips = {r["target"] for r in rules if r["kind"] == "ip"}

    def rule_for_app(self, exe: str):
        return next((r for r in self.settings["blocked"] if r["kind"] == "app" and r["target"].lower() == exe.lower()), None)

    def rule_for_ip(self, ip: str):
        return next((r for r in self.settings["blocked"] if r["kind"] == "ip" and r["target"] == ip), None)

    def block_app(self, info) -> bool:
        if info.protected:
            QMessageBox.warning(self, APP, f"Blocking “{info.name}” would break Windows networking, "
                                           "so Bloodshot won't do it.")
            return False
        if not info.exe:
            QMessageBox.warning(self, APP, f"Windows didn't say where “{info.name}” is installed, so it can't be "
                                           "blocked as a program. Block the servers it talks to instead.")
            return False
        ans = QMessageBox.question(self, APP, f"Block “{info.name}” from the internet?\n\n{info.exe}\n\n"
                                              "It won't be able to send or receive anything until you allow it "
                                              "again on the Blocked page.")
        if ans != QMessageBox.StandardButton.Yes:
            return False
        QApplication.setOverrideCursor(QCursor(Qt.CursorShape.WaitCursor))
        try:
            ok, err, rule = firewall.block_program(info.exe, info.name)
        finally:
            QApplication.restoreOverrideCursor()
        if not ok:
            QMessageBox.warning(self, APP, f"Couldn't block it.\n\n{err}")
            return False
        self.settings["blocked"].append(rule)
        self.settings.save()
        self.sync_blocked()
        self.toast_msg(f"⛔  {info.name} is blocked from the internet. Undo it on the Blocked page.")
        self.refresh_slow()
        return True

    def block_ip(self, ip: str, label: str) -> bool:
        res = self.an.resolver
        if ip == firewall.gateway() or (res and res.is_local(ip)):
            QMessageBox.warning(self, APP, f"{ip} is your router or this PC. Blocking it would cut you off, so "
                                           "Bloodshot won't do it.")
            return False
        try:
            a = ipaddress.ip_address(ip)
            if a.is_multicast or a.is_loopback or ip.endswith(".255"):
                QMessageBox.warning(self, APP, f"{ip} is a broadcast/system address and can't be blocked.")
                return False
        except ValueError:
            return False
        name = self.an.ip_names.get(ip, "")
        ans = QMessageBox.question(self, APP, f"Block all traffic to and from {ip}"
                                              f"{f' ({name})' if name else ''}?\n\nUndo it on the Blocked page.")
        if ans != QMessageBox.StandardButton.Yes:
            return False
        ok, err, rule = firewall.block_address(ip, label or name or ip)
        if not ok:
            QMessageBox.warning(self, APP, f"Couldn't block it.\n\n{err}")
            return False
        self.settings["blocked"].append(rule)
        self.settings.save()
        self.sync_blocked()
        self.toast_msg(f"⛔  {ip} is blocked. Undo it on the Blocked page.")
        self.refresh_slow()
        return True

    def unblock_rule(self, rule) -> bool:
        ok, err = firewall.unblock(rule)
        if not ok:
            QMessageBox.warning(self, APP, f"Couldn't remove the block.\n\n{err}")
            return False
        self.settings["blocked"] = [r for r in self.settings["blocked"] if r["name"] != rule["name"]]
        self.settings.save()
        self.sync_blocked()
        self.toast_msg(f"✓  {rule['label']} can use the internet again.")
        self.refresh_slow()
        return True


# ============================================================================ Apps page

class AppsPage:
    def build_apps(self, lay):
        lay.addWidget(page_header("Apps", "Every program on this PC that uses the internet: how much it sends and "
                                          "receives, and where to. Block anything you don't trust."))
        bar = QHBoxLayout()
        bar.setSpacing(6)
        self.app_search = search_box("Search programs…", self.refresh_apps)
        bar.addWidget(self.app_search)
        bar.addSpacing(10)
        self.app_view = "all"
        self.seg_apps = QButtonGroup(self)
        for i, (label, val) in enumerate((("All", "all"), ("Active now", "active"), ("Flagged", "flagged"),
                                          ("Blocked", "blocked"))):
            b = QPushButton(label, checkable=True)
            b.setObjectName("segment")
            b.setChecked(i == 0)
            b.clicked.connect(lambda _=False, v=val: (setattr(self, "app_view", v), self.refresh_apps()))
            self.seg_apps.addButton(b)
            bar.addWidget(b)
        bar.addStretch()
        self.apps_note = muted("", wrap=False)
        bar.addWidget(self.apps_note)
        lay.addLayout(bar)

        split = QSplitter(Qt.Orientation.Horizontal)
        self.app_tbl = make_table(["", "Program", "↓ Down", "↑ Up", "Where", "Servers", "Last active"],
                                  [30, 190, 78, 78, 165, 58])
        self.app_tbl.currentCellChanged.connect(lambda *_: self.show_app())
        self.app_tbl.cellDoubleClicked.connect(lambda *_: self.app_packets())
        split.addWidget(self.app_tbl)

        self.app_detail = panel()
        dl = QVBoxLayout(self.app_detail)
        dl.setContentsMargins(20, 16, 20, 14)
        dl.setSpacing(7)
        self.ad_title = h1("")
        self.ad_title.setWordWrap(True)
        dl.addWidget(self.ad_title)
        self.ad_path = muted("")
        self.ad_path.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        dl.addWidget(self.ad_path)
        self.ad_pills = QHBoxLayout()
        self.ad_pills.setSpacing(6)
        dl.addLayout(self.ad_pills)
        self.ad_stats = body()
        dl.addWidget(self.ad_stats)
        dl.addWidget(h2("WHERE ITS DATA GOES"))
        self.ad_share = ShareBar()
        dl.addWidget(self.ad_share)
        btns = QHBoxLayout()
        self.ad_block = QPushButton("⛔  Block internet access")
        self.ad_block.setObjectName("danger")
        self.ad_block.clicked.connect(self.app_block_toggle)
        self.ad_trust = QPushButton("♡  Trust")
        self.ad_trust.clicked.connect(self.app_trust)
        self.ad_pk = QPushButton("≡  Show packets")
        self.ad_pk.clicked.connect(self.app_packets)
        self.ad_folder = QPushButton("📂  Open file location")
        self.ad_folder.clicked.connect(lambda: self.sel_app and open_location(self.sel_app.exe))
        for b in (self.ad_block, self.ad_trust, self.ad_pk, self.ad_folder):
            btns.addWidget(b)
        btns.addStretch()
        dl.addLayout(btns)
        dl.addWidget(h2("SERVERS IT TALKED TO  ·  RIGHT-CLICK ONE TO BLOCK IT"))
        self.ad_servers = make_table(["Server", "Address", "Country", "↓ Down", "↑ Up", "Last"],
                                     [210, 120, 130, 75, 75])
        self.ad_servers.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.ad_servers.customContextMenuRequested.connect(self.server_menu)
        dl.addWidget(self.ad_servers, 1)
        credit = muted(geoip.CREDIT, wrap=False)
        credit.setStyleSheet("font-size:8pt;")
        dl.addWidget(credit)

        empty = QWidget()
        el = QVBoxLayout(empty)
        el.addStretch()
        self.app_empty = muted("Select a program on the left.")
        self.app_empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
        el.addWidget(self.app_empty)
        el.addStretch()
        self.app_stack = QStackedWidget()
        self.app_stack.addWidget(empty)
        self.app_stack.addWidget(self.app_detail)
        split.addWidget(self.app_stack)
        split.setSizes([760, 760])
        lay.addWidget(split, 1)
        self.sel_app = None

    def app_status(self, a, flagged):
        if a.exe and a.exe.lower() in self.an.blocked_apps:
            return "⛔"
        if a.key in flagged:
            return "⚠"
        if a.key in self.an.trusted:
            return "♡"
        if self.an.prior_apps and a.key not in self.an.prior_apps:
            return "✦"
        return "●" if self.now() - a.last < 10 else ""

    def refresh_apps(self):
        an = self.an
        res = an.resolver
        if res is None:
            self.apps_note.setText("Per-app info needs live capture or demo (not available for opened files).")
        elif getattr(res, "error", ""):
            self.apps_note.setText("⚠ " + res.error)
        else:
            self.apps_note.setText(f"{len(an.apps)} programs seen")
        flagged = {i.app_key for i in an.open_incidents() if i.app_key and i.severity != "LOW"}
        q = self.app_search.text().lower().strip()
        now = self.now()
        rows = sorted(an.apps.values(), key=lambda a: -a.total)
        if q:
            rows = [a for a in rows if q in f"{a.name} {a.exe} {a.image}".lower()]
        if self.app_view == "active":
            rows = [a for a in rows if now - a.last < 60]
        elif self.app_view == "flagged":
            rows = [a for a in rows if a.key in flagged]
        elif self.app_view == "blocked":
            rows = [a for a in rows if a.exe and a.exe.lower() in an.blocked_apps]
        sts = [self.app_status(a, flagged) for a in rows]
        tone = {"⛔": "#ff1744", "⚠": "#ff8a3d", "♡": GOOD, "✦": "#d6c36a", "●": CRIMSON}
        fill(self.app_tbl, [(sts[i], a.name, human(a.bytes_in), human(a.bytes_out), where(a), len(a.remotes),
                             ago(now - a.last)) for i, a in enumerate(rows)],
             keys=[a.key for a in rows],
             colors=lambda r, c: tone.get(sts[r], ASH) if c == 0 else (ASH if c in (5, 6) else None))
        if self.app_tbl.currentRow() < 0 and rows and self.sel_app is None:
            self.app_tbl.setCurrentCell(0, 1)
        self.show_app()

    def show_app(self):
        r = self.app_tbl.currentRow()
        key = self.app_tbl.item(r, 0).data(Qt.ItemDataRole.UserRole) if r >= 0 and self.app_tbl.item(r, 0) else None
        a = self.an.apps.get(key) if key else None
        self.sel_app = a
        if a is None:
            self.app_stack.setCurrentIndex(0)
            return
        self.app_stack.setCurrentIndex(1)
        now = self.now()
        self.ad_title.setText(a.name)
        self.ad_path.setText(a.exe or a.image)
        while self.ad_pills.count():
            w = self.ad_pills.takeAt(0).widget()
            if w:
                w.deleteLater()
        blocked = bool(a.exe) and a.exe.lower() in self.an.blocked_apps
        if blocked:
            self.ad_pills.addWidget(pill("BLOCKED", "#ff1744"))
        if a.key in self.an.trusted:
            self.ad_pills.addWidget(pill("TRUSTED", GOOD))
        if a.info.odd_place:
            self.ad_pills.addWidget(pill(f"RUNS FROM {a.info.odd_place.upper()}", "#ff8a3d"))
        if self.an.prior_apps and a.key not in self.an.prior_apps:
            self.ad_pills.addWidget(pill("NEW", "#d6c36a"))
        if a.info.protected:
            self.ad_pills.addWidget(pill("PART OF WINDOWS", "#b0a0a0"))
        self.ad_pills.addStretch()
        self.ad_stats.setText(f"↓ {human(a.bytes_in)}  downloaded     ↑ {human(a.bytes_out)}  uploaded\n"
                              f"{a.conns} connection{'s' if a.conns != 1 else ''} to {len(a.remotes)} "
                              f"server{'s' if len(a.remotes) != 1 else ''}   ·   first seen {ago(now - a.first)}"
                              f"   ·   last active {ago(now - a.last)}")
        self.ad_share.set_data([(geoip.name(cc), v) for cc, v in a.countries.most_common(6)])
        self.ad_block.setText("✓  Allow internet access again" if blocked else "⛔  Block internet access")
        self.ad_block.setObjectName("primary" if blocked else "danger")
        self.ad_block.style().unpolish(self.ad_block)
        self.ad_block.style().polish(self.ad_block)
        self.ad_block.setEnabled(not a.info.protected)
        self.ad_trust.setVisible(a.key not in self.an.trusted)
        self.ad_folder.setEnabled(bool(a.exe))
        srv = sorted(a.remotes.items(), key=lambda kv: -(kv[1][0] + kv[1][1]))[:300]
        fill(self.ad_servers, [(self.an.ip_names.get(ip, "—"), ip, geoip.name(v[3]) if v[3] else "?",
                                human(v[0]), human(v[1]), ago(now - v[2])) for ip, v in srv],
             keys=[ip for ip, _ in srv],
             colors=lambda r, c: ("#ff1744" if srv[r][0] in self.an.blocked_ips else CRIMSON) if c == 0
             else (ASH if c in (1, 5) else None))

    def app_block_toggle(self):
        a = self.sel_app
        if not a:
            return
        rule = self.rule_for_app(a.exe) if a.exe else None
        if rule:
            self.unblock_rule(rule)
        else:
            self.block_app(a.info)

    def app_trust(self):
        a = self.sel_app
        if a:
            self.an.trust(a.key)
            self.save_choices()
            self.toast_msg(f"♡  {a.name} is trusted: Bloodshot won't raise findings about it.")
            self.refresh_slow()

    def app_packets(self):
        a = self.sel_app
        if a:
            self.go(P_PACKETS)
            self.set_filter(f'app == "{a.name}"')

    def server_menu(self, pos):
        r = self.ad_servers.rowAt(pos.y())
        if r < 0:
            return
        ip = self.ad_servers.item(r, 0).data(Qt.ItemDataRole.UserRole)
        name = self.an.ip_names.get(ip, "")
        m = QMenu(self)
        rule = self.rule_for_ip(ip)
        if rule:
            m.addAction(f"✓  Allow {ip} again", lambda: self.unblock_rule(rule))
        else:
            m.addAction(f"⛔  Block {name or ip}", lambda: self.block_ip(ip, name or ip))
        m.addAction("≡  Show packets", lambda: (self.go(P_PACKETS), self.set_filter(f"ip.addr == {ip}")))
        m.addAction("Copy address", lambda: QApplication.clipboard().setText(ip))
        m.exec(self.ad_servers.viewport().mapToGlobal(pos))


# ============================================================================ History page

class HistoryPage:
    def build_history(self, lay):
        lay.addWidget(page_header("History", "What your PC did on the internet, day by day. Kept on this PC only, "
                                             "for 90 days."))
        nav = QHBoxLayout()
        prev = QPushButton("◀")
        prev.clicked.connect(lambda: self.history_shift(-1))
        nxt = QPushButton("▶")
        nxt.clicked.connect(lambda: self.history_shift(1))
        self.h_day_label = QLabel()
        self.h_day_label.setObjectName("h1")
        self.h_day_label.setMinimumWidth(330)
        self.h_day_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        nav.addWidget(prev)
        nav.addWidget(self.h_day_label)
        nav.addWidget(nxt)
        for label, delta in (("Today", 0), ("Yesterday", -1)):
            b = QPushButton(label)
            b.setObjectName("chip")
            b.clicked.connect(lambda _=False, d=delta: self.open_history_day(day_of(time.time() + d * 86400)))
            nav.addWidget(b)
        nav.addStretch()
        self.h_note = muted("", wrap=False)
        nav.addWidget(self.h_note)
        lay.addLayout(nav)

        top = panel()
        tl = QVBoxLayout(top)
        tl.setContentsMargins(18, 14, 18, 14)
        self.h_line = body()
        self.h_line.setStyleSheet("font-size:11.5pt; background:transparent;")
        tl.addWidget(self.h_line)
        tiles = QGridLayout()
        self.h_down, self.h_up, self.h_apps, self.h_find = Tile("DOWNLOADED"), Tile("UPLOADED"), Tile("PROGRAMS"), \
            Tile("FINDINGS")
        for i, t in enumerate((self.h_down, self.h_up, self.h_apps, self.h_find)):
            tiles.addWidget(t, 0, i)
        tl.addLayout(tiles)
        tl.addWidget(h2("ACTIVITY BY HOUR"))
        self.h_bars = HourBars()
        tl.addWidget(self.h_bars)
        lay.addWidget(top, 3)

        row = QHBoxLayout()
        row.setSpacing(12)
        left = panel()
        ll = QVBoxLayout(left)
        ll.setContentsMargins(14, 12, 14, 12)
        ll.addWidget(h2("PROGRAMS"))
        self.h_apps_tbl = make_table(["Program", "↓ Down", "↑ Up", "Share"], [260, 90, 90])
        ll.addWidget(self.h_apps_tbl)
        row.addWidget(left, 5)
        right = panel()
        rl = QVBoxLayout(right)
        rl.setContentsMargins(14, 12, 14, 12)
        rl.addWidget(h2("NEW THIS DAY"))
        self.h_new = make_table(["Time", "What"], [70])
        rl.addWidget(self.h_new)
        rl.addWidget(h2("FINDINGS"))
        self.h_find_tbl = make_table(["Time", "Risk", "Finding"], [70, 80])
        rl.addWidget(self.h_find_tbl)
        row.addWidget(right, 4)
        lay.addLayout(row, 4)
        self.h_day = day_of(time.time())

    def history_shift(self, d):
        t0, _ = day_bounds(self.h_day)
        self.open_history_day(day_of(t0 + 12 * 3600 + d * 86400))

    def open_history_day(self, day):
        if day > day_of(time.time()):
            return
        self.h_day = day
        self.go(P_HISTORY)
        self.refresh_history()

    def refresh_history(self):
        hist = self.hist
        today = day_of(time.time())
        t0, t1 = day_bounds(self.h_day)
        nice = time.strftime("%A %d %B", time.localtime(t0))
        rel = {today: "Today", day_of(time.time() - 86400): "Yesterday"}.get(self.h_day, "")
        self.h_day_label.setText(f"{rel} · {nice}" if rel else nice)
        if hist is None:
            self.h_note.setText("History is recorded while Bloodshot watches your connection (not for opened files).")
            for t in (self.h_down, self.h_up, self.h_apps, self.h_find):
                t.set("–")
            self.h_line.setText("Nothing recorded.")
            return
        self.h_note.setText("demo data (separate from your real history)" if hist.path.endswith("demo.sqlite") else "")
        self.flush_history()
        s = hist.summary(t0, t1)
        self.h_line.setText(one_liner(s) if s["apps"] else "Nothing recorded on this day.")
        self.h_down.set(human(s["total_in"]))
        self.h_up.set(human(s["total_out"]))
        self.h_apps.set(str(len(s["apps"])))
        serious = sum(f[3] in ("HIGH", "MED") for f in s["findings"])
        self.h_find.set(str(len(s["findings"])), alarm=serious > 0)
        self.h_bars.set_data(s["hours"])
        total = (s["total_in"] + s["total_out"]) or 1
        fill(self.h_apps_tbl, [(name, human(bi), human(bo), f"{100 * (bi + bo) / total:.0f}%")
                               for _, name, _, bi, bo in s["apps"][:200]],
             colors=lambda r, c: CRIMSON if c == 0 else None)
        news = [(f[3], f"✦ New program: {f[1]}") for f in s["new_apps"]] + \
               [(f[3], f"⌖ {f[1]} → {geoip.name(f[2])} (first time)") for f in s["new_countries"]]
        news.sort()
        fill(self.h_new, [(time.strftime("%H:%M", time.localtime(t)), w) for t, w in news],
             colors=lambda r, c: ASH if c == 0 else None)
        fl = s["findings"]
        fill(self.h_find_tbl, [(time.strftime("%H:%M", time.localtime(f[1])), f[3], f[5]) for f in fl],
             colors=lambda r, c: ASH if c == 0 else (SEV_COLOR.get(fl[r][3]) if c == 1 else None))

    def flush_history(self):
        h = self.an.history
        if h is None:
            return
        for inc in self.an.incidents.values():
            if inc.wall_first:
                h.finding(inc)
        h.flush()


# ============================================================================ Blocked page

class BlockedPage:
    def build_blocked(self, lay):
        lay.addWidget(page_header("Blocked", "Programs and addresses Bloodshot blocked in Windows Defender Firewall. "
                                             "Blocks stay on even when Bloodshot is closed."))
        bar = QHBoxLayout()
        b1 = QPushButton("✓  Allow selected again")
        b1.setObjectName("primary")
        b1.clicked.connect(self.unblock_selected)
        b2 = QPushButton("Allow everything again")
        b2.clicked.connect(self.unblock_all)
        bar.addWidget(b1)
        bar.addWidget(b2)
        bar.addStretch()
        self.blk_note = muted("", wrap=False)
        bar.addWidget(self.blk_note)
        lay.addLayout(bar)
        self.blk_tbl = make_table(["What", "Type", "Blocked", "Since"], [260, 90, 520])
        lay.addWidget(self.blk_tbl, 1)
        self.blk_empty = muted("Nothing is blocked. Use “Block” on the Apps page, on a finding, or on a server.")
        lay.addWidget(self.blk_empty)

    def refresh_blocked(self):
        rules = sorted(self.settings["blocked"], key=lambda r: -r["ts"])
        ok, why = firewall.supported()
        self.blk_note.setText("" if ok else "⚠ " + why)
        fill(self.blk_tbl, [(r["label"], "Program" if r["kind"] == "app" else "Address", r["target"],
                             time.strftime("%d %b %H:%M", time.localtime(r["ts"]))) for r in rules],
             keys=[r["name"] for r in rules], colors=lambda r, c: "#ff1744" if c == 0 else (ASH if c == 3 else None))
        self.blk_empty.setVisible(not rules)

    def unblock_selected(self):
        r = self.blk_tbl.currentRow()
        if r < 0:
            self.toast_msg("Select a row first.")
            return
        name = self.blk_tbl.item(r, 0).data(Qt.ItemDataRole.UserRole)
        rule = next((x for x in self.settings["blocked"] if x["name"] == name), None)
        if rule:
            self.unblock_rule(rule)

    def unblock_all(self):
        rules = list(self.settings["blocked"])
        if not rules or QMessageBox.question(self, APP, f"Remove all {len(rules)} blocks?") != \
                QMessageBox.StandardButton.Yes:
            return
        for r in rules:
            firewall.unblock(r)
        self.settings["blocked"] = []
        self.settings.save()
        self.sync_blocked()
        self.toast_msg("✓  Everything is allowed again.")
        self.refresh_slow()


# ============================================================================ tray, notifications, summaries

class TrayMode:
    def make_actions(self):
        """Settings actions shared by the ⚙ menu and the tray menu (created before any page)."""
        self.really_quit = False
        self.tray = None
        self._tray_click = None
        self.tray_alert = None
        self.act_autostart = QAction("Start with Windows (in the tray)", self, checkable=True)
        self.act_autostart.setChecked(autostart.enabled())
        self.act_autostart.toggled.connect(self.set_autostart)
        self.act_tray_close = QAction("Keep watching in the tray when I close the window", self, checkable=True)
        self.act_tray_close.setChecked(bool(self.settings["close_to_tray"]))
        self.act_tray_close.toggled.connect(lambda on: (self.settings.__setitem__("close_to_tray", on),
                                                        self.settings.save()))
        self.profile_group = QActionGroup(self)
        self.profile_actions = {}
        for name, desc in (("Quiet", "high risk only"), ("Balanced", "high + medium"), ("Paranoid", "everything")):
            a = QAction(f"{name}  ·  {desc}", self, checkable=True)
            a.setChecked(name == self.profile)
            a.triggered.connect(lambda _=False, n=name: self.set_profile(n))
            self.profile_group.addAction(a)
            self.profile_actions[name] = a

    def setup_tray(self):
        if not QSystemTrayIcon.isSystemTrayAvailable():
            return
        self.tray = QSystemTrayIcon(tray_icon(False), self)
        menu = QMenu()
        menu.addAction("◉  Open Bloodshot", self.show_from_tray)
        menu.addAction("◷  Today's summary", lambda: (self.show_from_tray(), self.open_history_day(day_of(time.time()))))
        self.act_pause = menu.addAction("⏸  Pause watching", self.toggle_pause)
        menu.addSeparator()
        sub = menu.addMenu("Pop-up alerts")
        for a in self.profile_actions.values():
            sub.addAction(a)
        menu.addAction(self.act_autostart)
        menu.addAction(self.act_tray_close)
        menu.addSeparator()
        menu.addAction("✖  Quit Bloodshot", self.quit_app)
        self.tray_menu = menu
        self.tray.setContextMenu(menu)
        self.tray.activated.connect(self.on_tray_activated)
        self.tray.messageClicked.connect(self.on_tray_message)
        self.update_tray()
        self.tray.show()

    def build_gear(self):
        b = QToolButton()
        b.setText("⚙")
        b.setToolTip("Settings")
        b.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        b.setStyleSheet("QToolButton { font-size: 15pt; padding: 2px 8px; border: none; background: transparent; }"
                        "QToolButton::menu-indicator { image: none; }")
        m = QMenu(b)
        m.addAction(self.act_autostart)
        m.addAction(self.act_tray_close)
        sub = m.addMenu("Pop-up alerts")
        for a in self.profile_actions.values():
            sub.addAction(a)
        m.addSeparator()
        m.addAction("Update country database now", self.update_geo)
        m.addAction("About Bloodshot", self.about)
        b.setMenu(m)
        return b

    def set_profile(self, name):
        self.profile = name
        self.settings["profile"] = name
        self.settings.save()
        if name in self.profile_actions:
            self.profile_actions[name].setChecked(True)
        i = self.prof.findData(name)
        if i >= 0 and self.prof.currentIndex() != i:
            self.prof.setCurrentIndex(i)

    def set_autostart(self, on):
        QApplication.setOverrideCursor(QCursor(Qt.CursorShape.WaitCursor))
        try:
            ok, err = autostart.enable() if on else autostart.disable()
        finally:
            QApplication.restoreOverrideCursor()
        if not ok:
            self.act_autostart.blockSignals(True)
            self.act_autostart.setChecked(not on)
            self.act_autostart.blockSignals(False)
            QMessageBox.warning(self, APP, f"Couldn't change “Start with Windows”.\n\n{err}")
        else:
            self.toast_msg("✓  Bloodshot will start in the tray when you log in." if on else
                           "Bloodshot won't start with Windows anymore.")

    def update_geo(self):
        self.toast_msg("Downloading the country database in the background…")
        import threading

        def run():
            ok = geoip._download(log=lambda *_: None)
            if ok:
                geoip._load()
        threading.Thread(target=run, daemon=True).start()

    def about(self):
        QMessageBox.about(self, APP, "<b>Bloodshot Capture</b><br>Network monitor and packet analyzer.<br><br>"
                                     f"Country data: {geoip.CREDIT}, licensed CC BY 4.0.<br>"
                                     "Packet capture: Npcap / libpcap via Scapy.<br><br>"
                                     "Only monitor networks you own or have permission to monitor.")

    def update_tray(self):
        if not self.tray:
            return
        opens = self.an.open_incidents()
        alert = any(i.severity in ("HIGH", "MED") and not i.seen for i in opens)
        if alert != self.tray_alert:
            self.tray_alert = alert
            self.tray.setIcon(tray_icon(alert))
        state = "paused" if self.source and self.source.paused else ("watching" if self.source else "stopped")
        tip = f"Bloodshot · {state}"
        if opens:
            tip += f" · {len(opens)} open finding{'s' if len(opens) > 1 else ''}"
        self.tray.setToolTip(tip[:120])
        if hasattr(self, "act_pause"):
            self.act_pause.setText("▶  Resume watching" if self.source and self.source.paused else "⏸  Pause watching")

    def on_tray_activated(self, reason):
        if reason in (QSystemTrayIcon.ActivationReason.Trigger, QSystemTrayIcon.ActivationReason.DoubleClick):
            if self.isVisible() and not self.isMinimized() and self.isActiveWindow():
                self.hide()
                self.mark_seen()
            else:
                self.show_from_tray()

    def on_tray_message(self):
        self.show_from_tray()
        if self._tray_click:
            self._tray_click()

    def window_hidden(self) -> bool:
        return not self.isVisible() or self.isMinimized()

    def notify(self, title: str, text: str, on_click=None, alert=True) -> bool:
        """Desktop notification when the window isn't on screen. Returns False if it wasn't shown."""
        if not self.tray or not self.window_hidden():
            return False
        self._tray_click = on_click
        icon = QSystemTrayIcon.MessageIcon.Warning if alert else QSystemTrayIcon.MessageIcon.Information
        self.tray.showMessage(title, text, icon, 9000)
        return True

    def show_from_tray(self):
        was_hidden = self.window_hidden()
        self.showNormal()
        self.raise_()
        self.activateWindow()
        if was_hidden:
            self.check_away()

    def quit_app(self):
        self.really_quit = True
        self.close()
        QApplication.quit()

    def hide_to_tray(self) -> bool:
        """Called from closeEvent. True if we hid instead of quitting."""
        if self.really_quit or not self.tray or not self.settings["close_to_tray"]:
            return False
        self.hide()
        self.mark_seen()
        if not self.settings["tray_hint_shown"]:
            self.settings["tray_hint_shown"] = True
            self.settings.save()
            self.tray.showMessage("Bloodshot is still watching",
                                  "It lives in the tray by the clock. Click the eye to open it, right-click to quit.",
                                  QSystemTrayIcon.MessageIcon.Information, 8000)
        return True

    # ---------------------------------------------------------------- summaries
    def build_away_banner(self):
        f = QFrame()
        f.setObjectName("panel")
        f.setStyleSheet("QFrame#panel { border-color: #8b0019; background: #12050a; }")
        lay = QHBoxLayout(f)
        lay.setContentsMargins(16, 10, 10, 10)
        self.away_title = h2("WHILE YOU WERE AWAY")
        col = QVBoxLayout()
        col.addWidget(self.away_title)
        self.away_text = body()
        col.addWidget(self.away_text)
        lay.addLayout(col, 1)
        b = QPushButton("Open history")
        b.clicked.connect(lambda: self.open_history_day(self.away_day))
        lay.addWidget(b)
        x = QPushButton("✕")
        x.setFixedWidth(34)
        x.clicked.connect(f.hide)
        lay.addWidget(x)
        f.hide()
        self.away_banner = f
        self.away_day = day_of(time.time())
        return f

    def show_banner(self, title, text, day):
        self.away_title.setText(title)
        self.away_text.setText(text)
        self.away_day = day
        self.away_banner.show()
        self.go(P_OVERVIEW)

    def mark_seen(self):
        self.settings["last_seen"] = time.time()
        self.settings.save()

    def check_away(self):
        last = float(self.settings["last_seen"] or 0)
        now = time.time()
        if self.hist and last and now - last > 20 * 60:
            self.flush_history()
            s = self.hist.summary(last, now)
            if s["apps"] or s["findings"]:
                hours = (now - last) / 3600
                dur = f"{hours:.0f} h" if hours >= 1.5 else f"{(now - last) / 60:.0f} min"
                self.show_banner(f"WHILE YOU WERE AWAY  ·  {dur}", one_liner(s), day_of(now))
        self.mark_seen()

    def periodic(self):
        """Every minute: remember the user is here, send the morning summary, keep history tidy."""
        if not self.window_hidden() and self.isActiveWindow():
            self.mark_seen()
        today = day_of(time.time())
        if self.hist and self.settings["last_summary_day"] != today and time.localtime().tm_hour >= 8:
            self.settings["last_summary_day"] = today
            self.settings.save()
            y = day_of(time.time() - 86400)
            self.flush_history()
            s = self.hist.summary(*day_bounds(y))
            if s["apps"]:
                text = one_liner(s)
                if not self.notify("Yesterday on your PC", text, lambda: self.open_history_day(y), alert=False):
                    self.show_banner("YESTERDAY ON YOUR PC", text, y)
            self.hist.prune()


def nav_badge_color(opens):
    return QColor("#ff2a50") if any(i.severity == "HIGH" for i in opens) else QColor(ASH)


__all__ = ["AppsPage", "HistoryPage", "BlockedPage", "TrayMode", "Blocking", "PAGES", "ICONS", "P_OVERVIEW",
           "P_APPS", "P_FINDINGS", "P_HISTORY", "P_PACKETS", "P_DEVICES", "P_CONVS", "P_DNS", "P_PROTO", "P_BLOCKED",
           "where", "is_ip"]
