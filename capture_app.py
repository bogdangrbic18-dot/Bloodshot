"""
BLOODSHOT // CAPTURE  -  desktop packet analyzer with a living eye.

    python capture_app.py            watch your internet connection (asks for Administrator, needs Npcap)
    python capture_app.py --demo     simulated traffic, no admin needed
    python capture_app.py --read x.pcap

    python capture_app.py --tray     start hidden in the system tray
    python capture_app.py --autostart on|off      start with Windows (in the tray)

Pages (left sidebar, or Ctrl+1..9, Ctrl+0):
    Overview       health score, the eye, what needs your attention
    Apps           which program talks to whom and where (country), block / allow
    Findings       grouped incidents in plain English, with resolve / trust / ignore / block
    History        day by day: what your PC did, new programs, findings
    Packets        the full Wireshark-style packet list, dissection and hex
    Devices        everything seen on the LAN, mark devices as trusted
    Conversations  who talks to whom
    DNS & Web      lookups and websites (TLS SNI)
    Protocols      protocol mix
    Blocked        everything blocked in Windows Firewall, with undo

Only capture on networks you own or have permission to monitor.
"""
from __future__ import annotations

import argparse
import os
import sys
import time

from PySide6.QtCore import QPoint, Qt, QTimer
from PySide6.QtGui import QColor, QIcon, QKeySequence, QShortcut
from PySide6.QtWidgets import (QAbstractItemView, QApplication, QButtonGroup, QCheckBox, QComboBox, QFileDialog,
                               QFrame, QGridLayout, QHBoxLayout, QHeaderView, QLabel, QLineEdit, QListWidget,
                               QListWidgetItem, QMainWindow, QMenu, QMessageBox, QPushButton, QScrollArea,
                               QSplitter, QStackedWidget, QTableView, QTableWidget, QTableWidgetItem, QTextEdit,
                               QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget)

import apps as appmod
import capture_engine as ce
import geoip
from appdata import Settings
from features import (ICONS, P_APPS, P_BLOCKED, P_CONVS, P_DEVICES, P_DNS, P_FINDINGS, P_HISTORY, P_OVERVIEW,
                      P_PACKETS, P_PROTO, PAGES, AppsPage, BlockedPage, Blocking, HistoryPage, TrayMode, is_ip, where)
from history import History, human
from ui_widgets import (APP, ASH, BLOOD, BONE, CRIMSON, GOOD, QSS, SEV_COLOR, SEV_NAME, ClickLabel, EyeWidget,
                        HealthGauge, IncidentCard, IOGraph, PacketModel, ProtoBars, StreamDialog, Tile, ago, body,
                        fill, h1, h2, human_bytes, is_admin, list_interfaces, make_table, mono, muted, page_header,
                        panel, pill, search_box)



class MainWindow(QMainWindow, AppsPage, HistoryPage, BlockedPage, TrayMode, Blocking):
    def __init__(self, start_source: str = "demo", read_path: str | None = None):
        super().__init__()
        self.setWindowTitle(APP)
        self.resize(1600, 980)
        self.an = ce.Analyzer()
        self.source: ce.Source | None = None
        self.source_label = ""
        self.pred = lambda r: True
        self.filter_text = ""
        self.rate_hist: list[tuple[float, int, int]] = []
        self.selected: ce.Rec | None = None
        self.sel_inc: ce.Incident | None = None
        self.settings = Settings()
        self.profile = self.settings["profile"] if self.settings["profile"] in ce.PROFILES else "Balanced"
        self.tracker = None
        self.hist = None
        self.histories: dict[str, History] = {}
        geoip.start()
        self.make_actions()
        self.toast_queue: list[ce.Incident] = []
        self.last_toast = 0.0
        self.cards_version = -1
        self.cards_built_at = 0.0
        self.inc_status = "open"
        self.inc_sev = "ALL"
        self.started_at = time.time()
        self.warned_empty = False
        self.need_admin = False

        central = QWidget()
        self.setCentralWidget(central)
        root = QVBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)
        root.addWidget(self.build_topbar())
        main = QHBoxLayout()
        main.setContentsMargins(0, 0, 0, 0)
        main.setSpacing(0)
        root.addLayout(main, 1)

        self.nav = QListWidget()
        self.nav.setObjectName("nav")
        self.nav.setFixedWidth(210)
        for icon, name in zip(ICONS, PAGES):
            self.nav.addItem(QListWidgetItem(f"{icon}   {name}"))
        main.addWidget(self.nav)

        self.stack = QStackedWidget()
        for build in (self.build_overview, self.build_apps, self.build_findings, self.build_history,
                      self.build_packets, self.build_devices, self.build_convs, self.build_dnsweb,
                      self.build_protocols, self.build_blocked):
            wrap = QWidget()
            lay = QVBoxLayout(wrap)
            lay.setContentsMargins(22, 18, 22, 16)
            lay.setSpacing(12)
            build(lay)
            self.stack.addWidget(wrap)
        main.addWidget(self.stack, 1)

        self.toast = ClickLabel(central, lambda: self.go(P_FINDINGS))
        self.toast.setObjectName("toast")
        self.toast.hide()
        self.toast_timer = QTimer(self, singleShot=True)
        self.toast_timer.timeout.connect(self.toast.hide)
        self.statusBar().hide()

        self.nav.currentRowChanged.connect(self.go)
        self.nav.setCurrentRow(0)

        self.pump_timer = QTimer(self)
        self.pump_timer.timeout.connect(self.pump)
        self.pump_timer.start(100)
        self.slow_timer = QTimer(self)
        self.slow_timer.timeout.connect(self.refresh_slow)
        self.slow_timer.start(1000)
        self.hist_timer = QTimer(self)
        self.hist_timer.timeout.connect(self.flush_history)
        self.hist_timer.start(10000)
        self.minute_timer = QTimer(self)
        self.minute_timer.timeout.connect(self.periodic)
        self.minute_timer.start(60000)
        self.setup_tray()

        QShortcut(QKeySequence("Ctrl+F"), self, activated=lambda: (self.go(P_PACKETS), self.filter.setFocus()))
        QShortcut(QKeySequence("Ctrl+E"), self, activated=self.toggle_capture)
        QShortcut(QKeySequence("Ctrl+S"), self, activated=self.save)
        QShortcut(QKeySequence("Ctrl+O"), self, activated=self.open_file)
        QShortcut(QKeySequence("Space"), self.table, activated=self.toggle_pause)
        for i in range(len(PAGES)):
            QShortcut(QKeySequence(f"Ctrl+{(i + 1) % 10}"), self, activated=lambda i=i: self.go(i))

        self.need_admin = False
        if read_path:
            self.start(ce.FileSource(read_path), f"file · {os.path.basename(read_path)}")
        elif start_source == "demo" or self.combo.itemData(0)[0] != "live":
            self.combo.setCurrentIndex(self.combo.findData(("demo", None)))
            self.toggle_capture()
        else:
            self.combo.setCurrentIndex(0)                  # ★ adapter = your internet connection
            if is_admin():
                self.toggle_capture()
            else:
                self.need_admin = True                     # UAC was declined: explain instead of nagging

    # ================================================================== top bar
    def build_topbar(self):
        f = QFrame()
        f.setObjectName("topbar")
        f.setFixedHeight(58)
        lay = QHBoxLayout(f)
        lay.setContentsMargins(18, 8, 14, 8)
        lay.setSpacing(8)
        brand = QLabel("BLOODSHOT")
        brand.setObjectName("brand")
        brand.setFixedWidth(178)
        lay.addWidget(brand)
        self.combo = QComboBox()
        for name, desc in list_interfaces():           # ★ your internet connection comes first
            self.combo.addItem(f"⌁  {desc}", ("live", name))
        self.combo.addItem("◉  Demo traffic (simulated)", ("demo", None))
        self.combo.addItem("📂  Open capture file…", ("file", None))
        self.combo.setMinimumWidth(320)
        self.combo.activated.connect(self.on_source_picked)
        lay.addWidget(self.combo)
        self.btn_start = QPushButton("▶  Start")
        self.btn_start.setObjectName("primary")
        self.btn_start.setMinimumWidth(96)
        self.btn_start.clicked.connect(self.toggle_capture)
        self.btn_pause = QPushButton("⏸  Pause", checkable=True)
        self.btn_pause.clicked.connect(self.toggle_pause)
        btn_open = QPushButton("📂  Open")
        btn_open.clicked.connect(self.open_file)
        btn_save = QPushButton("💾  Save")
        btn_save.clicked.connect(self.save)
        for b in (self.btn_start, self.btn_pause, btn_open, btn_save):
            lay.addWidget(b)
        lay.addSpacing(14)
        self.state = QLabel()
        self.state.setObjectName("state")
        lay.addWidget(self.state, 1)
        lay.addWidget(self.build_gear())
        self.btn_admin = QPushButton("🛡  Run as Administrator")
        self.btn_admin.setObjectName("admin")
        self.btn_admin.setToolTip("Live capture needs Administrator rights and Npcap (npcap.com)")
        self.btn_admin.clicked.connect(self.relaunch_admin)
        self.btn_admin.setVisible(not is_admin())
        lay.addWidget(self.btn_admin)
        return f

    def go(self, i: int):
        if self.nav.currentRow() != i:
            self.nav.setCurrentRow(i)      # re-enters go() through the signal
            return
        self.stack.setCurrentIndex(i)
        self.cards_version = -1
        self._hist_drawn = 0
        self.refresh_slow()

    # ================================================================== overview
    def build_overview(self, lay):
        lay.addWidget(self.build_away_banner())
        hero = panel()
        hl = QHBoxLayout(hero)
        hl.setContentsMargins(0, 0, 22, 0)
        hl.setSpacing(18)
        self.eye = EyeWidget(cols=200, rows=70, scale=0.9)
        self.eye.setMinimumHeight(300)
        hl.addWidget(self.eye, 6)
        side = QVBoxLayout()
        side.setContentsMargins(0, 20, 0, 18)
        side.setSpacing(10)
        top = QHBoxLayout()
        self.gauge = HealthGauge()
        top.addWidget(self.gauge)
        words = QVBoxLayout()
        words.addStretch()
        self.ov_head = h1("All quiet")
        self.ov_sub = muted("")
        words.addWidget(self.ov_head)
        words.addWidget(self.ov_sub)
        words.addStretch()
        top.addLayout(words, 1)
        side.addLayout(top)
        tiles = QGridLayout()
        tiles.setSpacing(8)
        self.t_pkts, self.t_rate, self.t_data = Tile("PACKETS"), Tile("PACKETS / S"), Tile("DATA")
        self.t_dev, self.t_sites, self.t_open = Tile("DEVICES"), Tile("PROGRAMS ONLINE"), Tile("OPEN FINDINGS")
        for i, t in enumerate((self.t_pkts, self.t_rate, self.t_data, self.t_dev, self.t_sites, self.t_open)):
            tiles.addWidget(t, i // 3, i % 3)
        side.addLayout(tiles)
        hl.addLayout(side, 5)
        lay.addWidget(hero, 5)

        row = QHBoxLayout()
        row.setSpacing(12)
        att = panel()
        al = QVBoxLayout(att)
        al.setContentsMargins(16, 14, 16, 14)
        hdr = QHBoxLayout()
        hdr.addWidget(h2("NEEDS YOUR ATTENTION"))
        hdr.addStretch()
        more = QPushButton("All findings  →")
        more.setObjectName("chip")
        more.clicked.connect(lambda: self.go(P_FINDINGS))
        hdr.addWidget(more)
        al.addLayout(hdr)
        self.att_box = QVBoxLayout()
        self.att_box.setSpacing(7)
        al.addLayout(self.att_box)
        al.addStretch()
        row.addWidget(att, 5)

        right = panel()
        rl = QVBoxLayout(right)
        rl.setContentsMargins(16, 14, 16, 14)
        rl.addWidget(h2("TRAFFIC  ·  LAST 90 SECONDS"))
        self.io = IOGraph()
        self.io.setMinimumHeight(110)
        rl.addWidget(self.io, 1)
        hdr2 = QHBoxLayout()
        hdr2.addWidget(h2("BUSIEST PROGRAMS"))
        hdr2.addStretch()
        all_apps = QPushButton("All apps  →")
        all_apps.setObjectName("chip")
        all_apps.clicked.connect(lambda: self.go(P_APPS))
        hdr2.addWidget(all_apps)
        rl.addLayout(hdr2)
        self.ov_top = make_table(["Program", "↓ / ↑", "Where"], [210, 150])
        self.ov_top.cellDoubleClicked.connect(self.ov_open_app)
        self.ov_top.setMaximumHeight(170)
        rl.addWidget(self.ov_top)
        row.addWidget(right, 4)
        lay.addLayout(row, 4)

    def refresh_overview(self):
        an = self.an
        opens = an.open_incidents()
        self.gauge.set_score(an.health())
        high = [i for i in opens if i.severity == "HIGH"]
        if self.need_admin and self.source is None:
            head = "Needs Administrator"
            sub = ("Watching your internet traffic needs Administrator rights. Click  🛡 Run as Administrator  "
                   "at the top right and choose Yes.")
        elif not an.recs and isinstance(self.source, ce.LiveCapture):
            head = "Listening…"
            sub = ("No packets yet. If this stays empty, pick the ★ adapter in the drop-down at the top and press "
                   "Stop, then Start.")
        elif not an.recs:
            head, sub = "Waiting for traffic", "Press Start to begin watching."
        elif self.learning_left() > 0 and not opens:
            head = "Learning your network"
            sub = (f"For the first {ce.LEARN_SECONDS}s Bloodshot learns which devices are normal. "
                   f"{self.learning_left():.0f}s to go.")
        elif not opens:
            head, sub = "All quiet", "Nothing needs your attention. The eye keeps watching."
        elif high:
            head = f"{len(high)} serious issue{'s' if len(high) > 1 else ''}"
            sub = "Open one below: each explains what happened and what to do."
        else:
            head = f"{len(opens)} thing{'s' if len(opens) > 1 else ''} to review"
            sub = "Nothing urgent. Resolve or trust them once you've had a look."
        self.ov_head.setText(head)
        self.ov_sub.setText(sub)

        while self.att_box.count():
            w = self.att_box.takeAt(0).widget()
            if w:
                w.deleteLater()
        now = self.now()
        if opens:
            for inc in opens[:4]:
                self.att_box.addWidget(IncidentCard(inc, now, self.open_incident, compact=True))
            if len(opens) > 4:
                self.att_box.addWidget(muted(f"+ {len(opens) - 4} more in Findings"))
        else:
            ok = body("✓  Nothing to review right now.")
            ok.setStyleSheet(f"color:{GOOD}; font-size:11pt; padding:18px 4px; background:transparent;")
            self.att_box.addWidget(ok)

        now_s = int(an.recs[-1].t) if an.recs else 0
        self.io.set_data([(an.io.get(s, [0, 0, 0])[0], an.io.get(s, [0, 0, 0])[2]) for s in range(now_s - 89, now_s + 1)])
        if an.apps:
            top = sorted(an.apps.values(), key=lambda a: -a.total)[:6]
            fill(self.ov_top, [(a.name, f"{human(a.bytes_in)} / {human(a.bytes_out)}", where(a)) for a in top],
                 keys=[a.key for a in top], colors=lambda r, c: CRIMSON if c == 0 else (ASH if c == 1 else None))
        else:
            sites = sorted(an.tls.items(), key=lambda kv: -kv[1][3])[:6]
            fill(self.ov_top, [(sni, f"{v[3]} connections", geoip.name(geoip.country(v[1]))) for sni, v in sites],
                 colors=lambda r, c: CRIMSON if c == 0 else (ASH if c == 1 else None))

    def ov_open_app(self, row, _col):
        key = self.ov_top.item(row, 0).data(Qt.ItemDataRole.UserRole)
        if key:
            self.go(P_APPS)
            for r in range(self.app_tbl.rowCount()):
                if self.app_tbl.item(r, 0).data(Qt.ItemDataRole.UserRole) == key:
                    self.app_tbl.setCurrentCell(r, 1)
                    break

    def save_choices(self):
        self.settings["trusted"] = sorted(self.an.trusted)
        self.settings["ignored_kinds"] = sorted(self.an.ignored_kinds)
        self.settings.save()

    # ================================================================== packets
    def build_packets(self, lay):
        bar = QHBoxLayout()
        self.filter = QLineEdit()
        self.filter.setPlaceholderText("Filter   ·   tls && ip.addr == 142.250.74.46   ·   dns or arp   ·   "
                                       "info contains \"github\"   (Enter to apply)")
        self.filter.setToolTip(
            "<b>Display filter syntax</b><br>"
            "protocols: tcp udp dns mdns http tls quic arp icmp ssdp ip ipv6 alert<br>"
            "fields: ip.src ip.dst ip.addr port tcp.port udp.port sport dport len proto info frame sev<br>"
            "operators: == != &gt; &lt; &gt;= &lt;= contains<br>"
            "logic: and or not  &amp;&amp; || !  ( )")
        self.filter.textChanged.connect(self.validate_filter)
        self.filter.returnPressed.connect(self.apply_filter)
        bar.addWidget(self.filter, 1)
        apply = QPushButton("Apply")
        apply.clicked.connect(self.apply_filter)
        bar.addWidget(apply)
        for label, expr in (("TLS", "tls"), ("DNS", "dns"), ("HTTP", "http"), ("ARP", "arp"),
                            ("● Flagged", "alert"), ("Clear", "")):
            b = QPushButton(label)
            b.setObjectName("chip")
            b.clicked.connect(lambda _=False, e=expr: self.set_filter(e))
            bar.addWidget(b)
        self.chk_scroll = QCheckBox("Follow live")
        self.chk_scroll.setChecked(True)
        bar.addWidget(self.chk_scroll)
        lay.addLayout(bar)

        split = QSplitter(Qt.Orientation.Vertical)
        self.model = PacketModel(self.an)
        self.table = QTableView()
        self.table.setModel(self.model)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(21)
        self.table.setShowGrid(False)
        self.table.setAlternatingRowColors(True)
        self.table.setWordWrap(False)
        for i, wd in enumerate((26, 64, 92, 140, 140, 150, 78, 60)):
            self.table.setColumnWidth(i, wd)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.selectionModel().currentRowChanged.connect(self.on_select)
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self.table_menu)
        self.table.doubleClicked.connect(lambda _: self.follow_stream())
        self.table.verticalScrollBar().valueChanged.connect(self.on_scroll)
        split.addWidget(self.table)
        bottom = QSplitter(Qt.Orientation.Horizontal)
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["Packet details"])
        self.tree.currentItemChanged.connect(self.on_tree_select)
        self.hex = QTextEdit(readOnly=True)
        self.hex.setLineWrapMode(QTextEdit.LineWrapMode.NoWrap)
        bottom.addWidget(self.tree)
        bottom.addWidget(self.hex)
        bottom.setSizes([700, 600])
        split.addWidget(bottom)
        split.setSizes([560, 320])
        lay.addWidget(split, 1)
        self.pk_status = muted("", wrap=False)
        lay.addWidget(self.pk_status)

    # ================================================================== findings
    def build_findings(self, lay):
        lay.addWidget(page_header(
            "Findings", "Similar events are grouped into one finding. Open one to see what it means and what to do. "
                        "Resolve it when you're done, or trust things you recognise so they stay quiet."))
        bar = QHBoxLayout()
        bar.setSpacing(6)
        self.seg_status = QButtonGroup(self)
        for i, (label, val) in enumerate((("Open", "open"), ("Resolved", "resolved"), ("All", "all"))):
            b = QPushButton(label, checkable=True)
            b.setObjectName("segment")
            b.setChecked(i == 0)
            b.clicked.connect(lambda _=False, v=val: self.set_inc_filter(status=v))
            self.seg_status.addButton(b)
            bar.addWidget(b)
        bar.addSpacing(18)
        self.seg_sev = QButtonGroup(self)
        for i, (label, val) in enumerate((("Any risk", "ALL"), ("High", "HIGH"), ("Medium", "MED"), ("Low", "LOW"))):
            b = QPushButton(label, checkable=True)
            b.setObjectName("segment")
            b.setChecked(i == 0)
            b.clicked.connect(lambda _=False, v=val: self.set_inc_filter(sev=v))
            self.seg_sev.addButton(b)
            bar.addWidget(b)
        bar.addStretch()
        bar.addWidget(muted("Pop-up alerts:", wrap=False))
        self.prof = QComboBox()
        self.prof.addItem("Quiet  ·  high risk only", "Quiet")
        self.prof.addItem("Balanced  ·  high + medium", "Balanced")
        self.prof.addItem("Paranoid  ·  everything", "Paranoid")
        self.prof.setCurrentIndex(max(0, self.prof.findData(self.profile)))
        self.prof.currentIndexChanged.connect(lambda _: self.set_profile(self.prof.currentData()))
        bar.addWidget(self.prof)
        res_all = QPushButton("✓  Resolve all")
        res_all.clicked.connect(self.resolve_all)
        bar.addWidget(res_all)
        lay.addLayout(bar)

        split = QSplitter(Qt.Orientation.Horizontal)
        self.card_scroll = QScrollArea()
        self.card_scroll.setWidgetResizable(True)
        holder = QWidget()
        self.card_box = QVBoxLayout(holder)
        self.card_box.setContentsMargins(0, 0, 8, 0)
        self.card_box.setSpacing(8)
        self.card_box.addStretch()
        self.card_scroll.setWidget(holder)
        self.card_scroll.setMinimumWidth(430)
        split.addWidget(self.card_scroll)

        self.detail = panel()
        dl = QVBoxLayout(self.detail)
        dl.setContentsMargins(22, 18, 22, 18)
        dl.setSpacing(8)
        head = QHBoxLayout()
        self.d_icon = QLabel()
        head.addWidget(self.d_icon)
        self.d_title = h1("")
        self.d_title.setWordWrap(True)
        head.addWidget(self.d_title, 1)
        dl.addLayout(head)
        self.d_pills = QHBoxLayout()
        self.d_pills.setSpacing(6)
        dl.addLayout(self.d_pills)
        self.d_meta = muted("")
        dl.addWidget(self.d_meta)
        dl.addSpacing(4)
        self.d_sections = {}
        for key, label in (("what", "WHAT HAPPENED"), ("why", "WHY IT MATTERS"), ("todo", "WHAT TO DO")):
            dl.addWidget(h2(label))
            self.d_sections[key] = body()
            dl.addWidget(self.d_sections[key])
            dl.addSpacing(2)
        dl.addWidget(h2("LATEST EVENT"))
        self.d_latest = body()
        self.d_latest.setFont(mono(9))
        dl.addWidget(self.d_latest)
        btns = QHBoxLayout()
        self.b_resolve = QPushButton("✓  Mark resolved")
        self.b_resolve.setObjectName("primary")
        self.b_resolve.clicked.connect(self.inc_resolve)
        self.b_trust = QPushButton("♡  Trust")
        self.b_trust.clicked.connect(self.inc_trust)
        self.b_ignore = QPushButton("🔕  Ignore this type")
        self.b_ignore.clicked.connect(self.inc_ignore)
        self.b_show = QPushButton("≡  Show packets")
        self.b_show.clicked.connect(self.inc_show_packets)
        self.b_block = QPushButton("⛔  Block")
        self.b_block.setObjectName("danger")
        self.b_block.clicked.connect(self.inc_block)
        for b in (self.b_resolve, self.b_block, self.b_trust, self.b_ignore, self.b_show):
            btns.addWidget(b)
        btns.addStretch()
        dl.addLayout(btns)
        dl.addWidget(h2("EVIDENCE  ·  DOUBLE-CLICK TO OPEN THE PACKET"))
        self.evidence = make_table(["No.", "Time", "Source", "Destination", "Proto", "Info"], [60, 80, 130, 130, 60])
        self.evidence.cellDoubleClicked.connect(self.evidence_open)
        dl.addWidget(self.evidence, 1)

        self.empty = QWidget()
        el = QVBoxLayout(self.empty)
        el.addStretch()
        big = QLabel("◉")
        big.setAlignment(Qt.AlignmentFlag.AlignCenter)
        big.setStyleSheet(f"color:{BLOOD}; font-size:60pt; background:transparent;")
        el.addWidget(big)
        self.empty_text = muted("Select a finding on the left.")
        self.empty_text.setAlignment(Qt.AlignmentFlag.AlignCenter)
        el.addWidget(self.empty_text)
        el.addStretch()
        self.detail_stack = QStackedWidget()
        self.detail_stack.addWidget(self.empty)
        self.detail_stack.addWidget(self.detail)
        split.addWidget(self.detail_stack)
        split.setSizes([520, 900])
        lay.addWidget(split, 1)

    def set_inc_filter(self, status=None, sev=None):
        if status:
            self.inc_status = status
        if sev:
            self.inc_sev = sev
        self.cards_version = -1
        self.refresh_findings()

    def visible_incidents(self):
        incs = list(self.an.incidents.values())
        if self.inc_status != "all":
            incs = [i for i in incs if i.status == self.inc_status]
        if self.inc_sev != "ALL":
            incs = [i for i in incs if i.severity == self.inc_sev]
        return sorted(incs, key=lambda i: (i.status != "open", -ce.SEV_RANK[i.severity], -i.last))

    def refresh_findings(self):
        now = time.time()
        if self.cards_version == self.an.version and now - self.cards_built_at < 5:
            return
        self.cards_version, self.cards_built_at = self.an.version, now
        pos = self.card_scroll.verticalScrollBar().value()
        holder = QWidget()
        self.card_box = QVBoxLayout(holder)
        self.card_box.setContentsMargins(0, 0, 8, 0)
        self.card_box.setSpacing(8)
        incs = self.visible_incidents()
        t = self.now()
        for inc in incs:
            card = IncidentCard(inc, t, self.open_incident)
            card.set_selected(inc is self.sel_inc)
            self.card_box.addWidget(card)
        if not incs:
            msg = {"open": "✓  No open findings. Nice and quiet.",
                   "resolved": "Nothing resolved yet.", "all": "No findings yet."}[self.inc_status]
            lab = muted(msg)
            lab.setStyleSheet("padding:24px 6px; font-size:11pt;")
            self.card_box.addWidget(lab)
        self.card_box.addStretch(1)
        self.card_scroll.setWidget(holder)
        QTimer.singleShot(0, lambda: self.card_scroll.verticalScrollBar().setValue(pos))
        if self.sel_inc is not None:
            self.show_incident(self.sel_inc)
        else:
            self.detail_stack.setCurrentIndex(0)
            self.empty_text.setText("Select a finding on the left." if incs else "Nothing to show.")

    def open_incident(self, inc: ce.Incident):
        self.sel_inc = inc
        inc.seen = True
        self.cards_version = -1
        if self.inc_status != "all" and inc.status != self.inc_status:
            self.seg_status.buttons()[2].setChecked(True)
            self.inc_status = "all"
        if self.inc_sev != "ALL" and inc.severity != self.inc_sev:
            self.seg_sev.buttons()[0].setChecked(True)
            self.inc_sev = "ALL"
        if self.stack.currentIndex() != P_FINDINGS:
            self.go(P_FINDINGS)
        else:
            self.refresh_findings()
        self.update_nav()

    def show_incident(self, inc: ce.Incident):
        self.detail_stack.setCurrentIndex(1)
        info = ce.KIND_INFO[inc.kind]
        col = SEV_COLOR[inc.severity] if inc.status == "open" else ASH
        self.d_icon.setText(info["icon"])
        self.d_icon.setStyleSheet(f"font-size:26pt; color:{col}; background:transparent;")
        self.d_title.setText(inc.title)
        while self.d_pills.count():
            w = self.d_pills.takeAt(0).widget()
            if w:
                w.deleteLater()
        self.d_pills.addWidget(pill(SEV_NAME[inc.severity], SEV_COLOR[inc.severity]))
        self.d_pills.addWidget(pill("OPEN" if inc.status == "open" else "RESOLVED ✓",
                                    "#ff2a50" if inc.status == "open" else GOOD))
        self.d_pills.addWidget(pill(f"{inc.count} EVENT{'S' if inc.count != 1 else ''}", "#b0a0a0"))
        if inc.subject in self.an.trusted:
            self.d_pills.addWidget(pill("TRUSTED", GOOD))
        self.d_pills.addStretch()
        t = self.now()
        self.d_meta.setText(f"About: {inc.subject}   ·   first seen {ago(t - inc.first)}   ·   "
                            f"last seen {ago(t - inc.last)}")
        for key, lab in self.d_sections.items():
            lab.setText(inc.text(key))
        self.d_latest.setText(inc.detail)
        self.b_resolve.setEnabled(inc.status == "open")
        app = self.an.apps.get(inc.app_key) if inc.app_key else None
        who = app.name if app else inc.subject
        self.b_trust.setText(f"♡  Trust {who[:22]}")
        self.b_trust.setVisible(inc.subject not in ("", "web") and (inc.app_key or inc.subject) not in self.an.trusted)
        if app:
            blocked = bool(app.exe) and app.exe.lower() in self.an.blocked_apps
            self.b_block.setText(f"⛔  Block {app.name[:22]}" if not blocked else "⛔  Blocked")
            self.b_block.setEnabled(not blocked and not app.info.protected)
            self.b_block.setVisible(True)
        elif is_ip(inc.subject):
            blocked = inc.subject in self.an.blocked_ips
            self.b_block.setText(f"⛔  Block {inc.subject}" if not blocked else "⛔  Blocked")
            self.b_block.setEnabled(not blocked)
            self.b_block.setVisible(True)
        else:
            self.b_block.setVisible(False)
        self.b_ignore.setText(f"🔕  Ignore all “{inc.kind.title()}”")
        self.b_ignore.setEnabled(inc.kind not in self.an.ignored_kinds)
        nos = inc.nos[-300:][::-1]
        recs = [self.an.recs[n - 1] for n in nos if 0 < n <= len(self.an.recs)]
        fill(self.evidence, [(r.no, f"{r.t:.3f}", r.src, r.dst, r.proto, r.info) for r in recs],
             keys=[r.no for r in recs], colors=lambda r, c: ASH if c < 2 else None)

    def inc_resolve(self):
        if self.sel_inc:
            self.an.resolve(self.sel_inc)
            self.toast_msg("✓  Resolved. It will reopen if it happens again.")
            self.after_inc_action()

    def inc_trust(self):
        if self.sel_inc and self.sel_inc.subject:
            inc = self.sel_inc
            subj = inc.app_key or inc.subject
            self.an.trust(subj)
            self.save_choices()
            app = self.an.apps.get(inc.app_key) if inc.app_key else None
            self.toast_msg(f"♡  {app.name if app else subj} is trusted and won't be flagged again.")
            self.after_inc_action()

    def inc_block(self):
        inc = self.sel_inc
        if not inc:
            return
        app = self.an.apps.get(inc.app_key) if inc.app_key else None
        done = self.block_app(app.info) if app else (self.block_ip(inc.subject, inc.title) if is_ip(inc.subject)
                                                    else False)
        if done:
            self.an.resolve(inc)
            self.after_inc_action()

    def inc_ignore(self):
        if not self.sel_inc:
            return
        kind = self.sel_inc.kind
        ans = QMessageBox.question(self, APP, f"Stop flagging every “{kind.title()}” finding?\n\n"
                                              "(You can turn it back on from the ⚙ menu → Reset ignored findings.)")
        if ans == QMessageBox.StandardButton.Yes:
            self.an.ignore_kind(kind)
            self.save_choices()
            self.toast_msg(f"🔕  Ignoring “{kind.title()}” findings.")
            self.after_inc_action()

    def resolve_all(self):
        opens = self.an.open_incidents()
        if not opens:
            return
        for inc in opens:
            self.an.resolve(inc)
        self.toast_msg(f"✓  Resolved {len(opens)} finding{'s' if len(opens) > 1 else ''}.")
        self.after_inc_action()

    def after_inc_action(self):
        if self.sel_inc and self.inc_status == "open" and self.sel_inc.status != "open":
            nxt = [i for i in self.visible_incidents() if i is not self.sel_inc]
            self.sel_inc = nxt[0] if nxt else None
            if self.sel_inc:
                self.sel_inc.seen = True
        self.cards_version = -1
        self.refresh_slow()

    def inc_show_packets(self):
        if not self.sel_inc:
            return
        no = self.sel_inc.nos[-1]
        self.go(P_PACKETS)
        self.set_filter("alert")
        self.jump_to_packet(no)

    def evidence_open(self, row, _col):
        no = self.evidence.item(row, 0).data(Qt.ItemDataRole.UserRole)
        if no:
            self.go(P_PACKETS)
            self.jump_to_packet(no)

    # ================================================================== devices
    def build_devices(self, lay):
        lay.addWidget(page_header("Devices", "Every device seen on your local network. Trust the ones you "
                                             "recognise and they will never be flagged. Double-click to see its packets."))
        bar = QHBoxLayout()
        self.dev_search = search_box("Search maker, MAC or IP…", self.refresh_devices)
        bar.addWidget(self.dev_search)
        bar.addStretch()
        b1 = QPushButton("♡  Trust selected")
        b1.clicked.connect(lambda: self.dev_trust(True))
        b2 = QPushButton("Untrust")
        b2.clicked.connect(lambda: self.dev_trust(False))
        bar.addWidget(b1)
        bar.addWidget(b2)
        lay.addLayout(bar)
        self.devices = make_table(["Status", "Maker", "MAC address", "IP addresses", "Packets", "Data",
                                   "First seen", "Last seen"], [110, 170, 150, 220, 80, 90, 90])
        self.devices.cellDoubleClicked.connect(self.dev_filter)
        lay.addWidget(self.devices, 1)

    def refresh_devices(self):
        an = self.an
        q = self.dev_search.text().lower().strip()
        devs = sorted(an.devices.values(), key=lambda d: -d.bytes)
        if q:
            devs = [d for d in devs if q in f"{d.mac} {d.vendor} {' '.join(d.ips)}".lower()]
        devs = devs[:500]
        flagged = {i.subject for i in an.open_incidents()}

        def status(d):
            if d.mac in an.trusted:
                return "♡ trusted"
            if d.mac in flagged or any(ip in flagged for ip in d.ips):
                return "⚠ flagged"
            if d.first > ce.LEARN_SECONDS:
                return "● new"
            return "known"
        sts = [status(d) for d in devs]
        tone = {"♡": GOOD, "⚠": "#ff1744", "●": "#ff8a3d"}
        fill(self.devices, [(sts[i], d.vendor if d.vendor and d.vendor != "unknown" else "—", d.mac, ", ".join(sorted(d.ips)) or "-", f"{d.pkts:,}",
                             human_bytes(d.bytes), f"{d.first:.0f}s", ago(self.now() - d.last))
                            for i, d in enumerate(devs)], keys=[d.mac for d in devs],
             colors=lambda r, c: tone.get(sts[r][0], ASH) if c == 0 else
             ((CRIMSON if devs[r].vendor not in ("", "unknown") else ASH) if c == 1 else None))

    def dev_trust(self, on: bool):
        r = self.devices.currentRow()
        if r < 0:
            self.toast_msg("Select a device first.")
            return
        mac = self.devices.item(r, 0).data(Qt.ItemDataRole.UserRole)
        dev = self.an.devices.get(mac)
        for subj in [mac] + sorted(dev.ips if dev else []):
            (self.an.trust if on else self.an.untrust)(subj)
        self.save_choices()
        self.toast_msg(f"♡  {mac} is trusted." if on else f"{mac} is no longer trusted.")
        self.refresh_slow()

    def dev_filter(self, row, _col):
        mac = self.devices.item(row, 0).data(Qt.ItemDataRole.UserRole)
        dev = self.an.devices.get(mac)
        ips = sorted(ip for ip in (dev.ips if dev else []) if ip.count(".") == 3)
        if ips:
            self.go(P_PACKETS)
            self.set_filter(" || ".join(f"ip.addr == {ip}" for ip in ips))

    # ================================================================== conversations
    def build_convs(self, lay):
        lay.addWidget(page_header("Conversations", "Who is talking to whom. Double-click one to see its packets."))
        self.conv_search = search_box("Search address or app…", self.refresh_convs)
        lay.addWidget(self.conv_search)
        self.convs = make_table(["Proto", "Endpoint A", "Endpoint B", "Packets", "Data", "Duration", "App"],
                                [70, 220, 220, 80, 90, 80])
        self.convs.cellDoubleClicked.connect(self.filter_conv)
        lay.addWidget(self.convs, 1)

    def refresh_convs(self):
        q = self.conv_search.text().lower().strip()
        cs = sorted(self.an.convs.values(), key=lambda c: -c.bytes)
        if q:
            cs = [c for c in cs if q in f"{c.a} {c.b} {c.label} {c.proto}".lower()]
        cs = cs[:500]
        fill(self.convs, [(c.proto, c.a, c.b, f"{c.pkts:,}", human_bytes(c.bytes), f"{c.end - c.start:.1f}s",
                           c.label) for c in cs], keys=[c.key for c in cs],
             colors=lambda r, c: CRIMSON if c == 0 else None)

    def filter_conv(self, row, _col):
        key = self.convs.item(row, 0).data(Qt.ItemDataRole.UserRole)
        if not key:
            return
        (a, pa), (b, pb) = key[1], key[2]
        self.go(P_PACKETS)
        self.set_filter(f"ip.addr == {a} && ip.addr == {b}" + (f" && port == {pa} && port == {pb}" if pa else ""))

    # ================================================================== dns & web
    def build_dnsweb(self, lay):
        lay.addWidget(page_header("DNS & Web", "Which names your devices look up, and which websites they "
                                               "connect to (read from the encrypted connection's server name)."))
        row = QHBoxLayout()
        row.setSpacing(12)
        for which in ("web", "dns"):
            p = panel()
            pl = QVBoxLayout(p)
            pl.setContentsMargins(14, 12, 14, 12)
            hdr = QHBoxLayout()
            hdr.addWidget(h2("WEBSITES" if which == "web" else "DNS LOOKUPS"))
            hdr.addStretch()
            box = search_box("Search…", self.refresh_dnsweb)
            hdr.addWidget(box)
            pl.addLayout(hdr)
            if which == "web":
                self.web_search = box
                self.sites = make_table(["Website", "Server", "Client", "Conns", "First seen"], [230, 120, 110, 60])
                pl.addWidget(self.sites, 1)
            else:
                self.dns_search = box
                self.dns_tbl = make_table(["Time", "Client", "Name", "Type", "Answer"], [70, 110, 230, 50])
                pl.addWidget(self.dns_tbl, 1)
            row.addWidget(p, 1)
        lay.addLayout(row, 1)

    def refresh_dnsweb(self):
        q = self.web_search.text().lower().strip()
        ss = sorted(self.an.tls.items(), key=lambda kv: -kv[1][3])
        if q:
            ss = [kv for kv in ss if q in f"{kv[0]} {kv[1][1]} {kv[1][2]}".lower()]
        fill(self.sites, [(sni, v[1], v[2], str(v[3]), f"{v[0]:.1f}s") for sni, v in ss[:400]],
             colors=lambda r, c: CRIMSON if c == 0 else None)
        q = self.dns_search.text().lower().strip()
        ds = self.an.dns[::-1]
        if q:
            ds = [d for d in ds if q in f"{d[2]} {d[3]} {d[5]}".lower()]
        fill(self.dns_tbl, [(f"{t:.2f}", cl, qn, ty, a or "…") for t, no, cl, qn, ty, a in ds[:400]],
             colors=lambda r, c: ASH if c == 0 else (CRIMSON if c == 2 else None))

    # ================================================================== protocols
    def build_protocols(self, lay):
        lay.addWidget(page_header("Protocols", "The mix of traffic on the wire, by packet count."))
        p = panel()
        pl = QVBoxLayout(p)
        pl.setContentsMargins(18, 14, 18, 14)
        self.protobars = ProtoBars()
        pl.addWidget(self.protobars)
        pl.addStretch()
        lay.addWidget(p, 1)

    # ================================================================== capture control
    def toggle_capture(self):
        if self.source is not None:
            self.stop()
            return
        kind, iface = self.combo.currentData()
        if kind == "file":
            self.open_file()
            return
        if kind == "live":
            if not is_admin():
                ans = QMessageBox.question(self, APP, "Live capture needs Administrator rights (and Npcap).\n\n"
                                           "Restart Bloodshot as Administrator now?")
                if ans == QMessageBox.StandardButton.Yes:
                    self.relaunch_admin()
                return
            self.need_admin = False
            self.start(ce.LiveCapture(iface), "live · " + self.combo.currentText()[3:].split("  ·  ")[0].lstrip("★ "))
        else:
            self.start(ce.DemoTraffic(), "demo traffic")

    def on_source_picked(self, _i):
        """Picking another adapter (or demo) while capturing switches to it right away."""
        if self.source is not None and self.combo.currentData()[0] != "file":
            self.stop()
            self.toggle_capture()

    def start(self, src: ce.Source, label: str):
        self.clear()
        self.source = src
        self.source_label = label
        an = self.an
        if isinstance(src, ce.DemoTraffic):
            an.resolver = appmod.DemoResolver(src.app_ports, src.local_ips)
            self.hist = self.history_db("history-demo.sqlite")
        elif isinstance(src, ce.LiveCapture):
            self.tracker = appmod.ProcessTracker().start()
            an.resolver = self.tracker
            self.hist = self.history_db("history.sqlite")
        else:
            self.hist = None                       # opened files aren't added to your history
        an.history = self.hist
        if self.hist:
            an.known_apps = set(self.hist.known_apps)
            an.prior_apps = set(self.hist.known_apps)
            an.known_countries = set(self.hist.known_countries)
        src.start()
        self.started_at = time.time()
        self.warned_empty = False
        self.btn_start.setText("■  Stop")
        self.btn_pause.setChecked(False)

    def history_db(self, name):
        if name not in self.histories:
            try:
                self.histories[name] = History(name)
            except Exception as e:  # noqa: BLE001
                self.toast_msg(f"History unavailable: {e}")
                return None
        return self.histories[name]

    def stop(self):
        if self.source:
            self.source.stop()
        if self.tracker:
            self.tracker.stop()
            self.tracker = None
        self.flush_history()
        self.source = None
        self.btn_start.setText("▶  Start")

    def toggle_pause(self):
        if self.source:
            self.source.paused = not self.source.paused
            self.btn_pause.setChecked(self.source.paused)

    def clear(self):
        self.flush_history()
        an = ce.Analyzer()
        an.trusted |= self.an.trusted | set(self.settings["trusted"])   # keep the user's choices
        an.ignored_kinds |= self.an.ignored_kinds | set(self.settings["ignored_kinds"])
        self.an = an
        self.sync_blocked()
        self.sel_app = None
        self.model.an = an
        self.model.reset([])
        self.tree.clear()
        self.hex.clear()
        self.selected = None
        self.sel_inc = None
        self.toast_queue.clear()
        self.cards_version = -1
        self.refresh_slow()

    def relaunch_admin(self):
        if sys.platform != "win32":
            QMessageBox.information(self, APP, "Run this app with sudo to capture live traffic.")
            return
        import ctypes
        if getattr(sys, "frozen", False):
            exe, args = sys.executable, "--no-elevate"
        else:
            exe, args = sys.executable, f'"{os.path.abspath(__file__)}" --no-elevate'
        if ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, args, os.getcwd(), 1) > 32:
            QApplication.quit()

    def now(self) -> float:
        """Capture-relative 'now', so 'x ago' also works for opened files."""
        return self.an.recs[-1].t if self.an.recs else 0.0

    def learning_left(self) -> float:
        return max(0.0, ce.LEARN_SECONDS - self.now())

    # ================================================================== data pump
    def pump(self):
        src = self.source
        if src is not None and src.error:
            self.toast_msg("✖  " + src.error, 8000)
            self.stop()
            return
        new_rows, out, new_incs = [], 0, []
        if src is not None:
            for _ in range(3000):
                try:
                    pkt = src.q.get_nowait()
                except Exception:  # noqa: BLE001
                    break
                rec, alerts = self.an.add(pkt)
                out += rec.outbound
                if self.pred(rec):
                    new_rows.append(rec.no - 1)
                new_incs += [a.incident for a in alerts if getattr(a, "new_incident", False)]
        if new_rows:
            self.model.append(new_rows)
            if self.chk_scroll.isChecked() and self.stack.currentIndex() == P_PACKETS:
                self.table.scrollToBottom()
        now = time.time()
        self.rate_hist.append((now, len(new_rows), out))
        self.rate_hist = [x for x in self.rate_hist if now - x[0] < 2]
        pkts = sum(x[1] for x in self.rate_hist)
        self.eye.traffic(sum(x[2] for x in self.rate_hist) / pkts if pkts else 0.5, pkts / 2)
        for inc in new_incs:
            self.eye.alarm(inc.severity)
            if ce.SEV_RANK[inc.severity] >= ce.PROFILES[self.profile] and inc not in self.toast_queue:
                self.toast_queue.append(inc)
        if self.toast_queue and now - self.last_toast > 4:
            self.flush_toasts()

    def flush_toasts(self):
        q = [i for i in self.toast_queue if i.status == "open"]
        self.toast_queue.clear()
        if not q:
            return
        self.last_toast = time.time()
        if self.window_hidden():                       # in the tray: a desktop notification instead
            inc = q[0]
            if len(q) == 1:
                self.notify(f"Bloodshot · {inc.title}", inc.text("what"), lambda: self.open_incident(inc))
            else:
                self.notify(f"Bloodshot · {len(q)} new findings", "  ·  ".join(i.title for i in q[:3]),
                            lambda: self.go(P_FINDINGS))
            return
        if len(q) == 1:
            inc = q[0]
            self.toast_msg(f"{ce.KIND_INFO[inc.kind]['icon']}  {inc.title}   ·   click to review", 6000)
            self.toast.on_click = lambda: self.open_incident(inc)
        else:
            self.toast_msg(f"⚠  {len(q)} new findings   ·   click to review", 6000)
            self.toast.on_click = lambda: self.go(P_FINDINGS)

    def toast_msg(self, text: str, ms: int = 4500):
        self.toast.on_click = lambda: None
        self.toast.setText(text)
        self.toast.adjustSize()
        self.place_toast()
        self.toast.show()
        self.toast.raise_()
        self.toast_timer.start(ms)

    def place_toast(self):
        cw = self.centralWidget()
        self.toast.move(cw.width() - self.toast.width() - 26, cw.height() - self.toast.height() - 26)

    def on_scroll(self, v):
        sb = self.table.verticalScrollBar()
        if v < sb.maximum() - 2 and self.chk_scroll.isChecked() and self.table.underMouse():
            self.chk_scroll.setChecked(False)

    # ================================================================== slow refresh
    def update_nav(self):
        opens = self.an.open_incidents()
        unseen = sum(not i.seen for i in opens)
        it = self.nav.item(2)
        it.setText("⚠   Findings" + (f"   ({len(opens)})" if opens else "") + ("  •" if unseen else ""))
        it.setForeground(QColor("#ff2a50") if any(i.severity == "HIGH" for i in opens) else QColor(ASH))

    def refresh_slow(self):
        an = self.an
        now_s = int(an.recs[-1].t) if an.recs else 0
        pps = an.io.get(now_s - 1, [0])[0] if an.recs else 0
        opens = an.open_incidents()
        self.t_pkts.set(f"{len(an.recs):,}")
        self.t_rate.set(f"{pps:,}")
        self.t_data.set(human_bytes(an.bytes))
        self.t_dev.set(str(len(an.devices)))
        self.t_sites.set(str(sum(self.now() - a.last < 60 for a in an.apps.values())) if an.apps
                         else str(len(an.tls)))
        self.t_open.set(str(len(opens)), alarm=any(i.severity == "HIGH" for i in opens))
        self.eye.floor = 0.55 if any(i.severity == "HIGH" for i in opens) else (0.2 if opens else 0.0)
        self.update_nav()

        live = isinstance(self.source, ce.LiveCapture)
        if live and not an.recs and not self.warned_empty and time.time() - self.started_at > 8:
            self.warned_empty = True
            QMessageBox.warning(self, APP, "No packets on this adapter yet.\n\n"
                                "• Pick the adapter marked ★ (your internet connection) in the drop-down at the "
                                "top, then press Stop and Start.\n"
                                "• Make sure Npcap is installed (npcap.com) and Bloodshot runs as Administrator.\n"
                                "• Open a website so there is some traffic.")
        if self.source is None:
            state = "○  stopped"
        elif self.source.paused:
            state = "⏸  paused"
        else:
            state = "●  watching"
        bits = [state, self.source_label, f"{len(an.recs):,} packets"]
        if an.recs and self.source is not None and self.learning_left() > 0:
            bits.append(f"learning your network… {self.learning_left():.0f}s")
        self.state.setText("   ·   ".join(b for b in bits if b))
        self.pk_status.setText(f"{len(self.model.rows):,} of {len(an.recs):,} packets shown"
                               + (f"   ·   filter: {self.filter_text}" if self.filter_text else "")
                               + "   ·   right-click a packet for options, double-click to follow its stream")

        self.update_tray()
        page = self.stack.currentIndex()
        if page == P_OVERVIEW:
            self.refresh_overview()
        elif page == P_APPS:
            self.refresh_apps()
        elif page == P_FINDINGS:
            self.refresh_findings()
        elif page == P_HISTORY:
            if time.time() - getattr(self, "_hist_drawn", 0) > 10:
                self._hist_drawn = time.time()
                self.refresh_history()
        elif page == P_DEVICES:
            self.refresh_devices()
        elif page == P_CONVS:
            self.refresh_convs()
        elif page == P_DNS:
            self.refresh_dnsweb()
        elif page == P_PROTO:
            self.protobars.set_data(an.protos.most_common(14))
        elif page == P_BLOCKED:
            self.refresh_blocked()

    # ================================================================== filter
    def validate_filter(self, text):
        try:
            ce.compile_filter(text)
            state = "good" if text.strip() else ""
        except ce.FilterError:
            state = "bad"
        self.filter.setProperty("state", state)
        self.filter.style().unpolish(self.filter)
        self.filter.style().polish(self.filter)

    def set_filter(self, expr):
        self.filter.setText(expr)
        self.apply_filter()

    def apply_filter(self):
        text = self.filter.text()
        try:
            self.pred = ce.compile_filter(text)
        except ce.FilterError as e:
            self.toast_msg(f"✖  bad filter: {e}", 3500)
            return
        self.filter_text = text.strip()
        keep = self.selected.no - 1 if self.selected else None
        rows = [i for i, r in enumerate(self.an.recs) if self.pred(r)]
        self.model.reset(rows)
        if keep is not None and keep in rows:
            self.select_row(rows.index(keep))
        elif self.chk_scroll.isChecked():
            self.table.scrollToBottom()
        self.refresh_slow()

    # ================================================================== selection / details
    def select_row(self, row):
        idx = self.model.index(row, 1)
        self.table.setCurrentIndex(idx)
        self.table.scrollTo(idx, QAbstractItemView.ScrollHint.PositionAtCenter)

    def jump_to_packet(self, no: int):
        try:
            row = self.model.rows.index(no - 1)
        except ValueError:
            self.set_filter("")
            row = self.model.rows.index(no - 1)
        self.chk_scroll.setChecked(False)
        self.select_row(row)

    def on_select(self, cur, _prev):
        if not cur.isValid():
            return
        rec = self.model.rec(cur.row())
        self.selected = rec
        self.show_details(rec)

    def incident_of(self, rec):
        return next((i for i in self.an.incidents.values() if rec.no in i.nos), None)

    def show_details(self, rec: ce.Rec):
        self.tree.clear()
        pkt = rec.pkt
        raw = bytes(pkt)
        if rec.alert:
            inc = self.incident_of(rec)
            a = QTreeWidgetItem([f"⚠  {inc.title if inc else rec.alert}   (right-click → Open finding)"])
            a.setForeground(0, QColor(SEV_COLOR.get(rec.sev, "#ff1744")))
            a.setFont(0, mono(9, True))
            self.tree.addTopLevelItem(a)
        top = QTreeWidgetItem([f"Frame {rec.no}: {rec.length} bytes, captured at {rec.t:.6f}s"])
        top.setForeground(0, QColor(BONE))
        top.setData(0, Qt.ItemDataRole.UserRole, (0, len(raw)))
        QTreeWidgetItem(top, [f"Protocols in frame: {' → '.join(l.__name__ for l in pkt.layers())}"]).setForeground(0, QColor(ASH))
        QTreeWidgetItem(top, [f"Conversation: {' ⇄ '.join(f'{h}:{p}' if p else h for h, p in self.an.conv_key(rec)[1:])}"]).setForeground(0, QColor(ASH))
        self.tree.addTopLevelItem(top)
        layer = pkt
        while layer is not None and layer.name != "NoPayload":
            lb = len(bytes(layer))
            start = len(raw) - lb
            plen = len(bytes(layer.payload)) if layer.payload is not None else 0
            rng = (start, start + max(1, lb - plen))
            if layer.name in ("Raw", "Padding"):
                rng = (start, start + lb)
            it = QTreeWidgetItem([self.layer_title(layer, rec)])
            it.setForeground(0, QColor(CRIMSON))
            it.setFont(0, mono(9, True))
            it.setData(0, Qt.ItemDataRole.UserRole, rng)
            for f in layer.fields_desc:
                try:
                    val = layer.getfieldval(f.name)
                    shown = f.i2repr(layer, val)
                except Exception:  # noqa: BLE001
                    val, shown = None, "?"
                if isinstance(val, bytes) and len(val) > 64:
                    shown = val[:64].hex() + f"… ({len(val)} bytes)"
                if f.name == "load" and isinstance(val, bytes):
                    printable = "".join(chr(b) if 32 <= b < 127 else "." for b in val[:96])
                    QTreeWidgetItem(it, [f"text: {printable}"]).setForeground(0, QColor(ASH))
                ch = QTreeWidgetItem(it, [f"{f.name}: {shown}"])
                ch.setForeground(0, QColor(BONE))
                ch.setData(0, Qt.ItemDataRole.UserRole, rng)
            self.tree.addTopLevelItem(it)
            it.setExpanded(layer.name not in ("Raw", "Padding", "Ethernet"))
            layer = layer.payload
        self.render_hex(raw, None)

    @staticmethod
    def layer_title(layer, rec) -> str:
        n, g = layer.name, layer.getfieldval
        try:
            if n == "Ethernet":
                return f"Ethernet II, Src: {g('src')} ({ce.vendor(g('src'))}), Dst: {g('dst')}"
            if n == "IP":
                return f"Internet Protocol Version 4, Src: {g('src')}, Dst: {g('dst')}, TTL: {g('ttl')}"
            if n == "IPv6":
                return f"Internet Protocol Version 6, Src: {g('src')}, Dst: {g('dst')}"
            if n == "TCP":
                return f"Transmission Control Protocol, Src Port: {g('sport')}, Dst Port: {g('dport')}, Flags: {g('flags')}"
            if n == "UDP":
                return f"User Datagram Protocol, Src Port: {g('sport')}, Dst Port: {g('dport')}"
            if n == "DNS":
                return "Domain Name System (" + ("response" if g("qr") else "query") + ")"
            if n == "ARP":
                return "Address Resolution Protocol (" + ("reply" if g("op") == 2 else "request") + ")"
            if n == "ICMP":
                return f"Internet Control Message Protocol (type {g('type')})"
            if n == "Raw":
                proto = rec.proto if rec.proto not in ("TCP", "UDP", "IPv4") else "Data"
                return f"{proto} payload ({len(g('load'))} bytes)"
        except Exception:  # noqa: BLE001
            pass
        return n

    def on_tree_select(self, cur, _prev):
        if cur is None or self.selected is None:
            return
        rng = cur.data(0, Qt.ItemDataRole.UserRole)
        self.render_hex(bytes(self.selected.pkt), rng)

    def render_hex(self, data: bytes, rng):
        import html
        lo, hi = rng if rng else (-1, -1)
        out = []
        for off in range(0, min(len(data), 4096), 16):
            chunk = data[off:off + 16]
            hx, asc = [], []
            for i, b in enumerate(chunk):
                on = lo <= off + i < hi
                st = f"background:{BLOOD};color:#ffffff;" if on else f"color:{BONE};"
                hx.append(f"<span style='{st}'>{b:02x}</span>")
                c = chr(b) if 32 <= b < 127 else "·"
                asc.append(f"<span style='{'background:' + BLOOD + ';color:#fff;' if on else 'color:' + ASH + ';'}'>"
                           f"{html.escape(c)}</span>")
                if i == 7:
                    hx.append(" ")
            pad = "&nbsp;" * (3 * (16 - len(chunk)) + (1 if len(chunk) <= 8 else 0))
            out.append(f"<span style='color:{CRIMSON}'>{off:04x}</span>&nbsp;&nbsp;" + " ".join(hx) + pad +
                       "&nbsp;&nbsp;&nbsp;" + "".join(asc))
        self.hex.setHtml("<div style='font-family:Cascadia Mono,Consolas,DejaVu Sans Mono;white-space:pre'>"
                         + "<br>".join(out) + "</div>")

    # ================================================================== menus & actions
    def table_menu(self, pos: QPoint):
        idx = self.table.indexAt(pos)
        if not idx.isValid():
            return
        self.table.setCurrentIndex(idx)
        r = self.model.rec(idx.row())
        m = QMenu(self)
        m.addAction(f"⇄  Follow {('TCP' if 'tcp' in r.layers else 'UDP')} stream",
                    self.follow_stream).setEnabled(r.sport is not None)
        inc = self.incident_of(r) if r.alert else None
        if inc:
            m.addAction("⚠  Open finding", lambda: self.open_incident(inc))
        m.addSeparator()
        sub = m.addMenu("Filter on")
        ipish = r.src.count(".") == 3
        sub.addAction(f"Source  {r.src}", lambda: self.set_filter(f"ip.src == {r.src}" if ipish else f"{r.src}"))
        sub.addAction(f"Destination  {r.dst}", lambda: self.set_filter(f"ip.dst == {r.dst}" if ipish else f"{r.dst}"))
        sub.addAction(f"Protocol  {r.proto}", lambda: self.set_filter(r.proto.split("v")[0].lower()))
        if r.sport is not None:
            sub.addAction("This conversation", lambda: self.set_filter(
                f"ip.addr == {r.src} && ip.addr == {r.dst} && port == {r.sport} && port == {r.dport}"))
        sub.addAction(f"Hide {r.proto}", lambda: self.set_filter(f"not {r.proto.split('v')[0].lower()}"))
        m.addSeparator()
        m.addAction("Copy summary", lambda: QApplication.clipboard().setText(
            f"{r.no}\t{r.t:.6f}\t{r.src}\t{r.dst}\t{r.proto}\t{r.length}\t{r.info}"))
        m.addAction("Copy bytes as hex", lambda: QApplication.clipboard().setText(bytes(r.pkt).hex()))
        m.exec(self.table.viewport().mapToGlobal(pos))

    def follow_stream(self):
        if self.selected is None or self.selected.sport is None:
            return
        StreamDialog(self, self.an, self.selected).exec()

    def save(self):
        if not self.model.rows:
            self.toast_msg("Nothing to save yet", 2500)
            return
        os.makedirs("captures", exist_ok=True)
        path, _ = QFileDialog.getSaveFileName(self, "Save capture", os.path.join(
            "captures", time.strftime("bloodshot_%Y%m%d_%H%M%S.pcap")), "pcap (*.pcap)")
        if not path:
            return
        from scapy.all import wrpcap
        wrpcap(path, [self.an.recs[i].pkt for i in self.model.rows])
        self.toast_msg(f"💾  Saved {len(self.model.rows):,} packets → {os.path.basename(path)}  (opens in Wireshark too)")

    def open_file(self):
        path, _ = QFileDialog.getOpenFileName(self, "Open capture", "captures" if os.path.isdir("captures") else "",
                                              "Captures (*.pcap *.pcapng *.cap);;All files (*)")
        if path:
            self.stop()
            self.start(ce.FileSource(path), f"file · {os.path.basename(path)}")

    def resizeEvent(self, ev):
        super().resizeEvent(ev)
        if self.toast.isVisible():
            self.place_toast()

    def closeEvent(self, ev):
        if self.hide_to_tray():
            ev.ignore()
            return
        self.mark_seen()
        self.stop()
        for h in self.histories.values():
            h.flush()
        if self.tray:
            self.tray.hide()
        super().closeEvent(ev)
        QApplication.quit()


def make_icon() -> QIcon:
    from app_icon import app_icon
    return app_icon()


def elevate_self(extra: str) -> bool:
    """Re-run this app as Administrator (UAC prompt). True if the elevated copy started."""
    try:
        import ctypes
        if getattr(sys, "frozen", False):
            exe, args = sys.executable, extra
        else:
            exe, args = sys.executable, f'"{os.path.abspath(__file__)}" {extra}'
        return ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, args, os.getcwd(), 1) > 32
    except Exception:  # noqa: BLE001
        return False


INSTANCE = "bloodshot-capture"


def signal_running_instance(msg: str = "show") -> bool:
    """If Bloodshot is already running, ask it to show itself. True if one answered."""
    from PySide6.QtNetwork import QLocalSocket
    sock = QLocalSocket()
    sock.connectToServer(INSTANCE)
    if not sock.waitForConnected(400):
        return False
    sock.write(msg.encode())
    sock.flush()
    sock.waitForBytesWritten(400)
    sock.disconnectFromServer()
    return True


def listen_for_instances(window):
    from PySide6.QtNetwork import QLocalServer
    QLocalServer.removeServer(INSTANCE)
    server = QLocalServer(window)
    server.setSocketOptions(QLocalServer.SocketOption.WorldAccessOption)   # the non-admin launcher can knock

    def on_conn():
        c = server.nextPendingConnection()
        if c is None:
            return
        c.waitForReadyRead(300)
        if bytes(c.readAll()).decode(errors="ignore").strip() == "show":
            window.show_from_tray()
        c.disconnectFromServer()
    server.newConnection.connect(on_conn)
    server.listen(INSTANCE)
    return server


def main():
    ap = argparse.ArgumentParser(description=APP)
    ap.add_argument("--live", action="store_true", help="(default) watch your real internet connection")
    ap.add_argument("--demo", action="store_true", help="simulated traffic instead of your real connection")
    ap.add_argument("--tray", action="store_true", help="start hidden in the system tray")
    ap.add_argument("--autostart", choices=["on", "off"], help="start with Windows (in the tray), then exit")
    ap.add_argument("--remove-firewall-rules", action="store_true", help="remove every block Bloodshot made, then exit")
    ap.add_argument("--no-elevate", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--read", default=None)
    ap.add_argument("--fps", type=int, default=int(os.environ.get("BLOODSHOT_FPS", 60)),
                    help="eye animation frame rate (default 60; try 120/144 on a fast PC)")
    a = ap.parse_args()

    if a.autostart or a.remove_firewall_rules:         # used by the installer / uninstaller
        import autostart
        import firewall
        ok, msg = True, ""
        if a.autostart:
            ok, msg = autostart.enable() if a.autostart == "on" else autostart.disable()
        if a.remove_firewall_rules:
            ok2, msg2 = firewall.remove_all()
            ok, msg = ok and ok2, msg or msg2
        if msg:
            print(msg)
        sys.exit(0 if ok else 1)

    EyeWidget.FPS = max(10, min(240, a.fps))
    live = not a.demo and not a.read
    if not a.read and signal_running_instance("hide" if a.tray else "show"):
        sys.exit(0)                                    # already running: bring that window up instead
    if live and sys.platform == "win32" and not is_admin() and not a.no_elevate:
        # watching real traffic needs Administrator: ask once (UAC) and hand over to the elevated copy
        extra = f"--no-elevate --fps {EyeWidget.FPS}" + (" --tray" if a.tray else "")
        if elevate_self(extra):
            sys.exit(0)
    if sys.platform == "win32":
        try:
            import ctypes
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("bloodshot.capture")
        except Exception:  # noqa: BLE001
            pass
    app = QApplication(sys.argv)
    app.setApplicationName("Bloodshot Capture")
    app.setQuitOnLastWindowClosed(False)               # closing the window can leave it in the tray
    if sys.platform == "win32":
        try:                                         # 1 ms Windows timer resolution so frames land on time
            import ctypes
            ctypes.windll.winmm.timeBeginPeriod(1)
        except Exception:  # noqa: BLE001
            pass
    app.setStyleSheet(QSS)
    app.setWindowIcon(make_icon())
    w = MainWindow("live" if live else "demo", a.read)
    w._server = listen_for_instances(w)
    if a.tray and w.tray:
        w.mark_seen()
    else:
        w.show()
        QTimer.singleShot(1500, w.check_away)
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
