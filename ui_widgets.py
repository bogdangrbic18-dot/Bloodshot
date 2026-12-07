"""ui_widgets.py - theme and reusable widgets for BLOODSHOT // CAPTURE."""
from __future__ import annotations

import argparse
import math
import os
import random
import sys
import time

import numpy as np
from PySide6.QtCore import QAbstractTableModel, QModelIndex, QPoint, QRectF, Qt, QTimer
from PySide6.QtGui import (QAction, QBrush, QColor, QCursor, QFont, QIcon, QImage, QKeySequence, QLinearGradient,
                           QPainter, QPainterPath, QPen, QPixmap, QShortcut)
from PySide6.QtWidgets import (QAbstractItemView, QApplication, QCheckBox, QComboBox, QDialog, QFileDialog, QFrame,
                               QHBoxLayout, QHeaderView, QLabel, QLineEdit, QMainWindow, QMenu, QMessageBox,
                               QPushButton, QSplitter, QTableView, QTableWidget, QTableWidgetItem, QTabWidget,
                               QTextEdit, QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget)

import capture_engine as ce
from eye_renderer import EyeRenderer

APP = "BLOODSHOT // CAPTURE"
CRIMSON, HOT, BLOOD, DEEP, BONE, ASH, BG = "#e0143c", "#ff2a50", "#8b0019", "#2a0810", "#ece2e2", "#8c7a7a", "#070304"
MONO = ["Cascadia Mono", "Consolas", "JetBrains Mono", "DejaVu Sans Mono", "Courier New"]

PROTO_COLOR = {
    "TCP": "#ece2e2", "UDP": "#cdbdbd", "DNS": "#ff6f8a", "MDNS": "#d9707f", "HTTP": "#ff2a50",
    "TLSv1.3": "#e0143c", "QUIC": "#b8183f", "ARP": "#9c8a8a", "ICMP": "#ffb3c1", "SSDP": "#b98d93",
    "IPv6": "#a89999", "DHCP": "#ff8fa3", "NTP": "#cfa6ad",
}
SEV_COLOR = {"HIGH": "#ff1744", "MED": "#ff8a3d", "LOW": "#d6c36a"}

QSS = f"""
* {{ font-family: "Segoe UI", "Inter", "DejaVu Sans"; font-size: 10pt; }}
QMainWindow, QWidget {{ background: {BG}; color: {BONE}; }}
QFrame#header {{ background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #0d0306, stop:1 #050203);
                 border-bottom: 1px solid {DEEP}; }}
QLabel#title {{ color: {CRIMSON}; font-size: 20pt; font-weight: 800; letter-spacing: 6px; background: transparent; }}
QLabel#subtitle {{ color: {ASH}; font-size: 9pt; letter-spacing: 3px; background: transparent; }}
QFrame#tile {{ background: #0e0407; border: 1px solid {DEEP}; border-radius: 6px; }}
QFrame#tile[alarm="true"] {{ border: 1px solid #ff1744; background: #2a0308; }}
QLabel#tileValue {{ color: {BONE}; font-size: 17pt; font-weight: 700; background: transparent; }}
QLabel#tileLabel {{ color: {ASH}; font-size: 8pt; letter-spacing: 2px; background: transparent; }}
QPushButton {{ background: #14060a; border: 1px solid #4a0914; padding: 6px 14px; border-radius: 5px; color: {BONE}; }}
QPushButton:hover {{ border-color: {CRIMSON}; background: #1f070c; }}
QPushButton:pressed {{ background: {BLOOD}; }}
QPushButton:checked {{ background: {BLOOD}; border-color: {HOT}; color: white; }}
QPushButton#primary {{ background: #b0102f; border-color: {HOT}; color: white; font-weight: 700; }}
QPushButton#primary:hover {{ background: {CRIMSON}; }}
QPushButton#chip {{ padding: 3px 10px; border-radius: 11px; font-size: 9pt; color: {ASH}; }}
QPushButton#chip:hover {{ color: white; }}
QPushButton#admin {{ border-color: #ff8a3d; color: #ffb37a; }}
QLineEdit {{ background: #0b0405; border: 1px solid #4a0914; border-radius: 5px; padding: 7px 10px;
             selection-background-color: {CRIMSON}; font-family: "Cascadia Mono", "Consolas", "DejaVu Sans Mono"; }}
QLineEdit:focus {{ border-color: {CRIMSON}; }}
QLineEdit[state="bad"] {{ border-color: #ff1744; background: #1a0306; }}
QLineEdit[state="good"] {{ border-color: #2f8a55; }}
QComboBox {{ background: #0b0405; border: 1px solid #4a0914; border-radius: 5px; padding: 5px 10px; min-width: 260px; }}
QComboBox:hover {{ border-color: {CRIMSON}; }}
QComboBox QAbstractItemView {{ background: #0d0507; border: 1px solid {BLOOD}; selection-background-color: {BLOOD}; }}
QCheckBox {{ color: {ASH}; background: transparent; }}
QCheckBox::indicator {{ width: 14px; height: 14px; border: 1px solid #4a0914; border-radius: 3px; background: #0b0405; }}
QCheckBox::indicator:checked {{ background: {CRIMSON}; border-color: {HOT}; }}
QTableView, QTableWidget, QTreeWidget {{ background: #050203; alternate-background-color: #0a0305; border: 1px solid {DEEP};
             gridline-color: #12040a; selection-background-color: {BLOOD}; selection-color: white;
             font-family: "Cascadia Mono", "Consolas", "DejaVu Sans Mono"; font-size: 9pt; }}
QHeaderView::section {{ background: #12040a; color: {CRIMSON}; border: none; border-right: 1px solid {DEEP};
                        border-bottom: 1px solid {BLOOD}; padding: 5px 6px; font-weight: 700; }}
QTreeWidget::item {{ padding: 2px 0; }}
QTreeWidget::item:selected {{ background: {BLOOD}; }}
QTextEdit {{ background: #050203; border: 1px solid {DEEP}; font-family: "Cascadia Mono", "Consolas", "DejaVu Sans Mono"; font-size: 9pt; }}
QTabWidget::pane {{ border: 1px solid {DEEP}; top: -1px; }}
QTabBar::tab {{ background: #0b0406; color: {ASH}; padding: 7px 14px; border: 1px solid {DEEP}; border-bottom: none;
                margin-right: 2px; border-top-left-radius: 5px; border-top-right-radius: 5px; }}
QTabBar::tab:selected {{ color: white; background: #17050a; border-top: 2px solid {CRIMSON}; }}
QTabBar::tab:hover {{ color: {BONE}; }}
QScrollBar:vertical {{ background: {BG}; width: 11px; margin: 0; }}
QScrollBar:horizontal {{ background: {BG}; height: 11px; margin: 0; }}
QScrollBar::handle {{ background: #3d0610; border-radius: 4px; min-height: 24px; min-width: 24px; }}
QScrollBar::handle:hover {{ background: {CRIMSON}; }}
QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}
QScrollBar::add-page, QScrollBar::sub-page {{ background: none; }}
QSplitter::handle {{ background: #12040a; }}
QSplitter::handle:hover {{ background: {BLOOD}; }}
QStatusBar {{ background: #0b0406; color: {ASH}; border-top: 1px solid {DEEP}; }}
QMenu {{ background: #0d0507; border: 1px solid {BLOOD}; padding: 4px; }}
QMenu::item {{ padding: 5px 22px; border-radius: 3px; }}
QMenu::item:selected {{ background: {BLOOD}; }}
QMenu::separator {{ height: 1px; background: {DEEP}; margin: 4px 8px; }}
QToolTip {{ background: #14050a; color: {BONE}; border: 1px solid {CRIMSON}; padding: 6px; }}
QLabel#toast {{ background: rgba(120, 0, 20, 235); color: white; border: 1px solid #ff1744; border-radius: 8px;
                padding: 10px 16px; font-weight: 700; }}
QDialog {{ background: {BG}; }}
QFrame#topbar {{ background: #0a0306; border-bottom: 1px solid {DEEP}; }}
QLabel#brand {{ color: {CRIMSON}; font-size: 13pt; font-weight: 800; letter-spacing: 5px; background: transparent; }}
QLabel#state {{ color: {ASH}; background: transparent; }}
QListWidget#nav {{ background: #080305; border: none; border-right: 1px solid {DEEP}; outline: 0; padding-top: 6px; }}
QListWidget#nav::item {{ color: {ASH}; padding: 12px 16px; margin: 2px 8px; border-radius: 7px; font-size: 10.5pt; }}
QListWidget#nav::item:hover {{ background: #14060a; color: {BONE}; }}
QListWidget#nav::item:selected {{ background: #22070d; color: white; border-left: 3px solid {CRIMSON}; }}
QLabel#h1 {{ color: {BONE}; font-size: 17pt; font-weight: 700; background: transparent; }}
QLabel#h2 {{ color: {CRIMSON}; font-size: 9pt; font-weight: 700; letter-spacing: 3px; background: transparent; }}
QLabel#muted {{ color: {ASH}; background: transparent; }}
QLabel#body {{ color: {BONE}; background: transparent; font-size: 10.5pt; }}
QFrame#panel {{ background: #0b0407; border: 1px solid {DEEP}; border-radius: 10px; }}
QFrame#card {{ background: #0e0508; border: 1px solid #22070d; border-radius: 9px; }}
QFrame#card:hover {{ border-color: {BLOOD}; background: #13060a; }}
QFrame#card[selected="true"] {{ border-color: {CRIMSON}; background: #1a060c; }}
QFrame#card[resolved="true"] {{ background: #0a0507; }}
QLabel#cardTitle {{ color: {BONE}; font-weight: 700; font-size: 10.5pt; background: transparent; }}
QLabel#cardMeta {{ color: {ASH}; font-size: 9pt; background: transparent; }}
QLabel#pill {{ border-radius: 9px; padding: 2px 9px; font-size: 8pt; font-weight: 800; letter-spacing: 1px; }}
QLabel#newdot {{ color: {HOT}; background: transparent; font-size: 9pt; }}
QScrollArea {{ background: transparent; border: none; }}
QScrollArea > QWidget > QWidget {{ background: transparent; }}
QPushButton#danger {{ background: #3a0410; border-color: {HOT}; color: white; }}
QPushButton#segment {{ padding: 5px 12px; color: {ASH}; border-radius: 13px; }}
QPushButton#segment:checked {{ color: white; background: {BLOOD}; border-color: {HOT}; }}
"""


def mono(size=9, bold=False) -> QFont:
    f = QFont()
    f.setFamilies(MONO)
    f.setPointSize(size)
    f.setBold(bold)
    f.setStyleHint(QFont.StyleHint.Monospace)
    return f


def human_bytes(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def is_admin() -> bool:
    try:
        if sys.platform == "win32":
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:  # noqa: BLE001
        return False


VIRTUAL = ("wan miniport", "loopback", "bluetooth", "hyper-v", "virtualbox", "vmware", "teredo", "isatap",
           "6to4", "kernel debug", "wi-fi direct", "microsoft wi-fi direct", "npcap loopback", "tap-windows")


def list_interfaces() -> list[tuple[str, str]]:
    """Adapters to capture on, best first: the one carrying your internet traffic is marked with a star."""
    best, good, rest = [], [], []
    try:
        from scapy.all import conf
        default = conf.iface
        default_name = getattr(default, "network_name", None) or getattr(default, "name", str(default))
        for iface in conf.ifaces.values():
            name = getattr(iface, "network_name", None) or iface.name
            desc = getattr(iface, "description", "") or iface.name
            friendly = iface.name if iface.name != desc else ""
            ip = getattr(iface, "ip", "") or ""
            low = f"{desc} {friendly}".lower()
            label = f"{friendly}  ·  {desc}" if friendly else desc
            if ip:
                label += f"  ·  {ip}"
            if name == default_name:
                best.append((name, f"★ {label}   (your internet connection)"))
            elif any(v in low for v in VIRTUAL) or not ip or ip.startswith("169.254."):
                rest.append((name, label))
            else:
                good.append((name, label))
    except Exception:  # noqa: BLE001
        pass
    return best + good + rest


# ============================================================================ eye

class EyeWidget(QWidget):
    """The live 3D Bloodshot eye: follows the mouse, reacts to traffic and threats."""

    FPS = 60                                   # set from --fps / BLOODSHOT_FPS

    def __init__(self, parent=None, cols=190, rows=64, scale=0.95, vignette=True):
        super().__init__(parent)
        self.eye = EyeRenderer(cols=cols, rows=rows, cell_w=4, cell_h=6)
        self.eye.EYE_SCALE = scale
        self.vignette = vignette
        self.floor = 0.0                       # persistent threat from open incidents
        self.setMinimumSize(120, 60)
        self.yaw = self.pitch = 0.0
        self.pupil = 0.5
        self.threat = self.glitch = 0.0
        self.kick = 0.0
        self.load = 0.0
        self.lid = 0.75
        self.blink_t = -1.0
        self.next_blink = time.time() + 2.5
        self.frame = None
        self.t0 = time.time()
        self.last = time.time()
        self._draw_rect = QRectF()
        self.timer = QTimer(self)
        self.timer.setTimerType(Qt.TimerType.PreciseTimer)   # default coarse timer can't hold 60+ fps on Windows
        self.timer.timeout.connect(self.tick)
        self.timer.start(max(1, round(1000 / self.FPS)))

    def traffic(self, outbound_frac: float, pps: float):
        self.kick += ((outbound_frac - 0.5) * 2 - self.kick) * 0.3
        self.load = min(1.0, math.log10(1 + pps) / 3)

    def alarm(self, sev: str):
        bump = {"HIGH": 1.0, "MED": 0.55, "LOW": 0.25}.get(sev, 0.3)
        self.threat = min(1.0, self.threat + bump)
        self.glitch = max(self.glitch, bump)

    def tick(self):
        if not self.isVisible():
            return
        now = time.time()
        dt = min(0.1, max(1e-4, now - self.last))
        self.last = now
        # gaze: the mouse anywhere on screen, nudged by traffic direction
        c = self.mapToGlobal(self.rect().center())
        p = QCursor.pos()
        tx = math.tanh((p.x() - c.x()) / max(200, self.width() * 0.9)) + 0.15 * self.kick
        ty = math.tanh((p.y() - c.y()) / max(150, self.height() * 1.2))
        k = 1 - math.exp(-12 * dt)
        self.yaw += (tx - self.yaw) * k
        self.pitch += (-ty - self.pitch) * k
        # pupil reflex: cursor on the pupil constricts it, distance + load dilate it
        r = self._draw_rect
        if r.width() > 0:
            pu, pv = self.eye.pupil_xy
            gp = self.mapFromGlobal(p)
            d = math.hypot(gp.x() - (r.x() + pu * r.width()), gp.y() - (r.y() + pv * r.height())) / max(1, r.width())
            far = min(1.0, max(0.0, (d - 0.02) / 0.35))
            target = min(1.0, 0.05 + 0.7 * far * far * (3 - 2 * far) + 0.25 * self.load + 0.3 * self.threat)
            rate = 9.0 if target < self.pupil else 2.2
            self.pupil += (target - self.pupil) * (1 - math.exp(-rate * dt))
        self.threat = max(self.floor, self.threat * math.exp(-0.25 * dt))
        self.glitch *= math.exp(-3.0 * dt)
        # lids + blinks (wider when threatened)
        base = 0.72 + 0.15 * self.threat
        if now >= self.next_blink and self.blink_t < 0:
            self.blink_t = 0.0
        lid = base
        if self.blink_t >= 0:
            self.blink_t += dt
            lid = base * abs(math.cos(min(1.0, self.blink_t / 0.16) * math.pi))
            if self.blink_t > 0.16:
                self.blink_t = -1.0
                self.next_blink = now + random.uniform(2.0, 6.5) * (1 - 0.5 * self.threat)
        self.lid = max(0.03, lid)
        self.frame = self.eye.render(now - self.t0, self.yaw, self.pitch, self.pupil, self.lid, self.threat,
                                     self.glitch if self.glitch > 0.05 else 0.0)
        self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        p.fillRect(self.rect(), QColor("#000000"))
        if self.frame is None:
            return
        h, w = self.frame.shape[:2]
        img = QImage(self.frame.data, w, h, 3 * w, QImage.Format.Format_BGR888)
        s = min(self.width() / w, self.height() / h)
        dw, dh = w * s, h * s
        self._draw_rect = QRectF((self.width() - dw) / 2, (self.height() - dh) / 2, dw, dh)
        p.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
        p.drawImage(self._draw_rect, img)
        if not self.vignette:
            return
        # vignette so it melts into the header
        g = QLinearGradient(0, 0, self.width(), 0)
        g.setColorAt(0, QColor(0, 0, 0, 255))
        g.setColorAt(0.12, QColor(0, 0, 0, 0))
        g.setColorAt(0.88, QColor(0, 0, 0, 0))
        g.setColorAt(1, QColor(0, 0, 0, 255))
        p.fillRect(self.rect(), g)


# ============================================================================ small widgets

class Tile(QFrame):
    def __init__(self, label: str):
        super().__init__()
        self.setObjectName("tile")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(12, 6, 12, 6)
        lay.setSpacing(0)
        self.value = QLabel("0")
        self.value.setObjectName("tileValue")
        cap = QLabel(label)
        cap.setObjectName("tileLabel")
        lay.addWidget(self.value)
        lay.addWidget(cap)

    def set(self, text: str, alarm: bool = False):
        self.value.setText(text)
        if self.property("alarm") != alarm:
            self.setProperty("alarm", alarm)
            self.style().unpolish(self)
            self.style().polish(self)


class IOGraph(QWidget):
    """Packets per second over the last 90 s, with alert markers."""

    def __init__(self):
        super().__init__()
        self.setMinimumHeight(70)
        self.series: list[tuple[int, int]] = []

    def set_data(self, series):
        self.series = series
        self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        r = self.rect().adjusted(1, 1, -1, -14)
        p.fillRect(self.rect(), QColor("#08030a"))
        p.setPen(QPen(QColor("#1d0710"), 1))
        for i in range(1, 4):
            y = r.top() + r.height() * i / 4
            p.drawLine(r.left(), int(y), r.right(), int(y))
        p.setPen(QColor(ASH))
        p.setFont(mono(7))
        p.drawText(4, self.height() - 2, "IO GRAPH · packets/s · last 90 s")
        if not self.series:
            return
        top = max(5, max(v for v, _ in self.series))
        n = len(self.series)
        pts = [(r.left() + r.width() * i / max(1, n - 1), r.bottom() - r.height() * v / top)
               for i, (v, _) in enumerate(self.series)]
        path = QPainterPath()
        path.moveTo(pts[0][0], r.bottom())
        for x, y in pts:
            path.lineTo(x, y)
        path.lineTo(pts[-1][0], r.bottom())
        g = QLinearGradient(0, r.top(), 0, r.bottom())
        g.setColorAt(0, QColor(224, 20, 60, 170))
        g.setColorAt(1, QColor(224, 20, 60, 10))
        p.fillPath(path, g)
        line = QPainterPath()
        line.moveTo(*pts[0])
        for x, y in pts[1:]:
            line.lineTo(x, y)
        p.setPen(QPen(QColor(HOT), 1.6))
        p.drawPath(line)
        for i, (_, a) in enumerate(self.series):
            if a:
                x = pts[i][0]
                p.setPen(QPen(QColor("#ff1744"), 1.2, Qt.PenStyle.DashLine))
                p.drawLine(int(x), r.top(), int(x), r.bottom())
        p.setPen(QColor(BONE))
        p.drawText(r.right() - 70, r.top() + 12, f"peak {top}/s")


class ProtoBars(QWidget):
    def __init__(self):
        super().__init__()
        self.data: list[tuple[str, int]] = []

    def set_data(self, data):
        self.data = data
        self.setMinimumHeight(30 + 26 * len(data))
        self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setFont(mono(9))
        total = sum(n for _, n in self.data) or 1
        y = 14
        p.setPen(QColor(CRIMSON))
        p.drawText(10, y, "PROTOCOL HIERARCHY")
        y += 14
        w = self.width() - 190
        for name, n in self.data:
            frac = n / total
            p.setPen(QColor(PROTO_COLOR.get(name, BONE)))
            p.drawText(10, y + 14, name)
            g = QLinearGradient(90, 0, 90 + w, 0)
            g.setColorAt(0, QColor(BLOOD))
            g.setColorAt(1, QColor(HOT))
            p.fillRect(QRectF(90, y + 3, max(2, w * frac), 14), g)
            p.setPen(QColor(ASH))
            p.drawText(int(96 + w), y + 14, f"{frac * 100:5.1f}%  {n:,}")
            y += 26


# ============================================================================ packet table model

class PacketModel(QAbstractTableModel):
    COLS = ["", "No.", "Time", "Source", "Destination", "App", "Protocol", "Length", "Info"]

    def __init__(self, an: ce.Analyzer):
        super().__init__()
        self.an = an
        self.rows: list[int] = []
        self._colors = {k: QColor(v) for k, v in PROTO_COLOR.items()}
        self._bone, self._ash = QColor(BONE), QColor(ASH)
        self._sev = {k: QColor(v) for k, v in SEV_COLOR.items()}
        self._high_bg = QBrush(QColor(60, 0, 12))
        self._bold = mono(9, True)

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent=QModelIndex()):
        return len(self.COLS)

    def headerData(self, s, orient, role=Qt.ItemDataRole.DisplayRole):
        if orient == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            return self.COLS[s]
        return None

    def rec(self, row: int) -> ce.Rec:
        return self.an.recs[self.rows[row]]

    def data(self, idx, role=Qt.ItemDataRole.DisplayRole):
        r = self.an.recs[self.rows[idx.row()]]
        c = idx.column()
        if role == Qt.ItemDataRole.DisplayRole:
            return ("●" if r.sev else "", r.no, f"{r.t:.6f}", r.src, r.dst, r.app or "", r.proto, r.length,
                    r.info)[c]
        if role == Qt.ItemDataRole.ForegroundRole:
            if c == 0 and r.sev:
                return self._sev[r.sev]
            if c in (1, 2, 5):
                return self._ash
            return self._colors.get(r.proto, self._bone)
        if role == Qt.ItemDataRole.BackgroundRole and r.sev == "HIGH":
            return self._high_bg
        if role == Qt.ItemDataRole.ToolTipRole and r.sev:
            return f"{r.sev}: {r.alert}  (see Findings)"
        if role == Qt.ItemDataRole.FontRole and c == 6:
            return self._bold
        if role == Qt.ItemDataRole.TextAlignmentRole and c in (0, 1, 7):
            h = Qt.AlignmentFlag.AlignHCenter if c == 0 else Qt.AlignmentFlag.AlignRight
            return int(h | Qt.AlignmentFlag.AlignVCenter)
        return None

    def append(self, idxs: list[int]):
        if not idxs:
            return
        n = len(self.rows)
        self.beginInsertRows(QModelIndex(), n, n + len(idxs) - 1)
        self.rows.extend(idxs)
        self.endInsertRows()

    def reset(self, idxs: list[int]):
        self.beginResetModel()
        self.rows = idxs
        self.endResetModel()


# ============================================================================ follow stream

class StreamDialog(QDialog):
    def __init__(self, parent, an: ce.Analyzer, rec: ce.Rec):
        super().__init__(parent)
        key = an.conv_key(rec)
        conv = an.convs.get(key)
        self.setWindowTitle(f"Follow {key[0]} stream  ·  {conv.a}  ⇄  {conv.b}")
        self.resize(980, 680)
        lay = QVBoxLayout(self)
        info = QLabel(f"<span style='color:{CRIMSON};font-weight:700'>{key[0]} STREAM</span>"
                      f"&nbsp;&nbsp;<span style='color:{BONE}'>{conv.a}</span>"
                      f"<span style='color:{ASH}'> ⇄ </span><span style='color:{HOT}'>{conv.b}</span>"
                      f"&nbsp;&nbsp;<span style='color:{ASH}'>{conv.pkts} packets · {human_bytes(conv.bytes)} · "
                      f"{conv.end - conv.start:.2f}s</span>")
        lay.addWidget(info)
        self.view = QTextEdit(readOnly=True)
        lay.addWidget(self.view, 1)
        row = QHBoxLayout()
        self.as_hex = QCheckBox("Show as hex")
        self.as_hex.toggled.connect(self.render)
        row.addWidget(self.as_hex)
        row.addStretch()
        legend = QLabel(f"<span style='color:{BONE}'>■ {conv.a}</span> &nbsp; <span style='color:{HOT}'>■ {conv.b}</span>")
        row.addWidget(legend)
        lay.addLayout(row)
        first_src = an.recs[conv.nos[0] - 1].src if conv.nos else rec.src
        self.chunks = []
        for no in conv.nos:
            r = an.recs[no - 1]
            from scapy.all import Raw
            if Raw in r.pkt:
                self.chunks.append((r.src == first_src, bytes(r.pkt[Raw].load)))
        self.render()

    def render(self):
        import html
        out = []
        for client, data in self.chunks:
            color = BONE if client else HOT
            if self.as_hex.isChecked():
                lines = []
                for off in range(0, len(data), 16):
                    ch = data[off:off + 16]
                    lines.append(f"{off:08x}  {' '.join(f'{b:02x}' for b in ch):<48}  "
                                 + "".join(chr(b) if 32 <= b < 127 else "." for b in ch))
                body = "\n".join(lines)
            else:
                body = "".join(chr(b) if (32 <= b < 127 or b in (10, 9)) else ("" if b == 13 else "·") for b in data)
            bg = "#0c0406" if client else "#1a0409"
            out.append(f"<pre style='color:{color};background:{bg};margin:0 0 4px 0;padding:4px;"
                       f"white-space:pre-wrap'>{html.escape(body)}</pre>")
        self.view.setHtml("".join(out) or f"<p style='color:{ASH}'>No payload bytes in this stream.</p>")


# ============================================================================ main window


# ============================================================================ new widgets

def ago(seconds: float) -> str:
    seconds = max(0, seconds)
    if seconds < 60:
        return f"{seconds:.0f}s ago"
    if seconds < 3600:
        return f"{seconds / 60:.0f} min ago"
    return f"{seconds / 3600:.1f} h ago"


def pill(text: str, color: str) -> QLabel:
    lab = QLabel(text)
    lab.setObjectName("pill")
    c = QColor(color)
    lab.setStyleSheet(f"#pill {{ color: {color}; background: rgba({c.red()},{c.green()},{c.blue()},40); "
                      f"border: 1px solid rgba({c.red()},{c.green()},{c.blue()},140); }}")
    return lab


SEV_NAME = {"HIGH": "HIGH RISK", "MED": "MEDIUM", "LOW": "LOW"}


class HealthGauge(QWidget):
    """A ring showing the network health score 0..100."""

    def __init__(self):
        super().__init__()
        self.score = 100
        self.setFixedSize(150, 150)

    def set_score(self, s: int):
        if s != self.score:
            self.score = s
            self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        r = QRectF(10, 10, 130, 130)
        p.setPen(QPen(QColor("#1f070d"), 11, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        p.drawArc(r, 225 * 16, -270 * 16)
        col = QColor("#ff1744") if self.score < 50 else (QColor("#ff8a3d") if self.score < 85 else QColor("#e8dede"))
        p.setPen(QPen(col, 11, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        p.drawArc(r, 225 * 16, int(-270 * 16 * self.score / 100))
        p.setPen(col)
        f = QFont()
        f.setPointSize(30)
        f.setBold(True)
        p.setFont(f)
        p.drawText(r.adjusted(0, -8, 0, -8), Qt.AlignmentFlag.AlignCenter, str(self.score))
        f.setPointSize(8)
        f.setBold(False)
        f.setLetterSpacing(QFont.SpacingType.AbsoluteSpacing, 2)
        p.setFont(f)
        p.setPen(QColor(ASH))
        p.drawText(r.adjusted(0, 52, 0, 0), Qt.AlignmentFlag.AlignCenter, "HEALTH")


class IncidentCard(QFrame):
    """One grouped finding. Click to open it."""

    def __init__(self, inc, now: float, on_click, compact=False):
        super().__init__()
        self.inc = inc
        self.setObjectName("card")
        self.setProperty("resolved", inc.status == "resolved")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.on_click = on_click
        lay = QHBoxLayout(self)
        lay.setContentsMargins(0, 0, 12, 0)
        lay.setSpacing(12)
        bar = QFrame()
        bar.setFixedWidth(5)
        col = SEV_COLOR[inc.severity] if inc.status == "open" else "#4a3a3e"
        bar.setStyleSheet(f"background:{col}; border-top-left-radius:9px; border-bottom-left-radius:9px;")
        lay.addWidget(bar)
        icon = QLabel(ce.KIND_INFO[inc.kind]["icon"])
        icon.setStyleSheet(f"color:{col}; font-size:18pt; background:transparent;")
        icon.setFixedWidth(30)
        lay.addWidget(icon)
        mid = QVBoxLayout()
        mid.setContentsMargins(0, 9, 0, 9)
        mid.setSpacing(3)
        t = QLabel(inc.title)
        t.setObjectName("cardTitle")
        t.setWordWrap(True)
        meta = QLabel(f"{inc.count} event{'s' if inc.count != 1 else ''}  ·  last {ago(now - inc.last)}"
                      + ("  ·  resolved" if inc.status == "resolved" else ""))
        meta.setObjectName("cardMeta")
        mid.addWidget(t)
        mid.addWidget(meta)
        lay.addLayout(mid, 1)
        right = QVBoxLayout()
        right.setSpacing(4)
        right.addStretch()
        right.addWidget(pill(SEV_NAME[inc.severity], col), 0, Qt.AlignmentFlag.AlignRight)
        if not inc.seen and inc.status == "open":
            nd = QLabel("● new")
            nd.setObjectName("newdot")
            right.addWidget(nd, 0, Qt.AlignmentFlag.AlignRight)
        right.addStretch()
        lay.addLayout(right)
        if compact:
            self.setMaximumHeight(66)

    def set_selected(self, on: bool):
        self.setProperty("selected", on)
        self.style().unpolish(self)
        self.style().polish(self)

    def mousePressEvent(self, ev):
        self.on_click(self.inc)


# ============================================================================ page helpers

GOOD = "#7fbf8a"


class ClickLabel(QLabel):
    def __init__(self, parent, on_click):
        super().__init__(parent)
        self.on_click = on_click
        self.setCursor(Qt.CursorShape.PointingHandCursor)

    def mousePressEvent(self, ev):
        self.hide()
        self.on_click()


def h1(text):
    lab = QLabel(text)
    lab.setObjectName("h1")
    return lab


def h2(text):
    lab = QLabel(text)
    lab.setObjectName("h2")
    return lab


def muted(text, wrap=True):
    lab = QLabel(text)
    lab.setObjectName("muted")
    lab.setWordWrap(wrap)
    return lab


def body(text=""):
    lab = QLabel(text)
    lab.setObjectName("body")
    lab.setWordWrap(True)
    lab.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    return lab


def panel():
    f = QFrame()
    f.setObjectName("panel")
    return f


def page_header(title, sub):
    w = QWidget()
    lay = QVBoxLayout(w)
    lay.setContentsMargins(0, 0, 0, 4)
    lay.setSpacing(2)
    lay.addWidget(h1(title))
    lay.addWidget(muted(sub))
    return w


def make_table(cols, widths=None):
    t = QTableWidget(0, len(cols))
    t.setHorizontalHeaderLabels(cols)
    t.verticalHeader().setVisible(False)
    t.verticalHeader().setDefaultSectionSize(23)
    t.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    t.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    t.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    t.setAlternatingRowColors(True)
    t.setShowGrid(False)
    t.setWordWrap(False)
    t.horizontalHeader().setStretchLastSection(True)
    t.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
    t.setHorizontalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
    for i, wd in enumerate(widths or []):
        t.setColumnWidth(i, wd)
    return t


def fill(table: QTableWidget, rows, keys=None, colors=None):
    """Fill a table in place, keeping the selected row if its key survives."""
    sel_key = None
    cur = table.currentRow()
    if keys is not None and cur >= 0 and table.item(cur, 0) is not None:
        sel_key = table.item(cur, 0).data(Qt.ItemDataRole.UserRole)
    table.setUpdatesEnabled(False)
    table.setRowCount(len(rows))
    for r, row in enumerate(rows):
        for c, val in enumerate(row):
            it = table.item(r, c)
            if it is None:
                it = QTableWidgetItem()
                table.setItem(r, c, it)
            it.setText(str(val))
            col = colors(r, c) if colors else None
            it.setForeground(QColor(col or BONE))
        if keys is not None:
            table.item(r, 0).setData(Qt.ItemDataRole.UserRole, keys[r])
            if sel_key is not None and keys[r] == sel_key:
                table.setCurrentCell(r, 0)
    table.setUpdatesEnabled(True)


def search_box(placeholder, on_change):
    e = QLineEdit()
    e.setPlaceholderText(placeholder)
    e.setClearButtonEnabled(True)
    e.setMaximumWidth(320)
    e.textChanged.connect(lambda _: on_change())
    return e


class HourBars(QWidget):
    """24 bars, one per hour: download (crimson) stacked under upload (bone)."""

    def __init__(self):
        super().__init__()
        self.hours = [[0, 0] for _ in range(24)]
        self.setMinimumHeight(150)

    def set_data(self, hours):
        self.hours = hours
        self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()
        top, bottom, left = 14, 22, 70
        peak = max((a + b for a, b in self.hours), default=0) or 1
        p.setPen(QColor("#2a0810"))
        for k in range(4):
            y = top + (h - top - bottom) * k / 3
            p.drawLine(left, int(y), w, int(y))
        p.setFont(mono(8))
        p.setPen(QColor(ASH))
        p.drawText(QRectF(0, top - 7, left - 6, 14), Qt.AlignmentFlag.AlignRight, human_bytes(peak))
        p.drawText(QRectF(0, h - bottom - 7, left - 6, 14), Qt.AlignmentFlag.AlignRight, "0")
        bw = (w - left) / 24
        for i, (bi, bo) in enumerate(self.hours):
            x = left + i * bw + 2
            hh = (h - top - bottom)
            yi = hh * bi / peak
            yo = hh * bo / peak
            base = h - bottom
            p.fillRect(QRectF(x, base - yi, bw - 4, yi), QColor("#b0102f"))
            p.fillRect(QRectF(x, base - yi - yo, bw - 4, yo), QColor("#e8c9cd"))
            if i % 3 == 0:
                p.setPen(QColor(ASH))
                p.drawText(QRectF(x - 6, base + 4, bw + 12, 14), Qt.AlignmentFlag.AlignHCenter, f"{i:02d}")
        p.setPen(QColor(ASH))
        p.drawText(QRectF(left, 0, w - left, 12), Qt.AlignmentFlag.AlignRight, "■ download   □ upload")


class ShareBar(QWidget):
    """One horizontal bar split by share (e.g. countries), with a legend under it."""

    COLORS = ["#e0143c", "#ff6f8a", "#b0102f", "#ffb3c1", "#8b0019", "#cfa6ad", "#5a0a18"]

    def __init__(self):
        super().__init__()
        self.parts: list[tuple[str, float]] = []
        self.setFixedHeight(46)

    def set_data(self, parts):
        self.parts = parts
        self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        total = sum(v for _, v in self.parts) or 1
        x, w = 0.0, self.width()
        path = QPainterPath()
        path.addRoundedRect(QRectF(0, 2, w, 12), 6, 6)
        p.setClipPath(path)
        p.fillRect(QRectF(0, 2, w, 12), QColor("#1f070d"))
        for i, (_, v) in enumerate(self.parts):
            ww = w * v / total
            p.fillRect(QRectF(x, 2, ww + 0.5, 12), QColor(self.COLORS[i % len(self.COLORS)]))
            x += ww
        p.setClipping(False)
        x = 0
        p.setFont(QFont(self.font().family(), 9))
        for i, (label, v) in enumerate(self.parts[:6]):
            text = f"{label} {100 * v / total:.0f}%"
            p.fillRect(QRectF(x, 25, 9, 9), QColor(self.COLORS[i % len(self.COLORS)]))
            p.setPen(QColor(BONE))
            tw = p.fontMetrics().horizontalAdvance(text)
            p.drawText(QRectF(x + 14, 20, tw + 4, 18), Qt.AlignmentFlag.AlignVCenter, text)
            x += tw + 32
            if x > w - 60:
                break
