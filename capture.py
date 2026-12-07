"""
BLOODSHOT // CAPTURE - a crimson packet analyzer in your terminal.

    python capture.py                 # demo traffic (no admin needed)
    python capture.py --live          # real traffic (Windows: Npcap + run as Administrator)
    python capture.py --read x.pcap   # open a capture file
    python capture.py --live --iface "Wi-Fi" --bpf "not port 22"

Keys:  /  filter      space  pause      a  auto-scroll      s  stats/alerts panel
       ctrl+s  save .pcap      c  clear      enter  inspect packet      q  quit
"""
from __future__ import annotations

import argparse
import math
import os
import random
import time
from collections import Counter, deque

from rich.text import Text
from textual import on
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.widgets import DataTable, Footer, Input, Static, Tree

import capture_engine as ce

CRIMSON, BLOOD, BONE, ASH = "#e0143c", "#6b0a1a", "#ece2e2", "#8c7a7a"

PROTO_STYLE = {
    "TCP": BONE, "UDP": "#cdbdbd", "DNS": "#ff5c7a", "MDNS": "#d9707f", "HTTP": "bold #ff2a50",
    "TLSv1.3": "#c4153a", "QUIC": "#a01436", "ARP": ASH, "ICMP": "#ffb3c1", "SSDP": "#b98d93",
    "IPv6": "#a89999", "DHCP": "#ff8fa3", "NTP": "#cfa6ad",
}

BANNER = [
    "██████╗ ██╗      ██████╗  ██████╗ ██████╗ ███████╗██╗  ██╗ ██████╗ ████████╗",
    "██╔══██╗██║     ██╔═══██╗██╔═══██╗██╔══██╗██╔════╝██║  ██║██╔═══██╗╚══██╔══╝",
    "██████╔╝██║     ██║   ██║██║   ██║██║  ██║███████╗███████║██║   ██║   ██║   ",
    "██╔══██╗██║     ██║   ██║██║   ██║██║  ██║╚════██║██╔══██║██║   ██║   ██║   ",
    "██████╔╝███████╗╚██████╔╝╚██████╔╝██████╔╝███████║██║  ██║╚██████╔╝   ██║   ",
    "╚═════╝ ╚══════╝ ╚═════╝  ╚═════╝ ╚═════╝ ╚══════╝╚═╝  ╚═╝ ╚═════╝    ╚═╝   ",
]


# ============================================================================ widgets

class MiniEye(Static):
    """A small ASCII eye that glances toward inbound (left) / outbound (right) traffic."""

    def on_mount(self):
        self.gaze, self.target, self.alarm = 0.0, 0.0, 0.0
        self.blink_at = time.time() + 3
        self.set_interval(1 / 20, self.tick)

    def look(self, outbound: bool):
        self.target = 0.8 if outbound else -0.8

    def tick(self):
        self.gaze += (self.target - self.gaze) * 0.25
        self.target *= 0.96
        self.alarm *= 0.97
        now = time.time()
        blinking = self.blink_at <= now < self.blink_at + 0.15
        if now > self.blink_at + 0.15:
            self.blink_at = now + random.uniform(2, 6)
        w = 21
        red = CRIMSON if self.alarm < 0.3 else "bold #ff1744"
        t = Text()
        if blinking:
            t.append("     ▄▄▄▄▄▄▄▄▄▄▄     \n", style=BLOOD)
            t.append("  ▄▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▄  \n", style=red)
            t.append("  ▀▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▀  \n", style=red)
            t.append("                     ", style=BLOOD)
        else:
            c = int(round(w / 2 + self.gaze * 4))
            rows = ["     ▄▄▀▀▀▀▀▀▀▄▄     ", "  ▄▀░░░░░░░░░░░░░▀▄  ", "  ▀▄░░░░░░░░░░░░░▄▀  ", "     ▀▀▄▄▄▄▄▄▄▀▀     "]
            for ri, row in enumerate(rows):
                for ci, ch in enumerate(row):
                    if ri in (1, 2) and abs(ci - c) <= 2 and ch == "░":
                        t.append("█", style="#000000" if abs(ci - c) <= 1 else red)
                    elif ch == "░":
                        t.append("░", style=BONE if (ci + ri) % 3 else "#d6bcbc")
                    else:
                        t.append(ch, style=red)
                if ri < 3:
                    t.append("\n")
        self.update(t)


class HexView(Static):
    per_row = 16
    _last: bytes | None = None

    def show(self, data: bytes | None):
        self._last = data
        if not data:
            self.update(Text("  select a packet", style=ASH))
            return
        t = Text()
        n = self.per_row
        for off in range(0, min(len(data), 4096), n):
            chunk = data[off:off + n]
            t.append(f"{off:04x}  ", style=CRIMSON)
            hx = " ".join(f"{b:02x}" for b in chunk[:8])
            if n > 8:
                hx += "  " + " ".join(f"{b:02x}" for b in chunk[8:])
            t.append(f"{hx:<{n * 3 + (1 if n > 8 else 0)}}", style=BONE)
            t.append(" ")
            t.append("".join(chr(b) if 32 <= b < 127 else "·" for b in chunk), style=ASH)
            t.append("\n")
        self.update(t)


# ============================================================================ app

class Capture(App):
    TITLE = "BLOODSHOT // CAPTURE"
    CSS = f"""
    Screen {{ background: #050203; color: {BONE}; }}
    #banner {{ height: 7; padding: 0 1; }}
    #top {{ height: 7; }}
    #eye {{ width: 23; height: 5; margin: 1 1 0 0; }}
    #status {{ height: 7; width: 1fr; padding: 1 1 0 2; }}
    #filter {{ margin: 0 1; border: tall {BLOOD}; background: #0b0405; color: {BONE}; height: 3; }}
    #filter:focus {{ border: tall {CRIMSON}; }}
    #filter.-bad {{ border: tall #ff1744; }}
    #packets {{ height: 1fr; margin: 0 1; border: heavy {BLOOD}; background: #070304; }}
    #packets:focus {{ border: heavy {CRIMSON}; }}
    DataTable > .datatable--header {{ background: #1a0508; color: {CRIMSON}; text-style: bold; }}
    DataTable > .datatable--cursor {{ background: {CRIMSON} 45%; color: #ffffff; }}
    DataTable > .datatable--hover {{ background: {BLOOD} 40%; }}
    #bottom {{ height: 16; margin: 0 1; }}
    #details {{ width: 1fr; border: heavy {BLOOD}; background: #070304; }}
    #details:focus {{ border: heavy {CRIMSON}; }}
    #hex {{ width: 76; border: heavy {BLOOD}; background: #070304; overflow-y: auto; }}
    #side {{ width: 44; border: heavy {BLOOD}; background: #070304; }}
    #side.-hidden {{ display: none; }}
    Tree > .tree--guides {{ color: {BLOOD}; }}
    Tree > .tree--cursor {{ background: {CRIMSON} 40%; }}
    Footer {{ background: #12040a; }}
    FooterKey .footer-key--key {{ background: {BLOOD}; color: #ffffff; }}
    FooterKey .footer-key--description {{ color: {ASH}; }}
    """

    BINDINGS = [
        Binding("slash", "focus_filter", "Filter"),
        Binding("space", "pause", "Pause"),
        Binding("a", "autoscroll", "Auto-scroll"),
        Binding("s", "side", "Stats"),
        Binding("ctrl+s", "save", "Save pcap"),
        Binding("c", "clear", "Clear"),
        Binding("q", "quit", "Quit"),
    ]

    def __init__(self, source: ce.Source):
        super().__init__()
        self.source = source
        self.recs: list[ce.Rec] = []
        self.shown_nos: list[int] = []
        self.pred = lambda r: True
        self.alerts = ce.AlertEngine()
        self.t0: float | None = None
        self.autoscroll = True
        self.rate = deque(maxlen=40)
        self.selected: ce.Rec | None = None
        self.proto_count: Counter = Counter()
        self.talkers: Counter = Counter()
        self.last_alert = ""
        self.flash = 0.0

    # ------------------------------------------------------------------ layout
    def compose(self) -> ComposeResult:
        with Horizontal(id="top"):
            yield Static(id="banner")
            yield Static(id="status")
            yield MiniEye(id="eye")
        yield Input(placeholder="display filter …  e.g.  tls && ip.addr == 142.250.74.46   |   dns or arp   |   "
                                "info contains \"github\"   |   alert", id="filter")
        yield DataTable(id="packets", cursor_type="row", zebra_stripes=False)
        with Horizontal(id="bottom"):
            yield Tree("packet", id="details")
            yield HexView(id="hex")
            yield Static(id="side")
        yield Footer()

    def on_mount(self):
        t = Text()
        for i, line in enumerate(BANNER):
            t.append(line + "\n", style=[CRIMSON, CRIMSON, "#c0102f", "#9e0c27", BLOOD, "#3d0610"][i])
        self.query_one("#banner", Static).update(t)
        self.query_one("#banner").styles.width = len(BANNER[0]) + 2
        tbl = self.query_one("#packets", DataTable)
        for name, w in (("No.", 7), ("Time", 10), ("Source", 19), ("Destination", 19), ("Protocol", 9),
                        ("Length", 7), ("Info", 200)):
            tbl.add_column(Text(name, style=f"bold {CRIMSON}"), width=w, key=name)
        tree = self.query_one("#details", Tree)
        tree.show_root = False
        tree.root.expand()
        tree.border_title = "▌ PACKET DISSECTION"
        self.query_one("#hex").border_title = "▌ BYTES"
        self.query_one("#side").border_title = "▌ THREATS & STATS"
        tbl.border_title = "▌ CAPTURE"
        self.query_one("#hex", HexView).show(None)
        self.source.start()
        self.set_interval(0.1, self.pump)
        self.set_interval(0.5, self.refresh_side)
        self.set_interval(0.25, self.refresh_status)
        tbl.focus()

    # ------------------------------------------------------------------ data
    def pump(self):
        tbl = self.query_one("#packets", DataTable)
        added = 0
        eye = self.query_one("#eye", MiniEye)
        while added < 800:
            try:
                pkt = self.source.q.get_nowait()
            except Exception:  # noqa: BLE001
                break
            ts = float(getattr(pkt, "time", time.time()))
            if self.t0 is None:
                self.t0 = ts
            d = ce.dissect(pkt)
            rec = ce.Rec(len(self.recs) + 1, ts - self.t0, pkt, d["src"], d["dst"], d["proto"], len(pkt),
                         d["info"], d["sport"], d["dport"], layers=d["layers"])
            rec.outbound = d["src"] in (ce.ME, ce.ME_MAC) or d["src"].startswith("192.168.") and \
                not d["dst"].startswith("192.168.")
            rec.alert = self.alerts.check(rec)
            self.recs.append(rec)
            self.proto_count[rec.proto] += 1
            self.talkers[rec.dst if rec.outbound else rec.src] += rec.length
            if rec.alert:
                self.last_alert, self.flash = rec.alert, 1.0
                eye.alarm = 1.0
                self.notify(rec.alert, title="⚠ BLOODSHOT", severity="error", timeout=6)
            if self.pred(rec):
                self.shown_nos.append(rec.no)
                tbl.add_row(*self.row_cells(rec), key=str(rec.no))
            eye.look(rec.outbound)
            added += 1
        self.rate.append((time.time(), added))
        if added and self.autoscroll:
            tbl.move_cursor(row=tbl.row_count - 1, animate=False)

    def row_cells(self, r: ce.Rec):
        style = PROTO_STYLE.get(r.proto, BONE)
        if r.alert:
            style = "bold #ffffff on #8b0019"
        info = ("⚠ " + r.alert + "  │  " + r.info) if r.alert else r.info
        return (Text(str(r.no), style=ASH if not r.alert else style), Text(f"{r.t:.6f}", style=ASH if not r.alert else style),
                Text(r.src, style=style), Text(r.dst, style=style), Text(r.proto, style=f"bold {style}"),
                Text(str(r.length), style=style), Text(info, style=style))

    def rebuild(self):
        tbl = self.query_one("#packets", DataTable)
        tbl.clear()
        self.shown_nos = []
        for r in self.recs:
            if self.pred(r):
                self.shown_nos.append(r.no)
                tbl.add_row(*self.row_cells(r), key=str(r.no))
        if self.autoscroll and tbl.row_count:
            tbl.move_cursor(row=tbl.row_count - 1, animate=False)

    # ------------------------------------------------------------------ panels
    def refresh_status(self):
        now = time.time()
        pkts = sum(n for t, n in self.rate if now - t < 2) / 2
        self.flash *= 0.85
        t = Text()
        mode = self.source.label + ("  ⏸ PAUSED" if self.source.paused else "  ● CAPTURING")
        t.append(" MODE ", style="bold #000000 on " + CRIMSON)
        t.append(f" {mode}\n", style="bold " + (ASH if self.source.paused else CRIMSON))
        t.append(" PACKETS ", style=f"bold {BONE} on {BLOOD}")
        t.append(f" {len(self.recs):,}   shown {len(self.shown_nos):,}\n", style=BONE)
        t.append(" RATE    ", style=f"bold {BONE} on {BLOOD}")
        bar = "▮" * min(20, int(math.log10(1 + pkts) * 7))
        t.append(f" {pkts:6.0f} pkt/s ", style=BONE)
        t.append(bar + "\n", style=CRIMSON)
        t.append(" SCROLL  ", style=f"bold {BONE} on {BLOOD}")
        t.append(f" {'auto' if self.autoscroll else 'locked'}\n", style=ASH)
        if self.source.error:
            t.append(f" ✖ {self.source.error}", style="bold #ff1744")
        elif self.last_alert:
            t.append(f" ⚠ {self.last_alert}", style="bold #ff1744" if self.flash > 0.2 else CRIMSON)
        self.query_one("#status", Static).update(t)

    def refresh_side(self):
        side = self.query_one("#side", Static)
        if side.has_class("-hidden"):
            return
        t = Text()
        t.append(" ALERTS\n", style=f"bold {CRIMSON}")
        if self.alerts.log:
            for line in list(self.alerts.log)[-5:]:
                t.append(" ⚠ " + line.split(None, 2)[2][:getattr(self, "side_w", 44) - 6] + "\n", style="#ff4d6d")
        else:
            t.append(" none - the eye sees nothing wrong\n", style=ASH)
        t.append("\n PROTOCOLS\n", style=f"bold {CRIMSON}")
        total = sum(self.proto_count.values()) or 1
        for proto, n in self.proto_count.most_common(6):
            w = max(1, int(n / total * 18))
            t.append(f" {proto:<8}", style=PROTO_STYLE.get(proto, BONE))
            t.append("█" * w, style=CRIMSON)
            t.append(f" {n / total * 100:4.1f}%\n", style=ASH)
        t.append("\n TOP TALKERS (bytes)\n", style=f"bold {CRIMSON}")
        for host, b in self.talkers.most_common(4):
            hw = getattr(self, "side_w", 44) - 16
            t.append(f" {host[:hw]:<{hw}} {b / 1024:7.1f} KB\n", style=BONE)
        side.update(t)

    @on(DataTable.RowHighlighted, "#packets")
    def show_packet(self, ev: DataTable.RowHighlighted):
        if ev.row_key is None or ev.row_key.value is None:
            return
        rec = self.recs[int(ev.row_key.value) - 1]
        if rec is self.selected:
            return
        self.selected = rec
        tree = self.query_one("#details", Tree)
        tree.clear()
        frame = tree.root.add(Text(f"Frame {rec.no}: {rec.length} bytes on wire, {rec.t:.6f}s", style=f"bold {BONE}"),
                              expand=False)
        frame.add_leaf(Text(f"Protocols in frame: {' → '.join(l.__name__ for l in rec.pkt.layers())}", style=ASH))
        if rec.alert:
            tree.root.add_leaf(Text(f"⚠ BLOODSHOT ALERT: {rec.alert}", style="bold #ff1744"))
        layer = rec.pkt
        while layer and layer.name != "NoPayload":
            name = layer.name
            node = tree.root.add(Text(self.layer_title(layer), style=f"bold {CRIMSON}"), expand=name not in ("Raw", "Padding"))
            for f in layer.fields_desc:
                if f.name in ("options",) and not layer.getfieldval(f.name):
                    continue
                try:
                    val = layer.getfieldval(f.name)
                    shown = f.i2repr(layer, val)
                except Exception:  # noqa: BLE001
                    shown = "?"
                if isinstance(val, bytes) and len(val) > 48:
                    shown = val[:48].hex() + "…"
                node.add_leaf(Text.assemble((f"{f.name}: ", ASH), (str(shown)[:120], BONE)))
            layer = layer.payload
        self.query_one("#hex", HexView).show(bytes(rec.pkt))

    @staticmethod
    def layer_title(layer) -> str:
        n = layer.name
        g = layer.getfieldval
        try:
            if n == "Ethernet":
                return f"Ethernet II, Src: {g('src')}, Dst: {g('dst')}"
            if n == "IP":
                return f"Internet Protocol Version 4, Src: {g('src')}, Dst: {g('dst')}"
            if n == "TCP":
                return f"Transmission Control Protocol, Src Port: {g('sport')}, Dst Port: {g('dport')}"
            if n == "UDP":
                return f"User Datagram Protocol, Src Port: {g('sport')}, Dst Port: {g('dport')}"
            if n == "DNS":
                return "Domain Name System (" + ("response" if g("qr") else "query") + ")"
            if n == "ARP":
                return "Address Resolution Protocol (" + ("reply" if g("op") == 2 else "request") + ")"
            if n == "Raw":
                return f"Data ({len(g('load'))} bytes)"
        except Exception:  # noqa: BLE001
            pass
        return n

    # ------------------------------------------------------------------ filter
    @on(Input.Changed, "#filter")
    def filter_typed(self, ev: Input.Changed):
        try:
            ce.compile_filter(ev.value)
            ev.input.remove_class("-bad")
            ev.input.border_subtitle = ""
        except ce.FilterError as e:
            ev.input.add_class("-bad")
            ev.input.border_subtitle = f"✖ {e}"

    @on(Input.Submitted, "#filter")
    def filter_apply(self, ev: Input.Submitted):
        try:
            self.pred = ce.compile_filter(ev.value)
        except ce.FilterError as e:
            self.notify(str(e), title="bad filter", severity="error")
            return
        self.query_one("#packets", DataTable).border_title = "▌ CAPTURE" + (f"  [{ev.value}]" if ev.value else "")
        self.rebuild()
        self.query_one("#packets").focus()

    # ------------------------------------------------------------------ actions
    def action_focus_filter(self):
        self.query_one("#filter", Input).focus()

    def action_pause(self):
        if isinstance(self.focused, Input):
            return
        self.source.paused = not self.source.paused

    def action_autoscroll(self):
        if isinstance(self.focused, Input):
            return
        self.autoscroll = not self.autoscroll

    def action_side(self):
        if isinstance(self.focused, Input):
            return
        self.query_one("#side").toggle_class("-hidden")

    def action_clear(self):
        if isinstance(self.focused, Input):
            return
        self.recs.clear()
        self.shown_nos.clear()
        self.proto_count.clear()
        self.talkers.clear()
        self.selected = None
        self.query_one("#packets", DataTable).clear()
        self.query_one("#details", Tree).clear()
        self.query_one("#hex", HexView).show(None)

    def action_save(self):
        from scapy.all import wrpcap
        os.makedirs("captures", exist_ok=True)
        path = os.path.join("captures", time.strftime("bloodshot_%Y%m%d_%H%M%S.pcap"))
        pkts = [self.recs[n - 1].pkt for n in self.shown_nos]
        if not pkts:
            self.notify("nothing to save", severity="warning")
            return
        wrpcap(path, pkts)
        self.notify(f"{len(pkts):,} packets → {path}\n(opens in Wireshark too)", title="saved")

    def on_resize(self, ev):
        # small terminal: drop the big logo, keep the data
        wide = ev.size.width >= 150
        self.query_one("#banner").display = wide
        self.side_w = 44 if ev.size.width >= 170 else 38
        self.query_one("#side").styles.width = self.side_w
        hexv = self.query_one("#hex", HexView)
        hexv.per_row = 16 if wide else 8
        hexv.styles.width = 76 if wide else 44
        hexv.show(hexv._last)

    def on_unmount(self):
        self.source.stop()


def main():
    ap = argparse.ArgumentParser(description="BLOODSHOT // CAPTURE")
    ap.add_argument("--live", action="store_true", help="capture real traffic (admin + Npcap on Windows)")
    ap.add_argument("--iface", default=None)
    ap.add_argument("--bpf", default=None, help='capture filter, e.g. "tcp port 443"')
    ap.add_argument("--read", default=None, help="open a .pcap / .pcapng file")
    a = ap.parse_args()
    if a.read:
        src = ce.FileSource(a.read)
    elif a.live:
        src = ce.LiveCapture(a.iface, a.bpf)
    else:
        src = ce.DemoTraffic()
    Capture(src).run()


if __name__ == "__main__":
    main()
