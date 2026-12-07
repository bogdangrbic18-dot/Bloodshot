"""
capture_engine.py - the non-UI half of BLOODSHOT // CAPTURE.

  * dissect()        turns a scapy packet into Wireshark-style columns
  * compile_filter() a small display-filter language (tcp && port == 443, ...)
  * AlertEngine      new devices, port scans, ARP spoofing
  * DemoTraffic      realistic fake traffic so the app works without admin rights
  * LiveCapture      real sniffing via scapy (needs Npcap + Administrator on Windows)
"""
from __future__ import annotations

import queue
import random
import re
import struct
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field

from scapy.all import (ARP, DNS, DNSQR, DNSRR, ICMP, IP, TCP, UDP, Ether, IPv6, Raw,  # noqa: F401
                       conf)

conf.verb = 0


# ============================================================================ records

@dataclass
class Rec:
    no: int
    t: float            # seconds since capture start
    pkt: object
    src: str
    dst: str
    proto: str
    length: int
    info: str
    sport: int | None = None
    dport: int | None = None
    alert: str | None = None
    sev: str | None = None
    outbound: bool = False
    layers: set = field(default_factory=set)
    app: str | None = None          # display name of the program that owns this packet's connection


TCP_FLAGS = {"F": "FIN", "S": "SYN", "R": "RST", "P": "PSH", "A": "ACK", "U": "URG", "E": "ECE", "C": "CWR"}
WELL_KNOWN = {53: "DNS", 80: "HTTP", 443: "TLS", 5353: "MDNS", 1900: "SSDP", 67: "DHCP", 68: "DHCP",
              123: "NTP", 22: "SSH", 445: "SMB", 3389: "RDP", 137: "NBNS", 5355: "LLMNR"}


def _tls_sni(p: bytes) -> str | None:
    """Server name from a TLS ClientHello, if this payload is one."""
    try:
        if len(p) < 43 or p[0] != 0x16 or p[5] != 0x01:
            return None
        i = 5 + 4 + 2 + 32
        i += 1 + p[i]                                   # session id
        i += 2 + struct.unpack(">H", p[i:i + 2])[0]     # cipher suites
        i += 1 + p[i]                                   # compression
        end = i + 2 + struct.unpack(">H", p[i:i + 2])[0]
        i += 2
        while i + 4 <= end:
            et, el = struct.unpack(">HH", p[i:i + 4])
            if et == 0:
                n = struct.unpack(">H", p[i + 7:i + 9])[0]
                return p[i + 9:i + 9 + n].decode(errors="replace")
            i += 4 + el
    except Exception:  # noqa: BLE001
        return None
    return None


def dissect(pkt) -> dict:
    """Wireshark-style summary columns for one packet."""
    d = {"src": "?", "dst": "?", "proto": pkt.lastlayer().name.upper()[:8], "info": pkt.summary(),
         "sport": None, "dport": None, "layers": set()}
    layers = d["layers"]
    for lay in pkt.layers():
        layers.add(lay.__name__.lower())

    if Ether in pkt:
        d["src"], d["dst"] = pkt[Ether].src, pkt[Ether].dst

    if ARP in pkt:
        a = pkt[ARP]
        d.update(src=a.hwsrc, dst=a.hwdst if a.op == 2 else "Broadcast", proto="ARP")
        d["info"] = (f"Who has {a.pdst}? Tell {a.psrc}" if a.op == 1 else f"{a.psrc} is at {a.hwsrc}")
        return d

    if IP in pkt:
        d["src"], d["dst"] = pkt[IP].src, pkt[IP].dst
        d["proto"] = "IPv4"
    elif IPv6 in pkt:
        d["src"], d["dst"] = pkt[IPv6].src, pkt[IPv6].dst
        d["proto"] = "IPv6"

    if ICMP in pkt:
        ic = pkt[ICMP]
        kind = {0: "Echo (ping) reply", 8: "Echo (ping) request", 3: "Destination unreachable",
                11: "Time-to-live exceeded"}.get(ic.type, f"Type {ic.type}")
        d.update(proto="ICMP", info=f"{kind}  id=0x{getattr(ic, 'id', 0):04x} seq={getattr(ic, 'seq', 0)}")
        return d

    if TCP in pkt:
        tc = pkt[TCP]
        d["sport"], d["dport"] = tc.sport, tc.dport
        payload = bytes(tc.payload)
        flags = ", ".join(TCP_FLAGS[f] for f in str(tc.flags) if f in TCP_FLAGS)
        d["proto"] = "TCP"
        d["info"] = f"{tc.sport} → {tc.dport} [{flags}] Seq={tc.seq} Ack={tc.ack} Win={tc.window} Len={len(payload)}"
        if payload:
            sni = _tls_sni(payload)
            if sni is not None:
                d.update(proto="TLSv1.3", info=f"Client Hello (SNI={sni})")
                layers.add("tls")
            elif payload[:1] in (b"\x17", b"\x16", b"\x14") and payload[1:2] == b"\x03":
                d.update(proto="TLSv1.3", info={0x17: "Application Data", 0x16: "Handshake",
                                                0x14: "Change Cipher Spec"}[payload[0]])
                layers.add("tls")
            elif re.match(rb"^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH) ", payload) or payload.startswith(b"HTTP/1."):
                d.update(proto="HTTP", info=payload.split(b"\r\n", 1)[0].decode(errors="replace"))
                layers.add("http")
        elif tc.sport in WELL_KNOWN or tc.dport in WELL_KNOWN:
            pass
        return d

    if UDP in pkt:
        u = pkt[UDP]
        d["sport"], d["dport"] = u.sport, u.dport
        d["proto"] = "UDP"
        d["info"] = f"{u.sport} → {u.dport} Len={len(u.payload)}"
        if DNS in pkt:
            dn = pkt[DNS]
            name = dn.qd.qname.decode(errors="replace").rstrip(".") if dn.qd else "?"
            qtype = {1: "A", 28: "AAAA", 12: "PTR", 5: "CNAME", 16: "TXT", 33: "SRV", 65: "HTTPS"}.get(
                dn.qd.qtype if dn.qd else 1, "?")
            label = "MDNS" if 5353 in (u.sport, u.dport) else "DNS"
            if dn.qr == 0:
                info = f"Standard query 0x{dn.id:04x} {qtype} {name}"
            else:
                ans = []
                for i in range(dn.ancount or 0):
                    try:
                        rr = dn.an[i]
                        ans.append(str(rr.rdata if not isinstance(rr.rdata, bytes) else rr.rdata.decode(errors='replace')))
                    except Exception:  # noqa: BLE001
                        break
                info = f"Standard query response 0x{dn.id:04x} {qtype} {name} " + " ".join(ans[:3])
            d.update(proto=label, info=info)
            layers.add(label.lower())
            return d
        payload = bytes(u.payload)
        if 1900 in (u.sport, u.dport):
            d.update(proto="SSDP", info=payload.split(b"\r\n", 1)[0].decode(errors="replace"))
        elif 443 in (u.sport, u.dport):
            d.update(proto="QUIC", info=("Initial, DCID=" + payload[6:14].hex()) if payload[:1] and payload[0] & 0x80
                     else "Protected Payload (1-RTT)")
        elif u.dport in WELL_KNOWN or u.sport in WELL_KNOWN:
            d["proto"] = WELL_KNOWN.get(u.dport) or WELL_KNOWN.get(u.sport)
        layers.add(d["proto"].lower())
        return d
    return d


# ============================================================================ filters

class FilterError(ValueError):
    pass


_TOKEN = re.compile(r'\s*(\(|\)|&&|\|\||==|!=|>=|<=|>|<|!|"[^"]*"|[A-Za-z0-9_.:\-/]+)')
PROTO_WORDS = {"tcp", "udp", "icmp", "arp", "dns", "mdns", "http", "tls", "quic", "ssdp", "dhcp",
               "ntp", "ip", "ipv6", "ether", "alert", "ssh", "smb", "rdp"}


def _field(rec: Rec, name: str):
    n = name.lower()
    if n in ("ip.src", "src", "eth.src"):
        return [rec.src]
    if n in ("ip.dst", "dst", "eth.dst"):
        return [rec.dst]
    if n in ("ip.addr", "addr", "host", "eth.addr"):
        return [rec.src, rec.dst]
    if n in ("port", "tcp.port", "udp.port"):
        if n == "tcp.port" and "tcp" not in rec.layers:
            return []
        if n == "udp.port" and "udp" not in rec.layers:
            return []
        return [p for p in (rec.sport, rec.dport) if p is not None]
    if n in ("tcp.srcport", "udp.srcport", "sport"):
        return [rec.sport] if rec.sport is not None else []
    if n in ("tcp.dstport", "udp.dstport", "dport"):
        return [rec.dport] if rec.dport is not None else []
    if n in ("len", "frame.len", "length"):
        return [rec.length]
    if n in ("proto", "protocol"):
        return [rec.proto]
    if n == "info":
        return [rec.info]
    if n in ("finding", "threat"):
        return [rec.alert or ""]
    if n in ("severity", "sev"):
        return [rec.sev or ""]
    if n in ("app", "program", "process"):
        return [rec.app or ""]
    if n in ("country", "geo"):
        import geoip
        return [geoip.country(rec.src), geoip.country(rec.dst), geoip.name(geoip.country(rec.src)),
                geoip.name(geoip.country(rec.dst))]
    if n in ("frame", "data"):
        return [bytes(rec.pkt)]
    if n == "no":
        return [rec.no]
    raise FilterError(f"unknown field '{name}'")


def _cmp(a, op, b):
    if isinstance(a, (int, float)):
        try:
            b = float(b)
        except ValueError:
            return False
    else:
        a, b = str(a).lower(), str(b).lower()
    return {"==": a == b, "!=": a != b, ">": a > b, "<": a < b, ">=": a >= b, "<=": a <= b}[op]


def compile_filter(text: str):
    """Returns a predicate(rec) -> bool. Raises FilterError on bad syntax."""
    text = text.strip()
    if not text:
        return lambda rec: True
    toks, pos = [], 0
    while pos < len(text):
        m = _TOKEN.match(text, pos)
        if not m or m.end() == pos:
            raise FilterError(f"unexpected '{text[pos:pos + 8]}'")
        toks.append(m.group(1))
        pos = m.end()
        while pos < len(text) and text[pos].isspace():
            pos += 1
    i = 0

    def peek():
        return toks[i].lower() if i < len(toks) else None

    def take():
        nonlocal i
        i += 1
        return toks[i - 1]

    def p_or():
        left = p_and()
        while peek() in ("or", "||"):
            take()
            right = p_and()
            left = (lambda l, r: lambda x: l(x) or r(x))(left, right)
        return left

    def p_and():
        left = p_not()
        while peek() in ("and", "&&"):
            take()
            right = p_not()
            left = (lambda l, r: lambda x: l(x) and r(x))(left, right)
        return left

    def p_not():
        if peek() in ("not", "!"):
            take()
            inner = p_not()
            return lambda x: not inner(x)
        return p_atom()

    def p_atom():
        t = peek()
        if t is None:
            raise FilterError("filter ends too early")
        if t == "(":
            take()
            e = p_or()
            if peek() != ")":
                raise FilterError("missing ')'")
            take()
            return e
        word = take()
        op = peek()
        if op in ("==", "!=", ">", "<", ">=", "<="):
            take()
            if peek() is None:
                raise FilterError(f"missing value after {op}")
            val = take().strip('"')
            _field(Rec(0, 0, b"", "", "", "", 0, ""), word) if word.lower() != "frame" else None
            return lambda x: (any(_cmp(v, op, val) for v in _field(x, word)) if op != "!="
                              else all(_cmp(v, op, val) for v in _field(x, word)))
        if op == "contains":
            take()
            if peek() is None:
                raise FilterError("missing value after contains")
            val = take().strip('"')
            needle_b = val.encode()

            def contains(x):
                for v in _field(x, word):
                    if isinstance(v, bytes):
                        if needle_b.lower() in v.lower():
                            return True
                    elif val.lower() in str(v).lower():
                        return True
                return False
            return contains
        w = word.lower()
        if w in PROTO_WORDS:
            if w == "alert":
                return lambda x: x.alert is not None
            if w == "ip":
                return lambda x: "ip" in x.layers
            return lambda x: w in x.layers or x.proto.lower().startswith(w)
        if re.match(r"^\d+\.\d+\.\d+\.\d+$", w) or re.match(r"^[0-9a-f:]{17}$", w):
            return lambda x: w in (x.src.lower(), x.dst.lower())
        raise FilterError(f"unknown word '{word}'")

    pred = p_or()
    if i != len(toks):
        raise FilterError(f"unexpected '{toks[i]}'")
    return pred


# ============================================================================ alerts

class AlertEngine:
    def __init__(self):
        self.ip_mac: dict[str, str] = {}
        self.macs: set[str] = set()
        self.syns: dict[str, deque] = defaultdict(lambda: deque(maxlen=128))
        self.scan_cooldown: dict[str, float] = {}
        self.log: deque[str] = deque(maxlen=200)

    def check(self, rec: Rec) -> str | None:
        pkt = rec.pkt
        alert = None
        if Ether in pkt:
            mac = pkt[Ether].src
            if mac not in self.macs:
                self.macs.add(mac)
                if len(self.macs) > 3:
                    alert = f"NEW DEVICE {mac}"
        if ARP in pkt and pkt[ARP].op == 2:
            ip, mac = pkt[ARP].psrc, pkt[ARP].hwsrc
            old = self.ip_mac.get(ip)
            if old and old != mac:
                alert = f"ARP SPOOF? {ip} moved {old} → {mac}"
            self.ip_mac[ip] = mac
        if TCP in pkt and str(pkt[TCP].flags) == "S" and IP in pkt:
            src = pkt[IP].src
            q = self.syns[src]
            q.append((rec.t, pkt[TCP].dport))
            ports = {p for t, p in q if rec.t - t < 3}
            if len(ports) > 15 and rec.t - self.scan_cooldown.get(src, -99) > 10:
                self.scan_cooldown[src] = rec.t
                alert = f"PORT SCAN from {src} ({len(ports)} ports in 3s)"
        if alert:
            self.log.append(f"{rec.t:9.3f}  #{rec.no:<6} {alert}")
        return alert


# ============================================================================ sources

ME, ME_MAC = "192.168.1.23", "3c:22:fb:9a:11:07"
ROUTER, ROUTER_MAC = "192.168.1.1", "f4:92:bf:00:5e:01"


def _client_hello(host: str) -> bytes:
    name = host.encode()
    sni = struct.pack(">HHHBH", 0, len(name) + 5, len(name) + 3, 0, len(name)) + name
    exts = sni + bytes.fromhex("002b0003020304")                      # supported_versions: TLS1.3
    body = (b"\x03\x03" + random.randbytes(32) + b"\x20" + random.randbytes(32) +
            b"\x00\x06\x13\x01\x13\x02\x13\x03" + b"\x01\x00" + struct.pack(">H", len(exts)) + exts)
    hs = b"\x01" + struct.pack(">I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs


class Source:
    def __init__(self):
        self.q: queue.Queue = queue.Queue(maxsize=100000)
        self._stop = threading.Event()
        self.error: str | None = None
        self.paused = False

    def start(self):
        threading.Thread(target=self.run, daemon=True).start()

    def stop(self):
        self._stop.set()

    def put(self, pkt):
        if not self.paused:
            try:
                self.q.put_nowait(pkt)
            except queue.Full:
                pass


DEMO_APPS = {   # image, exe, sites
    "code": ("Code.exe", r"C:\Users\you\AppData\Local\Programs\Microsoft VS Code\Code.exe",
             ["github.com", "pypi.org", "files.pythonhosted.org", "update.code.visualstudio.com"]),
    "chrome": ("chrome.exe", r"C:\Program Files\Google\Chrome\Application\chrome.exe",
               ["www.google.com", "youtube.com", "i.ytimg.com"]),
    "discord": ("Discord.exe", r"C:\Users\you\AppData\Local\Discord\app-1.0.9180\Discord.exe",
                ["discord.com", "cdn.discordapp.com"]),
    "spotify": ("Spotify.exe", r"C:\Users\you\AppData\Roaming\Spotify\Spotify.exe", ["api.spotify.com"]),
    "steam": ("steamwebhelper.exe", r"C:\Program Files (x86)\Steam\bin\cef\cef.win7x64\steamwebhelper.exe",
              ["steamcommunity.com", "store.steampowered.com"]),
    "onedrive": ("OneDrive.exe", r"C:\Program Files\Microsoft OneDrive\OneDrive.exe", ["login.microsoftonline.com"]),
}
DEMO_COUNTRY = {"github.com": "US", "pypi.org": "US", "files.pythonhosted.org": "DE", "update.code.visualstudio.com": "NL",
                "www.google.com": "US", "youtube.com": "US", "i.ytimg.com": "US", "discord.com": "US",
                "cdn.discordapp.com": "US", "api.spotify.com": "SE", "steamcommunity.com": "NL",
                "store.steampowered.com": "US", "login.microsoftonline.com": "IE"}


class DemoTraffic(Source):
    label = "DEMO"

    def __init__(self):
        super().__init__()
        import apps as _apps
        import geoip
        self.geoip = geoip
        self.app_ports: dict = {}
        self.local_ips = {ME}
        self.app_info = {k: _apps.AppInfo(img, exe) for k, (img, exe, _) in DEMO_APPS.items()}
        self.site_app = {site: k for k, (_, _, sites) in DEMO_APPS.items() for site in sites}
        self.app_info["dns"] = _apps.AppInfo("svchost.exe", r"C:\Windows\System32\svchost.exe",
                                             "Windows service (DNS Client)")
        self.app_info["dns"].key = "svchost:dns client"
        self.app_info["ncsi"] = _apps.AppInfo("svchost.exe", r"C:\Windows\System32\svchost.exe",
                                              "Windows service (Network Location Awareness)")
        self.app_info["ncsi"].key = "svchost:nla"
        self.app_info["router"] = _apps.AppInfo("RouterSetup.exe", r"C:\Users\you\Downloads\RouterSetup.exe")
        self.app_info["telnet"] = _apps.AppInfo("telnet.exe", r"C:\Windows\System32\telnet.exe")
        self.app_info["upd4te"] = _apps.AppInfo("upd4te.exe", r"C:\Users\you\AppData\Local\Temp\upd4te.exe")
        for ip, cc in (("203.0.113.50", "US"), ("198.51.100.23", "CN")):
            geoip.override(ip, cc)

    def own(self, proto: str, port: int, app: str):
        """Pretend program `app` opened local port `port` (what the OS socket table would say)."""
        self.app_ports[(proto, port)] = self.app_info[app]

    def put(self, pkt):
        # round-trip through bytes so every length/checksum field is filled in,
        # exactly like a packet captured off the wire
        t = time.time()
        built = Ether(bytes(pkt))
        built.time = t
        super().put(built)
    sites = ["github.com", "www.google.com", "discord.com", "api.spotify.com", "steamcommunity.com",
             "cdn.discordapp.com", "youtube.com", "i.ytimg.com", "store.steampowered.com",
             "login.microsoftonline.com", "update.code.visualstudio.com", "pypi.org", "files.pythonhosted.org"]
    devices = {"192.168.1.14": "a4:83:e7:2c:91:5d", "192.168.1.31": "dc:a6:32:7b:00:ee",
               "192.168.1.42": "70:ee:50:12:34:56"}

    def eth(self, src_mac=ME_MAC, dst_mac=ROUTER_MAC):
        return Ether(src=src_mac, dst=dst_mac)

    def run(self):
        rng = random.Random()
        dns_cache: dict[str, str] = {}
        next_scan = time.time() + rng.uniform(15, 25)
        next_spoof = time.time() + rng.uniform(35, 50)
        next_newdev = time.time() + rng.uniform(8, 14)
        next_sneaky = time.time() + rng.uniform(40, 50)
        sneaky_stage = 0
        while not self._stop.is_set():
            r = rng.random()
            if r < 0.22:                                                  # DNS lookup
                host = rng.choice(self.sites)
                qid, sport = rng.randint(0, 0xFFFF), rng.randint(49152, 65535)
                self.own("UDP", sport, "dns")
                self.put(self.eth() / IP(src=ME, dst=ROUTER) / UDP(sport=sport, dport=53) /
                         DNS(id=qid, rd=1, qd=DNSQR(qname=host)))
                ip = dns_cache.setdefault(host, f"{rng.choice([140, 142, 162, 104, 13, 20])}."
                                                f"{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}")
                self.geoip.override(ip, DEMO_COUNTRY.get(host, "US"))
                time.sleep(rng.uniform(0.005, 0.03))
                self.put(self.eth(ROUTER_MAC, ME_MAC) / IP(src=ROUTER, dst=ME) / UDP(sport=53, dport=sport) /
                         DNS(id=qid, qr=1, ra=1, qd=DNSQR(qname=host), an=DNSRR(rrname=host, rdata=ip, ttl=300)))
            elif r < 0.50:                                                # TLS session
                host = rng.choice(self.sites)
                ip = dns_cache.get(host, "142.250.74.46")
                self.geoip.override(ip, DEMO_COUNTRY.get(host, "US"))
                sp, seq, aseq = rng.randint(49152, 65535), rng.randint(0, 2 ** 31), rng.randint(0, 2 ** 31)
                self.own("TCP", sp, self.site_app.get(host, "chrome"))
                o = self.eth() / IP(src=ME, dst=ip)
                i = self.eth(ROUTER_MAC, ME_MAC) / IP(src=ip, dst=ME)
                self.put(o / TCP(sport=sp, dport=443, flags="S", seq=seq, window=64240))
                self.put(i / TCP(sport=443, dport=sp, flags="SA", seq=aseq, ack=seq + 1, window=65535))
                self.put(o / TCP(sport=sp, dport=443, flags="A", seq=seq + 1, ack=aseq + 1, window=1026))
                ch = _client_hello(host)
                self.put(o / TCP(sport=sp, dport=443, flags="PA", seq=seq + 1, ack=aseq + 1, window=1026) / Raw(ch))
                for _ in range(rng.randint(1, 6)):
                    n = rng.randint(80, 1400)
                    self.put(i / TCP(sport=443, dport=sp, flags="PA", seq=aseq + 1, ack=seq + 1 + len(ch)) /
                             Raw(b"\x17\x03\x03" + struct.pack(">H", n) + random.randbytes(n)))
                    time.sleep(rng.uniform(0.001, 0.02))
            elif r < 0.60:                                                # QUIC
                ip = f"142.250.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
                sp = rng.randint(49152, 65535)
                self.own("UDP", sp, "chrome")
                self.geoip.override(ip, "US")
                for k in range(rng.randint(2, 8)):
                    first = bytes([0xC3 if k == 0 else 0x43]) + b"\x00\x00\x00\x01\x08" + random.randbytes(rng.randint(40, 1200))
                    pkt = (self.eth() / IP(src=ME, dst=ip) / UDP(sport=sp, dport=443) / Raw(first)) if k % 2 == 0 else \
                          (self.eth(ROUTER_MAC, ME_MAC) / IP(src=ip, dst=ME) / UDP(sport=443, dport=sp) / Raw(first))
                    self.put(pkt)
            elif r < 0.66:                                                # plain HTTP
                ip = f"93.184.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
                sp = rng.randint(49152, 65535)
                self.own("TCP", sp, "ncsi")
                self.geoip.override(ip, "US")
                path = rng.choice(["/", "/connecttest.txt", "/ncsi.txt", "/update/check?v=3.1", "/favicon.ico"])
                self.put(self.eth() / IP(src=ME, dst=ip) / TCP(sport=sp, dport=80, flags="PA") /
                         Raw(f"GET {path} HTTP/1.1\r\nHost: {ip}\r\nUser-Agent: Bloodshot\r\n\r\n".encode()))
                self.put(self.eth(ROUTER_MAC, ME_MAC) / IP(src=ip, dst=ME) / TCP(sport=80, dport=sp, flags="PA") /
                         Raw(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 22\r\n\r\nMicrosoft Connect Test"))
            elif r < 0.74:                                                # ARP chatter
                dev = rng.choice(list(self.devices))
                self.put(Ether(src=ROUTER_MAC, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, psrc=ROUTER, hwsrc=ROUTER_MAC, pdst=dev))
                self.put(Ether(src=self.devices[dev], dst=ROUTER_MAC) /
                         ARP(op=2, psrc=dev, hwsrc=self.devices[dev], pdst=ROUTER, hwdst=ROUTER_MAC))
            elif r < 0.82:                                                # mDNS / SSDP
                dev = rng.choice(list(self.devices))
                if rng.random() < 0.5:
                    self.put(Ether(src=self.devices[dev], dst="01:00:5e:00:00:fb") / IP(src=dev, dst="224.0.0.251") /
                             UDP(sport=5353, dport=5353) /
                             DNS(qd=DNSQR(qname=rng.choice(["_googlecast._tcp.local", "_spotify-connect._tcp.local",
                                                            "_airplay._tcp.local"]), qtype=12)))
                else:
                    self.put(Ether(src=self.devices[dev], dst="01:00:5e:7f:ff:fa") / IP(src=dev, dst="239.255.255.250") /
                             UDP(sport=rng.randint(40000, 60000), dport=1900) /
                             Raw(b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\n\r\n"))
            elif r < 0.88:                                                # ping
                ident = rng.randint(1, 0xFFFF)
                for s in range(1, 4):
                    self.put(self.eth() / IP(src=ME, dst="1.1.1.1") / ICMP(type=8, id=ident, seq=s) / Raw(b"abcdefgh" * 4))
                    self.put(self.eth(ROUTER_MAC, ME_MAC) / IP(src="1.1.1.1", dst=ME) / ICMP(type=0, id=ident, seq=s) / Raw(b"abcdefgh" * 4))
            elif r < 0.884:                                               # cleartext login (bad!)
                ip = "203.0.113.50"
                sp = rng.randint(49152, 65535)
                self.own("TCP", sp, "router")
                self.put(self.eth() / IP(src=ME, dst=ip) / TCP(sport=sp, dport=80, flags="PA") /
                         Raw(b"POST /login HTTP/1.1\r\nHost: router-admin.example\r\nContent-Type: "
                             b"application/x-www-form-urlencoded\r\n\r\nusername=admin&password=hunter2"))
            elif r < 0.888:                                               # DNS tunnelling-looking lookup
                label = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(44))
                self.put(self.eth(self.devices["192.168.1.31"]) / IP(src="192.168.1.31", dst=ROUTER) / UDP(sport=rng.randint(49152, 65535), dport=53) /
                         DNS(id=rng.randint(0, 65535), rd=1, qd=DNSQR(qname=f"{label}.t.exfil-test.example", qtype=16)))
            elif r < 0.892:                                               # telnet attempt
                sp = rng.randint(49152, 65535)
                self.own("TCP", sp, "telnet")
                self.put(self.eth() / IP(src=ME, dst="198.51.100.23") / TCP(sport=sp, dport=23, flags="S"))
            now = time.time()
            if now > next_newdev:                                          # a new device joins
                ip = f"192.168.1.{rng.randint(100, 220)}"
                mac = ":".join(f"{rng.randint(0, 255):02x}" for _ in range(6))
                self.devices[ip] = mac
                self.put(Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, psrc=ip, hwsrc=mac, pdst=ROUTER))
                next_newdev = now + rng.uniform(25, 45)
            if now > next_scan:                                            # port scan burst
                attacker = "192.168.1.66"
                amac = "00:0c:29:66:66:66"
                for port in rng.sample(range(1, 10000), 40):
                    self.put(Ether(src=amac, dst=ME_MAC) / IP(src=attacker, dst=ME) /
                             TCP(sport=rng.randint(40000, 60000), dport=port, flags="S"))
                    self.put(self.eth(ME_MAC, amac) / IP(src=ME, dst=attacker) / TCP(sport=port, dport=40000, flags="RA"))
                next_scan = now + rng.uniform(40, 70)
            if now > next_sneaky:                                          # a program in Temp phones home
                stage_ip, cc = (("151.101.1.69", "US") if sneaky_stage == 0 else
                                (f"95.163.{rng.randint(0, 255)}.{rng.randint(1, 254)}", "RU"))
                self.geoip.override(stage_ip, cc)
                sp = rng.randint(49152, 65535)
                self.own("TCP", sp, "upd4te")
                o = self.eth() / IP(src=ME, dst=stage_ip)
                i = self.eth(ROUTER_MAC, ME_MAC) / IP(src=stage_ip, dst=ME)
                self.put(o / TCP(sport=sp, dport=8443, flags="S"))
                self.put(i / TCP(sport=8443, dport=sp, flags="SA"))
                for _ in range(rng.randint(12, 30) if sneaky_stage else 3):
                    self.put(o / TCP(sport=sp, dport=8443, flags="PA") / Raw(random.randbytes(1400)))
                sneaky_stage += 1
                next_sneaky = now + rng.uniform(8, 15) if sneaky_stage == 1 else now + rng.uniform(30, 50)
            if now > next_spoof:                                           # ARP spoof attempt
                self.put(Ether(src="00:0c:29:66:66:66", dst=ME_MAC) /
                         ARP(op=2, psrc=ROUTER, hwsrc="00:0c:29:66:66:66", pdst=ME, hwdst=ME_MAC))
                next_spoof = now + rng.uniform(60, 90)
            time.sleep(rng.uniform(0.02, 0.25))


class LiveCapture(Source):
    label = "LIVE"

    def __init__(self, iface=None, bpf=None):
        super().__init__()
        self.iface, self.bpf = iface, bpf

    def run(self):
        try:
            from scapy.all import sniff
            sniff(iface=self.iface, filter=self.bpf, prn=self.put, store=False,
                  stop_filter=lambda _: self._stop.is_set())
        except PermissionError:
            self.error = "Permission denied: run as Administrator (and install Npcap)"
        except Exception as e:  # noqa: BLE001
            msg = str(e)
            if any(w in msg.lower() for w in ("winpcap", "npcap", "libpcap", "pcap is not installed", "layer 2")):
                self.error = "Npcap isn't installed. Get it free from npcap.com, then restart Bloodshot."
            else:
                self.error = f"Capture failed: {msg}"


class FileSource(Source):
    label = "FILE"

    def __init__(self, path):
        super().__init__()
        self.path = path

    def run(self):
        try:
            from scapy.all import PcapReader
            with PcapReader(self.path) as rd:
                for pkt in rd:
                    while self.q.qsize() > 50000:
                        time.sleep(0.05)
                    self.q.put(pkt)
        except Exception as e:  # noqa: BLE001
            self.error = f"Could not read {self.path}: {e}"


# ============================================================================ analyzer (used by the desktop app)

import math as _math

VENDORS = {"00:0c:29": "VMware", "00:50:56": "VMware", "08:00:27": "VirtualBox", "52:54:00": "QEMU/KVM",
           "00:15:5d": "Hyper-V", "b8:27:eb": "Raspberry Pi", "dc:a6:32": "Raspberry Pi",
           "e4:5f:01": "Raspberry Pi", "ff:ff:ff": "Broadcast", "01:00:5e": "IPv4 multicast",
           "33:33:00": "IPv6 multicast"}


def vendor(mac: str) -> str:
    mac = (mac or "").lower()
    if mac[:8] in VENDORS:
        return VENDORS[mac[:8]]
    try:
        if int(mac[:2], 16) & 0x02:
            return "randomized (private MAC)"
    except ValueError:
        return ""
    return "unknown"


@dataclass
class Alert:
    t: float
    no: int
    severity: str        # HIGH / MED / LOW
    kind: str
    text: str


@dataclass
class Device:
    mac: str
    vendor: str
    ips: set = field(default_factory=set)
    first: float = 0.0
    last: float = 0.0
    pkts: int = 0
    bytes: int = 0
    name: str = ""


@dataclass
class Conv:
    key: tuple
    proto: str
    a: str
    b: str
    pkts: int = 0
    bytes: int = 0
    start: float = 0.0
    end: float = 0.0
    nos: list = field(default_factory=list)
    label: str = ""
    app: object = None              # AppStat once we know which program owns it
    app_tries: float = -1.0
    pend_in: int = 0                # bytes seen before the owner was known
    pend_out: int = 0


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    return -sum(n / len(s) * _math.log2(n / len(s)) for n in c.values())


from collections import Counter  # noqa: E402

LEARN_SECONDS = 30          # first N seconds: learn which devices are normal, don't flag them

KIND_INFO = {
    "PORT SCAN": dict(
        icon="◎", title="Port scan from {subject}",
        what="A device knocked on many different ports in a few seconds. That is how attackers (or nosy tools) "
             "map which services are open on a machine.",
        why="It is usually the first step before an attack, or a sign that a device on your network is compromised "
            "or running a scanner.",
        todo="Find out what {subject} is (see Devices). If you don't recognise it, block it on your router. "
             "If it's your own tool (Nmap, a game launcher scanning the LAN), mark it trusted."),
    "ARP SPOOF": dict(
        icon="⇋", title="Possible ARP spoofing of {subject}",
        what="Another device suddenly claimed to be {subject}. ARP spoofing lets an attacker sit between you and "
             "that address (often your router) and read or change your traffic.",
        why="This is a classic man-in-the-middle attack on local networks, especially public Wi-Fi.",
        todo="Check the MAC address shown in the evidence against your router's real MAC (printed on its label). "
             "On public Wi-Fi, disconnect or use a VPN."),
    "CLEARTEXT CREDENTIALS": dict(
        icon="⚿", title="Password sent unencrypted to {subject}",
        what="A login (username/password) left your computer without encryption. Anyone on the path could read it.",
        why="Unencrypted passwords can be stolen by anyone on the same Wi-Fi, your ISP, or any network in between.",
        todo="Change that password, and don't log in to that site/device over plain http://. Use https://, or "
             "update the device's firmware so it supports encryption."),
    "DNS TUNNEL?": dict(
        icon="≋", title="Suspicious DNS lookups to {subject}",
        what="Lookups with long random-looking names. Malware sometimes hides data inside DNS names to sneak it "
             "out of a network.",
        why="DNS tunnelling is used for data theft and for talking to attackers' servers past firewalls. Some "
            "legitimate services (antivirus, CDNs) also make lookups like this.",
        todo="See which device made the lookups (evidence). If the domain isn't something you know, scan that "
             "device for malware."),
    "NEW DEVICE": dict(
        icon="⊕", title="New device joined: {subject}",
        what="A device Bloodshot hadn't seen before started talking on your network.",
        why="Usually harmless (a phone, a guest, a smart plug), but an unknown device could be an intruder on your Wi-Fi.",
        todo="If you recognise it, press Trust. If not, check your router's connected-devices list and change "
             "the Wi-Fi password if needed."),
    "RISKY SERVICE": dict(
        icon="⚑", title="Connection to an old or risky service: {subject}",
        what="Your computer connected to a service like Telnet, FTP, SMB, RDP or VNC.",
        why="These services are frequently attacked, and some (Telnet, FTP) send everything unencrypted.",
        todo="Make sure you meant to use it. Prefer SSH instead of Telnet and SFTP instead of FTP."),
    "PLAIN HTTP": dict(
        icon="◌", title="Unencrypted web traffic",
        what="Some websites were loaded over plain http:// instead of https://.",
        why="Anyone on the network path can see and modify these pages. Mostly low risk (e.g. Windows "
            "connectivity checks), but never log in over http.",
        todo="Usually nothing to do. Make sure you never type passwords on http:// pages."),
    "NEW APP": dict(
        icon="✦", title="New program online: {subject}",
        what="{subject} connected to the internet for the first time since Bloodshot started keeping history.",
        why="Usually it's something you just installed or updated. Programs you don't recognise that start "
            "talking to the internet are worth a second look.",
        todo="Open it in Apps to see where it lives and who it talks to. If you don't know it, block it there "
             "and look it up online. If it's fine, mark it trusted."),
    "NEW COUNTRY": dict(
        icon="⌖", title="{subject}",
        what="This program connected to a server in a country it has never talked to before.",
        why="Apps normally talk to the same few places. A new country can be a new CDN server (harmless) or a "
            "program sending data somewhere unexpected.",
        todo="Check the server in Apps. If the program shouldn't be talking there, block the server or the app."),
    "ODD LOCATION": dict(
        icon="⚑", title="{subject} runs from an unusual folder",
        what="A program running from a temporary, Downloads or public folder is talking to the internet.",
        why="Real installed programs live in Program Files. Malware often runs from Temp or Downloads.",
        todo="If you just downloaded and opened it on purpose, mark it trusted. If not, block it, close it and "
             "scan your PC with Microsoft Defender."),
    "BIG UPLOAD": dict(
        icon="⇪", title="{subject} uploaded a lot of data",
        what="This program sent a large amount of data out of your PC in the last few minutes.",
        why="Uploading is normal for backups, video calls or streaming. Unexpected big uploads can mean your "
            "files are being sent somewhere.",
        todo="If you weren't uploading, sharing your screen or backing up, check the servers in Apps and block "
             "the program if you don't trust it."),
}
SEV_RANK = {"HIGH": 3, "MED": 2, "LOW": 1}
PROFILES = {"Quiet": 3, "Balanced": 2, "Paranoid": 1}     # minimum severity that pops up a notification


@dataclass
class Incident:
    id: int
    kind: str
    severity: str
    subject: str
    first: float
    last: float
    count: int = 0
    nos: list = field(default_factory=list)
    status: str = "open"          # open / resolved
    detail: str = ""
    seen: bool = False            # has the user looked at it
    wall_first: float = 0.0       # real clock time (for history)
    wall_last: float = 0.0
    app_key: str = ""             # for app findings: which program (lets the UI offer "Block app")

    @property
    def title(self):
        return KIND_INFO[self.kind]["title"].format(subject=self.subject)

    def text(self, key):
        return KIND_INFO[self.kind][key].format(subject=self.subject)

CRED_PATTERNS = [re.compile(p, re.I) for p in (rb"authorization:\s*basic\s+[a-z0-9+/=]+", rb"(pass(word)?|pwd)=[^&\s]+",
                                                rb"^USER \S+\r?\n", rb"^PASS \S+")]
RISKY_PORTS = {21: "FTP", 23: "Telnet", 445: "SMB", 3389: "RDP", 5900: "VNC", 1433: "MSSQL", 3306: "MySQL"}


@dataclass
class AppStat:
    key: str
    name: str
    image: str
    exe: str
    info: object = None            # apps.AppInfo
    bytes_in: int = 0
    bytes_out: int = 0
    pkts: int = 0
    first: float = 0.0
    last: float = 0.0
    remotes: dict = field(default_factory=dict)     # ip -> [bytes_in, bytes_out, last_t, cc]
    countries: Counter = field(default_factory=Counter)
    conns: int = 0
    up_window: deque = field(default_factory=lambda: deque(maxlen=600))   # (second, bytes_out)
    up_alerted: float = -1e9

    @property
    def total(self):
        return self.bytes_in + self.bytes_out


BIG_UPLOAD_BYTES = 150 * 1024 * 1024        # in 5 minutes, by a program that isn't a known uploader


class Analyzer:
    """Holds every packet plus the derived tables the UI shows."""

    def __init__(self):
        self.recs: list[Rec] = []
        self.t0: float | None = None
        self.alerts: list[Alert] = []
        self.devices: dict[str, Device] = {}
        self.convs: dict[tuple, Conv] = {}
        self.dns: list[tuple] = []           # (t, no, client, query, qtype, answers)
        self.tls: dict[str, list] = {}       # sni -> [first_t, server_ip, client, count]
        self.protos: Counter = Counter()
        self.io: dict[int, list] = defaultdict(lambda: [0, 0, 0])   # second -> [pkts, bytes, alerts]
        self.bytes = 0
        self._ip_mac: dict[str, str] = {}
        self._syns: dict[str, deque] = defaultdict(lambda: deque(maxlen=256))
        self._scan_cool: dict[str, float] = {}
        self._seen_risky: set = set()
        self._pending_dns: dict[int, int] = {}
        self.incidents: dict[tuple, Incident] = {}
        self.ignored_kinds: set[str] = set()
        self.trusted: set[str] = set()
        self.version = 0              # bumps whenever incidents change (UI refresh hint)
        # ---- per-app tracking (set up by the UI: a ProcessTracker for live capture, DemoResolver for demo)
        self.resolver = None
        self.history = None           # history.History, if this capture should be remembered
        self.apps: dict[str, AppStat] = {}
        self.ip_names: dict[str, str] = {}      # ip -> hostname learned from DNS answers / TLS SNI
        self.known_apps: set[str] = set()       # every app seen so far (history + this session)
        self.prior_apps: set[str] = set()       # apps seen in earlier sessions only
        self.known_countries: set[tuple] = set()
        self.blocked_apps: set[str] = set()     # exe paths (lowercase) blocked in the firewall
        self.blocked_ips: set[str] = set()

    # ------------------------------------------------------------------
    def conv_key(self, rec: Rec):
        if rec.sport is not None:
            ends = sorted([(rec.src, rec.sport), (rec.dst, rec.dport)])
            l4 = "TCP" if "tcp" in rec.layers else "UDP"
            return (l4,) + tuple(ends)
        return (rec.proto,) + tuple(sorted([(rec.src, 0), (rec.dst, 0)]))

    def alert(self, rec: Rec, sev: str, kind: str, text: str, subject: str = "", app_key: str = ""):
        """Record one finding. Findings with the same (kind, subject) are merged into one incident."""
        if kind in self.ignored_kinds or subject in self.trusted or rec.src in self.trusted \
                or (Ether in rec.pkt and rec.pkt[Ether].src.lower() in self.trusted) \
                or (app_key and app_key in self.trusted):
            return None
        a = Alert(rec.t, rec.no, sev, kind, text)
        self.alerts.append(a)
        if rec.alert is None:
            rec.alert, rec.sev = kind, sev
        self.io[int(rec.t)][2] += 1
        key = (kind, subject)
        inc = self.incidents.get(key)
        if inc is not None and inc.status == "resolved" and sev == "LOW" and inc.severity == "LOW":
            inc.count += 1                    # low-risk noise stays resolved once you've dismissed it
            inc.last = rec.t
            a.incident, a.new_incident = inc, False
            return a
        is_new = inc is None or inc.status == "resolved"
        if inc is None:
            inc = self.incidents[key] = Incident(len(self.incidents) + 1, kind, sev, subject, rec.t, rec.t,
                                                 app_key=app_key)
        if inc.status == "resolved":
            inc.status, inc.seen = "open", False
        inc.count += 1
        inc.last = rec.t
        inc.wall_last = (self.t0 or 0) + rec.t
        if not inc.wall_first:
            inc.wall_first = inc.wall_last
        inc.detail = text
        if len(inc.nos) < 2000:
            inc.nos.append(rec.no)
        if SEV_RANK[sev] > SEV_RANK[inc.severity]:
            inc.severity = sev
        self.version += 1
        a.incident, a.new_incident = inc, is_new
        return a

    def open_incidents(self):
        return sorted((i for i in self.incidents.values() if i.status == "open"),
                      key=lambda i: (-SEV_RANK[i.severity], -i.last))

    def health(self) -> int:
        """100 = nothing open. Each risk level has a cap so many small things never look like one big one."""
        n = {"HIGH": 0, "MED": 0, "LOW": 0}
        for i in self.open_incidents():
            n[i.severity] += 1
        score = 100 - min(60, 25 * n["HIGH"]) - min(25, 6 * n["MED"]) - min(8, 2 * n["LOW"])
        return max(5, score)

    def resolve(self, inc: Incident):
        inc.status = "resolved"
        self.version += 1

    def ignore_kind(self, kind: str):
        self.ignored_kinds.add(kind)
        for inc in self.incidents.values():
            if inc.kind == kind:
                inc.status = "resolved"
        self.version += 1

    def trust(self, subject: str):
        self.trusted.add(subject.lower())
        self.trusted.add(subject)
        for inc in self.incidents.values():
            if inc.subject in (subject, subject.lower()) or (inc.app_key and inc.app_key == subject):
                inc.status = "resolved"
        self.version += 1

    def untrust(self, subject: str):
        self.trusted.discard(subject)
        self.trusted.discard(subject.lower())
        self.version += 1

    # ------------------------------------------------------------------ per-app tracking
    def _account_app(self, rec: Rec, c: Conv, ts: float):
        res = self.resolver
        if res is None or rec.sport is None:
            return
        if res.is_local(rec.src):
            local_port, remote, out = rec.sport, rec.dst, True
        elif res.is_local(rec.dst):
            local_port, remote, out = rec.dport, rec.src, False
        else:
            return
        if c.app is None:
            if rec.t - c.app_tries < 0.5:          # owner unknown: retry at most twice a second
                (c.__setattr__("pend_out", c.pend_out + rec.length) if out else
                 c.__setattr__("pend_in", c.pend_in + rec.length))
                return
            c.app_tries = rec.t
            info = res.lookup("TCP" if "tcp" in rec.layers else "UDP", local_port)
            if info is None:
                if out:
                    c.pend_out += rec.length
                else:
                    c.pend_in += rec.length
                return
            c.app = self._app_for(info, rec)
            c.app.conns += 1
            if c.pend_in or c.pend_out:             # count what flowed before we knew the owner
                self._add_bytes(c.app, rec, remote, c.pend_in, c.pend_out, ts)
                c.pend_in = c.pend_out = 0
        a = c.app
        rec.app = a.name
        self._add_bytes(a, rec, remote, 0 if out else rec.length, rec.length if out else 0, ts)

    def _app_for(self, info, rec: Rec) -> AppStat:
        a = self.apps.get(info.key)
        if a is None:
            a = self.apps[info.key] = AppStat(info.key, info.name, info.image, info.exe, info, first=rec.t)
            if rec.t > LEARN_SECONDS and info.key not in self.known_apps and self.prior_apps:   # not on 1st run
                self.alert(rec, "LOW", "NEW APP", f"{info.name} ({info.exe or info.image})", subject=info.name,
                           app_key=info.key)
            self.known_apps.add(info.key)
            place = info.odd_place
            if place:
                self.alert(rec, "MED", "ODD LOCATION", f"{info.exe}", subject=info.name, app_key=info.key)
        return a

    def _add_bytes(self, a: AppStat, rec: Rec, remote: str, bin_: int, bout: int, ts: float):
        import geoip
        a.bytes_in += bin_
        a.bytes_out += bout
        a.pkts += 1
        a.last = rec.t
        r = a.remotes.get(remote)
        if r is None:
            cc = geoip.country(remote)
            r = a.remotes[remote] = [0, 0, rec.t, cc]
            if cc and cc != "LAN" and (a.key, cc) not in self.known_countries:
                self.known_countries.add((a.key, cc))
                settled = a.key in self.prior_apps or bool(a.info.odd_place)   # known from before, or suspicious
                if rec.t > LEARN_SECONDS and not a.info.is_browser and len(a.countries) > 0 and settled:
                    self.alert(rec, "LOW", "NEW COUNTRY",
                               f"{a.name} → {remote} ({self.ip_names.get(remote, 'no name')})",
                               subject=f"{a.name} talked to {geoip.name(cc)} for the first time", app_key=a.key)
        r[0] += bin_
        r[1] += bout
        r[2] = rec.t
        if r[3] and r[3] != "LAN":
            a.countries[r[3]] += bin_ + bout
        if bout:
            sec = int(rec.t)
            w = a.up_window
            if w and w[-1][0] == sec:
                w[-1] = (sec, w[-1][1] + bout)
            else:
                w.append((sec, bout))
            if not a.info.is_uploader and rec.t - a.up_alerted > 600:
                recent = sum(b for s_, b in w if rec.t - s_ < 300)
                if recent > BIG_UPLOAD_BYTES:
                    a.up_alerted = rec.t
                    self.alert(rec, "MED", "BIG UPLOAD", f"{a.name} sent {recent / 1048576:.0f} MB in 5 minutes",
                               subject=a.name, app_key=a.key)
        if self.history is not None:
            self.history.note(ts, a.key, a.name, a.exe, bin_, bout, remote, self.ip_names.get(remote, ""), r[3])

    def add(self, pkt) -> tuple[Rec, list[Alert]]:
        ts = float(getattr(pkt, "time", time.time()))
        if self.t0 is None:
            self.t0 = ts
        d = dissect(pkt)
        rec = Rec(len(self.recs) + 1, ts - self.t0, pkt, d["src"], d["dst"], d["proto"], len(pkt), d["info"],
                  d["sport"], d["dport"], layers=d["layers"])
        rec.outbound = d["src"] == ME or (d["src"].startswith(("192.168.", "10.", "172.")) and
                                          not d["dst"].startswith(("192.168.", "10.", "172.", "224.", "239.", "255.")))
        self.recs.append(rec)
        before = len(self.alerts)
        self.bytes += rec.length
        self.protos[rec.proto] += 1
        b = self.io[int(rec.t)]
        b[0] += 1
        b[1] += rec.length

        # ---- devices
        if Ether in pkt:
            mac = pkt[Ether].src.lower()
            if not (int(mac[:2], 16) & 1):                     # ignore multicast sources
                dev = self.devices.get(mac)
                if dev is None:
                    dev = self.devices[mac] = Device(mac, vendor(mac), first=rec.t)
                    if rec.t > LEARN_SECONDS:
                        self.alert(rec, "MED", "NEW DEVICE", f"{mac} ({dev.vendor})", subject=mac)
                dev.last, dev.pkts, dev.bytes = rec.t, dev.pkts + 1, dev.bytes + rec.length
                ip = pkt[ARP].psrc if ARP in pkt else (pkt[IP].src if IP in pkt else None)
                if ip and ip.startswith(("192.168.", "10.", "172.")):
                    dev.ips.add(ip)

        # ---- ARP spoofing
        if ARP in pkt and pkt[ARP].op == 2:
            ip, mac = pkt[ARP].psrc, pkt[ARP].hwsrc.lower()
            old = self._ip_mac.get(ip)
            if old and old != mac:
                self.alert(rec, "HIGH", "ARP SPOOF", f"{ip} moved from {old} to {mac}", subject=ip)
            self._ip_mac[ip] = mac

        # ---- port scans
        if TCP in pkt and str(pkt[TCP].flags) == "S" and IP in pkt:
            src = pkt[IP].src
            q = self._syns[src]
            q.append((rec.t, pkt[TCP].dport, pkt[IP].dst))
            ports = {p for t, p, _ in q if rec.t - t < 3}
            if len(ports) > 15 and rec.t - self._scan_cool.get(src, -99) > 10:
                self._scan_cool[src] = rec.t
                self.alert(rec, "HIGH", "PORT SCAN", f"{src} probed {len(ports)} ports in 3s", subject=src)

        # ---- cleartext credentials
        if (TCP in pkt or UDP in pkt) and Raw in pkt:
            load = bytes(pkt[Raw].load)
            k = (rec.src, rec.dst)
            if any(p.search(load) for p in CRED_PATTERNS) and rec.t - getattr(self, "_cred_seen", {}).get(k, -999) > 60:
                self.__dict__.setdefault("_cred_seen", {})[k] = rec.t
                self.alert(rec, "HIGH", "CLEARTEXT CREDENTIALS",
                           f"{rec.src} → {rec.dst}:{rec.dport} sent a password unencrypted", subject=rec.dst)

        # ---- risky services
        if TCP in pkt and str(pkt[TCP].flags) == "S":
            svc = RISKY_PORTS.get(pkt[TCP].dport)
            k = (rec.dst, pkt[TCP].dport)
            if svc and k not in self._seen_risky and not ("PORT SCAN" in (rec.alert or "")):
                self._seen_risky.add(k)
                if len(self._syns[rec.src]) < 10:
                    self.alert(rec, "LOW", "RISKY SERVICE", f"connection to {svc} on {rec.dst}",
                               subject=f"{svc} on {rec.dst}")

        # ---- DNS log + tunnelling heuristics
        if DNS in pkt and pkt[DNS].qd:
            dn = pkt[DNS]
            q = dn.qd.qname.decode(errors="replace").rstrip(".")
            qtype = {1: "A", 28: "AAAA", 12: "PTR", 5: "CNAME", 16: "TXT", 33: "SRV", 65: "HTTPS"}.get(dn.qd.qtype, str(dn.qd.qtype))
            if dn.qr == 0:
                self.dns.append([rec.t, rec.no, rec.src, q, qtype, ""])
                self._pending_dns[dn.id] = len(self.dns) - 1
                first = q.split(".")[0]
                if len(first) > 30 and _entropy(first) > 3.5:
                    self.alert(rec, "MED", "DNS TUNNEL?", f"lookup {q[:70]} from {rec.src}",
                               subject=".".join(q.split(".")[-2:]))
            else:
                i = self._pending_dns.pop(dn.id, None)
                ans = []
                for k in range(dn.ancount or 0):
                    try:
                        rd = dn.an[k].rdata
                        ans.append(rd.decode(errors="replace") if isinstance(rd, bytes) else str(rd))
                    except Exception:  # noqa: BLE001
                        break
                if i is not None:
                    self.dns[i][5] = ", ".join(ans[:4])
                for v in ans:
                    if v.count(".") == 3 and v.replace(".", "").isdigit() or ":" in v:
                        self.ip_names[v] = q

        # ---- TLS sites
        if rec.info.startswith("Client Hello (SNI="):
            sni = rec.info[18:-1]
            e = self.tls.get(sni)
            if e:
                e[3] += 1
            else:
                self.tls[sni] = [rec.t, rec.dst, rec.src, 1]
            self.ip_names[rec.dst] = sni

        # ---- plain HTTP leaving the network
        if rec.proto == "HTTP" and rec.outbound and rec.info.startswith(("GET", "POST")) and rec.alert is None:
            self.alert(rec, "LOW", "PLAIN HTTP", f"{rec.info[:60]} → {rec.dst}", subject="web")

        # ---- conversations
        key = self.conv_key(rec)
        c = self.convs.get(key)
        if c is None:
            c = self.convs[key] = Conv(key, key[0], f"{key[1][0]}:{key[1][1]}" if key[1][1] else key[1][0],
                                       f"{key[2][0]}:{key[2][1]}" if key[2][1] else key[2][0], start=rec.t)
        c.pkts, c.bytes, c.end = c.pkts + 1, c.bytes + rec.length, rec.t
        c.nos.append(rec.no)
        if rec.proto not in ("TCP", "UDP", "IPv4") and not c.label:
            c.label = rec.proto
        self._account_app(rec, c, ts)
        return rec, self.alerts[before:]
