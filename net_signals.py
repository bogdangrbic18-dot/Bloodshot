"""
BLOODSHOT - the eye that stays up all night watching your network.

net_signals.py - turns live network traffic into eye signals for crimson_eye.py

    sniffer thread (scapy)  ->  events  ->  SignalMixer  ->  yaw, pitch, pupil_scale, lid_open, threat, glitch

Usage in your main loop:

    from net_signals import NetWatcher
    watcher = NetWatcher(demo=False)   # demo=True fakes traffic, no admin/Npcap needed
    watcher.start()
    ...
    s = watcher.signals(dt)            # call once per frame
    frame = eye.render_frame(t, s.yaw, s.pitch, s.pupil_scale, s.lid_open, s.threat, s.glitch)
    for line in watcher.drain_log():   # optional crimson text overlay
        print(line)

Windows: install Npcap (https://npcap.com) and run the terminal as Administrator.
Only monitor networks you own or are allowed to monitor.
"""
from __future__ import annotations

import hashlib
import ipaddress
import math
import queue
import random
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass


APP_NAME = "Bloodshot"
TAG = "[BLOODSHOT]"

# --------------------------------------------------------------------------- output

@dataclass
class EyeSignals:
    yaw: float = 0.0          # -1..1  (left/right)
    pitch: float = 0.0        # -1..1  (down/up)
    pupil_scale: float = 0.5  # 0.2..1.0
    lid_open: float = 0.6     # 0.02..0.88  (matches your clip range)
    threat: float = 0.0       # 0..1
    glitch: float = 0.0       # 0..1


@dataclass
class Event:
    kind: str                 # packet | new_device | foreign | scan
    host: str
    size: int = 0
    note: str = ""


# --------------------------------------------------------------------------- helpers

def _is_local(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private or a.is_loopback or a.is_link_local or a.is_multicast
    except ValueError:
        return True


def host_direction(host: str) -> tuple[float, float]:
    """Stable gaze direction per host, so you learn where each device 'lives'."""
    h = hashlib.md5(host.encode()).digest()
    ang = (h[0] / 255.0) * 2 * math.pi
    r = 0.55 + 0.4 * (h[1] / 255.0)
    return math.cos(ang) * r, math.sin(ang) * r * 0.7


def _approach(cur: float, target: float, rate: float, dt: float) -> float:
    """Frame-rate independent exponential smoothing."""
    return cur + (target - cur) * (1.0 - math.exp(-rate * dt))


# --------------------------------------------------------------------------- mixer

class SignalMixer:
    def __init__(self) -> None:
        self.s = EyeSignals()
        self.rate = 0.0                       # packets counted this frame
        self.pps = 0.0                        # smoothed packets/sec
        self.load = 0.0
        self.host_bytes: dict[str, float] = defaultdict(float)
        self.threat_pulse = 0.0
        self.glitch_pulse = 0.0
        self.snap_target: tuple[float, float] | None = None
        self.snap_time = 0.0
        self.quiet_time = 0.0
        self.next_blink = time.time() + random.uniform(2, 6)
        self.blink_t = -1.0

    def feed(self, ev: Event, dt_window: float = 1.0) -> None:
        if ev.kind == "packet":
            self.rate += 1.0
            self.host_bytes[ev.host] += ev.size
        elif ev.kind == "new_device":
            self.glitch_pulse = max(self.glitch_pulse, 0.8)
            self.snap_target, self.snap_time = host_direction(ev.host), 1.5
        elif ev.kind == "foreign":
            self.threat_pulse = min(1.0, self.threat_pulse + 0.35)
            self.snap_target, self.snap_time = host_direction(ev.host), 1.0
        elif ev.kind == "scan":
            self.threat_pulse = 1.0
            self.glitch_pulse = 1.0
            self.snap_target, self.snap_time = host_direction(ev.host), 2.5

    def update(self, dt: float) -> EyeSignals:
        s = self.s
        # rate: count accumulated this frame -> packets/sec, smoothed
        pps = self.rate / max(dt, 1e-3)
        self.rate = 0.0
        self.pps = _approach(self.pps, pps, 2.0, dt)
        load = min(1.0, math.log10(1 + self.pps) / 3.0)   # ~1000 pps => 1.0

        # decay per-host bytes, find busiest
        for k in list(self.host_bytes):
            self.host_bytes[k] *= math.exp(-1.5 * dt)
            if self.host_bytes[k] < 1:
                del self.host_bytes[k]
        busiest = max(self.host_bytes, key=self.host_bytes.get, default=None)

        # gaze target: snap event > busiest host > idle drift
        t = time.time()
        if self.snap_time > 0:
            self.snap_time -= dt
            ty, tp = self.snap_target
            gaze_rate = 12.0
        elif busiest and load > 0.15:
            ty, tp = host_direction(busiest)
            gaze_rate = 3.0
        else:
            ty = 0.35 * math.sin(t * 0.31) + 0.1 * math.sin(t * 1.7)
            tp = 0.2 * math.sin(t * 0.23 + 1.0)
            gaze_rate = 1.0
        # micro-saccades scale with load
        ty += random.gauss(0, 0.01 + 0.03 * load)
        tp += random.gauss(0, 0.01 + 0.03 * load)
        s.yaw = _approach(s.yaw, max(-1, min(1, ty)), gaze_rate, dt)
        s.pitch = _approach(s.pitch, max(-1, min(1, tp)), gaze_rate, dt)

        # pulses decay
        self.threat_pulse *= math.exp(-0.2 * dt)
        self.glitch_pulse *= math.exp(-2.5 * dt)
        s.threat = _approach(s.threat, self.threat_pulse, 4.0, dt)
        s.glitch = max(self.glitch_pulse, 0.08 * load * (random.random() < 0.05))

        # pupil dilates with load and threat
        s.pupil_scale = _approach(s.pupil_scale, 0.2 + 0.35 * load + 0.3 * s.threat, 3.0, dt)

        # lid: sleepy when quiet, wide when threatened, plus blinks
        self.quiet_time = self.quiet_time + dt if load < 0.05 else 0.0
        drowsy = min(1.0, self.quiet_time / 20.0)
        base = 0.62 + 0.2 * s.threat + 0.08 * load - 0.35 * drowsy
        if t >= self.next_blink and self.blink_t < 0:
            self.blink_t = 0.0
        if self.blink_t >= 0:
            self.blink_t += dt
            base *= abs(math.cos(min(1.0, self.blink_t / 0.18) * math.pi))
            if self.blink_t > 0.18:
                self.blink_t = -1.0
                self.next_blink = t + random.uniform(2, 7) * (1.0 - 0.6 * s.threat)
        s.lid_open = max(0.02, min(0.88, base))
        self.load = load
        return s


# --------------------------------------------------------------------------- watcher

class NetWatcher:
    def __init__(self, demo: bool = False, iface: str | None = None,
                 trusted_ips: set[str] | None = None) -> None:
        self.demo = demo
        self.iface = iface
        self.events: queue.Queue[Event] = queue.Queue(maxsize=20000)
        self.mixer = SignalMixer()
        self.log: deque[str] = deque(maxlen=200)
        self.known_macs: dict[str, str] = {}
        self.seen_remote: set[str] = set(trusted_ips or ())
        self.syn_targets: dict[str, deque] = defaultdict(lambda: deque(maxlen=64))
        self._stop = threading.Event()

    # ---- public
    def start(self) -> None:
        target = self._demo_loop if self.demo else self._sniff_loop
        threading.Thread(target=target, daemon=True).start()

    def stop(self) -> None:
        self._stop.set()

    def signals(self, dt: float) -> EyeSignals:
        while True:
            try:
                self.mixer.feed(self.events.get_nowait())
            except queue.Empty:
                break
        return self.mixer.update(dt)

    def drain_log(self) -> list[str]:
        out = list(self.log)
        self.log.clear()
        return out

    # ---- internals
    def _emit(self, ev: Event) -> None:
        if self.demo:   # keep the HUD counters alive in demo mode
            if ev.kind == "new_device":
                self.known_macs[f"demo-{ev.host}"] = ev.host
            elif not _is_local(ev.host):
                self.seen_remote.add(ev.host)
        try:
            self.events.put_nowait(ev)
        except queue.Full:
            pass
        if ev.kind != "packet":
            tag = {"new_device": "NEW", "foreign": "EXT", "scan": "SCAN"}[ev.kind]
            self.log.append(f"{TAG} [{time.strftime('%H:%M:%S')}] [{tag}] {ev.host} {ev.note}")

    def _sniff_loop(self) -> None:
        try:
            from scapy.all import ARP, DNSQR, IP, TCP, Ether, sniff
        except ImportError:
            self.log.append(f"{TAG} [ERR] scapy not installed: pip install scapy  (falling back to demo)")
            return self._demo_loop()

        def handle(pkt) -> None:
            if Ether in pkt:
                mac = pkt[Ether].src
                ip = pkt[ARP].psrc if ARP in pkt else (pkt[IP].src if IP in pkt else "")
                if mac not in self.known_macs and ip and _is_local(ip):
                    self.known_macs[mac] = ip
                    if len(self.known_macs) > 1:   # skip the very first (usually us/router)
                        self._emit(Event("new_device", ip, note=f"mac={mac}"))
            if IP not in pkt:
                return
            src, dst = pkt[IP].src, pkt[IP].dst
            remote = dst if _is_local(src) else src
            self._emit(Event("packet", remote, size=len(pkt)))

            if not _is_local(remote) and remote not in self.seen_remote:
                self.seen_remote.add(remote)
                note = ""
                if DNSQR in pkt:
                    note = pkt[DNSQR].qname.decode(errors="ignore").rstrip(".")
                if len(self.seen_remote) > 50:   # first minute of normal traffic isn't scary
                    self._emit(Event("foreign", remote, note=note))

            # crude port-scan detection: one source SYNing many ports on us
            if TCP in pkt and pkt[TCP].flags == "S" and _is_local(dst):
                q = self.syn_targets[src]
                q.append((time.time(), pkt[TCP].dport))
                recent = {p for ts, p in q if time.time() - ts < 3}
                if len(recent) > 15:
                    q.clear()
                    self._emit(Event("scan", src, note=f"{len(recent)} ports in 3s"))

        self.log.append(f"{TAG} [NET] sniffing on {self.iface or 'default interface'}")
        try:
            sniff(iface=self.iface, prn=handle, store=False,
                  stop_filter=lambda _: self._stop.is_set())
        except PermissionError:
            self.log.append(f"{TAG} [ERR] need admin rights + Npcap (falling back to demo)")
            self._demo_loop()
        except Exception as e:  # noqa: BLE001
            self.log.append(f"{TAG} [ERR] sniff failed: {e} (falling back to demo)")
            self._demo_loop()

    def _demo_loop(self) -> None:
        hosts = [f"192.168.1.{i}" for i in (1, 14, 23, 42)] + ["142.250.74.46", "104.16.132.229"]
        self.log.append(f"{TAG} [DEMO] simulated traffic")
        next_event = time.time() + 4
        while not self._stop.is_set():
            burst = random.random() < 0.1
            for _ in range(random.randint(20, 300) if burst else random.randint(0, 15)):
                self._emit(Event("packet", random.choice(hosts), size=random.randint(60, 1500)))
            if time.time() > next_event:
                kind = random.choice(["new_device", "foreign", "foreign", "scan"])
                host = (f"192.168.1.{random.randint(100, 250)}" if kind != "foreign"
                        else f"{random.randint(20, 220)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}")
                self._emit(Event(kind, host, note="(demo)"))
                next_event = time.time() + random.uniform(5, 12)
            time.sleep(0.05)


# --------------------------------------------------------------------------- self-test

if __name__ == "__main__":
    import sys
    print(f"{TAG} {APP_NAME} online - watching" + (" (demo)" if "--live" not in sys.argv else ""))
    w = NetWatcher(demo="--live" not in sys.argv)
    w.start()
    last = time.time()
    try:
        while True:
            time.sleep(1 / 30)
            now = time.time()
            s = w.signals(now - last)
            last = now
            for line in w.drain_log():
                print("\n" + line)
            bar = lambda v: "#" * int(v * 20)  # noqa: E731
            print(f"\ryaw={s.yaw:+.2f} pitch={s.pitch:+.2f} pupil={s.pupil_scale:.2f} "
                  f"lid={s.lid_open:.2f} threat={bar(s.threat):<20} glitch={bar(s.glitch):<20}",
                  end="", flush=True)
    except KeyboardInterrupt:
        pass
