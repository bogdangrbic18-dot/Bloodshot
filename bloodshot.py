"""
BLOODSHOT - the eye that stays up all night watching your network.

    python bloodshot.py            # simulated traffic (no admin needed)
    python bloodshot.py --live     # real traffic (Windows: Npcap + run as Administrator)

Keys:  M = toggle cursor-follow (on by default) / network gaze   L = toggle event log   F = fullscreen   Q / Esc = quit
"""
from __future__ import annotations

import argparse
import time
from collections import deque
import math
import sys

import cv2
import numpy as np

from eye_renderer import EyeRenderer
from net_signals import APP_NAME, TAG, NetWatcher

CRIMSON = (40, 20, 220)      # BGR
DIM = (30, 10, 120)
WHITE = (225, 225, 235)
FONT = cv2.FONT_HERSHEY_PLAIN


def global_cursor():
    """Screen-wide cursor position (Windows), or None elsewhere."""
    if sys.platform != "win32":
        return None
    import ctypes
    from ctypes import wintypes
    pt = wintypes.POINT()
    if ctypes.windll.user32.GetCursorPos(ctypes.byref(pt)):
        return pt.x, pt.y
    return None


def screen_size():
    if sys.platform == "win32":
        try:
            import ctypes
            ctypes.windll.user32.SetProcessDPIAware()
            u = ctypes.windll.user32
            return u.GetSystemMetrics(0), u.GetSystemMetrics(1)
        except Exception:  # noqa: BLE001
            pass
    return 1600, 900


def bar(v: float, n: int = 12) -> str:
    k = int(round(max(0.0, min(1.0, v)) * n))
    return "|" * k + "." * (n - k)


def draw_hud(img, s, watcher, log, mode, fps, show_log, threat_flash, pupil):
    h, w = img.shape[:2]
    # top status line
    status = (f"{APP_NAME.upper()} :: {mode} :: {fps:4.1f} FPS :: "
              f"{watcher.mixer.pps:6.0f} pkt/s :: devices {len(watcher.known_macs):2d} :: "
              f"remote {len(watcher.seen_remote):4d}")
    cv2.rectangle(img, (0, 0), (w, 22), (0, 0, 0), -1)
    cv2.putText(img, status, (8, 16), FONT, 1.0, CRIMSON, 1, cv2.LINE_AA)
    meters = f"THREAT [{bar(s.threat)}]  GLITCH [{bar(s.glitch)}]  PUPIL [{bar(pupil)}]"
    tw = cv2.getTextSize(meters, FONT, 1.0, 1)[0][0]
    cv2.putText(img, meters, (w - tw - 8, 16), FONT, 1.0, WHITE if threat_flash else CRIMSON, 1, cv2.LINE_AA)

    if show_log and log:
        lines = list(log)[-7:]
        box_h = 18 * len(lines) + 10
        overlay = img.copy()
        cv2.rectangle(overlay, (0, h - box_h), (w, h), (0, 0, 0), -1)
        cv2.addWeighted(overlay, 0.75, img, 0.25, 0, img)
        for i, line in enumerate(lines):
            age = len(lines) - 1 - i
            color = WHITE if ("SCAN" in line and age == 0) else (CRIMSON if age < 3 else DIM)
            cv2.putText(img, line, (8, h - box_h + 20 + 18 * i), FONT, 1.0, color, 1, cv2.LINE_AA)


def set_window_icon(title: str) -> bool:
    """OpenCV windows show the Python logo; swap in bloodshot.ico (Windows only)."""
    if sys.platform != "win32":
        return True
    try:
        import ctypes
        import os
        ico = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bloodshot.ico")
        if not os.path.exists(ico):
            return True
        u = ctypes.windll.user32
        hwnd = u.FindWindowW(None, title)
        if not hwnd:
            return False
        for which, size in ((0, 16), (1, 48)):       # ICON_SMALL (title bar), ICON_BIG (taskbar / alt-tab)
            h = u.LoadImageW(None, ico, 1, size, size, 0x10)   # IMAGE_ICON, LR_LOADFROMFILE
            u.SendMessageW(hwnd, 0x80, which, h)                # WM_SETICON
        return True
    except Exception:  # noqa: BLE001
        return True


def main() -> None:
    ap = argparse.ArgumentParser(description="BLOODSHOT network eye")
    ap.add_argument("--live", action="store_true", help="sniff real traffic (needs admin + Npcap on Windows)")
    ap.add_argument("--iface", default=None, help="network interface to sniff")
    ap.add_argument("--fps", type=float, default=60.0)
    ap.add_argument("--glyph", type=int, default=8,
                    help="symbol height in pixels (smaller = more, tinier symbols; 12 = old look)")
    ap.add_argument("--size", default=None, help="window size WxH, default = fits your screen")
    ap.add_argument("--no-mouse", action="store_true", help="start with network-driven gaze instead of cursor")
    ap.add_argument("--snapshot", default=None, help="headless: save a PNG after --seconds and exit")
    ap.add_argument("--seconds", type=float, default=6.0)
    args = ap.parse_args()

    if args.size:
        sw, sh = (int(v) for v in args.size.lower().split("x"))
    else:
        sw, sh = screen_size()
        sw, sh = int(sw * 0.9), int(sh * 0.85)
    ch = max(5, args.glyph)
    cw = max(3, round(ch * 2 / 3))
    eye = EyeRenderer(cols=sw // cw, rows=sh // ch, cell_w=cw, cell_h=ch)
    watcher = NetWatcher(demo=not args.live, iface=args.iface)
    watcher.start()
    log: deque[str] = deque(maxlen=50)
    log.append(f"{TAG} {APP_NAME} online - {'LIVE' if args.live else 'DEMO'} mode")
    print(f"[ENGINE] {APP_NAME} :: 3D Spherical Ink ASCII ({eye.cols * eye.rows:,} glyphs)")

    win = APP_NAME
    mouse = {"on": not args.no_mouse, "x": 0.5, "y": 0.5}
    if sys.platform == "win32" and not args.snapshot:
        try:
            import ctypes
            ctypes.windll.user32.SetProcessDPIAware()   # real pixel coords on scaled displays
        except Exception:  # noqa: BLE001
            pass
    gaze = [0.0, 0.0]
    pupil_state = [0.5]
    last_print = 0.0
    print(f"[SHADER] Gothic 3-Tone Ink Ramp  |  {args.fps:.1f} FPS  |  Cursor Hook: {'ON' if mouse['on'] else 'OFF'}")
    if sys.platform == "win32":
        try:                                   # own taskbar entry instead of grouping under python.exe
            import ctypes
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("bloodshot.eye")
        except Exception:  # noqa: BLE001
            pass
    if not args.snapshot:
        cv2.namedWindow(win, cv2.WINDOW_NORMAL)
        cv2.resizeWindow(win, eye.width, eye.height)

        def on_mouse(event, mx, my, flags, param):
            mouse["x"], mouse["y"] = mx / eye.width, my / eye.height
        cv2.setMouseCallback(win, on_mouse)

    show_log, fullscreen = True, False
    icon_done = False
    t0 = last = time.perf_counter()
    fps = 0.0
    frame_budget = 1.0 / args.fps

    while True:
        now = time.perf_counter()
        dt = max(1e-3, now - last)
        last = now
        t = now - t0

        s = watcher.signals(dt)
        for line in watcher.drain_log():
            log.append(line)
            print("\n" + line if mouse["on"] else line)

        yaw, pitch = s.yaw, s.pitch
        if mouse["on"]:
            gp = None if args.snapshot else global_cursor()
            if gp is not None:
                # cursor anywhere on screen, relative to the window centre
                wx, wy, ww, wh = cv2.getWindowImageRect(win)
                cx, cy = wx + ww / 2, wy + wh / 2
                tx = (gp[0] - cx) / max(1, ww * 0.6)
                ty = (gp[1] - cy) / max(1, wh * 0.6)
                mx, my = gp
                cur_u, cur_v = (gp[0] - wx) / max(1, ww), (gp[1] - wy) / max(1, wh)
            else:
                tx = (mouse["x"] - 0.5) * 2.2
                ty = (mouse["y"] - 0.5) * 2.2
                mx, my = int(mouse["x"] * eye.width), int(mouse["y"] * eye.height)
                cur_u, cur_v = mouse["x"], mouse["y"]
            # soft-clamp so far-away cursors still read as "looking that way"
            tx, ty = math.tanh(tx), math.tanh(ty)
            # fast pursuit with a tiny overshoot-free lag, plus network micro-jitter
            k = 1 - math.exp(-14 * dt)
            gaze[0] += (tx - gaze[0]) * k
            gaze[1] += (-ty - gaze[1]) * k
            yaw = gaze[0]
            pitch = gaze[1]

            # pupil reflex: cursor on the pupil = bright light -> constrict fast,
            # cursor far away -> dilate slowly. Threat still widens it.
            pu, pv = eye.pupil_xy
            d = math.hypot((cur_u - pu) * eye.width, (cur_v - pv) * eye.height) / eye.width
            far = min(1.0, max(0.0, (d - 0.02) / 0.33))
            far = far * far * (3 - 2 * far)                       # smoothstep
            target = min(1.0, 0.03 + 0.92 * far + 0.35 * s.threat)
            rate = 9.0 if target < pupil_state[0] else 2.2
            pupil_state[0] += (target - pupil_state[0]) * (1 - math.exp(-rate * dt))
            if now - last_print > 0.25 and not args.snapshot:
                last_print = now
                print(f"\r[MOUSE] x={mx:04d} y={my:04d}  |  yaw={yaw:+.2f} pitch={pitch:+.2f}  |  "
                      f"pupil={pupil_state[0]:.2f}  ", end="", flush=True)

        pupil = pupil_state[0] if mouse["on"] else s.pupil_scale
        img = eye.render(t, yaw, pitch, pupil, s.lid_open, s.threat, s.glitch)
        fps = fps * 0.9 + (1.0 / dt) * 0.1
        mode = ("LIVE" if args.live else "DEMO") + (" + MOUSE" if mouse["on"] else "")
        draw_hud(img, s, watcher, log, mode, fps, show_log, s.threat > 0.6 and int(t * 4) % 2 == 0, pupil)

        if args.snapshot:
            if t >= args.seconds:
                cv2.imwrite(args.snapshot, img)
                print(f"saved {args.snapshot}")
                break
            time.sleep(max(0.0, frame_budget - (time.perf_counter() - now)))
            continue

        cv2.imshow(win, img)
        if not icon_done:
            icon_done = set_window_icon(win)
        wait = max(1, int((frame_budget - (time.perf_counter() - now)) * 1000))
        key = cv2.waitKey(wait) & 0xFF
        if key in (ord("q"), 27):
            break
        if key == ord("m"):
            mouse["on"] = not mouse["on"]
        elif key == ord("l"):
            show_log = not show_log
        elif key == ord("f"):
            fullscreen = not fullscreen
            cv2.setWindowProperty(win, cv2.WND_PROP_FULLSCREEN,
                                  cv2.WINDOW_FULLSCREEN if fullscreen else cv2.WINDOW_NORMAL)
        if cv2.getWindowProperty(win, cv2.WND_PROP_VISIBLE) < 1:
            break

    watcher.stop()
    if not args.snapshot:
        cv2.destroyAllWindows()


if __name__ == "__main__":
    main()
