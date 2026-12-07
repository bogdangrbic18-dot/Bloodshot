"""
eye_renderer.py - BLOODSHOT's 3D spherical crimson / black / white ASCII eye.

How it works
  1. At start-up a high-resolution eye texture is generated procedurally
     (iris fibres, red streaks, limbal ring, veined sclera) plus a skin texture.
  2. Every frame each of the 168 x 74 glyph cells is ray-cast onto a sphere,
     the sphere normal is inverse-rotated by (yaw, pitch) so the eye "looks"
     there, and the texture is sampled at that point (with the pupil warping
     the iris as it dilates).
  3. Luminance picks a glyph, the texture colour is snapped to a gothic
     3-tone ramp (black / crimson / bone-white), and glyphs are stamped from
     a pre-rendered atlas.
"""
from __future__ import annotations

import math

import cv2
import numpy as np

RAMP = " .`:,;'-~=+*xcoaOX#%&@"       # dark -> bright

BONE = np.array([0.93, 0.90, 0.90])
CRIMSON = np.array([0.88, 0.06, 0.18])
BLOOD = np.array([0.45, 0.0, 0.05])

IRIS_R = 0.40          # angular radius of the iris on the sphere (0..1 = 0..90 deg)
PUPIL_MIN, PUPIL_MAX = 0.08, 0.22


def _smooth_noise_1d(rng, n, octaves=(8, 32, 128, 512), weights=(1, .6, .4, .3)):
    out = np.zeros(n)
    xs = np.arange(n)
    for o, w in zip(octaves, weights):
        pts = rng.random(o + 1)
        pts[-1] = pts[0]                                     # wrap around
        out += w * np.interp(xs, np.linspace(0, n, o + 1), pts)
    out -= out.min()
    return out / out.max()


def _noise_2d(rng, h, w, scales=(4, 16, 64, 256), weights=(1, .5, .35, .25)):
    out = np.zeros((h, w), np.float32)
    for s, wt in zip(scales, weights):
        small = rng.random((s, s)).astype(np.float32)
        out += wt * cv2.resize(small, (w, h), interpolation=cv2.INTER_CUBIC)
    out -= out.min()
    return out / out.max()


class EyeRenderer:
    TEX = 1024
    EYE_SCALE = 0.74      # smaller = smaller eye in the window
    TILT_DEG = -7.0       # outer (right) corner slightly higher, like a real eye
    IRIS_DEPTH = 0.04     # how far the iris sits behind the cornea (parallax)

    def __init__(self, cols: int = 168, rows: int = 74, cell_w: int = 8, cell_h: int = 12,
                 seed: int = 13) -> None:
        self.cols, self.rows, self.cw, self.ch = cols, rows, cell_w, cell_h
        self.width, self.height = cols * cell_w, rows * cell_h
        self.rng = np.random.default_rng(seed)
        self._build_atlas()

        aspect = self.height / self.width
        xs = (np.arange(cols) + 0.5) / cols * 2 - 1
        ys = ((np.arange(rows) + 0.5) / rows * 2 - 1) * aspect
        self.x, self.y = np.meshgrid(xs, ys)

        self.eye_tex = self._build_eye_texture()           # (T, T, 4) rgb + lum
        self.skin_tex = self._build_skin_texture()          # (rows, cols, 4)
        self.flicker = self.rng.random((rows, cols))
        self.pupil_xy = (0.5, 0.5)

    # ================================================================== textures
    def _build_atlas(self) -> None:
        atlas = np.zeros((len(RAMP), self.ch, self.cw), np.uint8)
        for i, c in enumerate(RAMP):
            img = np.zeros((self.ch, self.cw), np.uint8)
            cv2.putText(img, c, (0, self.ch - max(1, self.ch // 6)), cv2.FONT_HERSHEY_PLAIN,
                        0.95 * self.ch / 12, 255, 1, cv2.LINE_AA)
            atlas[i] = img
        atlas[0] = 0
        block = np.zeros((1, self.ch, self.cw), np.uint8)
        block[0, 1:self.ch - 1, 0:self.cw - 1] = 255
        self.atlas = np.concatenate([atlas, block])

    def _build_eye_texture(self) -> np.ndarray:
        """Texture in polar 'eye space': centre = front of eyeball, edge = 90 deg."""
        T, rng = self.TEX, self.rng
        yy, xx = np.mgrid[0:T, 0:T].astype(np.float32)
        u, v = xx / T * 2 - 1, yy / T * 2 - 1
        r = np.hypot(u, v)
        th = np.arctan2(v, u)
        tbin = ((th + np.pi) / (2 * np.pi) * 4096).astype(int) % 4096

        # ---------------- iris (r in [0, IRIS_R]) in normalised iris radius ir
        ir = r / IRIS_R
        twist = 0.06 * np.sin(ir * 5.0)
        tb2 = ((th + twist + np.pi) / (2 * np.pi) * 4096).astype(int) % 4096
        fib_a = _smooth_noise_1d(rng, 4096, (64, 256, 1024), (1, .8, .6))[tb2]
        fib_b = _smooth_noise_1d(rng, 4096, (128, 512, 2048), (1, .7, .7))[tbin]
        fibres = 0.55 * fib_a + 0.45 * fib_b
        fibres = np.clip((fibres - 0.2) / 0.6, 0, 1) ** 0.9
        # red streaks: sparse thick radial bands
        streak = _smooth_noise_1d(rng, 4096, (24, 96, 384), (1, .6, .3))[tb2]
        red = np.clip((streak - 0.52) / 0.2, 0, 1)
        red *= np.clip(1 - np.abs(ir - 0.62) / 0.40, 0, 1)
        red = np.clip(red * 1.3, 0, 1)
        # rings
        limbus = np.clip((ir - 0.84) / 0.10, 0, 1)                    # dark outer ring
        inner_dark = np.exp(-((ir - 0.36) / 0.06) ** 2) * 0.55        # around pupil
        collarette = np.exp(-((ir - 0.48) / 0.045) ** 2) * 0.35
        crypts = _noise_2d(rng, T, T, (16, 64, 256), (1, .6, .4))
        iris_l = (0.45 + 0.65 * fibres) * (0.8 + 0.3 * crypts) + collarette
        iris_l = iris_l * (1 - inner_dark) * (1 - 0.92 * limbus)
        iris_l = np.clip(iris_l, 0, 1)
        iris_rgb = BONE[None, None] * (1 - red[..., None]) + CRIMSON[None, None] * red[..., None]
        iris_l = np.maximum(iris_l, red * 0.55 * (1 - limbus))

        # ---------------- sclera: off-white, darker toward the edges, branching veins
        base = 0.92 - 0.35 * np.clip((r - IRIS_R) / (1 - IRIS_R), 0, 1) ** 1.5
        mott = _noise_2d(rng, T, T)
        sclera_l = base * (0.85 + 0.15 * mott)
        veins = np.zeros((T, T), np.float32)

        def grow(x, y, ang, width, life):
            pts = [(x, y)]
            while life > 0:
                ang += rng.normal(0, 0.35)
                # bias inward toward the iris
                to_c = math.atan2(T / 2 - y, T / 2 - x)
                ang += 0.12 * math.atan2(math.sin(to_c - ang), math.cos(to_c - ang))
                step = rng.uniform(6, 14)
                x, y = x + math.cos(ang) * step, y + math.sin(ang) * step
                pts.append((x, y))
                life -= 1
                if math.hypot(x - T / 2, y - T / 2) < IRIS_R * T / 2 * 1.08:
                    break
                if width > 1 and rng.random() < 0.08:
                    grow(x, y, ang + rng.choice([-1, 1]) * rng.uniform(0.5, 1.1), width - 1,
                         int(life * 0.6))
            p = np.array(pts, np.int32).reshape(-1, 1, 2)
            cv2.polylines(veins, [p], False, 1.0, max(1, width), cv2.LINE_AA)

        for _ in range(46):
            a = rng.uniform(0, 2 * np.pi)
            rr = rng.uniform(0.82, 0.98) * T / 2
            grow(T / 2 + math.cos(a) * rr, T / 2 + math.sin(a) * rr, a + np.pi,
                 int(rng.integers(2, 6)), int(rng.integers(25, 60)))
        veins = cv2.GaussianBlur(veins, (0, 0), 1.2)
        veins = np.clip(veins * 1.4, 0, 1)
        sclera_rgb = BONE[None, None] * (1 - veins[..., None]) + CRIMSON[None, None] * veins[..., None]
        sclera_l = sclera_l * (1 - 0.25 * veins)

        # ---------------- combine with a soft iris edge
        m = np.clip((IRIS_R * 1.02 - r) / 0.012, 0, 1)[..., None]
        rgb = iris_rgb * m + sclera_rgb * (1 - m)
        lum = iris_l * m[..., 0] + sclera_l * (1 - m[..., 0])
        return np.dstack([rgb, lum]).astype(np.float32)

    def _build_skin_texture(self) -> np.ndarray:
        rows, cols, rng = self.rows, self.cols, self.rng
        n = _noise_2d(rng, rows, cols, (3, 9, 27, 81), (1, .7, .5, .6))
        speck = rng.random((rows, cols))
        # wrinkle folds following the lid curves
        x, y = np.meshgrid(np.linspace(-1, 1, cols), np.linspace(-0.66, 0.66, rows))
        folds = 0.5 + 0.5 * np.sin((y + 0.55 * (1 - x ** 2)) * 38 + 4 * n)
        lum = np.clip(0.10 + 0.55 * n * folds + 0.55 * (speck > 0.8) * n, 0, 1)
        redness = np.clip((n - 0.45) * 2.5, 0, 1) * (speck > 0.4)
        rgb = BONE[None, None] * (1 - redness[..., None]) + CRIMSON[None, None] * redness[..., None]
        return np.dstack([rgb, lum]).astype(np.float32)

    # ================================================================== frame
    def render(self, t: float, yaw: float, pitch: float, pupil_scale: float,
               lid_open: float, threat: float, glitch: float = 0.0) -> np.ndarray:
        rows, cols = self.rows, self.cols

        # ---- eye-local coordinates: scaled down and tilted (outer corner higher)
        S = self.EYE_SCALE
        tilt = math.radians(self.TILT_DEG)
        ct, st = math.cos(tilt), math.sin(tilt)
        x0, y0 = self.x, self.y - 0.02
        x = (ct * x0 + st * y0) / S
        y = (-st * x0 + ct * y0) / S

        # ---- ray-cast onto the eyeball
        R = 0.98
        ex, ey = x / R, (y - 0.02) / R
        rr = ex ** 2 + ey ** 2
        on_ball = rr < 1
        ez = np.sqrt(np.clip(1 - rr, 0, 1))

        # inverse-rotate normals by yaw (around Y) then pitch (around X)
        # positive yaw = look right, positive pitch = look up
        a, b = -np.clip(yaw, -1, 1) * 0.62, -np.clip(pitch, -1, 1) * 0.48
        ca, sa, cb, sb = math.cos(a), math.sin(a), math.cos(b), math.sin(b)
        nx = ca * ex + sa * ez
        nz = -sa * ex + ca * ez
        ny = cb * ey - sb * nz
        nz = sb * ey + cb * nz

        rho = np.arccos(np.clip(nz, -1, 1)) / (np.pi / 2)       # 0 = front, 1 = 90 deg
        ang = np.arctan2(ny, nx)

        # ---- 3D iris: a flat disc recessed behind the clear cornea.
        # Trace the view ray (straight into the screen) from the sphere surface
        # down to the iris plane, so the iris shifts and foreshortens with parallax.
        lim = IRIS_R * np.pi / 2                                  # limbus angle
        zi = math.cos(lim) - self.IRIS_DEPTH                      # iris plane depth
        dxv, dzv = -sa, -ca                                       # view dir (0,0,-1) rotated
        dyv = -sb * dzv
        dzv = cb * dzv
        cornea = nz > math.cos(lim)
        # refract the view ray into the cornea (Snell's law, n = 1.376)
        eta = 1 / 1.376
        cosi = -(nx * dxv + ny * dyv + nz * dzv)
        kk = np.sqrt(np.clip(1 - eta ** 2 * (1 - cosi ** 2), 0, 1))
        f = eta * cosi - kk
        rdx, rdy, rdz = eta * dxv + f * nx, eta * dyv + f * ny, eta * dzv + f * nz
        tq = (zi - nz) / np.minimum(-1e-3, rdz)
        qx, qy = nx + tq * rdx, ny + tq * rdy
        rq = np.hypot(qx, qy) / math.sin(lim) * IRIS_R * 0.95     # 0.95 = cornea magnifies
        rho = np.where(cornea, np.minimum(rq, IRIS_R * 1.02), rho)
        ang = np.where(cornea, np.arctan2(qy, qx), ang)
        # the iris is in shadow where the limbus wall blocks the light
        iris_depth_shade = np.clip(1 - 0.55 * np.clip((rq / IRIS_R - 0.78) / 0.25, 0, 1), 0.3, 1)

        # where the pupil centre is on screen (0..1), used for the cursor reflex
        k = int(np.argmin(np.where(on_ball, rho, 9)))
        self.pupil_xy = ((k % cols + 0.5) / cols, (k // cols + 0.5) / rows)

        # pupil warp: compress/expand the iris texture radially like a real iris
        rp = PUPIL_MIN + (PUPIL_MAX - PUPIL_MIN) * float(np.clip(pupil_scale, 0, 1))
        rp_tex = IRIS_R * 0.36
        in_iris = rho < IRIS_R
        rho_tex = np.where(in_iris,
                           rp_tex + (rho - rp) / max(1e-3, IRIS_R - rp) * (IRIS_R - rp_tex),
                           rho)
        pupil = rho < rp

        T = self.TEX
        tu = np.clip(((0.5 + 0.5 * np.cos(ang) * rho_tex) * T).astype(int), 0, T - 1)
        tv = np.clip(((0.5 + 0.5 * np.sin(ang) * rho_tex) * T).astype(int), 0, T - 1)
        samp = self.eye_tex[tv, tu]
        col = samp[..., :3].copy()
        lum = samp[..., 3].copy()

        # ---- lighting from the sphere normals (screen space)
        light = np.array([-0.45, -0.55, 0.70])
        light /= np.linalg.norm(light)
        ndl = ex * light[0] + ey * light[1] + ez * light[2]
        lam = np.clip(ndl, 0, 1)
        rimdark = np.clip(ez, 0, 1) ** 0.35                       # edges curve away -> darker
        lum *= (0.30 + 0.85 * lam) * (0.55 + 0.45 * rimdark)
        lum = np.where(cornea, lum * iris_depth_shade, lum)
        lum = np.where(pupil, 0.0, lum)

        # ---- wet specular: reflect the light off the surface (Phong).
        # The cornea bulges out of the eyeball, so give it a tighter curvature;
        # the highlight slides across it as the eye turns.
        gx, gy, gz = math.sin(-a) * cb, math.sin(-b) * 1.0, ca * cb  # gaze axis in screen space
        bulge = np.where(cornea, 0.9, 0.0)
        cnx, cny, cnz = ex + bulge * (ex - gx * 0.6), ey + bulge * (ey + gy * 0.6), ez
        nrm = np.sqrt(cnx ** 2 + cny ** 2 + cnz ** 2) + 1e-6
        cnx, cny, cnz = cnx / nrm, cny / nrm, cnz / nrm
        cdl = cnx * light[0] + cny * light[1] + cnz * light[2]
        refl_z = 2 * cdl * cnz - light[2]                         # reflected ray . view(0,0,1)
        spec = np.clip(refl_z, 0, 1) ** np.where(cornea, 180, 40) * np.where(cornea, 1.6, 0.35)
        # a second, dimmer window light from the right
        l2 = np.array([0.55, -0.25, 0.80]); l2 /= np.linalg.norm(l2)
        cdl2 = cnx * l2[0] + cny * l2[1] + cnz * l2[2]
        spec += np.clip(2 * cdl2 * cnz - l2[2], 0, 1) ** 260 * np.where(cornea, 0.9, 0.0)
        spec = np.clip(spec * on_ball, 0, 1)
        lum = np.maximum(lum, spec)
        col = col * (1 - spec[..., None]) + BONE * spec[..., None]
        self._hot = spec > 0.55                                   # drawn as solid glints

        # threat: the sclera flushes
        if threat > 0.01:
            redmask = (col[..., 0] - col[..., 1]) > 0.2
            col = np.where(redmask[..., None], col, col * (1 - 0.45 * threat) + CRIMSON * 0.45 * threat)

        # ---- eyelids: asymmetric almond (pointed inner corner on the left,
        #      upper-lid peak nearer the inner side), upper lid driven by lid_open
        W = 1.10
        u = np.clip(x / W, -1, 1)
        base = np.clip(1 - u ** 2, 0, None)
        up_shape = base ** 0.55 * (1 - 0.18 * u) * np.where(u < 0, base ** 0.25, 1)
        lo_shape = base ** 0.70 * (1 + 0.10 * u)
        top = -0.62 * (0.08 + 1.05 * lid_open) * up_shape + 0.05
        bot = 0.46 * lo_shape + 0.07
        inside = (y > top) & (y < bot) & on_ball & (np.abs(x) < W)
        lid_dist = np.minimum(y - top, bot - y)
        # lids cast shadows onto the eyeball: a deep band under the upper lid
        # (light comes from above) and a soft one along the lower lid
        up_sh = np.clip((y - top) / 0.16, 0, 1) ** 0.7
        lo_sh = np.clip((bot - y) / 0.07, 0, 1) ** 0.5
        lum *= 0.12 + 0.88 * up_sh * lo_sh
        # wet pink waterline along the lower lid
        water = inside & (bot - y < 0.035) & (np.abs(x) < 0.9 * W)
        col = np.where(water[..., None], CRIMSON * 0.9 + BONE * 0.1, col)
        lum = np.where(water, np.maximum(lum, 0.35), lum)

        # caruncle: small fleshy crimson patch in the inner corner
        car = inside & (x < -0.82 * W) & (np.abs(y - (top + bot) / 2) < 0.06)
        col = np.where(car[..., None], CRIMSON, col)
        lum = np.where(car, 0.45, lum)

        skin_col = self.skin_tex[..., :3] * (0.85 + 0.3 * threat)
        # skin: lit near the eye socket, fading into darkness further away
        away = np.hypot(x / 1.25, y / 0.75)
        fade = np.clip(1.25 - away, 0, 1) ** 1.2
        # height field: eyeball bulging under the lids, lid margins, crease groove,
        # brow ridge above and a soft bag below -> normals -> lambert
        ball = np.sqrt(np.clip(1 - (x / 1.25) ** 2 - ((y + 0.02) / 0.95) ** 2, 0, 1))
        lid_lip = np.exp(-((y - top + 0.03) / 0.05) ** 2) * 0.10 * (~inside)
        lo_lip = np.exp(-((y - bot - 0.025) / 0.04) ** 2) * 0.07 * (~inside)
        crease_y = top - 0.20 - 0.10 * (1 - lid_open)
        crease = -np.exp(-((y - crease_y) / 0.045) ** 2) * 0.12 * base
        brow = np.exp(-((y + 0.95 + 0.15 * x ** 2) / 0.22) ** 2) * 0.35
        bag = np.exp(-(((y - bot - 0.22) / 0.12) ** 2 + (x / 0.9) ** 2)) * 0.06
        H = 0.55 * ball + lid_lip + lo_lip + crease + brow + bag
        gy_, gx_ = np.gradient(H)
        sx = self.cols / 2 * S                                   # cells per local unit (x)
        sy = self.rows / 2 / (self.height / self.width) * S
        hnx, hny = -gx_ * sx, -gy_ * sy
        hnz = np.ones_like(H) * 1.0
        hn = np.sqrt(hnx ** 2 + hny ** 2 + hnz ** 2)
        skin_light = np.clip((hnx * light[0] + hny * light[1] + hnz * light[2]) / hn, 0, 1)
        skin_lum = self.skin_tex[..., 3] * (0.10 + 0.55 * fade) * (0.25 + 1.25 * skin_light ** 1.5)
        skin_lum = np.clip(skin_lum, 0, 1)
        # dark lid rims
        rim = (~inside) & (np.abs(lid_dist) < 0.045 / S * 0.8)
        skin_lum = np.where(rim, 0.03, skin_lum)

        # ---- faint eyelashes: curved strands sweeping up/outward from the upper lid,
        #      shorter and sparser ones under the lower lid
        d_up = top - y                                           # >0 above the upper lid
        length = 0.16 * (0.35 + 0.65 * base ** 0.5)
        sweep = x - d_up * (0.25 + 0.9 * u) - d_up ** 2 * 3.0 * np.sign(u)
        strand = np.abs(((sweep * 34) % 1.0) - 0.5) < 0.16
        up_lash = (d_up > 0.01) & (d_up < length) & strand & (np.abs(u) < 0.97)
        lash_l = 0.5 * (1 - 0.7 * d_up / np.maximum(length, 1e-3))
        d_lo = y - bot
        sweep_lo = x + d_lo * (0.3 + 0.8 * u)
        strand_lo = np.abs(((sweep_lo * 22) % 1.0) - 0.5) < 0.12
        lo_lash = (d_lo > 0.01) & (d_lo < length * 0.45) & strand_lo & (np.abs(u) < 0.85) & (u > -0.6)
        skin_lum = np.where(up_lash, np.maximum(skin_lum * 0.4, lash_l), skin_lum)
        skin_lum = np.where(lo_lash, np.maximum(skin_lum * 0.5, 0.28), skin_lum)
        lash_any = (up_lash | lo_lash)[..., None]
        skin_col = np.where(lash_any, BONE * 0.9, skin_col)

        lum = np.where(inside, lum, skin_lum)
        col = np.where(inside[..., None], col, skin_col)

        lum = lum ** 0.8                                         # denser glyphs
        # film grain + flicker
        lum = np.clip(lum + (self.rng.random((rows, cols)) - 0.5) * 0.07, 0, 1)

        # ---- 3-tone gothic ramp: snap colours to black / crimson / bone
        redness = np.clip((col[..., 0] - col[..., 1]) * 1.6, 0, 1)
        three = BONE * (1 - redness[..., None]) + CRIMSON * redness[..., None]
        three = np.where((lum < 0.18)[..., None], BLOOD * 1.3, three)
        hot = self._hot & inside
        three = np.where(hot[..., None], np.array([1.0, 0.97, 0.97]), three)
        return self._stamp(np.where(hot, 2.0, lum), three, glitch)

    # ================================================================== stamping
    def _stamp(self, lum: np.ndarray, col: np.ndarray, glitch: float) -> np.ndarray:
        rows, cols, ch, cw = self.rows, self.cols, self.ch, self.cw
        idx = np.clip((lum * (len(RAMP) - 1)).round().astype(int), 0, len(RAMP) - 1)
        idx = np.where(lum > 1.5, len(RAMP), idx)                 # solid glint glyph

        if glitch > 0.02:
            for _ in range(int(glitch * 18 * max(1, cols // 168))):
                r0, c0 = self.rng.integers(0, rows), self.rng.integers(0, cols)
                g = max(1, cols // 168)
                h, w = self.rng.integers(1, 4) * g, self.rng.integers(4, 30) * g
                idx[r0:r0 + h, c0:c0 + w] = self.rng.integers(
                    1, len(RAMP), (min(h, rows - r0), min(w, cols - c0)))

        mask = self.atlas[idx].transpose(0, 2, 1, 3).reshape(rows * ch, cols * cw)
        cell_bgr = np.ascontiguousarray((np.clip(col, 0, 1)[..., ::-1] * 255).astype(np.uint8))
        colour = cv2.resize(cell_bgr, (cols * cw, rows * ch), interpolation=cv2.INTER_NEAREST)
        img = cv2.multiply(cv2.merge([mask, mask, mask]), colour, scale=1 / 255.0)

        if glitch > 0.02:
            for _ in range(int(glitch * 10)):
                y0 = int(self.rng.integers(0, self.height - ch * 3))
                hgt = int(self.rng.integers(ch, ch * 4))
                img[y0:y0 + hgt] = np.roll(img[y0:y0 + hgt], int(self.rng.integers(-60, 60) * glitch), axis=1)
            k = int(2 + 10 * glitch)
            img[..., 2] = np.roll(img[..., 2], k, axis=1)
            img[..., 0] = np.roll(img[..., 0], -k // 2, axis=1)
        return img
