"""The Bloodshot app icon, drawn as vector art so it stays sharp from 16 px (taskbar) to 256 px.

    python app_icon.py       writes bloodshot.ico (16-256 px) and bloodshot.png
"""
from __future__ import annotations

import math
import random
import struct

from PySide6.QtCore import QBuffer, QByteArray, QIODevice, QPointF, QRectF, Qt
from PySide6.QtGui import QBrush, QColor, QIcon, QImage, QPainter, QPainterPath, QPen, QPixmap, QRadialGradient

SIZES = (16, 20, 24, 32, 40, 48, 64, 128, 256)


def paint_icon(size: int) -> QImage:
    img = QImage(size, size, QImage.Format.Format_ARGB32_Premultiplied)
    img.fill(Qt.GlobalColor.transparent)
    p = QPainter(img)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.scale(size / 256.0, size / 256.0)          # draw everything on a 256 grid
    small = size <= 32

    # --- background: rounded square, black with a deep crimson glow
    bg = QRadialGradient(QPointF(128, 128), 150)
    bg.setColorAt(0.0, QColor("#2a0610"))
    bg.setColorAt(0.65, QColor("#0d0205"))
    bg.setColorAt(1.0, QColor("#050102"))
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QBrush(bg))
    p.drawRoundedRect(QRectF(8, 8, 240, 240), 54, 54)
    p.setPen(QPen(QColor(224, 20, 60, 90), 3))
    p.setBrush(Qt.BrushStyle.NoBrush)
    p.drawRoundedRect(QRectF(9.5, 9.5, 237, 237), 53, 53)

    # --- almond eye shape (a bit bigger at taskbar sizes so it reads clearly)
    if size <= 48:
        p.translate(128, 128)
        p.scale(1.12, 1.12)
        p.translate(-128, -128)
    eye = QPainterPath()
    eye.moveTo(26, 128)
    eye.cubicTo(70, 58, 186, 58, 230, 128)
    eye.cubicTo(186, 198, 70, 198, 26, 128)

    p.save()
    p.setClipPath(eye)
    sclera = QRadialGradient(QPointF(128, 128), 110)
    sclera.setColorAt(0.0, QColor("#f4e6e6"))
    sclera.setColorAt(0.55, QColor("#e2c4c6"))
    sclera.setColorAt(1.0, QColor("#7a2030"))
    p.fillPath(eye, QBrush(sclera))
    # blood vessels creeping in from the corners
    if not small:
        rnd = random.Random(7)
        for side in (-1, 1):
            for _ in range(7):
                x, y = 128 + side * 104, 128 + rnd.uniform(-22, 22)
                ang = math.pi if side > 0 else 0.0
                ang += rnd.uniform(-0.5, 0.5)
                path = QPainterPath(QPointF(x, y))
                for _ in range(5):
                    ang += rnd.uniform(-0.45, 0.45)
                    step = rnd.uniform(9, 15)
                    x, y = x + math.cos(ang) * step, y + math.sin(ang) * step
                    path.lineTo(x, y)
                    if abs(x - 128) < 52:
                        break
                p.setPen(QPen(QColor(178, 14, 40, 200), rnd.uniform(1.6, 3.2), Qt.PenStyle.SolidLine,
                              Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
                p.drawPath(path)

    # iris
    iris_r = 50
    iris = QRadialGradient(QPointF(128, 128), iris_r)
    iris.setColorAt(0.0, QColor("#ff2a50"))
    iris.setColorAt(0.55, QColor("#c3102f"))
    iris.setColorAt(0.9, QColor("#6e0617"))
    iris.setColorAt(1.0, QColor("#2a0208"))
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QBrush(iris))
    p.drawEllipse(QPointF(128, 128), iris_r, iris_r)
    if not small:                                   # iris fibres
        p.setPen(QPen(QColor(255, 120, 140, 70), 1.6))
        for k in range(36):
            a = k / 36 * 2 * math.pi
            p.drawLine(QPointF(128 + math.cos(a) * 22, 128 + math.sin(a) * 22),
                       QPointF(128 + math.cos(a) * 46, 128 + math.sin(a) * 46))
    # pupil
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QColor("#050102"))
    p.drawEllipse(QPointF(128, 128), 21, 21)
    # top lid shadow
    shade = QRadialGradient(QPointF(128, 20), 120)
    shade.setColorAt(0.55, QColor(0, 0, 0, 150))
    shade.setColorAt(1.0, QColor(0, 0, 0, 0))
    p.fillPath(eye, QBrush(shade))
    p.restore()

    # glint
    p.setBrush(QColor(255, 255, 255, 235))
    p.drawEllipse(QPointF(142, 112), 9, 9)
    if not small:
        p.setBrush(QColor(255, 255, 255, 120))
        p.drawEllipse(QPointF(114, 142), 3.5, 3.5)

    # eye outline
    p.setBrush(Qt.BrushStyle.NoBrush)
    p.setPen(QPen(QColor("#e0143c"), 9 if small else 6, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap,
                  Qt.PenJoinStyle.RoundJoin))
    p.drawPath(eye)
    p.end()
    return img


def tray_image(size: int, alert: bool) -> QImage:
    """The tray version: on alert the eye gets a red ring and a bright badge, readable at 16 px."""
    img = paint_icon(size)
    if not alert:
        return img
    p = QPainter(img)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    s = size / 256.0
    p.setPen(QPen(QColor("#ff1744"), max(1.5, 14 * s)))
    p.setBrush(Qt.BrushStyle.NoBrush)
    p.drawRoundedRect(QRectF(7 * s, 7 * s, 242 * s, 242 * s), 54 * s, 54 * s)
    r = 52 * s
    p.setPen(QPen(QColor("#050102"), max(1.0, 10 * s)))
    p.setBrush(QColor("#ff1744"))
    p.drawEllipse(QPointF(size - r - 2 * s, r + 2 * s), r, r)
    p.end()
    return img


def tray_icon(alert: bool = False) -> QIcon:
    icon = QIcon()
    for s in (16, 20, 24, 32, 40, 48, 64):
        icon.addPixmap(QPixmap.fromImage(tray_image(s, alert)))
    return icon


def app_icon() -> QIcon:
    icon = QIcon()
    for s in SIZES:
        icon.addPixmap(QPixmap.fromImage(paint_icon(s)))
    return icon


def _png_bytes(img: QImage) -> bytes:
    ba = QByteArray()
    buf = QBuffer(ba)
    buf.open(QIODevice.OpenModeFlag.WriteOnly)
    img.save(buf, "PNG")
    return bytes(ba)


def write_ico(path: str):
    """Multi-size .ico (PNG-compressed entries, supported since Windows Vista)."""
    blobs = [(s, _png_bytes(paint_icon(s))) for s in SIZES]
    out = struct.pack("<HHH", 0, 1, len(blobs))
    offset = 6 + 16 * len(blobs)
    for s, b in blobs:
        out += struct.pack("<BBBBHHII", s % 256, s % 256, 0, 0, 1, 32, len(b), offset)
        offset += len(b)
    with open(path, "wb") as f:
        f.write(out + b"".join(b for _, b in blobs))


if __name__ == "__main__":
    import os
    import sys
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtGui import QGuiApplication
    app = QGuiApplication(sys.argv)
    write_ico("bloodshot.ico")
    paint_icon(256).save("bloodshot.png")
    print("bloodshot.ico + bloodshot.png written")
