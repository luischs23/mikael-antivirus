"""Iconos dibujados con código (QPainter): no hace falta incluir imágenes.

El escudo es el logo de Mikael Antivirus. Su color indica el estado:
verde = protegido, ámbar = atención, rojo = amenaza, gris = desactivado.
"""

from __future__ import annotations

from enum import StrEnum

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QIcon, QPainter, QPainterPath, QPen, QPixmap


class ShieldState(StrEnum):
    OK = "ok"
    WARNING = "warning"
    DANGER = "danger"
    OFF = "off"


SHIELD_COLORS = {
    ShieldState.OK: "#3fb68b",
    ShieldState.WARNING: "#f5a524",
    ShieldState.DANGER: "#f0556a",
    ShieldState.OFF: "#8b98a5",
}


def _shield_path(size: float) -> QPainterPath:
    """Contorno de escudo dentro de un cuadrado de ``size`` píxeles."""
    s = size
    path = QPainterPath()
    path.moveTo(s * 0.50, s * 0.06)
    path.lineTo(s * 0.88, s * 0.20)
    path.cubicTo(s * 0.88, s * 0.58, s * 0.74, s * 0.80, s * 0.50, s * 0.95)
    path.cubicTo(s * 0.26, s * 0.80, s * 0.12, s * 0.58, s * 0.12, s * 0.20)
    path.closeSubpath()
    return path


def shield_pixmap(state: ShieldState = ShieldState.OK, size: int = 64) -> QPixmap:
    pixmap = QPixmap(size, size)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)

    color = QColor(SHIELD_COLORS[state])
    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(color)
    painter.drawPath(_shield_path(size))

    # Símbolo interior: ✓ protegido, ! atención/amenaza, — desactivado.
    pen = QPen(QColor("#ffffff"), max(2.0, size * 0.09))
    pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    painter.setPen(pen)
    s = float(size)
    if state is ShieldState.OK:
        painter.drawPolyline(
            [QPointF(s * 0.34, s * 0.50), QPointF(s * 0.46, s * 0.62), QPointF(s * 0.67, s * 0.38)]
        )
    elif state is ShieldState.OFF:
        painter.drawLine(QPointF(s * 0.34, s * 0.50), QPointF(s * 0.66, s * 0.50))
    else:
        painter.drawLine(QPointF(s * 0.50, s * 0.30), QPointF(s * 0.50, s * 0.55))
        painter.setBrush(QColor("#ffffff"))
        painter.setPen(Qt.PenStyle.NoPen)
        dot = s * 0.055
        painter.drawEllipse(QRectF(s * 0.50 - dot, s * 0.68 - dot, dot * 2, dot * 2))
    painter.end()
    return pixmap


def shield_icon(state: ShieldState = ShieldState.OK) -> QIcon:
    icon = QIcon()
    for size in (16, 24, 32, 48, 64, 128, 256):
        icon.addPixmap(shield_pixmap(state, size))
    return icon
