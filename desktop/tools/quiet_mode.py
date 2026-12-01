"""Modo no molestar: guardar los avisos leves mientras juegas o ves algo a pantalla completa.

Windows ya sabe si el usuario está "ocupado": la función ``SHQueryUserNotificationState``
dice si hay un juego (Direct3D) o una aplicación a pantalla completa, o si está activado
el modo presentación. Es la misma que usa Windows para sus propias notificaciones.

Las amenazas graves (``critical``) se avisan SIEMPRE: la protección nunca se pausa. Lo
que se guarda son los avisos informativos (firmas actualizadas, versión nueva…), que se
muestran juntos al salir de la pantalla completa.
"""

from __future__ import annotations

import ctypes
import sys
from dataclasses import dataclass, field
from enum import IntEnum


class NotificationState(IntEnum):
    NOT_PRESENT = 1  # pantalla bloqueada o salvapantallas
    BUSY = 2  # aplicación a pantalla completa
    D3D_FULL_SCREEN = 3  # juego a pantalla completa
    PRESENTATION_MODE = 4  # modo presentación
    ACCEPTS_NOTIFICATIONS = 5  # normal
    QUIET_TIME = 6  # primera hora tras instalar Windows
    APP = 7  # aplicación de la Tienda a pantalla completa


BUSY_STATES = frozenset(
    {
        NotificationState.BUSY,
        NotificationState.D3D_FULL_SCREEN,
        NotificationState.PRESENTATION_MODE,
        NotificationState.APP,
    }
)

STATE_LABELS = {
    NotificationState.NOT_PRESENT: "pantalla bloqueada",
    NotificationState.BUSY: "aplicación a pantalla completa",
    NotificationState.D3D_FULL_SCREEN: "juego a pantalla completa",
    NotificationState.PRESENTATION_MODE: "modo presentación",
    NotificationState.ACCEPTS_NOTIFICATIONS: "normal (acepta avisos)",
    NotificationState.QUIET_TIME: "horas tranquilas de Windows",
    NotificationState.APP: "aplicación de la Tienda a pantalla completa",
}


def notification_state() -> NotificationState | None:
    """Estado actual según Windows (``None`` si no se puede saber)."""
    if sys.platform != "win32":
        return None
    value = ctypes.c_int(0)
    try:
        hresult = ctypes.windll.shell32.SHQueryUserNotificationState(ctypes.byref(value))
    except (AttributeError, OSError):
        return None
    if hresult != 0:
        return None
    try:
        return NotificationState(value.value)
    except ValueError:
        return None


def user_is_busy() -> bool:
    return notification_state() in BUSY_STATES


@dataclass(slots=True)
class QuietQueue:
    """Avisos guardados mientras el usuario está ocupado."""

    pending: list[tuple[str, str]] = field(default_factory=list)

    def hold(self, title: str, message: str) -> None:
        if (title, message) not in self.pending:
            self.pending.append((title, message))

    def release(self) -> tuple[str, str] | None:
        """Junta los avisos guardados en uno solo (y vacía la cola)."""
        if not self.pending:
            return None
        items, self.pending = self.pending, []
        if len(items) == 1:
            return items[0]
        listed = "\n".join(f"• {title}" for title, _ in items[:5])
        more = f"\n• y {len(items) - 5} más" if len(items) > 5 else ""
        return f"{len(items)} avisos mientras estabas ocupado", listed + more
