"""¿Qué programas usan la cámara y el micrófono?

Windows lo anota en el registro de cada usuario (lo que muestra Configuración →
Privacidad → Cámara):

    HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore
        \\webcam\\<app de la Tienda>             LastUsedTimeStart / LastUsedTimeStop
        \\webcam\\NonPackaged\\C:#ruta#al#programa.exe   (las "\\" se guardan como "#")
        \\microphone\\...                         (igual)

Las horas son FILETIME (centésimas de microsegundo desde 1601). Si un programa empezó
y aún no ha parado (``start > stop``), está usando el dispositivo AHORA.

Solo se lee: no hace falta controlador ni permisos especiales, y no se bloquea nada
(bloquear la cámara de verdad exige un controlador del núcleo).
"""

from __future__ import annotations

import os
import sys
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

CONSENT_STORE = r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore"
DEVICES = {"webcam": "Cámara", "microphone": "Micrófono"}
_EPOCH_1601 = datetime(1601, 1, 1, tzinfo=UTC)

# (dispositivo, nombre de la clave, inicio, fin, ¿es app de la Tienda?)
RawEntry = tuple[str, str, int, int, bool]
Reader = Callable[[], list[RawEntry]]


def filetime(value: int) -> datetime | None:
    if value <= 0:
        return None
    try:
        return _EPOCH_1601 + timedelta(microseconds=value // 10)
    except OverflowError:
        return None


def _suspicious_dirs(env: Mapping[str, str]) -> list[str]:
    home = env.get("USERPROFILE", "")
    dirs = [
        env.get("TEMP", ""),
        os.path.join(home, "Downloads") if home else "",
        os.path.join(home, "Desktop") if home else "",
        env.get("PUBLIC", ""),
        # AppData\Roaming NO: Zoom y otros programas legítimos se instalan ahí.
    ]
    return [os.path.normcase(d).rstrip("\\") for d in dirs if d]


@dataclass(frozen=True, slots=True)
class AppAccess:
    device: str  # "webcam" o "microphone"
    key: str  # ruta del programa (con "#") o nombre del paquete de la Tienda
    packaged: bool
    last_start: datetime | None
    last_stop: datetime | None

    @property
    def device_label(self) -> str:
        return DEVICES.get(self.device, self.device)

    @property
    def in_use(self) -> bool:
        if self.last_start is None:
            return False
        return self.last_stop is None or self.last_start > self.last_stop

    @property
    def path(self) -> str:
        return "" if self.packaged else self.key.replace("#", "\\")

    @property
    def name(self) -> str:
        if self.packaged:  # "Microsoft.WindowsCamera_8wekyb3d8bbwe" -> "Microsoft.WindowsCamera"
            return self.key.rsplit("_", 1)[0]
        return os.path.basename(self.path) or self.key

    @property
    def exists(self) -> bool:
        return self.packaged or os.path.exists(self.path)

    def suspicious(self, env: Mapping[str, str] | None = None) -> bool:
        """Programa en una carpeta donde no se instalan programas (Temp, Descargas,
        Escritorio, Público): así se esconden muchos programas espía."""
        if self.packaged:
            return False
        target = os.path.normcase(self.path)
        return any(
            target.startswith(folder + "\\")
            for folder in _suspicious_dirs(os.environ if env is None else env)
        )


def read_registry() -> list[RawEntry]:
    if sys.platform != "win32":
        return []
    import winreg

    entries: list[RawEntry] = []

    def times(key: winreg.HKEYType) -> tuple[int, int]:
        values = []
        for name in ("LastUsedTimeStart", "LastUsedTimeStop"):
            try:
                value, _ = winreg.QueryValueEx(key, name)
                values.append(int(value))
            except (OSError, ValueError, TypeError):
                values.append(0)
        return values[0], values[1]

    def walk(device: str, path: str, packaged: bool) -> None:
        try:
            root = winreg.OpenKey(winreg.HKEY_CURRENT_USER, path)
        except OSError:
            return
        with root:
            index = 0
            while True:
                try:
                    name = winreg.EnumKey(root, index)
                except OSError:
                    break
                index += 1
                if packaged and name == "NonPackaged":
                    continue
                try:
                    with winreg.OpenKey(root, name) as sub:
                        start, stop = times(sub)
                except OSError:
                    continue
                entries.append((device, name, start, stop, packaged))

    for device in DEVICES:
        walk(device, f"{CONSENT_STORE}\\{device}", packaged=True)
        walk(device, f"{CONSENT_STORE}\\{device}\\NonPackaged", packaged=False)
    return entries


def read_access(reader: Reader | None = None) -> list[AppAccess]:
    """Programas que han usado la cámara o el micrófono (los que están en uso, primero)."""
    entries = (reader or read_registry)()
    accesses = [
        AppAccess(device, key, packaged, filetime(start), filetime(stop))
        for device, key, start, stop, packaged in entries
        if start > 0  # pidieron permiso pero nunca la usaron: no interesa
    ]
    never = datetime.min.replace(tzinfo=UTC)
    accesses.sort(key=lambda a: (not a.in_use, -(a.last_start or never).timestamp()))
    return accesses


class AccessWatcher:
    """Detecta usos NUEVOS entre una lectura y la siguiente (para avisar una sola vez)."""

    def __init__(self) -> None:
        self._seen: dict[tuple[str, str], datetime | None] | None = None

    def check(self, accesses: Iterable[AppAccess]) -> list[AppAccess]:
        current = {(a.device, a.key): a for a in accesses}
        if self._seen is None:  # primera lectura: punto de partida, sin avisos
            self._seen = {k: a.last_start for k, a in current.items()}
            return []
        new = [a for k, a in current.items() if a.in_use and a.last_start != self._seen.get(k)]
        self._seen = {k: a.last_start for k, a in current.items()}
        return new
