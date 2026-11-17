"""Qué escanear en cada modo: rápido, completo o personalizado.

* **Rápido**: solo las carpetas donde el malware suele instalarse o llegar
  (descargas, escritorio, temporales, AppData, carpetas de inicio). En AppData se
  limita la profundidad para que siga siendo "rápido".
* **Completo**: todas las unidades fijas (C:\\, D:\\...). Las extraíbles son opcionales
  y las de red nunca se incluyen (lentas y pueden ser de otro equipo).
* **Personalizado**: las rutas que elige el usuario.
"""

from __future__ import annotations

import os
import string
import sys
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum

from engine.hash_analyzer import from_long_path


class ScanType(StrEnum):
    QUICK = "quick"
    FULL = "full"
    CUSTOM = "custom"


@dataclass(frozen=True, slots=True)
class ScanTarget:
    """Una ruta a escanear.

    ``max_depth``: cuántos niveles de subcarpetas recorrer. ``0`` = solo los archivos
    que están directamente en la carpeta; ``None`` = sin límite.
    """

    path: str
    max_depth: int | None = None

    def __post_init__(self) -> None:
        if self.max_depth is not None and self.max_depth < 0:
            raise ValueError("max_depth no puede ser negativo")

    @classmethod
    def of(cls, value: str | os.PathLike[str] | ScanTarget) -> ScanTarget:
        return value if isinstance(value, ScanTarget) else cls(os.fspath(value))


# (ruta con variables de entorno, profundidad máxima)
QUICK_SCAN_LOCATIONS: tuple[tuple[str, int | None], ...] = (
    ("%USERPROFILE%\\Downloads", 2),
    ("%USERPROFILE%\\Desktop", 2),
    # Temp puede tener decenas de miles de archivos anidados; el malware que llega por
    # navegador o instalador suele quedar en los primeros niveles.
    ("%TEMP%", 3),
    ("%SystemRoot%\\Temp", 3),
    ("%APPDATA%", 2),
    ("%LOCALAPPDATA%", 2),
    ("%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup", None),
    ("%ProgramData%\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp", None),
)


def _key(path: str) -> str:
    """Clave comparable: absoluta, minúsculas en Windows y sin separador final
    (``C:\\`` queda como ``c:``, así ``c:`` + ``\\`` es prefijo de todo el disco)."""
    return os.path.normcase(os.path.abspath(from_long_path(path))).rstrip("\\/")


def _is_within(child: str, parent: str) -> bool:
    """``True`` si ``child`` está dentro de ``parent`` (claves de :func:`_key`)."""
    return child.startswith(parent + os.sep)


def _expand_env(value: str, env: Mapping[str, str]) -> str | None:
    """Sustituye ``%VAR%`` sin distinguir mayúsculas. ``None`` si falta alguna variable."""
    lowered = {k.lower(): v for k, v in env.items()}
    parts = value.split("%")
    if len(parts) % 2 == 0:  # '%' desparejado
        return None
    out: list[str] = []
    for i, part in enumerate(parts):
        if i % 2 == 0:
            out.append(part)
        else:
            replacement = lowered.get(part.lower())
            if not replacement:
                return None
            out.append(replacement)
    return "".join(out)


def normalize_targets(targets: Iterable[ScanTarget]) -> list[ScanTarget]:
    """Quita duplicados y objetivos contenidos dentro de otro sin límite de profundidad.

    Ejemplo: si se escanea ``C:\\`` completo, escanear también ``C:\\Users`` sería
    repetir trabajo.
    """
    merged: dict[str, ScanTarget] = {}
    for target in targets:
        key = _key(target.path)
        current = merged.get(key)
        if current is None:
            merged[key] = target
        elif current.max_depth is not None and (
            target.max_depth is None or target.max_depth > current.max_depth
        ):
            merged[key] = target  # conservar el de mayor profundidad

    unlimited = [k for k, t in merged.items() if t.max_depth is None]
    return [
        t
        for k, t in merged.items()
        if not any(_is_within(k, parent) for parent in unlimited if parent != k)
    ]


def has_overlap(targets: Sequence[ScanTarget]) -> bool:
    """``True`` si algún objetivo está dentro de otro (requiere evitar duplicados)."""
    keys = [_key(t.path) for t in targets]
    return any(_is_within(a, b) for a in keys for b in keys if a != b)


def quick_scan_targets(
    env: Mapping[str, str] | None = None,
    is_dir: Callable[[str], bool] = os.path.isdir,
) -> list[ScanTarget]:
    """Carpetas críticas existentes en este equipo, sin duplicados."""
    environment = os.environ if env is None else env
    found: list[ScanTarget] = []
    for template, depth in QUICK_SCAN_LOCATIONS:
        path = _expand_env(template, environment)
        if path and is_dir(path):
            found.append(ScanTarget(path, depth))
    return normalize_targets(found)


# Tipos de unidad devueltos por GetDriveTypeW.
DRIVE_REMOVABLE = 2
DRIVE_FIXED = 3


def list_drives(include_removable: bool = False) -> list[str]:
    """Raíces de las unidades locales (``C:\\``...). En otros SO devuelve ``/``."""
    if sys.platform != "win32":
        return ["/"]

    import ctypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    mask = kernel32.GetLogicalDrives()
    allowed = {DRIVE_FIXED, DRIVE_REMOVABLE} if include_removable else {DRIVE_FIXED}
    drives: list[str] = []
    for index, letter in enumerate(string.ascii_uppercase):
        if mask & (1 << index):
            root = f"{letter}:\\"
            if kernel32.GetDriveTypeW(ctypes.c_wchar_p(root)) in allowed:
                drives.append(root)
    return drives


def full_scan_targets(
    include_removable: bool = False,
    drive_lister: Callable[[bool], list[str]] = list_drives,
) -> list[ScanTarget]:
    return [ScanTarget(root) for root in drive_lister(include_removable)]


def custom_scan_targets(paths: Iterable[str | os.PathLike[str]]) -> list[ScanTarget]:
    return normalize_targets(ScanTarget.of(p) for p in paths)
