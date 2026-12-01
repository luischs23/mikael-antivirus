"""Precauciones cuando la protección se ejecuta como SYSTEM (servicio de Windows).

Como usuario normal, Windows ya impide que Mikael rompa el sistema: no le deja borrar
``C:\\Windows`` ni congelar servicios del sistema. Como SYSTEM puede hacerlo todo, así
que un falso positivo o un truco de un virus podrían causar daños. Aquí están las
salvaguardas del modo servicio:

* **Archivos del sistema:** lo que esté en Windows, Archivos de programa o
  ``ProgramData\\Microsoft`` se avisa, pero nunca se borra ni se aísla.
* **Procesos del sistema:** nunca se congelan ni se terminan procesos de la sesión 0
  (la de los servicios) cuyo programa esté en esas carpetas.
* **Borrado verificado** (contra el truco del *junction*): un virus podría cambiar una
  carpeta por un enlace a ``C:\\Windows\\System32`` justo antes de que SYSTEM borre "su"
  archivo, para que se borre otro con el mismo nombre. Por eso se abre el archivo SIN
  seguir enlaces, se comprueba su ruta REAL y se borra ese mismo archivo abierto (por
  *handle*): aunque cambien la carpeta después, se borra lo que se comprobó.
"""

from __future__ import annotations

import ctypes
import logging
import os
import sys
from collections.abc import Callable, Iterable, Mapping
from ctypes import wintypes
from pathlib import Path
from typing import Any

import psutil

logger = logging.getLogger(__name__)


class PathRedirectedError(OSError):
    """La ruta real del archivo no es la esperada (hay un enlace por el camino)."""


# ---------------------------------------------------------------- rutas protegidas


def system_roots(env: Mapping[str, str] | None = None) -> list[str]:
    """Carpetas cuyos archivos nunca se borran en modo servicio."""
    environ = os.environ if env is None else env
    roots = [
        environ.get(name, "")
        for name in ("SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432")
    ]
    program_data = environ.get("ProgramData", "")
    if program_data:
        roots.append(os.path.join(program_data, "Microsoft"))
    return [r for r in roots if r]


def _norm(path: str) -> str:
    text = str(path)
    if text.startswith("\\\\?\\UNC\\"):
        text = "\\\\" + text[8:]
    elif text.startswith("\\\\?\\"):
        text = text[4:]
    return os.path.normcase(os.path.abspath(text)).rstrip("\\/")


def is_under(path: str, roots: Iterable[str]) -> bool:
    target = _norm(path)
    for root in roots:
        base = _norm(root)
        if target == base or target.startswith(base + os.sep):
            return True
    return False


# ---------------------------------------------------------------- Win32

if sys.platform == "win32":
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    def _fn(name: str, restype: Any, *argtypes: Any) -> Any:
        function = getattr(_kernel32, name)
        function.restype = restype
        function.argtypes = argtypes
        return function

    _CreateFileW = _fn(
        "CreateFileW", wintypes.HANDLE, wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
        wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
    )  # fmt: skip
    _GetFinalPathNameByHandleW = _fn(
        "GetFinalPathNameByHandleW", wintypes.DWORD, wintypes.HANDLE, wintypes.LPWSTR,
        wintypes.DWORD, wintypes.DWORD,
    )  # fmt: skip
    _SetFileInformationByHandle = _fn(
        "SetFileInformationByHandle", wintypes.BOOL, wintypes.HANDLE, ctypes.c_int,
        wintypes.LPVOID, wintypes.DWORD,
    )  # fmt: skip
    _CloseHandle = _fn("CloseHandle", wintypes.BOOL, wintypes.HANDLE)
    _ProcessIdToSessionId = _fn(
        "ProcessIdToSessionId", wintypes.BOOL, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)
    )

_INVALID = ctypes.c_void_p(-1).value
_DELETE = 0x00010000
_FILE_READ_ATTRIBUTES = 0x0080
_SHARE_ALL = 0x1 | 0x2 | 0x4
_OPEN_EXISTING = 3
_FLAG_OPEN_REPARSE_POINT = 0x00200000
_FLAG_BACKUP_SEMANTICS = 0x02000000
_FILE_DISPOSITION_INFO = 4
_FILE_DISPOSITION_INFO_EX = 21
# Borrar + semántica POSIX (desaparece ya aunque otro lo tenga abierto) + ignorar
# "solo lectura".
_DISPOSITION_FLAGS = 0x1 | 0x2 | 0x10


def _long(path: str) -> str:
    absolute = os.path.abspath(path)
    if absolute.startswith("\\\\?\\"):
        return absolute
    if absolute.startswith("\\\\"):
        return "\\\\?\\UNC\\" + absolute[2:]
    return "\\\\?\\" + absolute


def _open(path: str, access: int, *, follow: bool = False) -> int:
    flags = _FLAG_BACKUP_SEMANTICS | (0 if follow else _FLAG_OPEN_REPARSE_POINT)
    handle = _CreateFileW(_long(path), access, _SHARE_ALL, None, _OPEN_EXISTING, flags, None)
    if handle in (None, _INVALID):
        raise ctypes.WinError(ctypes.get_last_error())
    return int(handle)


def _final_path(handle: int) -> str:
    size = 1024
    while True:
        buffer = ctypes.create_unicode_buffer(size)
        length = _GetFinalPathNameByHandleW(handle, buffer, size, 0)
        if length == 0:
            raise ctypes.WinError(ctypes.get_last_error())
        if length < size:
            return str(buffer.value)
        size = length + 1


def real_path_matches(path: str | Path) -> bool:
    """``True`` si la ruta real (sin enlaces ni uniones por el camino) es ``path``."""
    if sys.platform != "win32":
        return os.path.realpath(path) == os.path.abspath(path)
    try:
        handle = _open(str(path), _FILE_READ_ATTRIBUTES, follow=True)
    except OSError:
        return False
    try:
        return _norm(_final_path(handle)) == _norm(str(path))
    except OSError:
        return False
    finally:
        _CloseHandle(handle)


def delete_verified(path: str | Path) -> None:
    """Borra ``path`` comprobando antes, sobre el mismo archivo abierto, que su ruta real
    es la esperada. Si es un enlace, se borra el enlace (nunca su destino).

    Raises:
        PathRedirectedError: si hay un enlace o unión por el camino.
        OSError: si Windows no deja borrarlo.
    """
    if sys.platform != "win32":
        os.remove(path)
        return
    handle = _open(str(path), _DELETE | _FILE_READ_ATTRIBUTES)
    try:
        real = _final_path(handle)
        if _norm(real) != _norm(str(path)):
            raise PathRedirectedError(f"La ruta real de {path} es {real}: no se borra")
        flags = wintypes.DWORD(_DISPOSITION_FLAGS)
        if _SetFileInformationByHandle(
            handle, _FILE_DISPOSITION_INFO_EX, ctypes.byref(flags), ctypes.sizeof(flags)
        ):
            return
        # Windows antiguo (sin FileDispositionInfoEx): borrado clásico por handle.
        delete = ctypes.c_ubyte(1)
        if not _SetFileInformationByHandle(
            handle, _FILE_DISPOSITION_INFO, ctypes.byref(delete), ctypes.sizeof(delete)
        ):
            raise ctypes.WinError(ctypes.get_last_error())
    finally:
        _CloseHandle(handle)


# ---------------------------------------------------------------- procesos


def session_of(pid: int) -> int | None:
    if sys.platform != "win32":
        return None
    session = wintypes.DWORD(0)
    if _ProcessIdToSessionId(pid, ctypes.byref(session)):
        return int(session.value)
    return None


def is_system_process(pid: int, roots: Iterable[str] | None = None) -> bool:
    """Proceso de la sesión de servicios (0) cuyo programa es del sistema (o desconocido)."""
    if pid in (0, 4) or pid == os.getpid():
        return True
    session = session_of(pid)  # None: Windows no deja consultarlo (proceso protegido)
    if session not in (0, None):
        return False
    try:
        exe = psutil.Process(pid).exe()
    except psutil.NoSuchProcess:
        return False
    except (psutil.Error, OSError):
        return True  # no sabemos qué es: mejor no tocarlo
    return not exe or is_under(exe, system_roots() if roots is None else roots)


def guarded(action: Callable[[int], bool], verb: str) -> Callable[[int], bool]:
    """Envuelve suspender/terminar para que nunca afecte a procesos del sistema."""

    def run(pid: int) -> bool:
        if is_system_process(pid):
            logger.warning("Modo servicio: no se va a %s el proceso del sistema %d", verb, pid)
            return False
        return action(pid)

    return run
