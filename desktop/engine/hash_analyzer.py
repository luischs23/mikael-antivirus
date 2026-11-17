"""Cálculo de SHA-256 leyendo archivos por bloques.

Decisiones clave:
* Se lee en bloques (1 MiB por defecto) para que un archivo de 10 GB no llene la RAM.
* En Windows se usa el prefijo ``\\\\?\\`` para soportar rutas de más de 260 caracteres.
* Los errores del sistema operativo se traducen a :class:`FileAccessError` con un
  ``kind`` claro (permiso denegado, archivo bloqueado...), para que el escáner
  pueda registrarlos y continuar en lugar de detenerse.
"""

from __future__ import annotations

import errno
import hashlib
import os
import sys
from enum import StrEnum

DEFAULT_CHUNK_SIZE = 1024 * 1024  # 1 MiB

_WIN_LONG_PREFIX = "\\\\?\\"
_WIN_UNC_PREFIX = "\\\\?\\UNC\\"

# Códigos de error nativos de Windows (atributo ``OSError.winerror``).
_WINERROR_SHARING_VIOLATION = 32  # otro proceso tiene el archivo abierto en exclusiva
_WINERROR_LOCK_VIOLATION = 33  # una región del archivo está bloqueada
_WINERROR_VIRUS_INFECTED = 225  # otro antivirus (p. ej. Defender) bloqueó la lectura
_WINERROR_VIRUS_DELETED = 226


class AccessErrorKind(StrEnum):
    NOT_FOUND = "not_found"
    PERMISSION_DENIED = "permission_denied"
    LOCKED = "locked"
    BLOCKED_BY_ANTIVIRUS = "blocked_by_antivirus"
    NOT_A_FILE = "not_a_file"
    IO_ERROR = "io_error"


class FileAccessError(Exception):
    """No se pudo leer un archivo. ``kind`` indica el motivo."""

    def __init__(self, path: str, kind: AccessErrorKind, message: str) -> None:
        super().__init__(f"[{kind.value}] {path}: {message}")
        self.path = path
        self.kind = kind
        self.message = message


def classify_os_error(exc: OSError) -> AccessErrorKind:
    """Traduce un ``OSError`` a una categoría entendible."""
    winerror = getattr(exc, "winerror", None)
    if winerror in (_WINERROR_SHARING_VIOLATION, _WINERROR_LOCK_VIOLATION):
        return AccessErrorKind.LOCKED
    if winerror in (_WINERROR_VIRUS_INFECTED, _WINERROR_VIRUS_DELETED):
        return AccessErrorKind.BLOCKED_BY_ANTIVIRUS
    if isinstance(exc, FileNotFoundError):
        return AccessErrorKind.NOT_FOUND
    if isinstance(exc, IsADirectoryError):
        return AccessErrorKind.NOT_A_FILE
    if isinstance(exc, PermissionError) or exc.errno == errno.EACCES:
        return AccessErrorKind.PERMISSION_DENIED
    return AccessErrorKind.IO_ERROR


def to_long_path(path: str | os.PathLike[str]) -> str:
    """Devuelve una ruta absoluta con prefijo ``\\\\?\\`` en Windows (sin efecto en otros SO).

    El prefijo le dice a Windows "no limites esta ruta a 260 caracteres".
    Requiere ruta absoluta y normalizada, por eso se usa ``abspath`` antes.
    """
    raw = os.fspath(path)
    if sys.platform != "win32" or raw.startswith(_WIN_LONG_PREFIX):
        return raw
    absolute = os.path.abspath(raw)
    if absolute.startswith("\\\\"):  # ruta de red: \\servidor\recurso
        return _WIN_UNC_PREFIX + absolute[2:]
    return _WIN_LONG_PREFIX + absolute


def from_long_path(path: str) -> str:
    """Quita el prefijo ``\\\\?\\`` para mostrar la ruta al usuario."""
    if path.startswith(_WIN_UNC_PREFIX):
        return "\\\\" + path[len(_WIN_UNC_PREFIX) :]
    if path.startswith(_WIN_LONG_PREFIX):
        return path[len(_WIN_LONG_PREFIX) :]
    return path


def sha256_bytes(data: bytes) -> str:
    """SHA-256 en hexadecimal (minúsculas) de un bloque de bytes en memoria."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | os.PathLike[str], chunk_size: int = DEFAULT_CHUNK_SIZE) -> str:
    """Calcula el SHA-256 de un archivo leyéndolo por bloques.

    Raises:
        ValueError: si ``chunk_size`` no es positivo.
        FileAccessError: si el archivo no se puede leer.
    """
    if chunk_size <= 0:
        raise ValueError("chunk_size debe ser mayor que 0")

    long_path = to_long_path(path)
    display_path = from_long_path(long_path)
    digest = hashlib.sha256()
    buffer = bytearray(chunk_size)
    view = memoryview(buffer)

    try:
        # Solo lectura y sin búfer adicional: Python abre con permisos de
        # compartición de lectura/escritura, así no bloqueamos a otros procesos.
        with open(long_path, "rb", buffering=0) as fh:
            while read := fh.readinto(view):
                digest.update(view[:read])
    except OSError as exc:
        kind = classify_os_error(exc)
        # En Windows abrir una carpeta da PermissionError, no IsADirectoryError.
        if kind is AccessErrorKind.PERMISSION_DENIED and os.path.isdir(long_path):
            kind = AccessErrorKind.NOT_A_FILE
        raise FileAccessError(display_path, kind, exc.strerror or str(exc)) from exc

    return digest.hexdigest()
