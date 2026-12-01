"""Cuarentena segura: aislar, restaurar y eliminar archivos peligrosos.

Poner un archivo en cuarentena significa:

1. **Cifrarlo** (AES-256-GCM) en la carpeta de cuarentena como ``<id>.mkq``. Cifrado,
   el archivo no se puede ejecutar ni abrir por accidente, y otros antivirus no lo
   vuelven a detectar. GCM además *autentica*: si alguien modifica el ``.mkq``, el
   descifrado falla en lugar de devolver un archivo corrupto.
2. **Guardar sus metadatos** en SQLite (ruta original, hash, amenaza, fecha...).
3. **Borrar el original.**

El orden importa: el original solo se borra cuando la copia cifrada y los metadatos
ya están guardados. Si cualquier paso falla, se deshace lo hecho y el original queda
intacto. Nunca debe existir un momento en que el archivo se pierda.

Formato de un ``.mkq``::

    "MIKQ" | versión (1 byte) | nonce (12 bytes) | datos cifrados ... | tag GCM (16 bytes)

La clave AES se genera una vez por instalación. En Windows se guarda protegida con
**DPAPI** (``CryptProtectData``): solo la misma cuenta de usuario, en el mismo equipo,
puede descifrarla. Si se pierde la clave, los archivos en cuarentena no se pueden
restaurar (sí eliminar).
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
import secrets
import sqlite3
import stat
import sys
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from engine.detection import DetectionResult
from engine.hash_analyzer import (
    DEFAULT_CHUNK_SIZE,
    AccessErrorKind,
    FileAccessError,
    classify_os_error,
    from_long_path,
    to_long_path,
)
from engine.system_safety import delete_verified

logger = logging.getLogger(__name__)

QUARANTINE_EXTENSION = ".mkq"
MAGIC = b"MIKQ"
FORMAT_VERSION = 1
HEADER = MAGIC + bytes([FORMAT_VERSION])
NONCE_SIZE = 12
TAG_SIZE = 16
KEY_SIZE = 32  # AES-256

_KEY_MAGIC = b"MKK1"
_KEY_RAW = 0
_KEY_DPAPI = 1
_ID_PREFIX_RE = re.compile(r"^[0-9a-f]{4,32}$")


# =============================================================================
# Errores
# =============================================================================


class QuarantineError(Exception):
    """Error genérico de cuarentena. ``kind`` indica la causa de acceso, si la hay."""

    def __init__(self, message: str, kind: AccessErrorKind | None = None) -> None:
        super().__init__(message)
        self.kind = kind


class QuarantineNotFoundError(QuarantineError):
    pass


class AmbiguousIdError(QuarantineError):
    pass


class QuarantineIntegrityError(QuarantineError):
    """El ``.mkq`` falta, está dañado, fue manipulado o la clave no es la correcta."""


class RestoreConflictError(QuarantineError):
    """Ya existe un archivo en la ruta de destino."""


# =============================================================================
# Clave de cifrado (DPAPI en Windows)
# =============================================================================

if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    class _DataBlob(ctypes.Structure):
        _fields_ = [
            ("cbData", wintypes.DWORD),
            ("pbData", ctypes.POINTER(ctypes.c_char)),
        ]

    _CRYPTPROTECT_UI_FORBIDDEN = 0x1

    def _dpapi(data: bytes, protect: bool) -> bytes:
        crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        buffer = ctypes.create_string_buffer(data, len(data))
        blob_in = _DataBlob(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char)))
        blob_out = _DataBlob()
        function = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
        description = ctypes.c_wchar_p("Mikael Antivirus") if protect else None
        ok = function(
            ctypes.byref(blob_in),
            description,
            None,
            None,
            None,
            _CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(blob_out),
        )
        if not ok:
            raise OSError(ctypes.get_last_error(), "DPAPI falló")
        try:
            return ctypes.string_at(blob_out.pbData, blob_out.cbData)
        finally:
            kernel32.LocalFree(blob_out.pbData)

    def protect_bytes(data: bytes) -> bytes:
        return _dpapi(data, protect=True)

    def unprotect_bytes(data: bytes) -> bytes:
        return _dpapi(data, protect=False)

    DPAPI_AVAILABLE = True
else:  # pragma: no cover - solo en sistemas no Windows

    def protect_bytes(data: bytes) -> bytes:
        raise OSError("DPAPI solo existe en Windows")

    def unprotect_bytes(data: bytes) -> bytes:
        raise OSError("DPAPI solo existe en Windows")

    DPAPI_AVAILABLE = False


def load_or_create_key(path: Path, use_dpapi: bool = DPAPI_AVAILABLE) -> bytes:
    """Carga la clave de cuarentena o crea una nueva (32 bytes aleatorios).

    Raises:
        QuarantineError: si el archivo de clave existe pero no se puede leer/descifrar.
    """
    if path.exists():
        try:
            blob = path.read_bytes()
        except OSError as exc:
            raise QuarantineError(f"No se pudo leer la clave {path}: {exc}") from exc
        if len(blob) < 6 or blob[:4] != _KEY_MAGIC:
            raise QuarantineError(f"Archivo de clave inválido: {path}")
        mode, payload = blob[4], blob[5:]
        try:
            key = unprotect_bytes(payload) if mode == _KEY_DPAPI else payload
        except OSError as exc:
            raise QuarantineError(
                "No se pudo descifrar la clave de cuarentena (¿otro usuario o equipo?)"
            ) from exc
        if len(key) != KEY_SIZE:
            raise QuarantineError(f"La clave de {path} tiene un tamaño incorrecto")
        return key

    key = secrets.token_bytes(KEY_SIZE)
    mode = _KEY_DPAPI if use_dpapi else _KEY_RAW
    payload = protect_bytes(key) if use_dpapi else key
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_bytes(_KEY_MAGIC + bytes([mode]) + payload)
    os.replace(tmp, path)  # atómico: nunca queda una clave a medio escribir
    logger.info("Clave de cuarentena creada en %s (DPAPI=%s)", path, use_dpapi)
    return key


# =============================================================================
# Cifrado por bloques
# =============================================================================


def _encrypt_file(source: str, dest: str, key: bytes, chunk_size: int) -> tuple[str, int]:
    """Cifra ``source`` en ``dest``. Devuelve ``(sha256_original, tamaño)``."""
    nonce = secrets.token_bytes(NONCE_SIZE)  # único por archivo: nunca reutilizar
    encryptor = Cipher(algorithms.AES(key), modes.GCM(nonce)).encryptor()
    encryptor.authenticate_additional_data(HEADER)  # la cabecera queda autenticada
    digest = hashlib.sha256()
    size = 0
    try:
        src = open(source, "rb", buffering=0)  # noqa: SIM115 - errores distintos por archivo
    except OSError as exc:
        raise FileAccessError(from_long_path(source), classify_os_error(exc), str(exc)) from exc
    with src, open(dest, "wb") as out:
        out.write(HEADER + nonce)
        while chunk := src.read(chunk_size):
            digest.update(chunk)
            size += len(chunk)
            out.write(encryptor.update(chunk))
        out.write(encryptor.finalize())
        out.write(encryptor.tag)
        out.flush()
        os.fsync(out.fileno())  # asegurar que está en disco antes de borrar el original
    return digest.hexdigest(), size


def _decrypt_file(source: str, dest: str | None, key: bytes, chunk_size: int) -> str:
    """Descifra ``source`` en ``dest`` (o solo verifica si ``dest`` es ``None``).

    Devuelve el SHA-256 del contenido descifrado.

    Raises:
        QuarantineIntegrityError: formato inválido, archivo manipulado o clave errónea.
    """
    try:
        total = os.path.getsize(source)
        src = open(source, "rb")  # noqa: SIM115
    except OSError as exc:
        raise QuarantineIntegrityError(
            f"No se puede abrir el archivo de cuarentena: {exc}"
        ) from exc

    with src:
        header = src.read(len(HEADER))
        if header != HEADER:
            raise QuarantineIntegrityError("No es un archivo de cuarentena válido")
        nonce = src.read(NONCE_SIZE)
        body_size = total - len(HEADER) - NONCE_SIZE - TAG_SIZE
        if len(nonce) != NONCE_SIZE or body_size < 0:
            raise QuarantineIntegrityError("Archivo de cuarentena truncado")
        src.seek(-TAG_SIZE, os.SEEK_END)
        tag = src.read(TAG_SIZE)
        src.seek(len(HEADER) + NONCE_SIZE)

        decryptor = Cipher(algorithms.AES(key), modes.GCM(nonce, tag)).decryptor()
        decryptor.authenticate_additional_data(HEADER)
        digest = hashlib.sha256()
        out = open(dest, "wb") if dest is not None else None  # noqa: SIM115
        try:
            remaining = body_size
            while remaining > 0:
                chunk = src.read(min(chunk_size, remaining))
                if not chunk:
                    raise QuarantineIntegrityError("Archivo de cuarentena truncado")
                remaining -= len(chunk)
                plain = decryptor.update(chunk)
                digest.update(plain)
                if out is not None:
                    out.write(plain)
            try:
                tail = decryptor.finalize()  # aquí se comprueba el tag GCM
            except InvalidTag as exc:
                raise QuarantineIntegrityError(
                    "El archivo de cuarentena fue modificado o la clave no es la correcta"
                ) from exc
            digest.update(tail)
            if out is not None:
                out.write(tail)
        finally:
            if out is not None:
                out.close()
    return digest.hexdigest()


# =============================================================================
# Gestor de cuarentena
# =============================================================================


@dataclass(frozen=True, slots=True)
class QuarantineEntry:
    id: str
    original_path: str
    sha256: str
    size: int
    threat_name: str
    verdict: str
    details: str
    original_mtime: float | None
    quarantined_at: datetime

    @property
    def short_id(self) -> str:
        return self.id[:8]


_COLUMNS = (
    "id, original_path, sha256, size, threat_name, verdict, details, original_mtime, quarantined_at"
)


def _row_to_entry(row: sqlite3.Row | tuple[object, ...]) -> QuarantineEntry:
    return QuarantineEntry(
        id=str(row[0]),
        original_path=str(row[1]),
        sha256=str(row[2]),
        size=int(str(row[3])),
        threat_name=str(row[4]),
        verdict=str(row[5]),
        details=str(row[6]),
        original_mtime=float(str(row[7])) if row[7] is not None else None,
        quarantined_at=datetime.fromisoformat(str(row[8])),
    )


def _remove_file(long_path: str) -> None:
    """Borra un archivo, quitando el atributo de solo lectura si hace falta."""
    try:
        os.remove(long_path)
        return
    except PermissionError:
        original_mode = os.stat(long_path).st_mode
        if original_mode & stat.S_IWRITE:
            raise  # no era solo lectura: está en uso o sin permisos
    os.chmod(long_path, stat.S_IWRITE | stat.S_IREAD)
    try:
        os.remove(long_path)
    except OSError:
        os.chmod(long_path, original_mode)  # dejarlo como estaba
        raise


def _unlink_quietly(path: str | Path) -> None:
    try:
        os.remove(path)
    except FileNotFoundError:
        pass
    except OSError as exc:
        logger.error("No se pudo borrar el temporal %s: %s", path, exc)


class QuarantineManager:
    def __init__(
        self,
        conn: sqlite3.Connection,
        quarantine_dir: Path,
        key: bytes,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        *,
        verified_delete: bool = False,
    ) -> None:
        if len(key) != KEY_SIZE:
            raise ValueError("La clave debe tener 32 bytes")
        self._conn = conn
        self._dir = quarantine_dir
        self._key = key
        self._chunk_size = chunk_size
        # Modo servicio (SYSTEM): el original se borra comprobando su ruta real (ver
        # engine/system_safety.py), para que un enlace no redirija el borrado.
        self._verified_delete = verified_delete

    @classmethod
    def open(
        cls,
        conn: sqlite3.Connection,
        quarantine_dir: Path,
        key_path: Path,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        *,
        verified_delete: bool = False,
    ) -> QuarantineManager:
        return cls(
            conn,
            quarantine_dir,
            load_or_create_key(key_path),
            chunk_size,
            verified_delete=verified_delete,
        )

    @property
    def directory(self) -> Path:
        return self._dir

    def _vault_path(self, entry_id: str) -> str:
        return to_long_path(self._dir / f"{entry_id}{QUARANTINE_EXTENSION}")

    # ---------------------------------------------------------------- consultar

    def list_entries(self) -> list[QuarantineEntry]:
        rows = self._conn.execute(
            f"SELECT {_COLUMNS} FROM quarantine ORDER BY quarantined_at DESC"
        ).fetchall()
        return [_row_to_entry(r) for r in rows]

    def get(self, entry_id: str) -> QuarantineEntry:
        """Busca por id completo o por un prefijo único (mín. 4 caracteres)."""
        prefix = entry_id.strip().lower()
        if not _ID_PREFIX_RE.fullmatch(prefix):
            raise QuarantineNotFoundError(f"Identificador inválido: {entry_id!r}")
        rows = self._conn.execute(
            f"SELECT {_COLUMNS} FROM quarantine WHERE id LIKE ? LIMIT 2", (prefix + "%",)
        ).fetchall()
        if not rows:
            raise QuarantineNotFoundError(f"No hay ningún elemento con id {entry_id!r}")
        if len(rows) > 1:
            raise AmbiguousIdError(f"El prefijo {entry_id!r} coincide con varios elementos")
        return _row_to_entry(rows[0])

    # ---------------------------------------------------------------- aislar

    def quarantine_file(
        self,
        path: str | os.PathLike[str],
        threat_name: str,
        verdict: str = "malicious",
        details: str = "",
    ) -> QuarantineEntry:
        """Cifra el archivo en la cuarentena, registra sus metadatos y borra el original.

        Raises:
            QuarantineError: si no se pudo completar (el original queda intacto).
        """
        long_path = to_long_path(path)
        display_path = from_long_path(long_path)
        try:
            st = os.lstat(long_path)
        except OSError as exc:
            raise QuarantineError(
                f"No se puede acceder a {display_path}: {exc}", classify_os_error(exc)
            ) from exc
        if stat.S_ISLNK(st.st_mode) or os.path.isjunction(long_path):
            raise QuarantineError(f"No se ponen en cuarentena enlaces simbólicos: {display_path}")
        if not stat.S_ISREG(st.st_mode):
            raise QuarantineError(f"No es un archivo regular: {display_path}")

        self._dir.mkdir(parents=True, exist_ok=True)
        entry_id = uuid.uuid4().hex
        vault = self._vault_path(entry_id)
        tmp = vault + ".tmp"

        # Paso 1: copia cifrada (si falla, no se ha tocado nada).
        try:
            sha256, size = _encrypt_file(long_path, tmp, self._key, self._chunk_size)
            os.replace(tmp, vault)
        except FileAccessError as exc:
            _unlink_quietly(tmp)
            raise QuarantineError(
                f"No se pudo leer {display_path}: {exc.message}", exc.kind
            ) from exc
        except OSError as exc:
            _unlink_quietly(tmp)
            raise QuarantineError(f"No se pudo escribir en la cuarentena: {exc}") from exc

        entry = QuarantineEntry(
            id=entry_id,
            original_path=display_path,
            sha256=sha256,
            size=size,
            threat_name=threat_name,
            verdict=verdict,
            details=details,
            original_mtime=st.st_mtime,
            quarantined_at=datetime.now(UTC),
        )

        # Pasos 2 y 3 en una transacción: si borrar el original falla, se revierte
        # el registro y se elimina la copia cifrada.
        try:
            with self._conn:
                self._conn.execute(
                    f"INSERT INTO quarantine ({_COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        entry.id,
                        entry.original_path,
                        entry.sha256,
                        entry.size,
                        entry.threat_name,
                        entry.verdict,
                        entry.details,
                        entry.original_mtime,
                        entry.quarantined_at.isoformat(),
                    ),
                )
                if self._verified_delete:
                    delete_verified(long_path)
                else:
                    _remove_file(long_path)
        except OSError as exc:
            _unlink_quietly(vault)
            kind = classify_os_error(exc)
            hint = (
                " (¿está en ejecución o abierto?)" if kind is not AccessErrorKind.NOT_FOUND else ""
            )
            raise QuarantineError(
                f"No se pudo eliminar el original {display_path}{hint}: {exc}", kind
            ) from exc
        except sqlite3.Error as exc:
            _unlink_quietly(vault)
            raise QuarantineError(f"No se pudo registrar en la base de datos: {exc}") from exc

        logger.info("En cuarentena: %s -> %s (%s)", display_path, entry.short_id, threat_name)
        return entry

    def quarantine_result(self, result: DetectionResult) -> QuarantineEntry:
        """Atajo para aislar el resultado de un escaneo."""
        details = "; ".join(f"{d.engine}: {d.details}" for d in result.detections)
        return self.quarantine_file(
            result.path,
            threat_name=", ".join(result.threat_names) or "Desconocida",
            verdict=result.verdict.value,
            details=details,
        )

    # ---------------------------------------------------------------- restaurar

    def restore(
        self,
        entry_id: str,
        destination: str | os.PathLike[str] | None = None,
        overwrite: bool = False,
    ) -> Path:
        """Descifra el archivo a su ruta original (o a ``destination``).

        Si ``destination`` es una carpeta existente, se restaura dentro con el nombre
        original. Devuelve la ruta final.

        Raises:
            RestoreConflictError: el destino ya existe y ``overwrite`` es ``False``.
            QuarantineIntegrityError: el ``.mkq`` está dañado o no coincide el hash.
        """
        entry = self.get(entry_id)
        target = Path(entry.original_path) if destination is None else Path(destination)
        if destination is not None and os.path.isdir(to_long_path(target)):
            target = target / Path(entry.original_path.replace("\\", "/")).name
        long_target = to_long_path(target)

        if os.path.lexists(long_target) and not overwrite:
            raise RestoreConflictError(f"Ya existe un archivo en {from_long_path(long_target)}")
        try:
            os.makedirs(os.path.dirname(long_target), exist_ok=True)
        except OSError as exc:
            raise QuarantineError(f"No se pudo crear la carpeta de destino: {exc}") from exc

        # Se descifra a un temporal en la MISMA carpeta (mismo disco) y se renombra al
        # final: el destino nunca contiene un archivo a medias.
        tmp = f"{long_target}.{entry.short_id}.restore.tmp"
        try:
            sha256 = _decrypt_file(self._vault_path(entry.id), tmp, self._key, self._chunk_size)
            if sha256 != entry.sha256:
                raise QuarantineIntegrityError("El contenido descifrado no coincide con el hash")
            os.replace(tmp, long_target)
        except OSError as exc:
            _unlink_quietly(tmp)
            raise QuarantineError(f"No se pudo restaurar: {exc}", classify_os_error(exc)) from exc
        except QuarantineError:
            _unlink_quietly(tmp)
            raise

        if entry.original_mtime is not None:
            try:
                os.utime(long_target, (entry.original_mtime, entry.original_mtime))
            except OSError as exc:  # no es crítico
                logger.warning("No se pudo restaurar la fecha de %s: %s", target, exc)

        self._forget(entry)
        logger.info("Restaurado %s -> %s", entry.short_id, target)
        return Path(from_long_path(long_target))

    # ---------------------------------------------------------------- eliminar

    def delete(self, entry_id: str) -> QuarantineEntry:
        """Elimina definitivamente un elemento de la cuarentena."""
        entry = self.get(entry_id)
        self._forget(entry)
        logger.info("Eliminado de la cuarentena: %s", entry.short_id)
        return entry

    def _forget(self, entry: QuarantineEntry) -> None:
        """Borra el ``.mkq`` y luego el registro (si el borrado falla, el registro sigue)."""
        try:
            os.remove(self._vault_path(entry.id))
        except FileNotFoundError:
            logger.warning("El archivo cifrado de %s ya no existía", entry.short_id)
        except OSError as exc:
            raise QuarantineError(f"No se pudo borrar el archivo cifrado: {exc}") from exc
        with self._conn:
            self._conn.execute("DELETE FROM quarantine WHERE id = ?", (entry.id,))

    # ---------------------------------------------------------------- verificar

    def verify(self, entry_id: str) -> QuarantineEntry:
        """Comprueba que el ``.mkq`` se descifra bien y que el hash coincide.

        Raises:
            QuarantineIntegrityError: si no es así.
        """
        entry = self.get(entry_id)
        sha256 = _decrypt_file(self._vault_path(entry.id), None, self._key, self._chunk_size)
        if sha256 != entry.sha256:
            raise QuarantineIntegrityError("El contenido descifrado no coincide con el hash")
        return entry
