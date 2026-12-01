"""Actualizador de firmas desde Firebase.

SQLite es la fuente principal; Firebase solo distribuye paquetes nuevos. Si no hay
internet o Firebase falla, la app sigue funcionando con las firmas que ya tiene.

Flujo de ``update()``:

1. Leer el documento ``signatures/latest`` de Firestore (API REST pública; las
   reglas de seguridad permiten leerlo a cualquiera y escribirlo solo a un admin).
2. Si la versión publicada es mayor que la instalada, descargar el paquete por HTTPS
   a un archivo ``.part``, calculando el SHA-256 mientras llegan los datos y cortando
   si supera el tamaño máximo.
3. Verificar tamaño y SHA-256 (y la firma Ed25519 si hay clave pública configurada).
4. Validar el contenido (``validate_package``): SQLite íntegro, tablas, datos, reglas.
5. Renombrar a ``signatures-<versión>.db`` y cambiar el "puntero" en la base
   principal dentro de UNA transacción. Ese cambio es atómico: o se instala la versión
   nueva completa, o queda la anterior. La versión anterior se conserva (respaldo).

Si algo falla en cualquier paso, se borra lo descargado y no cambia nada.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import logging
import os
import re
import sqlite3
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any, BinaryIO

from database.db import packages_dir
from updater.package import PackageError, validate_package, verify_digest_signature

logger = logging.getLogger(__name__)

DEFAULT_TIMEOUT = 20.0
DOWNLOAD_CHUNK = 64 * 1024
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}

Opener = Callable[..., BinaryIO]


class UpdateErrorKind(StrEnum):
    CONFIG = "config"  # falta el proyecto de Firebase, etc.
    NETWORK = "network"  # sin internet, servidor caído, timeout
    REMOTE_DATA = "remote_data"  # el documento publicado no es válido
    INTEGRITY = "integrity"  # hash, tamaño o firma no coinciden
    INVALID_PACKAGE = "invalid_package"  # el contenido del paquete no es válido
    LOCAL = "local"  # error de disco o de la base local


class UpdateError(Exception):
    def __init__(self, message: str, kind: UpdateErrorKind) -> None:
        super().__init__(message)
        self.kind = kind


@dataclass(frozen=True, slots=True)
class RemotePackage:
    version: int
    url: str
    sha256: str
    size: int
    signature: str | None = None
    published_at: str | None = None
    notes: str = ""


@dataclass(frozen=True, slots=True)
class UpdateStatus:
    current_version: int | None
    remote: RemotePackage | None

    @property
    def update_available(self) -> bool:
        if self.remote is None:
            return False
        return self.current_version is None or self.remote.version > self.current_version


@dataclass(frozen=True, slots=True)
class UpdateResult:
    installed: bool
    version: int | None
    previous_version: int | None
    message: str


# =============================================================================
# Firestore (API REST, solo lectura)
# =============================================================================


def _decode_value(value: dict[str, Any]) -> Any:
    """Convierte un valor tipado de la API REST de Firestore a Python."""
    if "stringValue" in value:
        return value["stringValue"]
    if "integerValue" in value:
        return int(value["integerValue"])  # la API los envía como texto
    if "doubleValue" in value:
        return float(value["doubleValue"])
    if "booleanValue" in value:
        return bool(value["booleanValue"])
    if "timestampValue" in value:
        return value["timestampValue"]
    if "nullValue" in value:
        return None
    if "mapValue" in value:
        return {k: _decode_value(v) for k, v in value["mapValue"].get("fields", {}).items()}
    if "arrayValue" in value:
        return [_decode_value(v) for v in value["arrayValue"].get("values", [])]
    return None


def decode_document(document: dict[str, Any]) -> dict[str, Any]:
    return {k: _decode_value(v) for k, v in document.get("fields", {}).items()}


class FirestoreReader:
    def __init__(
        self,
        project_id: str,
        base_url: str = "https://firestore.googleapis.com/v1",
        timeout: float = DEFAULT_TIMEOUT,
        opener: Opener | None = None,
    ) -> None:
        if not project_id:
            raise UpdateError(
                "Falta FIREBASE_PROJECT_ID (configúralo en desktop/.env)", UpdateErrorKind.CONFIG
            )
        self._project = project_id
        self._base = base_url.rstrip("/")
        self._timeout = timeout
        self._open: Opener = opener or urllib.request.urlopen

    def document_url(self, path: str) -> str:
        quoted = "/".join(urllib.parse.quote(part, safe="") for part in path.split("/"))
        project = urllib.parse.quote(self._project, safe="")
        return f"{self._base}/projects/{project}/databases/(default)/documents/{quoted}"

    def get(self, path: str) -> dict[str, Any] | None:
        """Devuelve los campos del documento, o ``None`` si no existe."""
        url = self.document_url(path)
        try:
            with self._open(url, timeout=self._timeout) as response:
                payload = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return None
            if exc.code in (401, 403):
                raise UpdateError(
                    "Firestore denegó la lectura: revisa las reglas de seguridad",
                    UpdateErrorKind.CONFIG,
                ) from exc
            raise UpdateError(f"Firestore respondió {exc.code}", UpdateErrorKind.NETWORK) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise UpdateError(f"Sin conexión con Firebase: {exc}", UpdateErrorKind.NETWORK) from exc
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise UpdateError(
                "Respuesta de Firestore ilegible", UpdateErrorKind.REMOTE_DATA
            ) from exc
        return decode_document(payload)


# =============================================================================
# Descarga verificada (la usan las firmas y las actualizaciones del programa)
# =============================================================================

Progress = Callable[[int, int], None]


def download_verified(
    open_fn: Opener,
    url: str,
    dest: Path,
    *,
    size: int,
    sha256: str,
    max_size: int,
    timeout: float = DEFAULT_TIMEOUT,
    progress: Progress | None = None,
) -> None:
    """Descarga ``url`` en ``dest`` calculando el SHA-256 mientras llegan los datos.

    Corta en cuanto se recibe más de lo publicado (un servidor malicioso no puede llenar
    el disco) y al final exige el tamaño y el SHA-256 exactos. ``progress(recibido,
    total)`` se llama tras cada bloque. Si algo falla, ``dest`` puede quedar a medias:
    lo borra quien llama.
    """
    digest = hashlib.sha256()
    received = 0
    try:
        with open_fn(url, timeout=timeout) as response, dest.open("wb") as out:
            while chunk := response.read(DOWNLOAD_CHUNK):
                received += len(chunk)
                if received > size or received > max_size:
                    raise UpdateError(
                        "La descarga es más grande de lo publicado", UpdateErrorKind.INTEGRITY
                    )
                digest.update(chunk)
                out.write(chunk)
                if progress is not None:
                    progress(received, size)
    except urllib.error.HTTPError as exc:
        raise UpdateError(f"Descarga fallida (HTTP {exc.code})", UpdateErrorKind.NETWORK) from exc
    except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
        raise UpdateError(f"Descarga interrumpida: {exc}", UpdateErrorKind.NETWORK) from exc
    except http.client.HTTPException as exc:  # p. ej. IncompleteRead: conexión cortada
        raise UpdateError(f"Descarga interrumpida: {exc!r}", UpdateErrorKind.NETWORK) from exc
    if received != size:
        raise UpdateError(
            f"Descarga incompleta ({received} de {size} bytes)", UpdateErrorKind.INTEGRITY
        )
    if digest.hexdigest() != sha256:
        raise UpdateError(
            "El SHA-256 descargado no coincide con el publicado", UpdateErrorKind.INTEGRITY
        )


def check_download_url(url: object, allow_insecure_local: bool) -> str:
    """Solo HTTPS (HTTP local se admite para el emulador de Firebase y las pruebas)."""
    if not isinstance(url, str):
        raise UpdateError("URL publicada inválida", UpdateErrorKind.REMOTE_DATA)
    parsed = urllib.parse.urlparse(url)
    is_local_http = parsed.scheme == "http" and parsed.hostname in _LOCAL_HOSTS
    if parsed.scheme != "https" and not (allow_insecure_local and is_local_http):
        raise UpdateError("La URL de descarga debe usar HTTPS", UpdateErrorKind.REMOTE_DATA)
    return url


# =============================================================================
# Actualizador
# =============================================================================


def parse_remote(
    fields: dict[str, Any], max_size: int, allow_insecure_local: bool
) -> RemotePackage:
    """Valida el documento publicado. Un dato raro = no se descarga nada."""
    version, url, sha256, size = (
        fields.get("version"),
        fields.get("url"),
        fields.get("sha256"),
        fields.get("size"),
    )
    if not isinstance(version, int) or isinstance(version, bool) or version <= 0:
        raise UpdateError("Versión publicada inválida", UpdateErrorKind.REMOTE_DATA)
    if not isinstance(sha256, str) or not _SHA256_RE.fullmatch(sha256):
        raise UpdateError("SHA-256 publicado inválido", UpdateErrorKind.REMOTE_DATA)
    if not isinstance(size, int) or isinstance(size, bool) or size <= 0:
        raise UpdateError("Tamaño publicado inválido", UpdateErrorKind.REMOTE_DATA)
    if size > max_size:
        raise UpdateError(
            f"El paquete publicado ({size} bytes) supera el máximo permitido",
            UpdateErrorKind.REMOTE_DATA,
        )
    if not isinstance(url, str):
        raise UpdateError("URL publicada inválida", UpdateErrorKind.REMOTE_DATA)
    parsed = urllib.parse.urlparse(url)
    is_local_http = parsed.scheme == "http" and parsed.hostname in _LOCAL_HOSTS
    if parsed.scheme != "https" and not (allow_insecure_local and is_local_http):
        # Solo HTTPS. (HTTP local se admite para el emulador de Firebase y las pruebas.)
        raise UpdateError("La URL del paquete debe usar HTTPS", UpdateErrorKind.REMOTE_DATA)
    signature = fields.get("signature")
    return RemotePackage(
        version=version,
        url=url,
        sha256=sha256,
        size=size,
        signature=signature if isinstance(signature, str) and signature else None,
        published_at=str(fields["published_at"]) if fields.get("published_at") else None,
        notes=str(fields.get("notes", "")),
    )


class SignatureUpdater:
    def __init__(
        self,
        conn: sqlite3.Connection,
        db_path: Path,
        reader: FirestoreReader,
        document_path: str = "signatures/latest",
        max_size: int = 50 * 1024 * 1024,
        public_key: str = "",
        allow_insecure_local: bool = False,
        timeout: float = DEFAULT_TIMEOUT,
        opener: Opener | None = None,
    ) -> None:
        self._conn = conn
        self._dir = packages_dir(db_path)
        self._reader = reader
        self._doc = document_path
        self._max_size = max_size
        self._public_key = public_key
        self._allow_insecure_local = allow_insecure_local
        self._timeout = timeout
        self._open: Opener = opener or urllib.request.urlopen

    @property
    def directory(self) -> Path:
        return self._dir

    # ---------------------------------------------------------------- consultar

    def current_version(self) -> int | None:
        row = self._conn.execute("SELECT version FROM signature_package WHERE id = 1").fetchone()
        return int(row[0]) if row is not None else None

    def check(self) -> UpdateStatus:
        fields = self._reader.get(self._doc)
        remote = (
            parse_remote(fields, self._max_size, self._allow_insecure_local) if fields else None
        )
        return UpdateStatus(current_version=self.current_version(), remote=remote)

    def update(self, force: bool = False) -> UpdateResult:
        """Busca e instala la última versión si es más nueva (o siempre, con ``force``)."""
        status = self.check()
        if status.remote is None:
            return UpdateResult(False, status.current_version, None, "No hay paquetes publicados")
        if not status.update_available and not force:
            return UpdateResult(
                False, status.current_version, None, "Las firmas ya están actualizadas"
            )
        return self.install(status.remote)

    # ---------------------------------------------------------------- instalar

    def install(self, remote: RemotePackage) -> UpdateResult:
        if self._public_key:
            if not remote.signature:
                raise UpdateError(
                    "El paquete no está firmado digitalmente", UpdateErrorKind.INTEGRITY
                )
            if not verify_digest_signature(self._public_key, remote.sha256, remote.signature):
                raise UpdateError("La firma digital no es válida", UpdateErrorKind.INTEGRITY)
        elif remote.signature is None:
            logger.warning("Paquete sin firma digital: solo se verifica el SHA-256")

        try:
            self._dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise UpdateError(
                f"No se pudo crear {self._dir}: {exc}", UpdateErrorKind.LOCAL
            ) from exc
        file_name = f"signatures-{remote.version}.db"
        final = self._dir / file_name
        part = self._dir / f"{file_name}.part"

        try:
            self._download(remote, part)
            info = validate_package(part, expected_version=remote.version)
            os.replace(part, final)
        except PackageError as exc:
            part.unlink(missing_ok=True)
            raise UpdateError(str(exc), UpdateErrorKind.INVALID_PACKAGE) from exc
        except OSError as exc:
            part.unlink(missing_ok=True)
            raise UpdateError(f"Error de disco: {exc}", UpdateErrorKind.LOCAL) from exc
        except UpdateError:
            part.unlink(missing_ok=True)
            raise

        previous = self.current_version()
        self._activate(remote.version, file_name, remote.sha256)
        self.cleanup()
        logger.info(
            "Firmas actualizadas a la versión %d (%d firmas, %d reglas)",
            remote.version,
            info.signature_count,
            info.rule_count,
        )
        return UpdateResult(
            True,
            remote.version,
            previous,
            f"Instalada la versión {remote.version}: {info.signature_count} firmas, "
            f"{info.rule_count} reglas YARA",
        )

    def _download(self, remote: RemotePackage, dest: Path) -> None:
        download_verified(
            self._open,
            remote.url,
            dest,
            size=remote.size,
            sha256=remote.sha256,
            max_size=self._max_size,
            timeout=self._timeout,
        )

    def _activate(self, version: int, file_name: str, sha256: str) -> None:
        """Cambia el paquete activo en UNA transacción (atómico)."""
        now = datetime.now(UTC).isoformat()
        try:
            with self._conn:
                row = self._conn.execute(
                    "SELECT version, file_name, sha256 FROM signature_package WHERE id = 1"
                ).fetchone()
                prev = (row[0], row[1], row[2]) if row and row[1] != file_name else (None,) * 3
                self._conn.execute(
                    "INSERT INTO signature_package (id, version, file_name, sha256, installed_at,"
                    " previous_version, previous_file, previous_sha256)"
                    " VALUES (1, ?, ?, ?, ?, ?, ?, ?)"
                    " ON CONFLICT(id) DO UPDATE SET version = excluded.version,"
                    " file_name = excluded.file_name, sha256 = excluded.sha256,"
                    " installed_at = excluded.installed_at,"
                    " previous_version = excluded.previous_version,"
                    " previous_file = excluded.previous_file,"
                    " previous_sha256 = excluded.previous_sha256",
                    (version, file_name, sha256, now, *prev),
                )
        except sqlite3.Error as exc:
            raise UpdateError(
                f"No se pudo activar el paquete: {exc}", UpdateErrorKind.LOCAL
            ) from exc

    # ---------------------------------------------------------------- revertir y limpiar

    def rollback(self) -> UpdateResult:
        """Vuelve a la versión anterior (si su archivo sigue existiendo y es válido)."""
        row = self._conn.execute(
            "SELECT version, previous_version, previous_file, previous_sha256"
            " FROM signature_package WHERE id = 1"
        ).fetchone()
        if row is None or row[1] is None:
            raise UpdateError("No hay una versión anterior a la que volver", UpdateErrorKind.LOCAL)
        current, prev_version, prev_file, prev_sha = int(row[0]), int(row[1]), str(row[2]), row[3]
        path = self._dir / prev_file
        try:
            validate_package(path, expected_version=prev_version)
        except PackageError as exc:
            raise UpdateError(
                f"La versión anterior no es utilizable: {exc}", UpdateErrorKind.INVALID_PACKAGE
            ) from exc
        self._activate(prev_version, prev_file, str(prev_sha))
        return UpdateResult(True, prev_version, current, f"Restaurada la versión {prev_version}")

    def cleanup(self) -> list[str]:
        """Borra paquetes viejos (conserva el activo y el anterior) y descargas a medias.

        Si un archivo está en uso (otra conexión abierta) se deja para la próxima vez.
        """
        row = self._conn.execute(
            "SELECT file_name, previous_file FROM signature_package WHERE id = 1"
        ).fetchone()
        keep = {str(v) for v in (row or ()) if v}
        removed: list[str] = []
        if not self._dir.is_dir():
            return removed
        for path in self._dir.iterdir():
            if path.name in keep or not path.is_file():
                continue
            if not (path.name.startswith("signatures-") or path.suffix == ".part"):
                continue
            try:
                path.unlink()
                removed.append(path.name)
            except OSError:
                logger.debug("No se pudo borrar %s (en uso); se reintentará", path)
        return removed
