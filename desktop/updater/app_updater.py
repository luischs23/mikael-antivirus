"""Actualizaciones del PROGRAMA (no de las firmas): nueva versión del instalador.

El administrador publica desde el panel web el documento ``releases/latest`` de
Firestore con la versión, la URL del instalador, su SHA-256, su tamaño y una FIRMA
Ed25519. La app:

1. Lee ``releases/latest`` y compara la versión con la suya (``version.py``).
2. Si es más nueva, comprueba la firma ANTES de descargar nada. La firma cubre
   versión + SHA-256 + tamaño, así que nadie puede:
     - cambiar el instalador (cambiaría el SHA-256), ni
     - volver a publicar un instalador viejo con un número de versión más alto
       (un "downgrade" a una versión con fallos conocidos).
   Sin clave pública configurada NO se actualiza: ejecutar un programa descargado
   exige más garantías que instalar un paquete de firmas.
3. Descarga a ``<datos>/updates/`` comprobando tamaño y SHA-256 sobre la marcha.
4. Ejecuta el instalador en modo silencioso (``/SILENT``: se ve el progreso, sin
   preguntas) con ``/AUTOUPDATE=1``. Inno Setup cierra la app, reemplaza los archivos y
   la vuelve a abrir (ver ``build/installer.iss``).

La firma usa la misma clave que los paquetes de firmas, pero el mensaje firmado es
distinto (empieza por ``mikael-release:v1``): una firma de un paquete nunca vale como
firma de un instalador, ni al revés.

Nota de seguridad: entre la verificación y la ejecución, el instalador está en una
carpeta del usuario. Un programa que ya se ejecute como ese usuario podría cambiarlo,
pero ese mismo programa también podría modificar directamente la app instalada (que
vive en ``%LOCALAPPDATA%``), así que no gana nada que no tuviera ya.
"""

from __future__ import annotations

import base64
import logging
import os
import re
import subprocess
import sys
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from updater.signature_updater import (
    DEFAULT_TIMEOUT,
    FirestoreReader,
    Opener,
    Progress,
    UpdateError,
    UpdateErrorKind,
    check_download_url,
    download_verified,
)

logger = logging.getLogger(__name__)

RELEASE_DOC = "releases/latest"
MAX_INSTALLER_BYTES = 300 * 1024 * 1024  # el mismo límite que firestore.rules
RELEASE_SIGNATURE_PREFIX = "mikael-release:v1"
INSTALLER_ARGS = ("/SILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/AUTOUPDATE=1")

_SEMVER_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


# =============================================================================
# Versiones
# =============================================================================


def parse_version(value: str) -> tuple[int, int, int]:
    """``"1.2.3"`` -> ``(1, 2, 3)``. Lanza ``ValueError`` si no tiene ese formato."""
    match = _SEMVER_RE.fullmatch(value.strip())
    if match is None:
        raise ValueError(f"Versión inválida: {value!r} (formato MAYOR.MENOR.PARCHE)")
    major, minor, patch = (int(part) for part in match.groups())
    return major, minor, patch


def is_newer(candidate: str, current: str) -> bool:
    return parse_version(candidate) > parse_version(current)


def installer_file_name(version: str) -> str:
    """Mismo nombre que usa el panel web al subirlo a Storage."""
    return f"MikaelAntivirus-{version}.exe"


# =============================================================================
# Firma de la versión
# =============================================================================


def release_message(version: str, sha256: str, size: int) -> bytes:
    """Texto exacto que se firma. Lo reproduce también el panel web (signature.ts)."""
    return f"{RELEASE_SIGNATURE_PREFIX}\n{version}\n{sha256}\n{size}".encode("ascii")


def sign_release(private_key: Ed25519PrivateKey, version: str, sha256: str, size: int) -> str:
    parse_version(version)
    return base64.b64encode(private_key.sign(release_message(version, sha256, size))).decode()


def verify_release_signature(
    public_key_b64: str, version: str, sha256: str, size: int, signature_b64: str
) -> bool:
    """``True`` solo si la firma corresponde a esa versión, ese SHA-256 y ese tamaño."""
    try:
        public_key = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64))
        public_key.verify(base64.b64decode(signature_b64), release_message(version, sha256, size))
    except (InvalidSignature, ValueError):
        return False
    return True


# =============================================================================
# Documento publicado
# =============================================================================


@dataclass(frozen=True, slots=True)
class RemoteRelease:
    version: str
    url: str
    sha256: str
    size: int
    signature: str | None = None
    notes: str = ""
    published_at: str | None = None


@dataclass(frozen=True, slots=True)
class AppUpdateStatus:
    current_version: str
    remote: RemoteRelease | None

    @property
    def update_available(self) -> bool:
        return self.remote is not None and is_newer(self.remote.version, self.current_version)


def parse_release(
    fields: dict[str, Any], max_size: int = MAX_INSTALLER_BYTES, allow_insecure_local: bool = False
) -> RemoteRelease:
    """Valida ``releases/latest``. Un dato raro = no se descarga nada."""
    version, sha256, size = fields.get("version"), fields.get("sha256"), fields.get("size")
    if not isinstance(version, str):
        raise UpdateError("Versión publicada inválida", UpdateErrorKind.REMOTE_DATA)
    try:
        parse_version(version)
    except ValueError as exc:
        raise UpdateError(str(exc), UpdateErrorKind.REMOTE_DATA) from exc
    if not isinstance(sha256, str) or not _SHA256_RE.fullmatch(sha256):
        raise UpdateError("SHA-256 publicado inválido", UpdateErrorKind.REMOTE_DATA)
    if not isinstance(size, int) or isinstance(size, bool) or size <= 0:
        raise UpdateError("Tamaño publicado inválido", UpdateErrorKind.REMOTE_DATA)
    if size > max_size:
        raise UpdateError(
            f"El instalador publicado ({size} bytes) supera el máximo permitido",
            UpdateErrorKind.REMOTE_DATA,
        )
    url = check_download_url(fields.get("url"), allow_insecure_local)
    signature = fields.get("signature")
    return RemoteRelease(
        version=version.strip(),
        url=url,
        sha256=sha256,
        size=size,
        signature=signature if isinstance(signature, str) and signature else None,
        notes=str(fields.get("notes", "")),
        published_at=str(fields["published_at"]) if fields.get("published_at") else None,
    )


# =============================================================================
# Actualizador
# =============================================================================


class AppUpdater:
    def __init__(
        self,
        reader: FirestoreReader,
        current_version: str,
        download_dir: Path,
        public_key: str,
        document_path: str = RELEASE_DOC,
        max_size: int = MAX_INSTALLER_BYTES,
        allow_insecure_local: bool = False,
        timeout: float = 60.0,
        opener: Opener | None = None,
    ) -> None:
        self._reader = reader
        self._current = current_version
        self._dir = download_dir
        self._public_key = public_key
        self._doc = document_path
        self._max_size = max_size
        self._allow_insecure_local = allow_insecure_local
        self._timeout = max(timeout, DEFAULT_TIMEOUT)
        self._open: Opener = opener or urllib.request.urlopen

    @property
    def directory(self) -> Path:
        return self._dir

    def check(self) -> AppUpdateStatus:
        fields = self._reader.get(self._doc)
        remote = (
            parse_release(fields, self._max_size, self._allow_insecure_local) if fields else None
        )
        return AppUpdateStatus(current_version=self._current, remote=remote)

    def verify(self, remote: RemoteRelease) -> None:
        """Comprueba la firma del documento publicado (antes de descargar)."""
        if not self._public_key:
            raise UpdateError(
                "Falta la clave pública ([updates] public_key): sin ella no se instalan "
                "versiones nuevas del programa",
                UpdateErrorKind.CONFIG,
            )
        if not remote.signature:
            raise UpdateError("La versión publicada no está firmada", UpdateErrorKind.INTEGRITY)
        if not verify_release_signature(
            self._public_key, remote.version, remote.sha256, remote.size, remote.signature
        ):
            raise UpdateError(
                "La firma digital de la versión no es válida", UpdateErrorKind.INTEGRITY
            )

    def download(self, remote: RemoteRelease, progress: Progress | None = None) -> Path:
        """Descarga y verifica el instalador. Devuelve su ruta, lista para ejecutar.

        Nunca descarga una versión que no sea más nueva que la instalada.
        """
        if not is_newer(remote.version, self._current):
            raise UpdateError(
                f"La versión {remote.version} no es más nueva que la instalada ({self._current})",
                UpdateErrorKind.REMOTE_DATA,
            )
        self.verify(remote)
        try:
            self._dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise UpdateError(
                f"No se pudo crear {self._dir}: {exc}", UpdateErrorKind.LOCAL
            ) from exc
        final = self._dir / installer_file_name(remote.version)
        part = final.with_name(final.name + ".part")
        try:
            download_verified(
                self._open,
                remote.url,
                part,
                size=remote.size,
                sha256=remote.sha256,
                max_size=self._max_size,
                timeout=self._timeout,
                progress=progress,
            )
            os.replace(part, final)
        except OSError as exc:
            part.unlink(missing_ok=True)
            raise UpdateError(f"Error de disco: {exc}", UpdateErrorKind.LOCAL) from exc
        except UpdateError:
            part.unlink(missing_ok=True)
            raise
        self.cleanup(keep=final)
        logger.info("Instalador %s descargado y verificado", final.name)
        return final

    def cleanup(self, keep: Path | None = None) -> list[str]:
        """Borra instaladores viejos y descargas a medias (los que no estén en uso)."""
        removed: list[str] = []
        if not self._dir.is_dir():
            return removed
        for path in self._dir.iterdir():
            if not path.is_file() or (keep is not None and path == keep):
                continue
            if not path.name.startswith("MikaelAntivirus-"):
                continue
            try:
                path.unlink()
                removed.append(path.name)
            except OSError:
                logger.debug("No se pudo borrar %s (en uso); se reintentará", path)
        return removed


# =============================================================================
# Ejecutar el instalador
# =============================================================================


def is_installed_build() -> bool:
    """``True`` en la app empaquetada (PyInstaller). Desde el código fuente no se
    instalan versiones: se mezclaría una instalación con la carpeta de desarrollo."""
    return bool(getattr(sys, "frozen", False))


def launch_installer(installer: Path) -> None:
    """Lanza el instalador sin esperar a que termine. Después, la app debe cerrarse.

    Desde la Fase 19 el instalador necesita permisos de administrador (instala el
    servicio de Windows): se lanza con el verbo ``runas`` y Windows muestra la UAC.
    """
    if sys.platform == "win32":
        try:
            os.startfile(  # ruta verificada: SHA-256 + firma Ed25519
                str(installer), "runas", subprocess.list2cmdline(INSTALLER_ARGS)
            )
        except OSError as exc:
            if getattr(exc, "winerror", None) == 1223:  # la persona canceló la UAC
                raise UpdateError(
                    "Actualización cancelada: hacen falta permisos de administrador.",
                    UpdateErrorKind.LOCAL,
                ) from exc
            raise UpdateError(
                f"No se pudo iniciar el instalador: {exc}", UpdateErrorKind.LOCAL
            ) from exc
        return
    flags = 0
    try:
        subprocess.Popen(  # ruta verificada: SHA-256 + firma Ed25519
            [str(installer), *INSTALLER_ARGS],
            creationflags=flags,
            close_fds=True,
        )
    except OSError as exc:
        raise UpdateError(
            f"No se pudo iniciar el instalador: {exc}", UpdateErrorKind.LOCAL
        ) from exc
