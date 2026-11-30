"""Registrar el puente de Mikael en Chrome y Edge (sin permisos de administrador).

Un navegador solo arranca un "host de mensajería nativa" si:

1. Existe la clave ``HKCU\\Software\\<navegador>\\NativeMessagingHosts\\com.mikael.antivirus``
   cuyo valor apunta a un manifiesto JSON.
2. Ese manifiesto dice qué programa ejecutar y QUÉ extensiones pueden usarlo
   (``allowed_origins``). Solo la extensión de Mikael (por su identificador) puede.

El identificador de una extensión cargada a mano depende de la carpeta donde está... salvo
que su ``manifest.json`` incluya una clave pública (``"key"``): entonces es fijo y se
calcula a partir de ella (``extension_id``). La clave privada correspondiente no se guarda
en ningún sitio: solo haría falta para publicar en una tienda.
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
import winreg
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from config.settings import DESKTOP_DIR, is_frozen
from protection.native_host import HOST_NAME

# Misma clave pública que "key" en browser/extension/manifest.json.
EXTENSION_KEY = (
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA4AXSm0VV2rigPbIW5in3XAkvjWMS5z9nlk6ToqJhbob7"
    "UEgIIiLWw8Dokf4nDUdNqV6hth6W43QkDTwFdsoCYTIhwmw7OPHWv7bsIwEdpCDfoyq64FRiX2ZfCR/ARZNaMjDe"
    "AETuROYVxqb5OMKYmINRvYpMDuX4teoiR0cTrRZBKv7xKN4Z6h4hHk6WjqAGHTOil8OeFNz9gE1jQqnOIq2jLMdA"
    "+KvHTjchjh+trLNbNcGBgK+tfYRCYt3qzFbeSun/Iv5svdeR7K3XX6mVesCVylEy9fAGOd8iyJ7ygZEllVdBOkjG"
    "cHXh3nevZud+dn+F8Ld/BGg8apFxjdQQDQIDAQAB"
)
BROWSER_KEYS: Mapping[str, str] = {
    "Chrome": r"Software\Google\Chrome\NativeMessagingHosts",
    "Edge": r"Software\Microsoft\Edge\NativeMessagingHosts",
}
FROZEN_HOST_EXE = "mikael-web-host.exe"
EXTENSION_DIR_NAME = "browser/extension"


class BrowserHostError(Exception):
    """No se pudo registrar o quitar el puente."""


def extension_id(public_key_b64: str = EXTENSION_KEY) -> str:
    """Identificador de la extensión: SHA-256 de su clave pública, en letras a-p."""
    digest = hashlib.sha256(base64.b64decode(public_key_b64)).hexdigest()[:32]
    return "".join(chr(ord("a") + int(c, 16)) for c in digest)


EXTENSION_ID = extension_id()


def extension_dir() -> Path:
    """Carpeta que el usuario carga en el navegador ("Cargar descomprimida")."""
    return DESKTOP_DIR / EXTENSION_DIR_NAME


def host_manifest(launcher: Path) -> dict[str, object]:
    return {
        "name": HOST_NAME,
        "description": "Mikael Antivirus - protección web",
        "path": str(launcher),
        "type": "stdio",
        "allowed_origins": [f"chrome-extension://{EXTENSION_ID}/"],
    }


def launcher_path(data_dir: Path) -> Path:
    """Programa que arranca el navegador.

    En la app instalada, ``mikael-web-host.exe``. En desarrollo, un ``.bat`` que ejecuta
    el Python del entorno virtual (Chrome y Edge admiten archivos .bat como host).
    """
    if is_frozen():
        return Path(sys.executable).with_name(FROZEN_HOST_EXE)
    script = DESKTOP_DIR / "native_host_main.py"
    launcher = data_dir / "web-host.bat"
    launcher.parent.mkdir(parents=True, exist_ok=True)
    launcher.write_text(f'@echo off\r\n"{sys.executable}" "{script}" %*\r\n', encoding="utf-8")
    return launcher


@dataclass(frozen=True, slots=True)
class HostStatus:
    browser: str
    manifest: Path | None  # el que figura en el registro
    launcher: Path | None  # el programa que dice el manifiesto

    @property
    def ok(self) -> bool:
        return bool(
            self.manifest and self.manifest.is_file() and self.launcher and self.launcher.is_file()
        )


def install(
    manifest_dir: Path,
    launcher: Path,
    *,
    hive: int = winreg.HKEY_CURRENT_USER,
    keys: Mapping[str, str] = BROWSER_KEYS,
) -> Path:
    """Escribe el manifiesto y lo registra en cada navegador. Devuelve su ruta."""
    manifest = manifest_dir / f"{HOST_NAME}.json"
    try:
        manifest_dir.mkdir(parents=True, exist_ok=True)
        manifest.write_text(json.dumps(host_manifest(launcher), indent=2), encoding="utf-8")
        for key in keys.values():
            with winreg.CreateKey(hive, rf"{key}\{HOST_NAME}") as handle:
                winreg.SetValueEx(handle, "", 0, winreg.REG_SZ, str(manifest))
    except OSError as exc:
        raise BrowserHostError(f"No se pudo registrar el puente: {exc}") from exc
    return manifest


def uninstall(
    *, hive: int = winreg.HKEY_CURRENT_USER, keys: Mapping[str, str] = BROWSER_KEYS
) -> bool:
    """Quita el registro (y el manifiesto). ``True`` si había algo instalado."""
    found = False
    for item in status(hive=hive, keys=keys):
        if item.manifest is not None:
            found = True
            item.manifest.unlink(missing_ok=True)
    for key in keys.values():
        try:
            winreg.DeleteKey(hive, rf"{key}\{HOST_NAME}")
            found = True
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise BrowserHostError(f"No se pudo quitar el puente: {exc}") from exc
    return found


def status(
    *, hive: int = winreg.HKEY_CURRENT_USER, keys: Mapping[str, str] = BROWSER_KEYS
) -> list[HostStatus]:
    result: list[HostStatus] = []
    for browser, key in keys.items():
        try:
            with winreg.OpenKey(hive, rf"{key}\{HOST_NAME}") as handle:
                manifest: Path | None = Path(str(winreg.QueryValueEx(handle, "")[0]))
        except OSError:
            manifest = None
        launcher: Path | None = None
        if manifest is not None:
            try:
                launcher = Path(str(json.loads(manifest.read_text(encoding="utf-8"))["path"]))
            except (OSError, ValueError, KeyError, TypeError):
                launcher = None
        result.append(HostStatus(browser, manifest, launcher))
    return result
