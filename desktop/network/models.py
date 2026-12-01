"""Tipos comunes del inspector de red y ejecución de comandos de Windows."""

from __future__ import annotations

import subprocess
import sys
import unicodedata
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from enum import IntEnum

# Ejecuta un comando y devuelve su salida de texto (se puede sustituir en las pruebas).
CommandRunner = Callable[[Sequence[str]], str]


class Severity(IntEnum):
    """Gravedad de un hallazgo. El orden importa: se comparan con ``max()``."""

    OK = 0
    INFO = 1
    WARNING = 2
    DANGER = 3


SEVERITY_LABELS = {
    Severity.OK: "Bien",
    Severity.INFO: "Información",
    Severity.WARNING: "Revisar",
    Severity.DANGER: "Peligro",
}


@dataclass(frozen=True, slots=True)
class Finding:
    """Un resultado del análisis, explicado para cualquier usuario."""

    area: str  # "wifi", "dns", "devices", "ports", "upnp"
    severity: Severity
    title: str
    detail: str = ""
    advice: str = ""


class CommandError(Exception):
    """Un comando de Windows no se pudo ejecutar o falló."""


def run_command(args: Sequence[str], timeout: float = 10.0) -> str:
    """Ejecuta un comando de Windows y devuelve su salida.

    La consola de Windows escribe en la página de códigos OEM (cp850 en español), no en
    UTF-8. ``CREATE_NO_WINDOW`` evita que aparezca una ventana negra en la app gráfica.
    """
    flags = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
    encoding = "oem" if sys.platform == "win32" else "utf-8"
    try:
        result = subprocess.run(  # comandos fijos, sin entrada del usuario
            list(args),
            capture_output=True,
            text=True,
            encoding=encoding,
            errors="replace",
            timeout=timeout,
            creationflags=flags,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise CommandError(f"No se pudo ejecutar {args[0]}: {exc}") from exc
    return result.stdout + result.stderr


def normalize_label(text: str) -> str:
    """``"Autenticación "`` -> ``"autenticacion"``. Compara etiquetas sin acentos ni
    mayúsculas: la salida de Windows depende del idioma y a veces llega mal codificada
    (por eso los analizadores comparan solo el COMIENZO de cada etiqueta)."""
    decomposed = unicodedata.normalize("NFKD", text)
    ascii_only = "".join(ch for ch in decomposed if ch.isascii())
    return " ".join(ascii_only.lower().split())
