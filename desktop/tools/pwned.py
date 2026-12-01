"""¿Tu contraseña aparece en filtraciones? (Pwned Passwords de Have I Been Pwned).

La contraseña NUNCA sale del equipo. Se usa el método de *k-anonimato*:

1. Se calcula la huella SHA-1 de la contraseña (40 caracteres hexadecimales).
2. Solo se envían los **5 primeros** caracteres al servicio.
3. El servicio devuelve cientos de huellas que empiezan igual (y, con la cabecera
   ``Add-Padding``, otras de relleno), y la comparación se hace aquí, en local.

Así el servicio no puede saber cuál era la contraseña (ni siquiera su huella completa).
El servicio es gratuito y no necesita clave. La búsqueda por **correo** de Have I Been
Pwned sí es de pago, por eso no se incluye.
"""

from __future__ import annotations

import hashlib
import urllib.error
import urllib.request
from collections.abc import Callable
from typing import BinaryIO

API_URL = "https://api.pwnedpasswords.com/range/"
USER_AGENT = "MikaelAntivirus-password-check"
MAX_RESPONSE_BYTES = 2 * 1024 * 1024  # la respuesta real ronda los 30-40 KB

Opener = Callable[..., BinaryIO]


class PwnedError(Exception):
    """No se pudo consultar el servicio (sin Internet, respuesta extraña…)."""


def sha1_hex(password: str) -> str:
    # SHA-1 lo impone la API (no se usa para proteger nada, solo para buscar).
    return hashlib.sha1(password.encode("utf-8"), usedforsecurity=False).hexdigest().upper()


def parse_range(body: str, suffix: str) -> int:
    """Busca ``suffix`` en la respuesta (líneas ``SUFIJO:VECES``). 0 si no aparece."""
    suffix = suffix.upper()
    for line in body.splitlines():
        found, _, count = line.strip().partition(":")
        if found.upper() == suffix:
            try:
                return int(count)  # las líneas de relleno traen 0
            except ValueError:
                return 0
    return 0


def times_leaked(password: str, opener: Opener | None = None, timeout: float = 10.0) -> int:
    """Cuántas veces aparece la contraseña en filtraciones conocidas (0 = ninguna)."""
    if not password:
        raise PwnedError("Escribe una contraseña.")
    digest = sha1_hex(password)
    prefix, suffix = digest[:5], digest[5:]
    request = urllib.request.Request(
        API_URL + prefix, headers={"User-Agent": USER_AGENT, "Add-Padding": "true"}
    )
    try:
        with (opener or urllib.request.urlopen)(request, timeout=timeout) as response:
            raw = response.read(MAX_RESPONSE_BYTES + 1)
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        raise PwnedError(f"No se pudo consultar el servicio: {exc}") from exc
    if len(raw) > MAX_RESPONSE_BYTES:
        raise PwnedError("Respuesta del servicio demasiado grande.")
    try:
        body = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise PwnedError("Respuesta del servicio ilegible.") from exc
    return parse_range(body, suffix)


def verdict(count: int) -> str:
    if count == 0:
        return (
            "No aparece en ninguna filtración conocida. Eso no garantiza que sea segura: "
            "usa una contraseña larga y distinta para cada sitio."
        )
    times = f"{count:,}".replace(",", ".")
    return (
        f"Esta contraseña aparece {times} veces en filtraciones de datos. "
        "No la uses: cámbiala en todos los sitios donde la tengas."
    )
