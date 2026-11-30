"""Origen de un archivo descargado ("Mark of the Web").

Cuando un navegador (o Outlook, o WhatsApp...) guarda un archivo de Internet, Windows le
añade un flujo de datos oculto llamado ``Zone.Identifier`` con este contenido::

    [ZoneTransfer]
    ZoneId=3
    ReferrerUrl=https://pagina-que-tenia-el-enlace/
    HostUrl=https://servidor-de-donde-se-bajo/archivo.zip

Es lo que usa Windows para avisar "Este archivo viene de otro equipo". Mikael lo lee
para saber de qué dominio vino un archivo y si ese dominio es malicioso conocido.
No todos los programas lo escriben, y copiarlo a un pendrive FAT32 lo borra: es una pista
más, no una garantía.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

ZONE_INTERNET = 3
ZONE_UNTRUSTED = 4
_MAX_BYTES = 64 * 1024


@dataclass(frozen=True, slots=True)
class WebOrigin:
    zone: int | None
    host_url: str | None
    referrer_url: str | None

    @property
    def urls(self) -> list[str]:
        return [u for u in (self.host_url, self.referrer_url) if u]

    @property
    def from_internet(self) -> bool:
        return self.zone in (ZONE_INTERNET, ZONE_UNTRUSTED)


def parse_zone_identifier(text: str) -> WebOrigin:
    values: dict[str, str] = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep:
            values[key.strip().lower()] = value.strip()
    try:
        zone: int | None = int(values["zoneid"])
    except (KeyError, ValueError):
        zone = None
    # "about:internet" es lo que escriben algunos programas cuando no saben la URL.
    host = values.get("hosturl") or None
    referrer = values.get("referrerurl") or None
    return WebOrigin(
        zone=zone,
        host_url=None if host == "about:internet" else host,
        referrer_url=None if referrer == "about:internet" else referrer,
    )


def read_origin(path: str | os.PathLike[str]) -> WebOrigin | None:
    """Origen del archivo, o ``None`` si no tiene marca (no vino de Internet o se perdió)."""
    stream = os.fspath(path) + ":Zone.Identifier"
    try:
        with open(stream, "rb") as fh:
            raw = fh.read(_MAX_BYTES)
    except OSError:
        return None
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = raw.decode("utf-16", errors="replace")
    else:
        text = raw.decode("utf-8-sig", errors="replace")
    return parse_zone_identifier(text)
