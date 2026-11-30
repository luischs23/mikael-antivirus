"""Reputación de URLs y dominios: ¿lleva este enlace a un sitio malicioso conocido?

La lista de dominios llega en el paquete de firmas (tabla ``url_blocklist``). Cada dominio
se guarda como un número de 64 bits: los primeros 8 bytes del SHA-256 del dominio ya
normalizado. Así 400.000 dominios ocupan ~4 MB en lugar de ~12 MB, y la búsqueda es un
índice de enteros (microsegundos). La probabilidad de que dos dominios distintos den el
mismo número es despreciable (1 entre 2^64).

Reglas de comparación:

* Se normaliza: minúsculas, sin puerto ni punto final, dominios internacionales en su
  forma ``xn--`` (punycode), igual que al construir la lista.
* Se comprueban el dominio y sus "padres": si ``malo.com`` está en la lista, también
  ``www.malo.com`` y ``login.malo.com``. Nunca el dominio de primer nivel (``.com``).
* La lista blanca (``[web] allow_domains``) gana siempre, también para los subdominios.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import urllib.parse
from collections.abc import Callable, Iterable
from dataclasses import dataclass

_LABEL = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")
MAX_DOMAIN_LENGTH = 253


def domain_hash(domain: str) -> int:
    """Número de 64 bits (con signo, como el ``INTEGER`` de SQLite) de un dominio normalizado."""
    digest = hashlib.sha256(domain.encode("ascii")).digest()[:8]
    return int.from_bytes(digest, "big", signed=True)


def normalize_domain(value: str) -> str | None:
    """``'WWW.Ejemplo.COM.'`` → ``'www.ejemplo.com'``. ``None`` si no es un dominio válido.

    Las direcciones IP se devuelven en su forma canónica.
    """
    host = value.strip().strip(".").lower()
    if not host or len(host) > MAX_DOMAIN_LENGTH:
        return None
    try:
        return str(ipaddress.ip_address(host.strip("[]")))
    except ValueError:
        pass
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    labels = host.split(".")
    if len(labels) < 2 or not all(_LABEL.match(label) for label in labels):
        return None
    return host


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def host_of(url: str) -> str | None:
    """Dominio (normalizado) de una URL. Acepta URLs sin esquema (``ejemplo.com/x``)."""
    text = url.strip()
    if not text:
        return None
    if "://" not in text:
        text = "http://" + text
    try:
        host = urllib.parse.urlsplit(text).hostname
    except ValueError:
        return None
    return normalize_domain(host) if host else None


def candidates(host: str) -> list[str]:
    """El dominio y sus padres, del más concreto al más general (sin el de primer nivel)."""
    if is_ip(host):
        return [host]
    labels = host.split(".")
    return [".".join(labels[i:]) for i in range(len(labels) - 1)]


@dataclass(frozen=True, slots=True)
class UrlVerdict:
    url: str
    host: str | None
    matched: str | None = None  # dominio de la lista que coincidió
    allowed: bool = False  # está en la lista blanca

    @property
    def is_malicious(self) -> bool:
        return self.matched is not None


DomainLookup = Callable[[int], bool]


class UrlReputation:
    """Consulta una lista de dominios (por su hash) con lista blanca."""

    def __init__(self, lookup: DomainLookup, allow: Iterable[str] = ()) -> None:
        self._lookup = lookup
        self._allow = {d for d in (normalize_domain(a) for a in allow) if d is not None}

    @classmethod
    def from_domains(cls, domains: Iterable[str], allow: Iterable[str] = ()) -> UrlReputation:
        """Lista en memoria (pruebas y listas pequeñas)."""
        hashes = {domain_hash(d) for d in (normalize_domain(x) for x in domains) if d}
        return cls(hashes.__contains__, allow)

    def check(self, url: str) -> UrlVerdict:
        host = host_of(url)
        if host is None:
            return UrlVerdict(url, None)
        names = candidates(host)
        if any(name in self._allow for name in names):
            return UrlVerdict(url, host, allowed=True)
        for name in names:
            if self._lookup(domain_hash(name)):
                return UrlVerdict(url, host, matched=name)
        return UrlVerdict(url, host)
