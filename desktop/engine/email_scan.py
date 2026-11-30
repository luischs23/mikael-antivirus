"""Análisis de correo electrónico: archivos ``.eml`` y buzones de Thunderbird (mbox).

Un correo se revisa por dos lados:

1. **Adjuntos**: se extraen (ya decodificados de base64) y pasan por el motor como
   cualquier archivo: firmas, YARA, heurística, aprendizaje automático.
2. **Enlaces** (del texto y del HTML). Señales de phishing:

   * ``known_malicious``: el dominio está en la lista de dominios maliciosos.
   * ``deceptive``: el texto del enlace muestra un sitio (``www.mibanco.com``) pero el
     enlace lleva a otro (``mibanco.login-seguro.xyz``). Es el truco clásico.
   * ``ip_address``: lleva a una IP en vez de a un dominio.
   * ``punycode``: dominio internacional (``xn--``), a veces usado para imitar letras
     (``apple.com`` escrito con una "a" del alfabeto cirílico, idéntica a la vista).
   * ``credentials``: lleva usuario en la URL (``https://banco.com@malo.com/``): el
     navegador va a ``malo.com``, aunque parezca ``banco.com``.

Este módulo no conoce el motor: recibe una función ``analyze`` para los adjuntos (así se
evita una importación circular y se prueba por separado).
"""

from __future__ import annotations

import contextlib
import mailbox
import os
import re
import urllib.parse
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from email import policy
from email.message import Message
from email.parser import BytesParser
from enum import StrEnum
from html.parser import HTMLParser
from pathlib import Path
from typing import TYPE_CHECKING

from engine.url_reputation import UrlReputation, host_of, is_ip

if TYPE_CHECKING:
    from engine.detection import DetectionResult

MAX_LINKS = 500  # un boletín puede traer cientos; más no aporta
_URL_IN_TEXT = re.compile(r"\bhttps?://[^\s<>\"'()\[\]]+", re.IGNORECASE)
_SHOWN_DOMAIN = re.compile(
    r"^(?:https?://)?(?:www\.)?([a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,})(?:[/:?#]\S*)?$",
    re.IGNORECASE,
)


class LinkIssue(StrEnum):
    KNOWN_MALICIOUS = "known_malicious"
    DECEPTIVE = "deceptive"
    IP_ADDRESS = "ip_address"
    PUNYCODE = "punycode"
    CREDENTIALS = "credentials"


ISSUE_THREATS = {
    LinkIssue.KNOWN_MALICIOUS: "Web.MaliciousLink",
    LinkIssue.DECEPTIVE: "Phish.Link.Deceptive",
    LinkIssue.IP_ADDRESS: "Phish.Link.IpAddress",
    LinkIssue.PUNYCODE: "Phish.Link.Punycode",
    LinkIssue.CREDENTIALS: "Phish.Link.Credentials",
}
ISSUE_LABELS = {
    LinkIssue.KNOWN_MALICIOUS: "enlace a un dominio malicioso conocido",
    LinkIssue.DECEPTIVE: "el texto del enlace muestra un sitio y lleva a otro",
    LinkIssue.IP_ADDRESS: "enlace a una dirección IP",
    LinkIssue.PUNYCODE: "dominio internacional que puede imitar a otro",
    LinkIssue.CREDENTIALS: "enlace con usuario oculto en la dirección",
}


@dataclass(frozen=True, slots=True)
class Attachment:
    name: str
    content_type: str
    data: bytes


@dataclass(frozen=True, slots=True)
class Link:
    url: str
    text: str = ""


@dataclass(frozen=True, slots=True)
class LinkFinding:
    link: Link
    issue: LinkIssue
    detail: str


@dataclass(frozen=True, slots=True)
class ParsedEmail:
    subject: str
    sender: str
    date: str
    attachments: tuple[Attachment, ...]
    links: tuple[Link, ...]


@dataclass(slots=True)
class EmailReport:
    email: ParsedEmail
    attachments: list[tuple[Attachment, DetectionResult]] = field(default_factory=list)
    links: list[LinkFinding] = field(default_factory=list)

    @property
    def infected_attachments(self) -> list[tuple[Attachment, DetectionResult]]:
        return [(a, r) for a, r in self.attachments if r.is_threat]

    @property
    def is_threat(self) -> bool:
        return bool(self.infected_attachments or self.links)


# ---------------------------------------------------------------- lectura


class _LinkParser(HTMLParser):
    """Recoge ``<a href="...">texto</a>`` de un HTML (sin ejecutar nada)."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[Link] = []
        self._href: str | None = None
        self._text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() == "a":
            self._href = dict(attrs).get("href")
            self._text = []

    def handle_data(self, data: str) -> None:
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "a" and self._href is not None:
            self.links.append(Link(self._href.strip(), " ".join("".join(self._text).split())))
            self._href = None


def _text_of(part: Message) -> str:
    payload = part.get_payload(decode=True)
    if not isinstance(payload, bytes):
        return ""
    charset = part.get_content_charset() or "utf-8"
    try:
        return payload.decode(charset, errors="replace")
    except LookupError:  # juego de caracteres desconocido
        return payload.decode("utf-8", errors="replace")


def parse_email(data: bytes) -> ParsedEmail:
    """Separa un correo en adjuntos y enlaces. Nunca falla: un correo mal formado
    simplemente produce menos datos."""
    message = BytesParser(policy=policy.default).parsebytes(data)
    attachments: list[Attachment] = []
    links: list[Link] = []
    for part in message.walk():
        if part.is_multipart():
            continue
        filename = part.get_filename()
        if filename or part.get_content_disposition() == "attachment":
            payload = part.get_payload(decode=True)
            content = payload if isinstance(payload, bytes) else b""
            attachments.append(
                Attachment(filename or "sin_nombre", part.get_content_type(), content)
            )
            continue
        content_type = part.get_content_type()
        if content_type == "text/html":
            parser = _LinkParser()
            # HTML muy roto: se usan los enlaces recogidos hasta ese punto.
            with contextlib.suppress(Exception):
                parser.feed(_text_of(part))
            links += parser.links
        elif content_type == "text/plain":
            links += [Link(url) for url in _URL_IN_TEXT.findall(_text_of(part))]
    return ParsedEmail(
        subject=str(message.get("Subject", "")),
        sender=str(message.get("From", "")),
        date=str(message.get("Date", "")),
        attachments=tuple(attachments),
        links=tuple(dict.fromkeys(links))[:MAX_LINKS],
    )


# ---------------------------------------------------------------- enlaces


def _related(a: str, b: str) -> bool:
    """``www.banco.com`` y ``banco.com`` son el mismo sitio; ``banco.com.malo.xyz``, no."""
    return a == b or a.endswith("." + b) or b.endswith("." + a)


def _shown_domain(text: str) -> str | None:
    """Si el texto del enlace parece una dirección, el dominio que muestra."""
    match = _SHOWN_DOMAIN.match(text.strip())
    return host_of(match.group(1)) if match else None


def check_link(link: Link, urls: UrlReputation | None) -> list[LinkFinding]:
    if not link.url.lower().startswith(("http://", "https://")):
        return []  # mailto:, tel:, anclas internas...
    host = host_of(link.url)
    if host is None:
        return []
    if urls is not None:
        verdict = urls.check(link.url)
        if verdict.allowed:
            return []
        if verdict.matched:
            return [LinkFinding(link, LinkIssue.KNOWN_MALICIOUS, verdict.matched)]
    findings: list[LinkFinding] = []
    if is_ip(host):
        findings.append(LinkFinding(link, LinkIssue.IP_ADDRESS, host))
    if any(label.startswith("xn--") for label in host.split(".")):
        try:
            shown = host.encode("ascii").decode("idna")
        except UnicodeError:
            shown = host
        findings.append(LinkFinding(link, LinkIssue.PUNYCODE, f"{shown} ({host})"))
    try:
        username = urllib.parse.urlsplit(link.url).username
    except ValueError:
        username = None
    if username:
        findings.append(LinkFinding(link, LinkIssue.CREDENTIALS, f"{username}@… → {host}"))
    shown_domain = _shown_domain(link.text)
    if shown_domain and not _related(shown_domain, host):
        findings.append(
            LinkFinding(link, LinkIssue.DECEPTIVE, f"muestra {shown_domain} pero lleva a {host}")
        )
    return findings


# ---------------------------------------------------------------- análisis


Analyze = Callable[[str, bytes], "DetectionResult"]


def scan_email(
    data: bytes, analyze: Analyze, urls: UrlReputation | None, label: str = "correo"
) -> EmailReport:
    parsed = parse_email(data)
    report = EmailReport(parsed)
    for attachment in parsed.attachments:
        report.attachments.append(
            (attachment, analyze(f"{label} » {attachment.name}", attachment.data))
        )
    for link in parsed.links:
        report.links += check_link(link, urls)
    return report


def iter_mbox(path: str | os.PathLike[str]) -> Iterator[tuple[int, bytes]]:
    """Mensajes de un buzón mbox (formato de Thunderbird): ``(número, bytes)``."""
    box = mailbox.mbox(os.fspath(path), create=False)
    try:
        for number, key in enumerate(box.iterkeys(), start=1):
            yield number, box.get_bytes(key)
    finally:
        box.close()


def is_mbox(path: Path) -> bool:
    """Los buzones de Thunderbird no tienen extensión y empiezan por ``From ``."""
    if path.suffix or not path.is_file():
        return False
    try:
        with path.open("rb") as fh:
            return fh.read(5) == b"From "
    except OSError:
        return False


def thunderbird_mailboxes(appdata: str | None = None) -> list[Path]:
    """Buzones de todos los perfiles de Thunderbird del usuario."""
    base = Path(appdata or os.environ.get("APPDATA", "")) / "Thunderbird" / "Profiles"
    if not base.is_dir():
        return []
    found: list[Path] = []
    for profile in base.iterdir():
        for store in ("Mail", "ImapMail"):
            root = profile / store
            if root.is_dir():
                found += [p for p in root.rglob("*") if is_mbox(p)]
    return sorted(found)
