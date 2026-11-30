"""Puente entre la extensión del navegador y Mikael ("native messaging").

Chrome y Edge no dejan que una extensión hable con programas del equipo... salvo con los
que estén registrados como "host de mensajería nativa" (ver ``browser_hosts.py``). El
navegador arranca este programa y le habla por la entrada/salida estándar:

    cada mensaje = 4 bytes con la longitud (little-endian) + JSON en UTF-8

Mensajes de la extensión y respuestas:

* ``{"id": 1, "type": "ping"}`` → ``{"id": 1, "ok": true, "version": "1.0.0"}``
* ``{"id": 2, "type": "check", "url": "https://..."}`` →
  ``{"id": 2, "verdict": "malicious", "domain": "malo.com", "host": "www.malo.com"}``
  (``verdict``: ``malicious``, ``clean``, ``allowed`` (lista blanca), ``invalid`` o
  ``disabled`` si la protección web está apagada).
* ``{"id": 3, "type": "report", "url": "...", "action": "blocked" | "proceeded"}`` →
  se guarda en el historial ("proceeded" = el usuario decidió continuar).

Decisiones:

* **Funciona aunque la app esté cerrada**: el puente lee la lista de dominios del paquete
  de firmas directamente. No necesita la ventana ni la protección en tiempo real.
* **Nada por la salida estándar salvo el protocolo**: un ``print`` suelto rompería la
  conversación con el navegador. Los avisos van a un archivo de registro.
* **Límites**: mensajes de 1 MB como mucho y URLs de 8 KB.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import struct
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, BinaryIO

from engine.detection import Detection, DetectionResult, Verdict
from engine.history import History, ThreatOrigin
from engine.url_reputation import UrlReputation

logger = logging.getLogger(__name__)

HOST_NAME = "com.mikael.antivirus"
MAX_MESSAGE = 1024 * 1024
MAX_URL = 8 * 1024
WEB_THREAT = "Web.MaliciousSite"
_HEADER = struct.Struct("<I")

Recorder = Callable[[str, str, "str | None"], None]


class NativeMessagingError(Exception):
    """El navegador envió algo que no respeta el protocolo."""


def read_message(stream: BinaryIO) -> dict[str, Any] | None:
    """Lee un mensaje. ``None`` si el navegador cerró la conexión."""
    header = stream.read(_HEADER.size)
    if not header:
        return None
    if len(header) != _HEADER.size:
        raise NativeMessagingError("Cabecera incompleta")
    (length,) = _HEADER.unpack(header)
    if length > MAX_MESSAGE:
        raise NativeMessagingError(f"Mensaje demasiado grande: {length} bytes")
    body = stream.read(length)
    if len(body) != length:
        raise NativeMessagingError("Mensaje incompleto")
    try:
        message = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise NativeMessagingError(f"JSON inválido: {exc}") from exc
    if not isinstance(message, dict):
        raise NativeMessagingError("El mensaje debe ser un objeto JSON")
    return message


def write_message(stream: BinaryIO, message: dict[str, Any]) -> None:
    data = json.dumps(message, ensure_ascii=False).encode("utf-8")
    stream.write(_HEADER.pack(len(data)))
    stream.write(data)
    stream.flush()


def history_recorder(conn: sqlite3.Connection) -> Recorder:
    """Guarda en el historial los sitios bloqueados (y los que el usuario abrió igual)."""

    def record(url: str, action: str, domain: str | None) -> None:
        detail = f"Dominio en la lista de sitios maliciosos: {domain or '?'}"
        result = DetectionResult(
            path=url,
            sha256="",
            verdict=Verdict.MALICIOUS,
            detections=(Detection("web", WEB_THREAT, Verdict.MALICIOUS, detail),),
        )
        stored = "blocked" if action == "blocked" else "allowed_by_user"
        History(conn).record_threat(
            result, ThreatOrigin.WEB, action=stored, detected_at=datetime.now(UTC)
        )

    return record


class WebHost:
    """Responde a los mensajes de la extensión (sin E/S: fácil de probar)."""

    def __init__(
        self,
        reputation: UrlReputation,
        *,
        enabled: bool = True,
        record: Recorder | None = None,
        version: str = "",
    ) -> None:
        self._reputation = reputation
        self._enabled = enabled
        self._record = record
        self._version = version

    def handle(self, message: dict[str, Any]) -> dict[str, Any]:
        reply: dict[str, Any] = {"id": message.get("id")}
        kind = message.get("type")
        if kind == "ping":
            return reply | {"ok": True, "version": self._version, "enabled": self._enabled}
        url = message.get("url")
        if not isinstance(url, str) or not url or len(url) > MAX_URL:
            return reply | {"error": "Falta una URL válida"}
        if kind == "check":
            return reply | self._check(url)
        if kind == "report":
            action = message.get("action")
            if action not in ("blocked", "proceeded"):
                return reply | {"error": "Acción desconocida"}
            domain = message.get("domain")
            if self._record is not None:
                try:
                    self._record(url, str(action), domain if isinstance(domain, str) else None)
                except sqlite3.Error as exc:  # el historial no es imprescindible
                    logger.warning("No se pudo guardar en el historial: %s", exc)
            return reply | {"ok": True}
        return reply | {"error": f"Tipo de mensaje desconocido: {kind!r}"}

    def _check(self, url: str) -> dict[str, Any]:
        if not self._enabled:
            return {"verdict": "disabled"}
        verdict = self._reputation.check(url)
        if verdict.host is None:
            return {"verdict": "invalid"}
        if verdict.allowed:
            return {"verdict": "allowed", "host": verdict.host}
        if verdict.matched:
            return {"verdict": "malicious", "domain": verdict.matched, "host": verdict.host}
        return {"verdict": "clean", "host": verdict.host}

    def serve(self, stdin: BinaryIO, stdout: BinaryIO) -> None:
        """Atiende mensajes hasta que el navegador cierre la conexión."""
        while True:
            try:
                message = read_message(stdin)
            except NativeMessagingError as exc:
                logger.error("Mensaje inválido del navegador: %s", exc)
                return
            if message is None:
                return
            write_message(stdout, self.handle(message))


def main() -> int:
    """Punto de entrada del puente (lo arranca el navegador, nunca el usuario)."""
    import sys

    from config.settings import SettingsError, load_settings
    from core import factory
    from database.db import DatabaseError, connect
    from engine.signatures import SignatureStore
    from version import __version__

    try:
        settings = load_settings()
    except SettingsError:
        return 1
    log_file = settings.db_path.parent / "web-host.log"
    try:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        logging.basicConfig(
            filename=log_file, level=logging.WARNING, encoding="utf-8",
            format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        )  # fmt: skip
    except OSError:
        pass  # sin registro: el puente sigue funcionando
    try:
        conn = connect(settings.db_path, check_same_thread=False)
    except DatabaseError as exc:
        logger.error("No se pudo abrir la base de datos: %s", exc)
        return 1
    try:
        host = WebHost(
            factory.build_url_reputation(settings, SignatureStore(conn)),
            enabled=settings.web_enabled,
            record=history_recorder(conn),
            version=__version__,
        )
        host.serve(sys.stdin.buffer, sys.stdout.buffer)
    finally:
        conn.close()
    return 0
