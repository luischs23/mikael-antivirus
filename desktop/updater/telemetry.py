"""Telemetría OPCIONAL y anónima (desactivada por defecto).

Solo se envía si el usuario la activa en Configuración. Contenido (y nada más):

* ``install_id``: identificador aleatorio de la instalación (no deriva del equipo
  ni del usuario; se genera con ``uuid4``).
* ``app_version``, ``os``: versión de la app y de Windows.
* ``signatures_version``: versión del paquete de firmas instalado.
* ``scans_7d``, ``threats_7d``: número de escaneos y amenazas de los últimos 7 días.
* ``sent_at``: fecha y hora del envío (para agrupar las estadísticas por día).

Nunca se envían rutas, nombres de archivo, hashes, IP de usuario ni datos personales.
Las reglas de Firestore solo permiten CREAR documentos con exactamente estos campos.
"""

from __future__ import annotations

import json
import logging
import platform
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any, BinaryIO

logger = logging.getLogger(__name__)

TELEMETRY_COLLECTION = "telemetry"
Opener = Callable[..., BinaryIO]


def new_install_id() -> str:
    return uuid.uuid4().hex


def os_description() -> str:
    return f"{platform.system()} {platform.release()}"[:39]


@dataclass(frozen=True, slots=True)
class TelemetryReport:
    install_id: str
    app_version: str
    os: str
    signatures_version: int
    scans_7d: int
    threats_7d: int
    # Momento del envío. Las reglas de Firestore exigen que esté a menos de 1 hora de
    # la hora del servidor: así no se pueden inventar envíos "del pasado".
    sent_at: datetime = field(default_factory=lambda: datetime.now(UTC))


def _encode(value: object) -> dict[str, Any]:
    if isinstance(value, datetime):
        stamp = value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        return {"timestampValue": stamp}
    if isinstance(value, bool):
        return {"booleanValue": value}
    if isinstance(value, int):
        return {"integerValue": str(value)}
    return {"stringValue": str(value)}


def send_report(
    report: TelemetryReport,
    project_id: str,
    base_url: str = "https://firestore.googleapis.com/v1",
    timeout: float = 10.0,
    opener: Opener | None = None,
) -> bool:
    """Crea un documento en ``telemetry``. Devuelve ``True`` si se envió.

    Nunca lanza excepciones: la telemetría no debe afectar al funcionamiento.
    """
    if not project_id:
        return False
    project = urllib.parse.quote(project_id, safe="")
    documents = f"{base_url.rstrip('/')}/projects/{project}/databases/(default)/documents"
    url = f"{documents}/{TELEMETRY_COLLECTION}"
    body = json.dumps({"fields": {k: _encode(v) for k, v in asdict(report).items()}}).encode()
    request = urllib.request.Request(
        url, data=body, method="POST", headers={"Content-Type": "application/json"}
    )
    try:
        with (opener or urllib.request.urlopen)(request, timeout=timeout) as response:
            response.read()
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        logger.info("No se pudo enviar la telemetría: %s", exc)
        return False
    return True
