"""Mensajes entre la app (o la CLI) y el servicio.

Cada mensaje es JSON en UTF-8 precedido de su tamaño (4 bytes, *little endian*). Una
conexión = una petición y una respuesta:

    petición:  {"cmd": "status", ...argumentos}
    respuesta: {"ok": true, ...datos}   o   {"ok": false, "code": "...", "error": "..."}

**Autorización.** Cualquier usuario del equipo puede consultar el estado, recibir los
avisos y REFORZAR la protección. Lo que la DEBILITA (pausarla, desactivar partes, añadir
exclusiones, reanudar un proceso congelado, restaurar desde la cuarentena) exige un
administrador con permisos elevados: así un virus que corre como el usuario no puede
apagar el antivirus pidiéndoselo al servicio. La respuesta en ese caso lleva el código
``needs_admin`` y la app lo repite con permisos de administrador (pantalla de UAC).
"""

from __future__ import annotations

import dataclasses
import json
import struct
from datetime import datetime
from typing import Any

from database.preferences import Preferences
from engine.detection import Detection, DetectionResult, Verdict
from engine.quarantine import QuarantineEntry
from protection.handler import ThreatAction, ThreatEvent, ThreatSource

HEADER = struct.Struct("<I")
MAX_REQUEST = 1024 * 1024  # 1 MB: las peticiones son pequeñas
MAX_RESPONSE = 16 * 1024 * 1024  # listas de cuarentena o de eventos

NEEDS_ADMIN = "needs_admin"
BAD_REQUEST = "bad_request"
FAILED = "failed"
UNAVAILABLE = "unavailable"

# Preferencias que gobierna el servicio (las demás son de cada usuario: tema, avisos…).
PROTECTION_FIELDS = (
    "realtime_enabled",
    "watch_processes",
    "ransomware_protection",
    "auto_quarantine",
    "heuristics_enabled",
    "heuristics_threshold",
    "extra_exclusions",
    "auto_update",
)
# Desactivar cualquiera de estas debilita la protección.
_SAFETY_SWITCHES = (
    "realtime_enabled",
    "watch_processes",
    "ransomware_protection",
    "auto_quarantine",
    "heuristics_enabled",
    "auto_update",
)


class ServiceError(Exception):
    def __init__(self, message: str, code: str = FAILED) -> None:
        super().__init__(message)
        self.code = code

    @property
    def needs_admin(self) -> bool:
        return self.code == NEEDS_ADMIN


# ---------------------------------------------------------------- marco


def encode(message: dict[str, Any]) -> bytes:
    body = json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return HEADER.pack(len(body)) + body


def body_size(header: bytes, limit: int) -> int:
    if len(header) != HEADER.size:
        raise ServiceError("Cabecera incompleta", BAD_REQUEST)
    (size,) = HEADER.unpack(header)
    if size > limit:
        raise ServiceError(f"Mensaje demasiado grande ({size} bytes)", BAD_REQUEST)
    return int(size)


def decode(body: bytes) -> dict[str, Any]:
    try:
        message = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ServiceError("Mensaje ilegible", BAD_REQUEST) from exc
    if not isinstance(message, dict):
        raise ServiceError("El mensaje debe ser un objeto JSON", BAD_REQUEST)
    return message


def ok(**data: Any) -> dict[str, Any]:
    return {"ok": True, **data}


def error(message: str, code: str = FAILED) -> dict[str, Any]:
    return {"ok": False, "code": code, "error": message}


# ---------------------------------------------------------------- eventos


def event_to_dict(event: ThreatEvent) -> dict[str, Any]:
    result = event.result
    return {
        "source": event.source.value,
        "path": event.path,
        "actions": [a.value for a in event.actions],
        "timestamp": event.timestamp.isoformat(),
        "pid": event.pid,
        "process_name": event.process_name,
        "quarantine_id": event.quarantine_id,
        "error": event.error,
        "incident_id": event.incident_id,
        "result": {
            "path": result.path,
            "sha256": result.sha256,
            "verdict": result.verdict.value,
            "detections": [dataclasses.asdict(d) for d in result.detections],
        },
    }


def event_from_dict(data: dict[str, Any]) -> ThreatEvent:
    try:
        raw = data["result"]
        result = DetectionResult(
            path=str(raw["path"]),
            sha256=str(raw["sha256"]),
            verdict=Verdict(raw["verdict"]),
            detections=tuple(
                Detection(
                    engine=str(d["engine"]),
                    threat_name=str(d["threat_name"]),
                    verdict=Verdict(d["verdict"]),
                    details=str(d.get("details", "")),
                )
                for d in raw.get("detections", [])
            ),
        )
        return ThreatEvent(
            source=ThreatSource(data["source"]),
            path=str(data["path"]),
            result=result,
            actions=tuple(ThreatAction(a) for a in data.get("actions", [])),
            timestamp=datetime.fromisoformat(str(data["timestamp"])),
            pid=_opt_int(data.get("pid")),
            process_name=_opt_str(data.get("process_name")),
            quarantine_id=_opt_str(data.get("quarantine_id")),
            error=_opt_str(data.get("error")),
            incident_id=_opt_str(data.get("incident_id")),
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise ServiceError(f"Evento con formato inválido: {exc}", BAD_REQUEST) from exc


def _opt_int(value: object) -> int | None:
    return value if isinstance(value, int) else None


def _opt_str(value: object) -> str | None:
    return str(value) if value is not None else None


# ---------------------------------------------------------------- cuarentena


def entry_to_dict(entry: QuarantineEntry) -> dict[str, Any]:
    data = dataclasses.asdict(entry)
    data["quarantined_at"] = entry.quarantined_at.isoformat()
    return data


def entry_from_dict(data: dict[str, Any]) -> QuarantineEntry:
    try:
        mtime = data.get("original_mtime")
        return QuarantineEntry(
            id=str(data["id"]),
            original_path=str(data["original_path"]),
            sha256=str(data["sha256"]),
            size=int(data["size"]),
            threat_name=str(data["threat_name"]),
            verdict=str(data["verdict"]),
            details=str(data.get("details", "")),
            original_mtime=float(mtime) if isinstance(mtime, int | float) else None,
            quarantined_at=datetime.fromisoformat(str(data["quarantined_at"])),
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise ServiceError(f"Entrada de cuarentena inválida: {exc}", BAD_REQUEST) from exc


# ---------------------------------------------------------------- configuración


def protection_config(prefs: Preferences) -> dict[str, Any]:
    data = {name: getattr(prefs, name) for name in PROTECTION_FIELDS}
    data["extra_exclusions"] = list(prefs.extra_exclusions)
    return data


def apply_protection_config(prefs: Preferences, data: dict[str, Any]) -> Preferences:
    """Copia los campos de protección de ``data`` sobre ``prefs`` (validando tipos)."""
    changes: dict[str, Any] = {}
    for name in PROTECTION_FIELDS:
        if name not in data:
            continue
        value = data[name]
        current = getattr(prefs, name)
        if name == "extra_exclusions":
            if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
                raise ServiceError("extra_exclusions debe ser una lista de textos", BAD_REQUEST)
            value = tuple(value)
        elif type(value) is not type(current):
            raise ServiceError(f"Tipo incorrecto para {name}", BAD_REQUEST)
        changes[name] = value
    try:
        return dataclasses.replace(prefs, **changes)
    except ValueError as exc:
        raise ServiceError(str(exc), BAD_REQUEST) from exc


def weakens(old: Preferences, new: Preferences) -> list[str]:
    """Qué cambios de ``old`` a ``new`` debilitan la protección (vacío = ninguno)."""
    reasons = [name for name in _SAFETY_SWITCHES if getattr(old, name) and not getattr(new, name)]
    if new.heuristics_threshold > old.heuristics_threshold:
        reasons.append("heuristics_threshold")
    if set(new.extra_exclusions) - set(old.extra_exclusions):
        reasons.append("extra_exclusions")
    return reasons
