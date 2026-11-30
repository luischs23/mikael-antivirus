"""Protocolo entre el proveedor AMSI (DLL en C++) y la app (servidor en Python).

Debe coincidir EXACTAMENTE con ``native/amsi/src/protocol.h``. Todo en little-endian,
por una tubería con nombre en modo bytes::

    Petición   cabecera (20 bytes): magic "MKA1", versión u16, flags u16,
               bytes del nombre de la app u32, bytes del nombre del contenido u32,
               bytes del contenido u32
               + nombre de la app (UTF-16LE) + nombre del contenido (UTF-16LE)
               + contenido (bytes tal cual)
    Respuesta  magic "MKR1" + acción u32 (0 permitir, 1 notificado, 2 bloquear)

Este módulo no toca Windows: solo codifica y valida, así que se prueba sin tuberías.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from enum import IntEnum

REQUEST_MAGIC = b"MKA1"
RESPONSE_MAGIC = b"MKR1"
PROTOCOL_VERSION = 1
FLAG_TRUNCATED = 0x0001

MAX_NAME_BYTES = 2048
MAX_CONTENT_BYTES = 8 * 1024 * 1024  # igual que kMaxContentBytes en protocol.h

# La DLL se conecta a PIPE_BASE + SID del usuario: cada usuario habla con SU app.
PIPE_PREFIX = "\\\\.\\pipe\\MikaelAntivirus."
PIPE_BASE = PIPE_PREFIX + "Amsi."

_HEADER = struct.Struct("<4sHHIII")
_RESPONSE = struct.Struct("<4sI")
HEADER_SIZE = _HEADER.size
RESPONSE_SIZE = _RESPONSE.size


class ProtocolError(Exception):
    """Mensaje mal formado (o de otra versión)."""


class AmsiAction(IntEnum):
    ALLOW = 0  # limpio: se ejecuta
    REPORTED = 1  # sospechoso: se ejecuta, pero queda registrado y se avisa
    BLOCK = 2  # malicioso: la DLL responde AMSI_RESULT_DETECTED


@dataclass(frozen=True, slots=True)
class RequestHeader:
    flags: int
    app_name_bytes: int
    content_name_bytes: int
    content_bytes: int

    @property
    def payload_size(self) -> int:
        return self.app_name_bytes + self.content_name_bytes + self.content_bytes

    @property
    def truncated(self) -> bool:
        return bool(self.flags & FLAG_TRUNCATED)


@dataclass(frozen=True, slots=True)
class AmsiRequest:
    """Lo que un programa (PowerShell, Word...) está a punto de ejecutar."""

    content: bytes
    app_name: str = ""
    content_name: str = ""
    truncated: bool = False


def pipe_name_for_sid(sid: str) -> str:
    return PIPE_BASE + sid


def parse_header(data: bytes) -> RequestHeader:
    """Valida la cabecera ANTES de leer el resto: así nadie nos hace reservar 4 GB."""
    if len(data) != HEADER_SIZE:
        raise ProtocolError(f"Cabecera de {len(data)} bytes (se esperaban {HEADER_SIZE})")
    magic, version, flags, app_bytes, name_bytes, content_bytes = _HEADER.unpack(data)
    if magic != REQUEST_MAGIC:
        raise ProtocolError("Firma de petición desconocida")
    if version != PROTOCOL_VERSION:
        raise ProtocolError(f"Versión de protocolo no soportada: {version}")
    for value, what in ((app_bytes, "nombre de la app"), (name_bytes, "nombre del contenido")):
        if value > MAX_NAME_BYTES or value % 2:
            raise ProtocolError(f"Longitud inválida del {what}: {value}")
    if content_bytes > MAX_CONTENT_BYTES:
        raise ProtocolError(f"Contenido demasiado grande: {content_bytes} bytes")
    return RequestHeader(flags, app_bytes, name_bytes, content_bytes)


def decode_payload(header: RequestHeader, payload: bytes) -> AmsiRequest:
    if len(payload) != header.payload_size:
        raise ProtocolError("El tamaño de los datos no coincide con la cabecera")
    app_end = header.app_name_bytes
    name_end = app_end + header.content_name_bytes
    return AmsiRequest(
        content=payload[name_end:],
        app_name=payload[:app_end].decode("utf-16-le", errors="replace"),
        content_name=payload[app_end:name_end].decode("utf-16-le", errors="replace"),
        truncated=header.truncated,
    )


def _name_bytes(text: str) -> bytes:
    data = text.encode("utf-16-le")
    return data[:MAX_NAME_BYTES]  # MAX_NAME_BYTES es par: nunca corta un carácter a medias


def encode_request(request: AmsiRequest) -> bytes:
    """Lo que envía la DLL (aquí lo usan la CLI ``amsi test`` y las pruebas)."""
    if len(request.content) > MAX_CONTENT_BYTES:
        raise ProtocolError("Contenido demasiado grande para una petición")
    app = _name_bytes(request.app_name)
    name = _name_bytes(request.content_name)
    flags = FLAG_TRUNCATED if request.truncated else 0
    header = _HEADER.pack(
        REQUEST_MAGIC, PROTOCOL_VERSION, flags, len(app), len(name), len(request.content)
    )
    return header + app + name + request.content


def encode_response(action: AmsiAction) -> bytes:
    return _RESPONSE.pack(RESPONSE_MAGIC, int(action))


def decode_response(data: bytes) -> AmsiAction:
    if len(data) != RESPONSE_SIZE:
        raise ProtocolError("Respuesta incompleta")
    magic, action = _RESPONSE.unpack(data)
    if magic != RESPONSE_MAGIC:
        raise ProtocolError("Firma de respuesta desconocida")
    try:
        return AmsiAction(action)
    except ValueError as exc:
        raise ProtocolError(f"Acción desconocida: {action}") from exc
