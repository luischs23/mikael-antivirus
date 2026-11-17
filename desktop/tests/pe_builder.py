"""Construye ejecutables PE *sintéticos* para las pruebas.

Solo tienen cabeceras válidas y secciones con bytes de relleno: no contienen código
y no hacen nada si se intentan ejecutar. Permiten probar el analizador PE de la
heurística sin incluir ningún ejecutable real (ni mucho menos malware) en el repo.
"""

from __future__ import annotations

import random
import struct
from dataclasses import dataclass

# Banderas típicas de sección.
CODE_RX = 0x60000020  # código: leer + ejecutar
DATA_RW = 0xC0000040  # datos: leer + escribir
CODE_RWX = 0xE0000020  # leer + escribir + ejecutar (sospechoso)

_FILE_ALIGN = 0x200
_SECTION_ALIGN = 0x1000
_OPT_HEADER_SIZE = 224  # PE32


def _align(value: int, alignment: int) -> int:
    return (value + alignment - 1) // alignment * alignment


@dataclass(frozen=True)
class Section:
    name: str
    characteristics: int
    data: bytes


def low_entropy(size: int = 4096) -> bytes:
    """Bytes repetitivos (entropía 4.0)."""
    return bytes(i % 16 for i in range(size))


def high_entropy(size: int = 8192) -> bytes:
    """Bytes pseudoaleatorios (entropía ~8), como código cifrado o comprimido."""
    return random.Random(42).randbytes(size)


def build_pe(
    sections: list[Section],
    entry_rva: int | None = None,
    dll: bool = False,
) -> bytes:
    """Devuelve los bytes de un PE32 mínimo con las secciones indicadas.

    Las secciones se colocan a partir de la RVA 0x1000. Si ``entry_rva`` es ``None``
    el punto de entrada apunta al inicio de la primera sección.
    """
    pe_offset = 0x40
    headers_size = pe_offset + 4 + 20 + _OPT_HEADER_SIZE + 40 * len(sections)
    raw_offset = _align(headers_size, _FILE_ALIGN)
    rva = _SECTION_ALIGN

    table = bytearray()
    body = bytearray()
    for section in sections:
        raw_size = _align(len(section.data), _FILE_ALIGN)
        table += struct.pack(
            "<8sIIIIIIHHI",
            section.name.encode("latin-1")[:8],
            len(section.data),  # VirtualSize
            rva,  # VirtualAddress
            raw_size,  # SizeOfRawData
            raw_offset + len(body),  # PointerToRawData
            0,
            0,
            0,
            0,
            section.characteristics,
        )
        body += section.data.ljust(raw_size, b"\0")
        rva += _align(max(len(section.data), 1), _SECTION_ALIGN)

    dos = bytearray(pe_offset)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, pe_offset)

    characteristics = 0x0102 | (0x2000 if dll else 0)
    coff = struct.pack("<HHIIIHH", 0x14C, len(sections), 0, 0, 0, _OPT_HEADER_SIZE, characteristics)
    optional = bytearray(_OPT_HEADER_SIZE)
    struct.pack_into("<H", optional, 0, 0x10B)
    struct.pack_into("<I", optional, 16, _SECTION_ALIGN if entry_rva is None else entry_rva)

    headers = bytes(dos) + b"PE\0\0" + coff + bytes(optional) + bytes(table)
    return headers.ljust(raw_offset, b"\0") + bytes(body)


def normal_pe() -> bytes:
    """Ejecutable "normal": .text ejecutable, .data escribible, entrada en .text."""
    return build_pe(
        [Section(".text", CODE_RX, low_entropy()), Section(".data", DATA_RW, b"\0" * 512)]
    )


def packed_pe() -> bytes:
    """Ejecutable con los rasgos típicos de un empaquetador (tipo UPX)."""
    return build_pe(
        [
            Section("UPX0", CODE_RWX, b"\0" * 512),
            Section("UPX1", CODE_RWX, high_entropy()),
        ],
        entry_rva=0x2000 + 16,  # dentro de UPX1
    )
