"""Características EMBER2024 (versión 3) de un ejecutable PE: 2568 números.

Adaptado de ``thrember/features.py`` del proyecto EMBER2024
(https://github.com/FutureComputing4AI/EMBER2024), licencia Apache-2.0 (ver
``LICENSE-EMBER2024.txt``). Cambios respecto al original:

* Sin scikit-learn: el "hashing trick" está en :mod:`engine.ml.hashing`.
* Con tipos, y más rápido en archivos grandes (histograma de entropía vectorizado y
  búsqueda de patrones de texto en una sola pasada).
* Más tolerante a archivos raros: un error en un bloque no tumba el análisis.

Se conservan a propósito las rarezas del original (por ejemplo, el recuento de
exportaciones), porque el modelo se entrenó con vectores calculados así: cualquier
diferencia haría que el modelo viera algo distinto de lo que aprendió.

Dos pasos, como en EMBER:

1. ``raw_features(bytes)`` → diccionario JSON con datos "en bruto" (el conjunto de datos
   EMBER2024 contiene exactamente esto, una línea por archivo).
2. ``vector_from_raw(dict)`` → vector ``float32`` de tamaño fijo para el modelo.
"""

from __future__ import annotations

import io
import logging
import re
from bisect import bisect_right
from functools import cache
from pathlib import Path
from typing import Any

import numpy as np
import numpy.typing as npt
import pefile
import signify.exceptions

# EMBER2024 calculó sus datos con la API de signify < 0.8 (SignedPEFile); en 0.8 cambió.
from signify.authenticode import SignedPEFile

from engine.ml.hashing import hash_pairs, hash_strings

logger = logging.getLogger(__name__)

FEATURE_VERSION = "ember2024-v3"
Json = Any  # objetos JSON (dict/list/números/texto) tal como los guarda EMBER
Vector = npt.NDArray[np.float32]
WARNINGS_FILE = Path(__file__).with_name("pefile_warnings.txt")


def _entropy_bits(counts: npt.NDArray[np.int64], size: int) -> float:
    """Entropía de Shannon (bits/byte) a partir de un histograma."""
    nonzero = counts[counts > 0].astype(np.float64) / size
    return float(-(nonzero * np.log2(nonzero)).sum())


# =============================================================================
# Bloques simples (no necesitan entender el formato PE)
# =============================================================================

GENERAL_DIM = 3 + 4


def general_raw(bytez: bytes, pe: pefile.PE | None) -> Json:
    size = len(bytez)
    counts = np.bincount(np.frombuffer(bytez, dtype=np.uint8), minlength=256)
    return {
        "size": size,
        "entropy": _entropy_bits(counts, size) if size else 0.0,
        "is_pe": 0 if pe is None else 1,
        "start_bytes": [bytez[i] if size > i else 0 for i in range(4)],
    }


def general_vector(raw: Json) -> Vector:
    return np.hstack(
        [raw["size"], raw["entropy"], raw["is_pe"], raw["start_bytes"]], dtype=np.float32
    )


HISTOGRAM_DIM = 256


def histogram_raw(bytez: bytes, pe: pefile.PE | None) -> Json:
    return np.bincount(np.frombuffer(bytez, dtype=np.uint8), minlength=256).tolist()


def _normalized(raw: Json) -> Vector:
    counts = np.array(raw, dtype=np.float32)
    total = counts.sum()
    return counts / total if total else counts


histogram_vector = _normalized

BYTEENTROPY_DIM = 256
_WINDOW = 2048
_STEP = 1024
_BLOCK_BATCH = 2048  # ventanas procesadas a la vez (limita la memoria)


def _entropy_bins(blocks: npt.NDArray[np.uint8]) -> tuple[npt.NDArray[np.intp], Any]:
    """Para cada ventana: su "cajón" de entropía (0-15) y su histograma de 16 niveles."""
    n = blocks.shape[0]
    coarse = (blocks >> 4).astype(np.intp) + 16 * np.arange(n, dtype=np.intp)[:, None]
    counts = np.bincount(coarse.ravel(), minlength=16 * n).reshape(n, 16)
    p = counts.astype(np.float32) / np.float32(_WINDOW)
    with np.errstate(divide="ignore", invalid="ignore"):
        terms = np.where(counts > 0, -p * np.log2(p), np.float32(0))
    entropy = terms.sum(axis=1, dtype=np.float32) * np.float32(2)
    bins = np.minimum((entropy * np.float32(2)).astype(np.intp), 15)
    return bins, counts


def byteentropy_raw(bytez: bytes, pe: pefile.PE | None) -> Json:
    output = np.zeros((16, 16), dtype=np.int64)
    a = np.frombuffer(bytez, dtype=np.uint8)
    if a.shape[0] < _WINDOW:
        bins, counts = _entropy_bins(a[None, :])
        output[bins[0], :] += counts[0]
    else:
        windows = np.lib.stride_tricks.sliding_window_view(a, _WINDOW)[::_STEP]
        for start in range(0, windows.shape[0], _BLOCK_BATCH):
            bins, counts = _entropy_bins(windows[start : start + _BLOCK_BATCH])
            np.add.at(output, bins, counts)
    return output.flatten().tolist()


byteentropy_vector = _normalized


# =============================================================================
# Cadenas de texto
# =============================================================================

_ALL_STRINGS = re.compile(rb"[\x20-\x7f]{5,}")
_STRING_PATTERNS: dict[str, re.Pattern[str]] = {
    # Indicadores (IOC)
    "url": re.compile(r"\b(?:http|https|ftp):\/\/[a-zA-Z0-9-._~:?#[\]@!$&'()*+,;=]+"),
    "ipv4_addr": re.compile(
        r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}"
        r"(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b"
    ),
    "ipv6_addr": re.compile(
        r"\b(?:[A-Fa-f0-9]{1,4}:){7}[A-Fa-f0-9]{1,4}\b|\b(?:[A-Fa-f0-9]{1,4}:){1,7}:\b"
        r"|\b:[A-Fa-f0-9]{1,4}(?::[A-Fa-f0-9]{1,4}){1,6}\b"
    ),
    "mac_addr": re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}(?:[0-9A-Fa-f]{2})\b"),
    # (sic) en EMBER2024 el patrón de e-mail es el mismo que el de MAC; se conserva.
    "email_addr": re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}(?:[0-9A-Fa-f]{2})\b"),
    "btc_wallet": re.compile(r"[13][a-km-zA-HJ-NP-Z1-9]{25,34}"),
    # Windows
    "file_path": re.compile(r"\bC:/"),
    "dos_msg": re.compile(r"!This program "),
    "registry_key": re.compile(r"\b(?:KHEY_|KHLM|HKCU)"),
    # Linux
    "/dev/": re.compile(r"/dev/"),
    "/proc/": re.compile(r"/proc/"),
    "/bin/": re.compile(r"/bin/"),
    "/usr/": re.compile(r"/usr/"),
    "/tmp/": re.compile(r"/tmp/"),
    # PDF
    "/URI": re.compile(r"/URI"),
    "/FlateDecode": re.compile(r"/FlateDecode"),
    "/EmbeddedFile": re.compile(r"/EmbeddedFile"),
    # HTML y JavaScript
    "html": re.compile(r"html", re.IGNORECASE),
    "javascript": re.compile(r"javascript", re.IGNORECASE),
    "<script": re.compile(r"<script", re.IGNORECASE),
    ".click(": re.compile(r".click", re.IGNORECASE),
    "onlick": re.compile(r"onclick", re.IGNORECASE),
    # PowerShell
    "powershell": re.compile(r"powershell", re.IGNORECASE),
    "Invoke-Expression": re.compile(r"Invoke-Expression"),
    "Invoke-Command": re.compile(r"Invoke-Command"),
    "Start-process": re.compile(r"Start-process"),
    # Red
    "get": re.compile(r"GET /", re.IGNORECASE),
    "post": re.compile(r"POST /", re.IGNORECASE),
    "http": re.compile(r"HTTP/", re.IGNORECASE),
    "http://": re.compile(r"http://", re.IGNORECASE),
    "https://": re.compile(r"https://", re.IGNORECASE),
    "ftp": re.compile(r"ftp:", re.IGNORECASE),
    "useragent": re.compile(r"User-Agent", re.IGNORECASE),
    "cookie": re.compile(r"cookie", re.IGNORECASE),
    "internet": re.compile(r"internet", re.IGNORECASE),
    "download": re.compile(r"download", re.IGNORECASE),
    "connect": re.compile(r"connect", re.IGNORECASE),
    # Criptografía y codificación
    "base64": re.compile(r"base64", re.IGNORECASE),
    "base64string": re.compile(r"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"),
    "crypt": re.compile(r"crypt"),
    "encode": re.compile(r"encode", re.IGNORECASE),
    "decode": re.compile(r"decode", re.IGNORECASE),
    # Varios
    **{
        word: re.compile(word, re.IGNORECASE)
        for word in [
            "cache",
            "certificate",
            "clipboard",
            "command",
            "create",
            "debug",
            "delete",
            "desktop",
            "directory",
            "disk",
            "environment",
            "enum",
            "exit",
            "file",
            "hostname",
            "install",
            "hidden",
            "keyboard",
            "memory",
            "module",
            "mutex",
            "password",
            "privilege",
            "process",
            "remote",
            "resource",
            "security",
            "service",
            "shell",
            "snapshot",
            "system",
            "thread",
            "token",
            "wallet",
            "window",
        ]
    },
}
_STRING_INDEX = {name: i for i, name in enumerate(sorted(_STRING_PATTERNS))}
# numstrings, avlength, printables + 96 frecuencias + entropía + un contador por patrón
STRINGS_DIM = 3 + 96 + 1 + len(_STRING_PATTERNS)  # = 177, igual que EMBER2024


def strings_raw(bytez: bytes, pe: pefile.PE | None) -> Json:
    found = _ALL_STRINGS.findall(bytez)
    if found:
        lengths = [len(s) for s in found]
        joined = b"".join(found)
        counts = np.bincount(np.frombuffer(joined, dtype=np.uint8) - 0x20, minlength=96)
        p = counts.astype(np.float32) / counts.sum()
        nonzero = p[counts > 0]
        entropy = float(np.sum(-nonzero * np.log2(nonzero)))
        avlength: float = sum(lengths) / len(lengths)
        printables = int(counts.sum())
        dist: list[int] | list[float] = counts.tolist()
    else:
        lengths, avlength, entropy, printables, dist = [], 0, 0.0, 0, [0.0] * 96

    # EMBER cuenta en CUÁNTAS cadenas aparece cada patrón. En vez de probar los 76
    # patrones en cada cadena (lentísimo), se unen con saltos de línea —ningún patrón
    # puede cruzar un salto— y se busca una vez por patrón.
    string_counts: dict[str, int] = {}
    if found:
        text = "\n".join(s.decode("ascii") for s in found)
        starts: list[int] = []
        offset = 0
        for length in lengths:
            starts.append(offset)
            offset += length + 1
        for name, pattern in _STRING_PATTERNS.items():
            hits = {bisect_right(starts, m.start()) - 1 for m in pattern.finditer(text)}
            if hits:
                string_counts[name] = len(hits)
    return {
        "numstrings": len(found),
        "avlength": avlength,
        "printabledist": dist,
        "printables": printables,
        "entropy": entropy,
        "string_counts": dict(sorted(string_counts.items())),
    }


def strings_vector(raw: Json) -> Vector:
    divisor = float(raw["printables"]) if raw["printables"] > 0 else 1.0
    counts = np.zeros(len(_STRING_INDEX), dtype=np.float32)
    for name, count in raw["string_counts"].items():
        if name in _STRING_INDEX:
            counts[_STRING_INDEX[name]] = count
    return np.hstack(
        [
            raw["numstrings"],
            raw["avlength"],
            raw["printables"],
            np.asarray(raw["printabledist"]) / divisor,
            raw["entropy"],
            counts,
        ]
    ).astype(np.float32)


# =============================================================================
# Cabeceras (COFF, opcional, DOS)
# =============================================================================

_MACHINE_TYPES = [
    f"IMAGE_FILE_MACHINE_{m}"
    for m in [
        "UNKNOWN",
        "I386",
        "R3000",
        "R4000",
        "R10000",
        "WCEMIPSV2",
        "ALPHA",
        "SH3",
        "SH3DSP",
        "SH3E",
        "SH4",
        "SH5",
        "ARM",
        "THUMB",
        "ARMNT",
        "AM33",
        "POWERPC",
        "POWERPCFP",
        "IA64",
        "MIPS16",
        "ALPHA64",
        "AXP64",
        "MIPSFPU",
        "MIPSFPU16",
        "TRICORE",
        "CEF",
        "EBC",
        "RISCV32",
        "RISCV64",
        "RISCV128",
        "LOONGARCH32",
        "LOONGARCH64",
        "AMD64",
        "M32R",
        "ARM64",
        "CEE",
    ]
]
_MACHINE_INDEX = {m: i for i, m in enumerate(_MACHINE_TYPES)}
_SUBSYSTEMS = [
    f"IMAGE_SUBSYSTEM_{s}"
    for s in [
        "UNKNOWN",
        "NATIVE",
        "WINDOWS_GUI",
        "WINDOWS_CUI",
        "OS2_CUI",
        "POSIX_CUI",
        "NATIVE_WINDOWS",
        "WINDOWS_CE_GUI",
        "EFI_APPLICATION",
        "EFI_BOOT_SERVICE_DRIVER",
        "EFI_RUNTIME_DRIVER",
        "EFI_ROM",
        "XBOX",
        "WINDOWS_BOOT_APPLICATION",
    ]
]
_SUBSYSTEM_INDEX = {s: i for i, s in enumerate(_SUBSYSTEMS)}
_IMAGE_CHARACTERISTICS = [
    "RELOCS_STRIPPED",
    "EXECUTABLE_IMAGE",
    "LINE_NUMS_STRIPPED",
    "LOCAL_SYMS_STRIPPED",
    "AGGRESIVE_WS_TRIM",
    "LARGE_ADDRESS_AWARE",
    "16BIT_MACHINE",
    "BYTES_REVERSED_LO",
    "32BIT_MACHINE",
    "DEBUG_STRIPPED",
    "REMOVABLE_RUN_FROM_SWAP",
    "NET_RUN_FROM_SWAP",
    "SYSTEM",
    "DLL",
    "UP_SYSTEM_ONLY",
    "BYTES_REVERSED_HI",
]
_DLL_CHARACTERISTICS = [
    "HIGH_ENTROPY_VA",
    "DYNAMIC_BASE",
    "FORCE_INTEGRITY",
    "NX_COMPAT",
    "NO_ISOLATION",
    "NO_SEH",
    "NO_BIND",
    "APPCONTAINER",
    "WDM_DRIVER",
    "GUARD_CF",
    "TERMINAL_SERVER_AWARE",
]
_DOS_MEMBERS = [
    "e_magic",
    "e_cblp",
    "e_cp",
    "e_crlc",
    "e_cparhdr",
    "e_minalloc",
    "e_maxalloc",
    "e_ss",
    "e_sp",
    "e_csum",
    "e_ip",
    "e_cs",
    "e_lfarlc",
    "e_ovno",
    "e_oemid",
    "e_oeminfo",
    "e_lfanew",
]
_OPTIONAL_FIELDS: tuple[tuple[str, str], ...] = (
    ("major_image_version", "MajorImageVersion"),
    ("minor_image_version", "MinorImageVersion"),
    ("major_linker_version", "MajorLinkerVersion"),
    ("minor_linker_version", "MinorLinkerVersion"),
    ("major_operating_system_version", "MajorOperatingSystemVersion"),
    ("minor_operating_system_version", "MinorOperatingSystemVersion"),
    ("major_subsystem_version", "MajorSubsystemVersion"),
    ("minor_subsystem_version", "MinorSubsystemVersion"),
    ("sizeof_code", "SizeOfCode"),
    ("sizeof_headers", "SizeOfHeaders"),
    ("sizeof_image", "SizeOfImage"),
    ("sizeof_initialized_data", "SizeOfInitializedData"),
    ("sizeof_uninitialized_data", "SizeOfUninitializedData"),
    ("sizeof_stack_reserve", "SizeOfStackReserve"),
    ("sizeof_stack_commit", "SizeOfStackCommit"),
    ("sizeof_heap_reserve", "SizeOfHeapReserve"),
    ("sizeof_heap_commit", "SizeOfHeapCommit"),
    ("address_of_entrypoint", "AddressOfEntryPoint"),
    ("base_of_code", "BaseOfCode"),
    ("image_base", "ImageBase"),
    ("section_alignment", "SectionAlignment"),
    ("checksum", "CheckSum"),
    ("number_of_rvas_and_sizes", "NumberOfRvaAndSizes"),
)
HEADER_DIM = 74


def header_raw(bytez: bytes, pe: pefile.PE | None) -> Json:
    if pe is None:
        return {}
    fh = pe.FILE_HEADER
    oh = pe.OPTIONAL_HEADER
    dos = pe.DOS_HEADER.dump_dict()
    return {
        "coff": {
            "timestamp": fh.TimeDateStamp,
            "machine": pefile.MACHINE_TYPE.get(fh.Machine, "IMAGE_FILE_MACHINE_UNKNOWN"),
            "number_of_sections": fh.NumberOfSections,
            "number_of_symbols": fh.NumberOfSymbols,
            "sizeof_optional_header": fh.SizeOfOptionalHeader,
            "pointer_to_symbol_table": fh.PointerToSymbolTable,
            "characteristics": [
                k[11:] for k, v in fh.__dict__.items() if k.startswith("IMAGE_FILE_") and v
            ],
        },
        "optional": {
            "magic": oh.Magic,
            "subsystem": pefile.SUBSYSTEM_TYPE.get(oh.Subsystem, "IMAGE_SUBSYSTEM_UNKNOWN"),
            **{key: getattr(oh, attr, 0) for key, attr in _OPTIONAL_FIELDS},
            "base_of_data": 0,
            "dll_characteristics": [
                k[25:]
                for k, v in oh.__dict__.items()
                if k.startswith("IMAGE_DLLCHARACTERISTICS_") and v
            ],
        },
        "dos": {
            m: (dos[m]["Value"] if m in dos and dos[m].get("Value") is not None else 0)
            for m in _DOS_MEMBERS
        },
    }


def header_vector(raw: Json) -> Vector:
    if not raw:
        return np.zeros(HEADER_DIM, dtype=np.float32)
    coff, opt = raw["coff"], raw["optional"]
    return np.hstack(
        [
            coff["timestamp"],
            coff["number_of_sections"],
            coff["number_of_symbols"],
            coff["sizeof_optional_header"],
            coff["pointer_to_symbol_table"],
            _MACHINE_INDEX.get(coff["machine"], 0),
            _SUBSYSTEM_INDEX.get(opt["subsystem"], 0),
            *(opt[key] for key, _ in _OPTIONAL_FIELDS),
            [c in coff["characteristics"] for c in _IMAGE_CHARACTERISTICS],
            [c in opt["dll_characteristics"] for c in _DLL_CHARACTERISTICS],
            [raw["dos"][m] for m in _DOS_MEMBERS],
        ]
    ).astype(np.float32)


# =============================================================================
# Secciones
# =============================================================================

SECTION_DIM = 11 + 50 + 50 + 50 + 50 + 10 + 3


def _section_name(section: Any) -> str:
    return str(section.Name.strip(b"\x00").decode(errors="ignore").lower())


def _fast_entropy(data: bytes) -> float:
    """Misma entropía que ``pefile`` (``entropy_H``), pero con NumPy: ~50 veces más rápida."""
    if not data:
        return 0.0
    counts = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)
    return _entropy_bits(counts, len(data))


def section_raw(bytez: bytes, pe: pefile.PE | None) -> Json:
    if pe is None:
        return {}
    entry = ""
    aoep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    for section in pe.sections:
        if section.contains_rva(aoep):
            entry = _section_name(section)
    for section in pe.sections:
        if entry:
            break
        if section.Characteristics & 0x20000000:
            entry = _section_name(section)

    sections = [
        {
            "name": _section_name(s),
            "size": s.SizeOfRawData,
            "entropy": _fast_entropy(s.get_data()),
            "vsize": s.Misc_VirtualSize,
            "size_ratio": s.SizeOfRawData / len(bytez),
            "vsize_ratio": s.SizeOfRawData / max(s.Misc_VirtualSize, 1),
            "props": [sc[10:] for sc, _ in pefile.section_characteristics if s.__dict__.get(sc)],
        }
        for s in pe.sections
    ]
    overlay = pe.get_overlay()
    overlay_info: dict[str, float] = {"size": 0, "size_ratio": 0, "entropy": 0}
    if overlay:
        overlay_info = {
            "size": len(overlay),
            "size_ratio": len(overlay) / len(bytez),
            "entropy": _fast_entropy(bytes(overlay)),
        }
    return {"entry": entry, "sections": sections, "overlay": overlay_info}


def section_vector(raw: Json) -> Vector:
    if not raw:
        return np.zeros(SECTION_DIM, dtype=np.float32)
    sections = raw["sections"]
    overlay = raw["overlay"]
    entropies = [s["entropy"] for s in sections] + [overlay["entropy"], 0]
    size_ratios = [s["size_ratio"] for s in sections] + [overlay["size_ratio"], 0]
    vsize_ratios = [s["vsize_ratio"] for s in sections] + [0]
    general = [
        len(sections),
        sum(1 for s in sections if s["size"] == 0),
        sum(1 for s in sections if s["name"] == ""),
        sum(1 for s in sections if "MEM_READ" in s["props"] and "MEM_EXECUTE" in s["props"]),
        sum(1 for s in sections if "MEM_WRITE" in s["props"]),
        max(entropies),
        min(entropies),
        max(size_ratios),
        min(size_ratios),
        max(vsize_ratios),
        min(vsize_ratios),
    ]
    return np.hstack(
        [
            general,
            hash_pairs(((s["name"], s["size"]) for s in sections), 50),
            hash_pairs(((s["name"], s["vsize"]) for s in sections), 50),
            hash_pairs(((s["name"], s["entropy"]) for s in sections), 50),
            hash_strings((f"{s['name']}:{p}" for s in sections for p in s["props"]), 50),
            hash_strings([raw["entry"]], 10),
            overlay["size"],
            overlay["size_ratio"],
            overlay["entropy"],
        ]
    ).astype(np.float32)


# =============================================================================
# Importaciones y exportaciones
# =============================================================================

IMPORTS_DIM = 2 + 256 + 1024
EXPORTS_DIM = 1 + 128


def _decode(value: bytes) -> str:
    return value.decode("utf-8", errors="replace")


def imports_raw(bytez: bytes, pe: pefile.PE | None) -> Json:
    imports: dict[str, list[str]] = {}
    if pe is None or not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        return imports
    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        dll = _decode(entry.dll)
        functions: list[str] = []
        imports[dll] = functions  # como el original: una DLL repetida conserva su última lista
        for imp in entry.imports:
            if imp.name:
                functions.append(_decode(imp.name)[:10000])
            elif imp.ordinal is not None:
                functions.append(f"{dll}:ordinal{imp.ordinal}")
    return imports


def imports_vector(raw: Json) -> Vector:
    if not raw:
        return np.zeros(IMPORTS_DIM, dtype=np.float32)
    libraries = list({lib.lower() for lib in raw})
    functions = [lib.lower() + ":" + f for lib, flist in raw.items() for f in flist]
    return np.hstack(
        [
            [len(functions), len(libraries)],
            hash_strings(libraries, 256, alternate_sign=False),
            hash_strings(functions, 1024, alternate_sign=False),
        ]
    ).astype(np.float32)


def exports_raw(bytez: bytes, pe: pefile.PE | None) -> Json:
    if pe is None:
        return []
    exports: list[str] = []
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            if exp.name:
                exports.append(_decode(exp.name)[:10000])
            elif exp.ordinal is not None:
                exports.append(f"ordinal{exp.ordinal}")
    return exports


def exports_vector(raw: Json) -> Vector:
    if not raw:
        return np.zeros(EXPORTS_DIM, dtype=np.float32)
    hashed = hash_strings(raw, 128)
    # (sic) EMBER2024 guarda len(vector) = 128 en vez del número de exportaciones.
    return np.hstack([[len(hashed)], hashed]).astype(np.float32)


# =============================================================================
# Directorios de datos, Rich header y firma Authenticode
# =============================================================================

_DIRECTORY_ORDER = [
    "EXPORT",
    "IMPORT",
    "RESOURCE",
    "EXCEPTION",
    "SECURITY",
    "BASERELOC",
    "DEBUG",
    "COPYRIGHT",
    "GLOBALPTR",
    "TLS",
    "LOAD_CONFIG",
    "BOUND_IMPORT",
    "IAT",
    "DELAY_IMPORT",
    "COM_DESCRIPTOR",
    "RESERVED",
]
DATADIRECTORIES_DIM = 16 * 2 + 2


def datadirectories_raw(bytez: bytes, pe: pefile.PE | None) -> Json:
    if pe is None:
        return []
    output: list[dict[str, Any]] = [
        {"has_relocs": int(pe.has_relocs()), "has_dynamic_relocs": int(pe.has_dynamic_relocs())}
    ]
    for directory in pe.OPTIONAL_HEADER.DATA_DIRECTORY:
        output.append(
            {
                "name": str(directory.name).replace("IMAGE_DIRECTORY_ENTRY_", ""),
                "size": directory.Size,
                "virtual_address": directory.VirtualAddress,
            }
        )
    return output


def datadirectories_vector(raw: Json) -> Vector:
    if not raw:
        return np.zeros(DATADIRECTORIES_DIM, dtype=np.float32)
    features = np.zeros(DATADIRECTORIES_DIM, dtype=np.float32)
    for entry in raw[1:-1]:  # (sic) el original omite el último directorio
        if entry["name"] in _DIRECTORY_ORDER:
            idx = _DIRECTORY_ORDER.index(entry["name"])
            features[2 * idx] = entry["size"]
            features[2 * idx + 1] = entry["virtual_address"]
    features[-2] = raw[0]["has_relocs"]
    features[-1] = raw[0]["has_dynamic_relocs"]
    return features


RICHHEADER_DIM = 1 + 32


def richheader_raw(bytez: bytes, pe: pefile.PE | None) -> Json:
    if pe is not None and pe.RICH_HEADER is not None:
        return list(pe.RICH_HEADER.values)
    return []


def richheader_vector(raw: Json) -> Vector:
    if not raw:
        return np.zeros(RICHHEADER_DIM, dtype=np.float32)
    pairs = [(str(raw[i]), raw[i + 1]) for i in range(0, len(raw) - 1, 2)]
    return np.hstack([len(raw) // 2, hash_pairs(pairs, 32)]).astype(np.float32)


AUTHENTICODE_DIM = 8
_AUTHENTICODE_KEYS = (
    "num_certs",
    "self_signed",
    "empty_program_name",
    "no_countersigner",
    "parse_error",
    "chain_max_depth",
    "latest_signing_time",
    "signing_time_diff",
)


def authenticode_raw(bytez: bytes, pe: pefile.PE | None) -> Json:
    if pe is None:
        return {}
    raw: dict[str, float] = dict.fromkeys(_AUTHENTICODE_KEYS, 0)
    try:
        signed = SignedPEFile(io.BytesIO(bytez))
        for data in signed.iter_signed_datas():
            raw["num_certs"] += 1
            signer = data.signer_info
            if signer.program_name is None:
                raw["empty_program_name"] = 1
            countersigner = signer.countersigner
            if countersigner is not None:
                if countersigner.signing_time is None:  # contrafirma incompleta
                    raise AttributeError("contrafirma sin fecha")
                signing_time = countersigner.signing_time.timestamp()
                raw["latest_signing_time"] = max(raw["latest_signing_time"], signing_time)
                raw["signing_time_diff"] = signing_time - pe.FILE_HEADER.TimeDateStamp
            else:
                raw["no_countersigner"] = 1
            certs = list(data.certificates)
            raw["chain_max_depth"] = max(raw["chain_max_depth"], len(certs))
            if any(c.issuer == c.subject for c in certs[:-1]):
                raw["self_signed"] = 1
    # Mismas excepciones que EMBER2024 (una firma dañada es un dato más), más
    # AttributeError/TypeError por firmas incompletas (p. ej. sin fecha de contrafirma).
    except (signify.exceptions.ParseError, ValueError, KeyError, AttributeError, TypeError):
        raw["parse_error"] = 1
    return raw


def authenticode_vector(raw: Json) -> Vector:
    if not raw:
        return np.zeros(AUTHENTICODE_DIM, dtype=np.float32)
    return np.array([raw[k] for k in _AUTHENTICODE_KEYS], dtype=np.float32)


# =============================================================================
# Avisos de pefile (formato PE anómalo)
# =============================================================================


@cache
def _warning_catalog() -> tuple[dict[str, int], tuple[str, ...], tuple[str, ...]]:
    ids: dict[str, int] = {}
    prefixes: list[str] = []
    suffixes: list[str] = []
    lines = WARNINGS_FILE.read_text(encoding="utf-8").splitlines()
    for i, line in enumerate(x.strip() for x in lines):
        ids[line] = i
        if line.startswith("..."):
            suffixes.append(line[3:])
        else:
            prefixes.append(line[:-3])
    return ids, tuple(sorted(prefixes)), tuple(sorted(suffixes))


PEFILEWARNINGS_DIM = 87 + 1
# Avisos que solo produce el análisis del directorio de EXCEPCIONES (tablas de "unwind"
# de x64). Analizarlo es lo más lento de pefile (80 % del tiempo) y ninguna otra
# característica lo usa, así que la app lo omite. Para que el modelo no aprenda algo que
# la app no ve, estos avisos se ignoran TAMBIÉN al entrenar (siempre valen 0).
EXCLUDED_WARNINGS = frozenset(
    {
        "Failed parsing FunctionEntry of UNWIND_INFO at...",
        "FunctionEntry of UNWIND_INFO at...",
        "Unknown UNWIND_CODE at...",
        "Unsupported version of UNWIND_INFO...",
    }
)


def pefilewarnings_raw(bytez: bytes, pe: pefile.PE | None) -> Json:
    if pe is None:
        return []
    _, prefixes, suffixes = _warning_catalog()
    normalized: set[str] = set()
    for warning in set(pe.get_warnings()):
        suffix = next((s for s in suffixes if warning.endswith(s)), None)
        if suffix is not None:
            normalized.add("..." + suffix)
            continue
        prefix = next((p for p in prefixes if warning.startswith(p)), None)
        if prefix is not None:
            normalized.add(prefix + "...")
        else:
            logger.debug("Aviso de pefile desconocido: %s", warning)
    return sorted(normalized)


def pefilewarnings_vector(raw: Json) -> Vector:
    if not raw:
        return np.zeros(PEFILEWARNINGS_DIM, dtype=np.float32)
    ids, _, _ = _warning_catalog()
    out = np.zeros(PEFILEWARNINGS_DIM, dtype=np.float32)
    kept = [w for w in raw if w not in EXCLUDED_WARNINGS]
    for warning in kept:
        if warning in ids:
            out[ids[warning]] = 1.0
    out[-1] = len(kept)
    return out


# =============================================================================
# Extractor completo
# =============================================================================

# (nombre en el JSON de EMBER, función "raw", función "vector", tamaño)
BLOCKS = (
    ("general", general_raw, general_vector, GENERAL_DIM),
    ("histogram", histogram_raw, histogram_vector, HISTOGRAM_DIM),
    ("byteentropy", byteentropy_raw, byteentropy_vector, BYTEENTROPY_DIM),
    ("strings", strings_raw, strings_vector, STRINGS_DIM),
    ("header", header_raw, header_vector, HEADER_DIM),
    ("section", section_raw, section_vector, SECTION_DIM),
    ("imports", imports_raw, imports_vector, IMPORTS_DIM),
    ("exports", exports_raw, exports_vector, EXPORTS_DIM),
    ("datadirectories", datadirectories_raw, datadirectories_vector, DATADIRECTORIES_DIM),
    ("richheader", richheader_raw, richheader_vector, RICHHEADER_DIM),
    ("authenticode", authenticode_raw, authenticode_vector, AUTHENTICODE_DIM),
    ("pefilewarnings", pefilewarnings_raw, pefilewarnings_vector, PEFILEWARNINGS_DIM),
)
FEATURE_DIM = sum(block[3] for block in BLOCKS)  # 2568


class FeatureError(Exception):
    """No se pudieron calcular las características de un archivo."""


class _PeWithoutExceptions(pefile.PE):  # type: ignore[misc]
    """``pefile.PE`` completo, salvo el directorio de excepciones (ver EXCLUDED_WARNINGS)."""

    def parse_exceptions_directory(self, rva: int, size: int) -> None:
        return None


def parse_pe_file(bytez: bytes) -> pefile.PE | None:
    """``None`` si no es un PE válido (igual que EMBER: también se puede vectorizar)."""
    try:
        return _PeWithoutExceptions(data=bytez)
    except (pefile.PEFormatError, AttributeError):
        return None
    except Exception as exc:  # pefile puede fallar de formas inesperadas con PE dañados
        raise FeatureError(f"pefile no pudo analizar el archivo: {exc}") from exc


def raw_features(bytez: bytes) -> dict[str, Json]:
    """Datos "en bruto" en el mismo formato que el conjunto EMBER2024."""
    if not bytez:
        raise FeatureError("Archivo vacío")
    pe = parse_pe_file(bytez)
    try:
        result: dict[str, Json] = {}
        for name, raw_fn, _, _ in BLOCKS:
            try:
                result[name] = raw_fn(bytez, pe)
            except Exception as exc:
                raise FeatureError(f"Bloque '{name}': {exc}") from exc
        return result
    finally:
        if pe is not None:
            pe.close()


def vector_from_raw(raw: dict[str, Json]) -> Vector:
    """Vector de ``FEATURE_DIM`` números a partir de los datos en bruto."""
    parts = []
    for name, _, vector_fn, dim in BLOCKS:
        try:
            part = vector_fn(raw[name])
        except (KeyError, TypeError, ValueError, IndexError) as exc:
            raise FeatureError(f"Datos en bruto inválidos en '{name}': {exc}") from exc
        if part.shape != (dim,):
            raise FeatureError(f"El bloque '{name}' mide {part.shape[0]} y debía medir {dim}")
        parts.append(part)
    return np.hstack(parts).astype(np.float32)


def feature_vector(bytez: bytes) -> Vector:
    return vector_from_raw(raw_features(bytez))
