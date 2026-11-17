"""Heurística básica: detectar archivos *sospechosos* sin conocerlos de antemano.

A diferencia del hash (identidad exacta) o YARA (patrones conocidos), la heurística
busca **indicios** típicos del malware. Cada indicio suma puntos; si el total supera
un umbral, el archivo se marca como SOSPECHOSO (nunca como malicioso: la heurística
puede equivocarse y la decisión final queda en manos del usuario).

Indicios implementados:

* **Nombre engañoso**: doble extensión (``factura.pdf.exe``), relleno de espacios
  antes de la extensión real, o el carácter Unicode RTLO (U+202E), que invierte el
  texto para que ``fotoexe.jpg`` se vea distinto de lo que es.
* **Ejecutable disfrazado**: contenido PE (empieza por ``MZ``) con extensión de
  documento o imagen.
* **Ubicación de riesgo**: un ejecutable en carpetas temporales, de inicio
  automático, Pública o Papelera.
* **Estructura PE anómala** (cabeceras leídas a mano con ``struct``): secciones
  escribibles y ejecutables a la vez, nombres de empaquetadores, punto de entrada
  fuera de las secciones, y código con entropía muy alta (cifrado o comprimido).

Entropía de Shannon: mide lo "impredecible" que es un conjunto de bytes, de 0
(todos iguales) a 8 (totalmente aleatorio). El código normal ronda 5-6.5; el
código cifrado o comprimido por un empaquetador se acerca a 8.
"""

from __future__ import annotations

import math
import os
import struct
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import PurePath

from engine.hash_analyzer import from_long_path
from engine.scan_targets import expand_env

DEFAULT_THRESHOLD = 60
HIGH_ENTROPY = 7.2
MIN_SECTION_SIZE_FOR_ENTROPY = 1024
MAX_ENTROPY_SAMPLE = 4 * 1024 * 1024
MIN_PADDING_SPACES = 5

EXECUTABLE_EXTENSIONS = frozenset(
    {
        ".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".dll", ".cpl", ".msi",
        ".js", ".jse", ".vbs", ".vbe", ".wsf", ".hta", ".ps1", ".jar", ".lnk",
    }
)  # fmt: skip
# Extensiones que el usuario percibe como "inofensivas" (señuelos típicos).
DECOY_EXTENSIONS = frozenset(
    {
        ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".rtf",
        ".csv", ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".mp3", ".mp4", ".avi",
        ".mkv", ".wav", ".zip", ".rar",
    }
)  # fmt: skip
PACKER_SECTION_NAMES = frozenset(
    {
        "upx0", "upx1", "upx2", ".aspack", ".adata", "mpress1", "mpress2",
        ".petite", "pec2", ".themida", ".vmp0", ".vmp1", ".enigma1",
    }
)  # fmt: skip

RTLO = "‮"

# (carpeta con variables, puntos, id)
RISKY_LOCATIONS: tuple[tuple[str, int, str], ...] = (
    ("%TEMP%", 25, "Location.Temp"),
    ("%SystemRoot%\\Temp", 25, "Location.Temp"),
    ("%PUBLIC%", 25, "Location.Public"),
    ("%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup", 35, "Location.Startup"),
    ("%ProgramData%\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp", 35, "Location.Startup"),
)

# Banderas de las secciones PE (IMAGE_SCN_*).
_SCN_MEM_EXECUTE = 0x20000000
_SCN_MEM_WRITE = 0x80000000
_FILE_DLL = 0x2000
_PE32 = 0x10B
_PE32_PLUS = 0x20B
_MAX_SECTIONS = 96


# =============================================================================
# Entropía
# =============================================================================


def shannon_entropy(data: bytes) -> float:
    """Entropía de Shannon en bits por byte (de 0.0 a 8.0)."""
    if not data:
        return 0.0
    total = len(data)
    return -sum((n / total) * math.log2(n / total) for n in Counter(data).values())


# =============================================================================
# Lectura de cabeceras PE (formato de ejecutables de Windows)
# =============================================================================


class PeFormatError(ValueError):
    """Empieza por 'MZ' pero las cabeceras PE están dañadas o incompletas."""


@dataclass(frozen=True, slots=True)
class PeSection:
    name: str
    virtual_address: int
    virtual_size: int
    raw_offset: int
    raw_size: int
    characteristics: int

    @property
    def is_executable(self) -> bool:
        return bool(self.characteristics & _SCN_MEM_EXECUTE)

    @property
    def is_writable(self) -> bool:
        return bool(self.characteristics & _SCN_MEM_WRITE)

    def contains_rva(self, rva: int) -> bool:
        size = max(self.virtual_size, self.raw_size)
        return self.virtual_address <= rva < self.virtual_address + size


@dataclass(frozen=True, slots=True)
class PeInfo:
    is_64bit: bool
    is_dll: bool
    entry_point: int
    sections: tuple[PeSection, ...]


def parse_pe(buf: bytes) -> PeInfo | None:
    """Interpreta las cabeceras PE de ``buf`` (basta con los primeros KiB del archivo).

    Devuelve ``None`` si no es un ejecutable (no empieza por 'MZ').

    Raises:
        PeFormatError: si empieza por 'MZ' pero la estructura no es válida.
    """
    if len(buf) < 0x40 or buf[:2] != b"MZ":
        return None
    try:
        (pe_offset,) = struct.unpack_from("<I", buf, 0x3C)
        if buf[pe_offset : pe_offset + 4] != b"PE\0\0":
            raise PeFormatError("falta la firma 'PE\\0\\0'")
        (_machine, n_sections, _ts, _sym, _nsym, opt_size, file_chars) = struct.unpack_from(
            "<HHIIIHH", buf, pe_offset + 4
        )
        if not 0 < n_sections <= _MAX_SECTIONS:
            raise PeFormatError(f"número de secciones inválido: {n_sections}")
        opt_offset = pe_offset + 24
        (magic,) = struct.unpack_from("<H", buf, opt_offset)
        if magic not in (_PE32, _PE32_PLUS):
            raise PeFormatError(f"cabecera opcional desconocida: {magic:#x}")
        (entry_point,) = struct.unpack_from("<I", buf, opt_offset + 16)

        sections: list[PeSection] = []
        table = opt_offset + opt_size
        for index in range(n_sections):
            base = table + 40 * index
            raw_name, vsize, vaddr, rsize, roffset = struct.unpack_from("<8sIIII", buf, base)
            (chars,) = struct.unpack_from("<I", buf, base + 36)
            name = raw_name.rstrip(b"\0").decode("latin-1")
            sections.append(PeSection(name, vaddr, vsize, roffset, rsize, chars))
    except struct.error as exc:  # leer fuera del búfer = cabecera truncada
        raise PeFormatError(f"cabecera truncada: {exc}") from exc

    return PeInfo(
        is_64bit=magic == _PE32_PLUS,
        is_dll=bool(file_chars & _FILE_DLL),
        entry_point=entry_point,
        sections=tuple(sections),
    )


# =============================================================================
# Motor heurístico
# =============================================================================


@dataclass(frozen=True, slots=True)
class HeuristicFinding:
    rule_id: str
    description: str
    score: int


@dataclass(frozen=True, slots=True)
class HeuristicResult:
    score: int
    findings: tuple[HeuristicFinding, ...]
    threshold: int

    @property
    def is_suspicious(self) -> bool:
        return self.score >= self.threshold

    @property
    def top_finding(self) -> HeuristicFinding | None:
        return max(self.findings, key=lambda f: f.score, default=None)


class HeuristicEngine:
    def __init__(
        self,
        threshold: int = DEFAULT_THRESHOLD,
        env: Mapping[str, str] | None = None,
    ) -> None:
        if threshold <= 0:
            raise ValueError("El umbral debe ser mayor que 0")
        self.threshold = threshold
        environment = os.environ if env is None else env
        self._locations: list[tuple[str, int, str]] = []
        for template, score, rule_id in RISKY_LOCATIONS:
            folder = expand_env(template, environment)
            if folder:
                key = os.path.normcase(os.path.abspath(folder)).rstrip("\\/")
                self._locations.append((key, score, rule_id))

    def analyze(self, path: str, head: bytes, data: bytes | None = None) -> HeuristicResult:
        """Evalúa un archivo a partir de su ruta y sus bytes.

        ``head``: primeros KiB (siempre). ``data``: contenido completo si se tiene;
        sin él no se calcula la entropía de las secciones.
        """
        display_path = from_long_path(path)
        name = PurePath(display_path.replace("\\", "/")).name
        extension = os.path.splitext(name)[1].lower()
        findings: list[HeuristicFinding] = []

        findings += self._check_name(name)

        pe: PeInfo | None = None
        is_pe_candidate = head[:2] == b"MZ"
        if is_pe_candidate:
            try:
                pe = parse_pe(data if data is not None else head)
            except PeFormatError as exc:
                findings.append(
                    HeuristicFinding("PE.Malformed", f"Cabeceras PE dañadas ({exc})", 15)
                )
            if extension in DECOY_EXTENSIONS:
                findings.append(
                    HeuristicFinding(
                        "Disguised.Executable",
                        f"Contenido ejecutable con extensión de documento '{extension}'",
                        60,
                    )
                )

        if is_pe_candidate or extension in EXECUTABLE_EXTENSIONS:
            findings += self._check_location(display_path)

        if pe is not None:
            findings += self._check_pe(pe, data)

        score = sum(f.score for f in findings)
        return HeuristicResult(score=score, findings=tuple(findings), threshold=self.threshold)

    # ------------------------------------------------------------------ indicios

    @staticmethod
    def _check_name(name: str) -> list[HeuristicFinding]:
        findings: list[HeuristicFinding] = []
        if RTLO in name:
            findings.append(
                HeuristicFinding(
                    "Name.RightToLeftOverride",
                    "El nombre contiene el carácter RTLO, que invierte el texto visible",
                    70,
                )
            )
        lowered = name.lower()
        stem, last_ext = os.path.splitext(lowered)
        if last_ext in EXECUTABLE_EXTENSIONS:
            inner_ext = os.path.splitext(stem.rstrip())[1]
            if inner_ext in DECOY_EXTENSIONS:
                findings.append(
                    HeuristicFinding(
                        "Name.DoubleExtension",
                        f"Doble extensión '{inner_ext}{last_ext}': parece un documento "
                        "pero es ejecutable",
                        60,
                    )
                )
            if stem.endswith(" " * MIN_PADDING_SPACES):
                findings.append(
                    HeuristicFinding(
                        "Name.PaddedExtension",
                        "Muchos espacios antes de la extensión para ocultarla",
                        40,
                    )
                )
        return findings

    def _check_location(self, path: str) -> list[HeuristicFinding]:
        key = os.path.normcase(os.path.abspath(path))
        findings: list[HeuristicFinding] = []
        for folder, score, rule_id in self._locations:
            if key.startswith(folder + os.sep):
                findings.append(
                    HeuristicFinding(rule_id, f"Ejecutable en ubicación de riesgo: {folder}", score)
                )
                break  # una ubicación basta
        parts = {p.lower() for p in PurePath(path.replace("\\", "/")).parts}
        if "$recycle.bin" in parts:
            findings.append(
                HeuristicFinding("Location.RecycleBin", "Ejecutable dentro de la Papelera", 30)
            )
        return findings

    @staticmethod
    def _check_pe(pe: PeInfo, data: bytes | None) -> list[HeuristicFinding]:
        findings: list[HeuristicFinding] = []

        wx = [s.name for s in pe.sections if s.is_executable and s.is_writable]
        if wx:
            findings.append(
                HeuristicFinding(
                    "PE.WritableCode",
                    f"Secciones escribibles y ejecutables a la vez: {', '.join(wx)}",
                    25,
                )
            )

        packers = [s.name for s in pe.sections if s.name.lower() in PACKER_SECTION_NAMES]
        if packers:
            findings.append(
                HeuristicFinding(
                    "PE.PackerSection", f"Secciones de empaquetador: {', '.join(packers)}", 20
                )
            )

        if pe.entry_point:
            entry_section = next((s for s in pe.sections if s.contains_rva(pe.entry_point)), None)
            if entry_section is None:
                findings.append(
                    HeuristicFinding(
                        "PE.EntryPointAnomaly",
                        "El punto de entrada está fuera de las secciones",
                        25,
                    )
                )
            elif not entry_section.is_executable:
                findings.append(
                    HeuristicFinding(
                        "PE.EntryPointAnomaly",
                        f"El punto de entrada está en una sección no ejecutable "
                        f"({entry_section.name})",
                        25,
                    )
                )

        if data is not None:
            for section in pe.sections:
                if not section.is_executable or section.raw_size < MIN_SECTION_SIZE_FOR_ENTROPY:
                    continue
                end = section.raw_offset + min(section.raw_size, MAX_ENTROPY_SAMPLE)
                entropy = shannon_entropy(data[section.raw_offset : end])
                if entropy >= HIGH_ENTROPY:
                    findings.append(
                        HeuristicFinding(
                            "PE.HighEntropyCode",
                            f"Código con entropía {entropy:.2f}/8 en '{section.name}' "
                            "(probablemente cifrado o empaquetado)",
                            30,
                        )
                    )
                    break
        return findings
