"""Documentos con datos sensibles: tarjetas, cédulas, cuentas, contraseñas y claves.

Un documento olvidado con el número de la tarjeta o las contraseñas es justo lo que
buscan los programas espía. Aquí se buscan, en el propio equipo (nada sale de él), en:

* texto (``.txt``, ``.csv``, ``.md``, ``.json``, ``.env``, ``.log``…) y
* documentos de Office/LibreOffice (``.docx``, ``.xlsx``, ``.pptx``, ``.odt``, ``.ods``):
  son ZIP con XML dentro, así que no hace falta Office. Los PDF no se analizan.

Para no confundir cualquier número con un dato sensible:

* **Tarjetas:** 13 a 19 cifras que cumplen el algoritmo de Luhn (el dígito de control
  que usan los bancos) y empiezan como una tarjeta real.
* **Cédulas y cuentas bancarias:** solo si van precedidas de su palabra ("cédula",
  "C.C.", "cuenta de ahorros"…).
* **Contraseñas:** "contraseña: …", "password = …".
* **Claves privadas:** el bloque ``-----BEGIN … PRIVATE KEY-----``.

Los datos NUNCA se guardan ni se muestran completos: solo una versión oculta.
"""

from __future__ import annotations

import os
import re
import zipfile
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

MAX_FILE_SIZE = 20 * 1024 * 1024
MAX_XML_SIZE = 50 * 1024 * 1024  # dentro de un .docx/.xlsx (contra "bombas ZIP")
TEXT_EXTENSIONS = frozenset(
    {".txt", ".csv", ".tsv", ".md", ".json", ".xml", ".log", ".ini", ".cfg", ".conf",
     ".env", ".yaml", ".yml", ".html", ".htm", ".rtf", ".sql"}
)  # fmt: skip
OFFICE_PARTS = {
    ".docx": ("word/document.xml",),
    ".xlsx": ("xl/sharedStrings.xml", "xl/worksheets/"),
    ".pptx": ("ppt/slides/",),
    ".odt": ("content.xml",),
    ".ods": ("content.xml",),
}
# Carpetas de programas y de código de terceros: ni son documentos ni interesan.
SKIP_DIRS = frozenset(
    {"node_modules", "__pycache__", "site-packages", "appdata", "$recycle.bin", "venv"}
)

Progress = Callable[[int, str], None]  # (archivos revisados, ruta actual)
StopCheck = Callable[[], bool]


class Kind(StrEnum):
    CARD = "card"
    ID_NUMBER = "id_number"
    BANK_ACCOUNT = "bank_account"
    PASSWORD = "password"
    PRIVATE_KEY = "private_key"


KIND_LABELS = {
    Kind.CARD: "Número de tarjeta",
    Kind.ID_NUMBER: "Cédula o documento de identidad",
    Kind.BANK_ACCOUNT: "Cuenta bancaria",
    Kind.PASSWORD: "Contraseña escrita",
    Kind.PRIVATE_KEY: "Clave privada (certificado, SSH…)",
}


@dataclass(frozen=True, slots=True)
class Finding:
    path: str
    kind: Kind
    count: int
    sample: str  # siempre oculto

    @property
    def label(self) -> str:
        return KIND_LABELS[self.kind]


# ---------------------------------------------------------------- detectores

_CARD_RE = re.compile(r"(?<![\d.,])(?:\d[ -]?){12,18}\d(?![\d]|[.,]\d)")
_ID_RE = re.compile(
    r"\b(?:c[ée]dula(?:\s+de\s+ciudadan[íi]a)?|C\.\s?C\.?|CC|documento\s+de\s+identidad|"
    r"n[úu]mero\s+de\s+(?:identificaci[óo]n|documento)|DNI|NIT)\s*(?:n[o°º]\.?|#|:)?\s*"
    r"(\d[\d.\s]{4,14}\d)\b",
    re.IGNORECASE,
)
_ACCOUNT_RE = re.compile(
    r"\b(?:cuenta\s+(?:de\s+)?(?:ahorros?|corriente)|n[úu]mero\s+de\s+cuenta|"
    r"cta\.?\s+(?:de\s+)?(?:ahorros?|cte\.?|corriente))\s*(?:n[o°º]\.?|#|:)?\s*"
    r"(\d[\d\s-]{6,22}\d)\b",
    re.IGNORECASE,
)
_PASSWORD_RE = re.compile(
    r"\b(contrase[ñn]a|password|passwd|pwd|clave\s+de\s+acceso)\s*[:=]\s*[\"']?[^\s\"'<>]{4,}",
    re.IGNORECASE,
)
_KEY_RE = re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")
_CARD_PREFIXES = ("2", "3", "4", "5", "6")


def luhn_ok(digits: str) -> bool:
    total = 0
    for index, char in enumerate(reversed(digits)):
        value = int(char)
        if index % 2 == 1:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


def _digits(text: str) -> str:
    return re.sub(r"\D", "", text)


def _mask_tail(digits: str, keep: int = 4) -> str:
    return "•••• " + digits[-keep:]


def find_cards(text: str) -> list[str]:
    found = []
    for match in _CARD_RE.finditer(text):
        digits = _digits(match.group())
        if not 13 <= len(digits) <= 19 or not digits.startswith(_CARD_PREFIXES):
            continue
        if len(set(digits)) == 1 or not luhn_ok(digits):
            continue
        found.append(_mask_tail(digits))
    return found


def scan_text(text: str) -> dict[Kind, list[str]]:
    """``{tipo: [muestras ocultas]}`` de lo encontrado en ``text``."""
    results: dict[Kind, list[str]] = {}
    cards = find_cards(text)
    if cards:
        results[Kind.CARD] = cards
    ids = [_digits(m.group(1)) for m in _ID_RE.finditer(text)]
    ids = ["•••" + d[-3:] for d in ids if 6 <= len(d) <= 11]
    if ids:
        results[Kind.ID_NUMBER] = ids
    accounts = [_digits(m.group(1)) for m in _ACCOUNT_RE.finditer(text)]
    accounts = [_mask_tail(d) for d in accounts if 8 <= len(d) <= 20]
    if accounts:
        results[Kind.BANK_ACCOUNT] = accounts
    passwords = [f"{m.group(1)}: ••••" for m in _PASSWORD_RE.finditer(text)]
    if passwords:
        results[Kind.PASSWORD] = passwords
    keys = _KEY_RE.findall(text)
    if keys:
        results[Kind.PRIVATE_KEY] = ["-----BEGIN … PRIVATE KEY-----"] * len(keys)
    return results


# ---------------------------------------------------------------- extracción de texto

_TAG_RE = re.compile(r"<[^>]+>")


def _decode(data: bytes) -> str:
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="replace")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def extract_text(path: Path) -> str | None:
    """Texto del archivo (``None`` si no es de un tipo que se analice)."""
    suffix = path.suffix.lower()
    if suffix not in TEXT_EXTENSIONS and suffix not in OFFICE_PARTS:
        return None
    if path.stat().st_size > MAX_FILE_SIZE:
        return None
    if suffix in TEXT_EXTENSIONS:
        return _decode(path.read_bytes())
    parts = OFFICE_PARTS[suffix]
    chunks: list[str] = []
    try:
        with zipfile.ZipFile(path) as archive:
            budget = MAX_XML_SIZE
            for info in archive.infolist():
                if not info.filename.startswith(parts) or not info.filename.endswith(".xml"):
                    continue
                if info.file_size > budget:
                    break
                budget -= info.file_size
                xml = archive.read(info).decode("utf-8", errors="replace")
                # Cada etiqueta se cambia por un espacio: el texto de dos celdas vecinas
                # no debe pegarse y parecer un número más largo.
                chunks.append(_TAG_RE.sub(" ", xml))
    except (zipfile.BadZipFile, OSError, KeyError, RuntimeError, ValueError):
        return None
    return "\n".join(chunks)


# ---------------------------------------------------------------- recorrido


def default_folders(env: Mapping[str, str] | None = None) -> list[Path]:
    home = Path((os.environ if env is None else env).get("USERPROFILE") or Path.home())
    return [home / name for name in ("Documents", "Desktop", "Downloads")]


def iter_files(paths: Iterable[Path]) -> Iterator[Path]:
    for root in paths:
        if root.is_file():
            yield root
            continue
        for current, dirs, files in os.walk(root, followlinks=False):
            dirs[:] = [d for d in dirs if d.lower() not in SKIP_DIRS and not d.startswith(".")]
            for name in files:
                yield Path(current) / name


def scan(
    paths: Iterable[Path],
    progress: Progress | None = None,
    should_stop: StopCheck | None = None,
) -> list[Finding]:
    """Busca datos sensibles. Devuelve un hallazgo por archivo y tipo de dato."""
    findings: list[Finding] = []
    for count, file in enumerate(iter_files(paths), start=1):
        if should_stop is not None and should_stop():
            break
        if progress is not None and count % 25 == 1:
            progress(count, str(file))
        try:
            text = extract_text(file)
        except OSError:
            continue
        if not text:
            continue
        for kind, samples in scan_text(text).items():
            findings.append(Finding(str(file), kind, len(samples), samples[0]))
    order = list(Kind)
    findings.sort(key=lambda f: (order.index(f.kind), f.path.lower()))
    return findings
