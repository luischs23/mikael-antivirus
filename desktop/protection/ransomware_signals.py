"""Señales de ransomware y su puntuación (sin hilos ni procesos: fácil de probar).

El ransomware se reconoce por lo que HACE, no por su firma: cada muestra es nueva.
Señales y su peso (la alarma salta al llegar a ``threshold`` dentro de la ventana):

=====================  ======  ===============================================
Señal                  Peso    Qué significa
=====================  ======  ===============================================
decoy_tampered         100     Un archivo señuelo cambió de contenido o de nombre.
                               Nadie tiene motivo para tocarlo: alarma inmediata.
decoy_deleted          60      Un señuelo desapareció.
encrypted_content      20      Un documento ya no tiene la "firma" de su tipo y su
                               contenido parece aleatorio (entropía alta = cifrado).
ransom_extension       35      Se añadió una extensión típica (``.locked``, ``.crypt``).
appended_extension     10      Se añadió una extensión desconocida (``x.docx.abcd``).
ransom_note            30      Apareció una "nota de rescate" (``HOW_TO_DECRYPT.txt``).
=====================  ======  ===============================================

Cada archivo cuenta una sola vez por señal dentro de la ventana: que Word guarde 50
veces el mismo documento no suma nada.

Lo que NO es señal: muchos cambios normales seguidos (``git checkout``, compilar,
descomprimir). Por eso no hay "ráfaga de cambios" a secas: solo cuentan cambios cuyo
contenido o nombre delata un cifrado.
"""

from __future__ import annotations

import os
import re
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum

from engine.heuristics import shannon_entropy

SAMPLE_BYTES = 64 * 1024
DEFAULT_WINDOW_SECONDS = 10.0
DEFAULT_THRESHOLD = 100


class SignalKind(StrEnum):
    DECOY_TAMPERED = "decoy_tampered"
    DECOY_DELETED = "decoy_deleted"
    ENCRYPTED_CONTENT = "encrypted_content"
    RANSOM_EXTENSION = "ransom_extension"
    APPENDED_EXTENSION = "appended_extension"
    RANSOM_NOTE = "ransom_note"


WEIGHTS = {
    SignalKind.DECOY_TAMPERED: 100,
    SignalKind.DECOY_DELETED: 60,
    SignalKind.ENCRYPTED_CONTENT: 20,
    SignalKind.RANSOM_EXTENSION: 35,
    SignalKind.APPENDED_EXTENSION: 10,
    SignalKind.RANSOM_NOTE: 30,
}

LABELS = {
    SignalKind.DECOY_TAMPERED: "se modificó un archivo señuelo",
    SignalKind.DECOY_DELETED: "se borró un archivo señuelo",
    SignalKind.ENCRYPTED_CONTENT: "documentos con contenido cifrado",
    SignalKind.RANSOM_EXTENSION: "extensiones típicas de ransomware",
    SignalKind.APPENDED_EXTENSION: "extensiones desconocidas añadidas",
    SignalKind.RANSOM_NOTE: "notas de rescate",
}

# Primeros bytes ("número mágico") de los tipos que el ransomware suele cifrar.
MAGIC: dict[str, tuple[bytes, ...]] = {
    ".docx": (b"PK\x03\x04",),
    ".xlsx": (b"PK\x03\x04",),
    ".pptx": (b"PK\x03\x04",),
    ".odt": (b"PK\x03\x04",),
    ".ods": (b"PK\x03\x04",),
    ".zip": (b"PK\x03\x04", b"PK\x05\x06"),
    ".pdf": (b"%PDF",),
    ".jpg": (b"\xff\xd8\xff",),
    ".jpeg": (b"\xff\xd8\xff",),
    ".png": (b"\x89PNG",),
    ".gif": (b"GIF8",),
    ".bmp": (b"BM",),
    ".doc": (b"\xd0\xcf\x11\xe0",),
    ".xls": (b"\xd0\xcf\x11\xe0",),
    ".ppt": (b"\xd0\xcf\x11\xe0",),
    ".rtf": (b"{\\rtf",),
    ".mp3": (b"ID3", b"\xff\xfb", b"\xff\xf3", b"\xff\xf2"),
}
# Texto plano: no tiene firma, pero nunca tiene entropía alta.
TEXT_TYPES = frozenset({".txt", ".csv", ".md", ".html", ".htm", ".xml", ".json", ".ini"})
DOCUMENT_TYPES = frozenset(MAGIC) | TEXT_TYPES

RANSOM_EXTENSIONS = frozenset(
    {
        ".locked", ".encrypted", ".enc", ".crypt", ".crypted", ".crypto", ".cry",
        ".cerber", ".locky", ".wncry", ".wnry", ".zepto", ".odin", ".ryk", ".conti",
        ".lockbit", ".akira", ".rhysida", ".phobos", ".makop", ".djvu", ".ransom",
        ".pay", ".paym", ".cryptolocker", ".kraken", ".darkness",
    }
)  # fmt: skip
# Extensiones que los programas normales añaden al guardar (no son señal).
BENIGN_APPENDED = frozenset(
    {".tmp", ".temp", ".bak", ".old", ".orig", ".part", ".partial", ".crdownload",
     ".download", ".swp", ".lock", ".new", ".backup", ".autosave"}
)  # fmt: skip

_RANSOM_NOTE = re.compile(
    r"(decrypt|recover|restore|unlock|ransom)[\w\s.-]*(file|data|instruction|readme|info)"
    r"|how[\s_-]*to[\s_-]*(decrypt|recover|restore|back)"
    r"|^_?readme_?(to|for)?_?(decrypt|unlock|restore)"
    r"|^!+[\w\s-]*(read|info|help)[\w\s-]*!*\.",
    re.IGNORECASE,
)
_NOTE_EXTENSIONS = frozenset({".txt", ".html", ".htm", ".hta", ".url", ".rtf"})


@dataclass(frozen=True, slots=True)
class Signal:
    kind: SignalKind
    path: str
    detail: str = ""

    @property
    def weight(self) -> int:
        return WEIGHTS[self.kind]


# ---------------------------------------------------------------- nombres


def split_extensions(name: str) -> tuple[str, str]:
    """``"informe.docx.locked" -> (".docx", ".locked")``; extensiones en minúscula."""
    stem, outer = os.path.splitext(name)
    _, inner = os.path.splitext(stem)
    return inner.lower(), outer.lower()


def original_type(name: str) -> str | None:
    """Tipo de documento que el archivo era (o dice ser), mirando la última o la penúltima
    extensión: ``foto.jpg`` y ``foto.jpg.locked`` son ``.jpg``."""
    inner, outer = split_extensions(name)
    if outer in DOCUMENT_TYPES:
        return outer
    if inner in DOCUMENT_TYPES:
        return inner
    return None


def name_signal(path: str, previous: str | None = None) -> Signal | None:
    """Señal por el nombre de un archivo creado o renombrado (``previous`` = ruta antes
    de renombrar)."""
    name = os.path.basename(path)
    inner, outer = split_extensions(name)
    if previous is not None:
        old_name = os.path.basename(previous)
        if not name.lower().startswith(old_name.lower() + "."):
            return None  # renombrado normal (no se añadió nada al final)
        inner = os.path.splitext(old_name)[1].lower()
    if inner not in DOCUMENT_TYPES or outer in DOCUMENT_TYPES or outer in BENIGN_APPENDED:
        return None
    if outer in RANSOM_EXTENSIONS:
        return Signal(SignalKind.RANSOM_EXTENSION, path, outer)
    if outer:
        return Signal(SignalKind.APPENDED_EXTENSION, path, outer)
    return None


def is_ransom_note(path: str) -> bool:
    name = os.path.basename(path)
    return os.path.splitext(name)[1].lower() in _NOTE_EXTENSIONS and bool(_RANSOM_NOTE.search(name))


# ---------------------------------------------------------------- contenido


def looks_encrypted(sample: bytes, file_type: str) -> bool:
    """``True`` si el contenido NO corresponde a su tipo y parece aleatorio."""
    if len(sample) < 256:
        return False  # demasiado poco para medir la entropía con fiabilidad
    entropy = shannon_entropy(sample)
    if file_type in TEXT_TYPES:
        return entropy > 6.5  # el texto real ronda 4-5 bits por byte
    magics = MAGIC.get(file_type)
    if magics is None or sample.startswith(magics):
        return False  # tiene la firma correcta (un .docx o .jpg ya va comprimido)
    limit = 7.5 if len(sample) >= 4096 else 7.0  # con pocos bytes la entropía sale menor
    return entropy >= limit


def content_signal(path: str, read: Callable[[str], bytes] | None = None) -> Signal | None:
    """Lee el principio del archivo y comprueba si parece cifrado."""
    file_type = original_type(os.path.basename(path))
    if file_type is None:
        return None
    reader = read or _read_sample
    try:
        sample = reader(path)
    except OSError:
        return None  # ya no existe o está bloqueado: otras señales lo cubrirán
    if looks_encrypted(sample, file_type):
        return Signal(SignalKind.ENCRYPTED_CONTENT, path, file_type)
    return None


def _read_sample(path: str) -> bytes:
    with open(path, "rb") as fh:
        return fh.read(SAMPLE_BYTES)


# ---------------------------------------------------------------- puntuación


@dataclass(frozen=True, slots=True)
class Alarm:
    score: int
    signals: tuple[Signal, ...]

    @property
    def summary(self) -> str:
        counts: dict[SignalKind, int] = {}
        for signal in self.signals:
            counts[signal.kind] = counts.get(signal.kind, 0) + 1
        return "; ".join(f"{LABELS[kind]} ({n})" for kind, n in counts.items())

    @property
    def paths(self) -> list[str]:
        return list(dict.fromkeys(s.path for s in self.signals))


class Scorer:
    """Suma las señales de los últimos ``window`` segundos.

    No es seguro entre hilos: lo usa solo el hilo trabajador del guardián.
    """

    def __init__(
        self, threshold: int = DEFAULT_THRESHOLD, window: float = DEFAULT_WINDOW_SECONDS
    ) -> None:
        if threshold <= 0 or window <= 0:
            raise ValueError("El umbral y la ventana deben ser mayores que 0")
        self._threshold = threshold
        self._window = window
        self._items: deque[tuple[float, Signal]] = deque()
        self._seen: set[tuple[SignalKind, str]] = set()

    @property
    def score(self) -> int:
        return sum(signal.weight for _, signal in self._items)

    def add(self, signal: Signal, now: float) -> Alarm | None:
        """Registra una señal. Devuelve una :class:`Alarm` si se supera el umbral (y
        entonces vacía la ventana para empezar de cero)."""
        self._expire(now)
        key = (signal.kind, os.path.normcase(signal.path))
        if key in self._seen:
            return None
        self._seen.add(key)
        self._items.append((now, signal))
        score = self.score
        if score < self._threshold:
            return None
        alarm = Alarm(score, tuple(s for _, s in self._items))
        self.reset()
        return alarm

    def reset(self) -> None:
        self._items.clear()
        self._seen.clear()

    def _expire(self, now: float) -> None:
        while self._items and now - self._items[0][0] > self._window:
            _, old = self._items.popleft()
            self._seen.discard((old.kind, os.path.normcase(old.path)))
