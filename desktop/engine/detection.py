"""Combina los motores de detección y emite un veredicto por archivo.

Fase 1: solo firmas hash. En la Fase 3 se sumarán YARA y heurística; cada motor
aporta ``Detection`` y el veredicto final es el más grave de todos.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from enum import StrEnum

from engine.hash_analyzer import DEFAULT_CHUNK_SIZE, from_long_path, sha256_file
from engine.signatures import SignatureLookup

logger = logging.getLogger(__name__)

ENGINE_HASH = "hash"


class Verdict(StrEnum):
    CLEAN = "clean"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"

    @property
    def severity(self) -> int:
        return _SEVERITY[self]


_SEVERITY = {Verdict.CLEAN: 0, Verdict.SUSPICIOUS: 1, Verdict.MALICIOUS: 2}


@dataclass(frozen=True, slots=True)
class Detection:
    """Un hallazgo de un motor concreto."""

    engine: str
    threat_name: str
    verdict: Verdict
    details: str = ""


@dataclass(frozen=True, slots=True)
class DetectionResult:
    path: str
    sha256: str
    verdict: Verdict
    detections: tuple[Detection, ...] = ()

    @property
    def is_threat(self) -> bool:
        return self.verdict is not Verdict.CLEAN

    @property
    def threat_names(self) -> list[str]:
        return [d.threat_name for d in self.detections]


class DetectionEngine:
    def __init__(self, signatures: SignatureLookup, chunk_size: int = DEFAULT_CHUNK_SIZE) -> None:
        self._signatures = signatures
        self._chunk_size = chunk_size

    def analyze_file(self, path: str | os.PathLike[str]) -> DetectionResult:
        """Calcula el hash del archivo y lo evalúa.

        Raises:
            FileAccessError: si el archivo no se puede leer.
        """
        sha256 = sha256_file(path, self._chunk_size)
        return self.analyze_hash(from_long_path(os.fspath(path)), sha256)

    def analyze_hash(self, path: str, sha256: str) -> DetectionResult:
        """Evalúa un hash ya calculado (no toca el disco)."""
        detections: list[Detection] = []

        signature = self._signatures.lookup(sha256)
        if signature is not None:
            detections.append(
                Detection(
                    engine=ENGINE_HASH,
                    threat_name=signature.name,
                    verdict=Verdict.MALICIOUS,
                    details=f"SHA-256 coincide con firma ({signature.source})",
                )
            )

        verdict = max(
            (d.verdict for d in detections), key=lambda v: v.severity, default=Verdict.CLEAN
        )
        if detections:
            logger.warning("Amenaza en %s: %s", path, ", ".join(d.threat_name for d in detections))
        return DetectionResult(
            path=path, sha256=sha256, verdict=verdict, detections=tuple(detections)
        )
