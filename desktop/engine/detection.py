"""Combina los motores de detección y emite un veredicto por archivo.

Orden de análisis (de más certero a menos):

1. **Hash** (firmas exactas) → MALICIOSO. Si coincide, se termina ahí: es una
   identificación segura y no hace falta gastar tiempo en los demás motores.
2. **YARA** (patrones) → MALICIOSO o SOSPECHOSO según la regla.
3. **Heurística** (indicios con puntuación) → como mucho SOSPECHOSO.
4. **Aprendizaje automático** (modelo EMBER2024, solo ejecutables PE) → como mucho
   SOSPECHOSO: un modelo estadístico se equivoca a veces, así que avisa pero nunca
   pone nada en cuarentena por sí solo.

El veredicto final es el más grave de todos los hallazgos.

El archivo se lee del disco **una sola vez** (``read_file_sample``): el hash, YARA y
la heurística trabajan sobre esos mismos bytes en memoria. Los archivos más grandes
que ``content_limit`` solo pasan por hash y heurística sobre la cabecera.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from enum import StrEnum
from typing import TYPE_CHECKING

from engine.hash_analyzer import (
    DEFAULT_CHUNK_SIZE,
    DEFAULT_HEAD_SIZE,
    FileSample,
    from_long_path,
    read_file_sample,
)
from engine.heuristics import HeuristicEngine
from engine.signatures import SignatureLookup
from engine.yara_engine import SEVERITY_MALICIOUS, YaraEngine

if TYPE_CHECKING:  # import diferido: numpy/pefile solo se cargan si hay modelo
    from engine.ml.model import MlDetector

logger = logging.getLogger(__name__)

ENGINE_HASH = "hash"
ENGINE_YARA = "yara"
ENGINE_HEURISTIC = "heuristic"
ENGINE_ML = "ml"
ML_THREAT_NAME = "ML.PE.Sospechoso"

DEFAULT_CONTENT_LIMIT = 64 * 1024 * 1024  # 64 MiB en memoria como máximo por archivo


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
    def __init__(
        self,
        signatures: SignatureLookup,
        yara: YaraEngine | None = None,
        heuristics: HeuristicEngine | None = None,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        content_limit: int = DEFAULT_CONTENT_LIMIT,
        ml: MlDetector | None = None,
    ) -> None:
        self._signatures = signatures
        self._yara = yara
        self._heuristics = heuristics
        self._ml = ml
        self._chunk_size = chunk_size
        # Solo hace falta guardar el contenido si algún motor lo va a usar.
        self._content_limit = content_limit if (yara or heuristics or ml) else 0

    @property
    def ml(self) -> MlDetector | None:
        return self._ml

    def analyze_file(self, path: str | os.PathLike[str]) -> DetectionResult:
        """Lee el archivo una vez y lo evalúa con todos los motores activos.

        Raises:
            FileAccessError: si el archivo no se puede leer.
        """
        sample = read_file_sample(
            path,
            chunk_size=self._chunk_size,
            keep_limit=self._content_limit,
            head_size=DEFAULT_HEAD_SIZE if self._heuristics else 0,
        )
        return self.analyze_sample(from_long_path(os.fspath(path)), sample)

    def analyze_sample(self, path: str, sample: FileSample) -> DetectionResult:
        """Evalúa un archivo ya leído (no toca el disco)."""
        detections: list[Detection] = []

        hash_hit = self._check_hash(sample.sha256)
        if hash_hit is not None:
            detections.append(hash_hit)
        else:
            if self._yara is not None and sample.data is not None:
                detections += self._check_yara(sample.data)
            if self._heuristics is not None:
                heuristic = self._check_heuristics(path, sample)
                if heuristic is not None:
                    detections.append(heuristic)
            if self._ml is not None and sample.data is not None:
                ml_hit = self._check_ml(sample.data)
                if ml_hit is not None:
                    detections.append(ml_hit)

        return self._result(path, sample.sha256, detections)

    def analyze_hash(self, path: str, sha256: str) -> DetectionResult:
        """Evalúa solo un hash ya calculado (no toca el disco)."""
        hit = self._check_hash(sha256)
        return self._result(path, sha256, [hit] if hit else [])

    # ------------------------------------------------------------------ motores

    def _check_hash(self, sha256: str) -> Detection | None:
        signature = self._signatures.lookup(sha256)
        if signature is None:
            return None
        return Detection(
            engine=ENGINE_HASH,
            threat_name=signature.name,
            verdict=Verdict.MALICIOUS,
            details=f"SHA-256 coincide con firma ({signature.source})",
        )

    def _check_yara(self, data: bytes) -> list[Detection]:
        assert self._yara is not None
        return [
            Detection(
                engine=ENGINE_YARA,
                threat_name=m.threat_name,
                verdict=Verdict.MALICIOUS
                if m.severity == SEVERITY_MALICIOUS
                else Verdict.SUSPICIOUS,
                details=f"Regla {m.namespace}.{m.rule}"
                + (f": {m.description}" if m.description else ""),
            )
            for m in self._yara.match(data)
        ]

    def _check_heuristics(self, path: str, sample: FileSample) -> Detection | None:
        assert self._heuristics is not None
        result = self._heuristics.analyze(path, sample.head, sample.data)
        top = result.top_finding
        if not result.is_suspicious or top is None:
            return None
        details = "; ".join(f"{f.description} (+{f.score})" for f in result.findings)
        return Detection(
            engine=ENGINE_HEURISTIC,
            threat_name=f"Heur.{top.rule_id}",
            verdict=Verdict.SUSPICIOUS,
            details=f"Puntuación {result.score}/{result.threshold}: {details}",
        )

    def _check_ml(self, data: bytes) -> Detection | None:
        assert self._ml is not None
        score = self._ml.score(data)
        if score is None or not score.is_malicious:
            return None
        return Detection(
            engine=ENGINE_ML,
            threat_name=ML_THREAT_NAME,
            verdict=Verdict.SUSPICIOUS,
            details=(
                f"Aprendizaje automático: {score.probability:.1%} de probabilidad de malware "
                f"(umbral {score.threshold:.1%}, modelo {self._ml.model_id})"
            ),
        )

    @staticmethod
    def _result(path: str, sha256: str, detections: list[Detection]) -> DetectionResult:
        verdict = max(
            (d.verdict for d in detections), key=lambda v: v.severity, default=Verdict.CLEAN
        )
        if detections:
            # INFO: quien llama (CLI/GUI) ya muestra las amenazas; esto es para el log.
            logger.info("Amenaza en %s: %s", path, ", ".join(d.threat_name for d in detections))
        return DetectionResult(
            path=path, sha256=sha256, verdict=verdict, detections=tuple(detections)
        )
