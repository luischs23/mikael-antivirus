"""Detección por reglas YARA.

YARA describe familias de malware con patrones (textos, bytes, condiciones) en lugar
de un hash exacto: un mismo patrón detecta muchas variantes de un archivo.

Cada regla puede declarar en ``meta``:

* ``threat_name``: nombre que verá el usuario (por defecto ``YARA.<regla>``).
* ``severity``: ``"malicious"`` o ``"suspicious"`` (por defecto ``"suspicious"``,
  la opción prudente si alguien olvida indicarlo).
* ``description``: explicación breve.

Decisiones:
* Las reglas se compilan desde texto (leído con Python) y no pasando la ruta a YARA:
  la librería en C puede fallar con rutas de Windows que tienen tildes o ñ.
* Cada archivo ``.yar`` se valida por separado: una regla con errores de sintaxis
  se descarta y se registra, pero no impide cargar las demás.
* Se escanean bytes ya leídos en memoria (ver ``read_file_sample``), con un tiempo
  máximo por archivo para que un archivo patológico no congele el escaneo.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

try:
    import yara
except ImportError:  # pragma: no cover - depende de la instalación
    yara = None

logger = logging.getLogger(__name__)

SEVERITY_MALICIOUS = "malicious"
SEVERITY_SUSPICIOUS = "suspicious"
_VALID_SEVERITIES = {SEVERITY_MALICIOUS, SEVERITY_SUSPICIOUS}
RULE_EXTENSIONS = (".yar", ".yara")
DEFAULT_TIMEOUT_SECONDS = 10


class YaraUnavailableError(RuntimeError):
    """``yara-python`` no está instalado."""


def is_available() -> bool:
    return yara is not None


@dataclass(frozen=True, slots=True)
class YaraMatch:
    rule: str
    namespace: str
    threat_name: str
    severity: str
    description: str = ""


@dataclass(slots=True)
class RuleLoadReport:
    loaded: list[str] = field(default_factory=list)  # namespaces cargados
    failed: dict[str, str] = field(default_factory=dict)  # namespace -> error


class YaraEngine:
    def __init__(self, rules: Any, report: RuleLoadReport, timeout: int) -> None:
        self._rules = rules  # yara.Rules o None si no hay reglas válidas
        self.report = report
        self._timeout = timeout
        self.rule_count = sum(1 for _ in rules) if rules is not None else 0

    # ---------------------------------------------------------------- creación

    @classmethod
    def from_sources(
        cls, sources: Mapping[str, str], timeout: int = DEFAULT_TIMEOUT_SECONDS
    ) -> YaraEngine:
        """Compila reglas a partir de ``{namespace: texto_de_la_regla}``."""
        if yara is None:
            raise YaraUnavailableError("Instala yara-python: pip install yara-python")
        report = RuleLoadReport()
        valid: dict[str, str] = {}
        for namespace, source in sources.items():
            try:
                yara.compile(source=source)
            except yara.SyntaxError as exc:
                logger.error("Regla YARA inválida en %s: %s", namespace, exc)
                report.failed[namespace] = str(exc)
                continue
            valid[namespace] = source
            report.loaded.append(namespace)

        rules = yara.compile(sources=valid) if valid else None
        return cls(rules, report, timeout)

    @classmethod
    def from_directory(
        cls,
        rules_dir: Path,
        timeout: int = DEFAULT_TIMEOUT_SECONDS,
        extra_sources: Mapping[str, str] | None = None,
    ) -> YaraEngine:
        """Carga todos los ``.yar``/``.yara`` de una carpeta (no recursivo).

        ``extra_sources``: reglas adicionales ``{namespace: texto}`` (p. ej. las que
        trae el paquete de firmas descargado).
        """
        sources: dict[str, str] = dict(extra_sources or {})
        unreadable: dict[str, str] = {}
        if rules_dir.is_dir():
            for path in sorted(rules_dir.iterdir()):
                if path.suffix.lower() not in RULE_EXTENSIONS or not path.is_file():
                    continue
                try:
                    sources[path.stem] = path.read_text(encoding="utf-8")
                except (OSError, UnicodeDecodeError) as exc:
                    logger.error("No se pudo leer %s: %s", path, exc)
                    unreadable[path.stem] = str(exc)
        else:
            logger.warning("La carpeta de reglas YARA no existe: %s", rules_dir)

        engine = cls.from_sources(sources, timeout)
        engine.report.failed.update(unreadable)
        return engine

    # ---------------------------------------------------------------- análisis

    def match(self, data: bytes) -> list[YaraMatch]:
        """Aplica las reglas a ``data``. Nunca lanza excepción: si YARA falla, registra
        el error y devuelve ``[]`` (un fallo de YARA no debe detener el escaneo)."""
        if self._rules is None or yara is None:
            return []
        try:
            raw_matches = self._rules.match(data=data, timeout=self._timeout)
        except yara.TimeoutError:
            logger.warning("YARA superó el tiempo máximo (%ss)", self._timeout)
            return []
        except yara.Error as exc:
            logger.error("Error de YARA: %s", exc)
            return []
        return [self._convert(m) for m in raw_matches]

    @staticmethod
    def _convert(match: Any) -> YaraMatch:
        meta: dict[str, Any] = dict(match.meta)
        severity = str(meta.get("severity", SEVERITY_SUSPICIOUS)).lower()
        if severity not in _VALID_SEVERITIES:
            severity = SEVERITY_SUSPICIOUS
        return YaraMatch(
            rule=str(match.rule),
            namespace=str(match.namespace),
            threat_name=str(meta.get("threat_name") or f"YARA.{match.rule}"),
            severity=severity,
            description=str(meta.get("description", "")),
        )
