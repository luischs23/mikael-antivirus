"""Respuesta a amenazas: analizar, decidir qué hacer y avisar.

Lo usan tanto el monitor de archivos como el de procesos, cada uno desde su propio
hilo. Por eso:

* Un ``threading.Lock`` serializa el acceso al motor y a la cuarentena (comparten la
  misma conexión SQLite, que no admite uso simultáneo desde varios hilos).
* Una caché de veredictos evita volver a analizar un archivo que no ha cambiado
  (misma ruta, tamaño y fecha de modificación). Sin ella, el monitor de procesos
  analizaría ``chrome.exe`` cada vez que se abre una pestaña.

Política de respuesta:

* MALICIOSO → se aísla en cuarentena (y, si es un proceso, antes se termina).
* SOSPECHOSO → solo se avisa: la heurística puede equivocarse.
"""

from __future__ import annotations

import logging
import os
import threading
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum

from engine.detection import DetectionEngine, DetectionResult, Verdict
from engine.hash_analyzer import FileAccessError, classify_os_error, from_long_path, to_long_path
from engine.quarantine import QuarantineError, QuarantineManager

logger = logging.getLogger(__name__)

DEFAULT_CACHE_SIZE = 4096


class ThreatSource(StrEnum):
    FILE = "file"
    PROCESS = "process"


class ThreatAction(StrEnum):
    REPORTED = "reported"
    QUARANTINED = "quarantined"
    PROCESS_TERMINATED = "process_terminated"
    FAILED = "failed"


@dataclass(frozen=True, slots=True)
class ResponsePolicy:
    quarantine_malicious: bool = True
    terminate_malicious_processes: bool = True


@dataclass(frozen=True, slots=True)
class ThreatEvent:
    source: ThreatSource
    path: str
    result: DetectionResult
    actions: tuple[ThreatAction, ...]
    timestamp: datetime
    pid: int | None = None
    process_name: str | None = None
    quarantine_id: str | None = None
    error: str | None = None

    @property
    def verdict(self) -> Verdict:
        return self.result.verdict


EventCallback = Callable[[ThreatEvent], None]
Terminator = Callable[[int], bool]


class VerdictCache:
    """Caché LRU de resultados, invalidada si el archivo cambia (tamaño o fecha)."""

    def __init__(self, max_size: int = DEFAULT_CACHE_SIZE) -> None:
        self._max_size = max_size
        self._items: OrderedDict[tuple[str, int, int], DetectionResult] = OrderedDict()

    @staticmethod
    def key_for(long_path: str) -> tuple[str, int, int]:
        st = os.stat(long_path)
        return (os.path.normcase(long_path), st.st_size, st.st_mtime_ns)

    def get(self, key: tuple[str, int, int]) -> DetectionResult | None:
        result = self._items.get(key)
        if result is not None:
            self._items.move_to_end(key)  # usado recientemente
        return result

    def put(self, key: tuple[str, int, int], result: DetectionResult) -> None:
        self._items[key] = result
        self._items.move_to_end(key)
        while len(self._items) > self._max_size:
            self._items.popitem(last=False)  # descarta el menos usado

    def __len__(self) -> int:
        return len(self._items)


class ThreatHandler:
    def __init__(
        self,
        engine: DetectionEngine,
        quarantine: QuarantineManager | None = None,
        policy: ResponsePolicy | None = None,
        on_event: EventCallback | None = None,
        cache_size: int = DEFAULT_CACHE_SIZE,
    ) -> None:
        self._engine = engine
        self._quarantine = quarantine
        self._policy = policy or ResponsePolicy()
        self._on_event = on_event
        self._cache = VerdictCache(cache_size)
        self._lock = threading.Lock()
        self.files_scanned = 0
        self.cache_hits = 0

    @property
    def policy(self) -> ResponsePolicy:
        return self._policy

    # ---------------------------------------------------------------- análisis

    def scan(self, path: str) -> DetectionResult:
        """Analiza un archivo (usando la caché si no ha cambiado).

        Raises:
            FileAccessError: si no se puede leer.
        """
        long_path = to_long_path(path)
        try:
            key = VerdictCache.key_for(long_path)
        except OSError as exc:
            raise FileAccessError(
                from_long_path(long_path), classify_os_error(exc), str(exc)
            ) from exc
        with self._lock:
            cached = self._cache.get(key)
            if cached is not None:
                self.cache_hits += 1
                return cached
            result = self._engine.analyze_file(long_path)
            self.files_scanned += 1
            self._cache.put(key, result)
            return result

    # ---------------------------------------------------------------- archivos

    def handle_file(self, path: str) -> ThreatEvent | None:
        """Analiza un archivo nuevo/modificado y responde si es una amenaza."""
        result = self.scan(path)
        if not result.is_threat:
            return None
        actions, quarantine_id, error = self._respond(result)
        return self._emit(
            ThreatEvent(
                source=ThreatSource.FILE,
                path=result.path,
                result=result,
                actions=actions,
                timestamp=datetime.now(UTC),
                quarantine_id=quarantine_id,
                error=error,
            )
        )

    # ---------------------------------------------------------------- procesos

    def handle_process(
        self, pid: int, name: str, exe: str, terminate: Terminator
    ) -> ThreatEvent | None:
        """Analiza el ejecutable de un proceso; si es malicioso lo termina y lo aísla."""
        result = self.scan(exe)
        if not result.is_threat:
            return None

        actions: list[ThreatAction] = []
        quarantine_id: str | None = None
        error: str | None = None
        can_quarantine = True
        if result.verdict is Verdict.MALICIOUS and self._policy.terminate_malicious_processes:
            if terminate(pid):
                actions.append(ThreatAction.PROCESS_TERMINATED)
            else:
                actions.append(ThreatAction.FAILED)
                error = f"No se pudo terminar el proceso {name} (PID {pid})"
                can_quarantine = False  # en ejecución, Windows no deja borrar el .exe

        if can_quarantine:
            more, quarantine_id, q_error = self._respond(result)
            actions.extend(more)
            error = error or q_error
        else:
            actions.append(ThreatAction.REPORTED)

        return self._emit(
            ThreatEvent(
                source=ThreatSource.PROCESS,
                path=result.path,
                result=result,
                actions=tuple(actions),
                timestamp=datetime.now(UTC),
                pid=pid,
                process_name=name,
                quarantine_id=quarantine_id,
                error=error,
            )
        )

    # ---------------------------------------------------------------- internos

    def _respond(
        self, result: DetectionResult
    ) -> tuple[tuple[ThreatAction, ...], str | None, str | None]:
        """Aísla si corresponde. Devuelve (acciones, id_cuarentena, error)."""
        should_quarantine = (
            result.verdict is Verdict.MALICIOUS
            and self._policy.quarantine_malicious
            and self._quarantine is not None
        )
        if not should_quarantine:
            return (ThreatAction.REPORTED,), None, None
        assert self._quarantine is not None
        try:
            with self._lock:
                entry = self._quarantine.quarantine_result(result)
        except QuarantineError as exc:
            logger.error("No se pudo aislar %s: %s", result.path, exc)
            return (ThreatAction.FAILED,), None, str(exc)
        return (ThreatAction.QUARANTINED,), entry.id, None

    def _emit(self, event: ThreatEvent) -> ThreatEvent:
        logger.warning(
            "Tiempo real [%s] %s: %s -> %s",
            event.source.value,
            event.path,
            ", ".join(event.result.threat_names),
            ", ".join(a.value for a in event.actions),
        )
        if self._on_event is not None:
            try:
                self._on_event(event)
            except Exception:  # un fallo de la GUI no debe detener la protección
                logger.exception("Error en el callback de eventos")
        return event
