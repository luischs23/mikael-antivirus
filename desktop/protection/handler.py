"""Respuesta a amenazas: analizar, decidir qué hacer y avisar.

Lo usan el monitor de archivos, el de procesos y el servidor AMSI (scripts), cada uno
desde sus propios hilos. Por eso:

* Un ``threading.Lock`` serializa el acceso al motor y a la cuarentena (comparten la
  misma conexión SQLite, que no admite uso simultáneo desde varios hilos).
* Una caché de veredictos evita volver a analizar un archivo que no ha cambiado
  (misma ruta, tamaño y fecha de modificación). Sin ella, el monitor de procesos
  analizaría ``chrome.exe`` cada vez que se abre una pestaña.

Política de respuesta:

* MALICIOSO → se aísla en cuarentena (y, si es un proceso, antes se termina).
  Si es un script (AMSI) no hay archivo que aislar: se bloquea su ejecución.
* SOSPECHOSO → solo se avisa: la heurística puede equivocarse.
"""

from __future__ import annotations

import dataclasses
import hashlib
import logging
import os
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Hashable
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum

from engine.detection import DetectionEngine, DetectionResult, Verdict
from engine.hash_analyzer import (
    DEFAULT_HEAD_SIZE,
    FileAccessError,
    FileSample,
    classify_os_error,
    from_long_path,
    to_long_path,
)
from engine.history import ThreatOrigin
from engine.quarantine import QuarantineError, QuarantineManager
from engine.system_safety import is_under

logger = logging.getLogger(__name__)

DEFAULT_CACHE_SIZE = 4096
# PowerShell puede pedir analizar el mismo bloque varias veces seguidas: un solo aviso
# por (contenido, proceso) en este intervalo. El bloqueo se aplica siempre.
SCRIPT_EVENT_WINDOW = 60.0


class ThreatSource(StrEnum):
    FILE = "file"
    PROCESS = "process"
    AMSI = "amsi"
    RANSOMWARE = "ransomware"


HISTORY_ORIGIN = {
    ThreatSource.FILE: ThreatOrigin.REALTIME_FILE,
    ThreatSource.PROCESS: ThreatOrigin.REALTIME_PROCESS,
    ThreatSource.AMSI: ThreatOrigin.AMSI,
    ThreatSource.RANSOMWARE: ThreatOrigin.RANSOMWARE,
}


class ThreatAction(StrEnum):
    REPORTED = "reported"
    QUARANTINED = "quarantined"
    PROCESS_TERMINATED = "process_terminated"
    PROCESS_SUSPENDED = "process_suspended"
    PROCESS_RESUMED = "process_resumed"
    BLOCKED = "blocked"
    FAILED = "failed"


@dataclass(frozen=True, slots=True)
class ResponsePolicy:
    quarantine_malicious: bool = True
    terminate_malicious_processes: bool = True
    block_malicious_scripts: bool = True
    # Modo servicio (SYSTEM): lo que esté aquí dentro (Windows, Archivos de programa…)
    # solo se avisa; nunca se aísla ni se termina. Ver engine/system_safety.py.
    protected_roots: tuple[str, ...] = ()

    def is_protected(self, path: str) -> bool:
        return bool(self.protected_roots) and is_under(path, self.protected_roots)


SYSTEM_FILE_NOTE = "Archivo del sistema: solo se avisa (el servicio nunca lo toca)"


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
    incident_id: str | None = None  # ransomware: para decidir después (terminar/reanudar)

    @property
    def verdict(self) -> Verdict:
        return self.result.verdict

    @property
    def origin(self) -> ThreatOrigin:
        """Cómo se guarda en el historial."""
        return HISTORY_ORIGIN[self.source]


@dataclass(frozen=True, slots=True)
class ScriptSample:
    """Contenido que un programa está a punto de ejecutar (llega por AMSI): un script
    de PowerShell, una macro de Office, un ensamblado .NET cargado en memoria..."""

    content: bytes
    app_name: str = ""
    content_name: str = ""
    pid: int | None = None
    process_name: str | None = None

    @property
    def label(self) -> str:
        """Qué mostrar como "ruta" en avisos e historial."""
        if self.content_name:
            return self.content_name
        who = self.process_name or self.app_name or "programa desconocido"
        return f"[{who}] script en memoria"


@dataclass(frozen=True, slots=True)
class ScriptVerdict:
    result: DetectionResult
    blocked: bool
    event: ThreatEvent | None  # None si está limpio o si ya se avisó hace poco


EventCallback = Callable[[ThreatEvent], None]
Terminator = Callable[[int], bool]


def script_variants(content: bytes) -> list[bytes]:
    """Versiones del contenido que se analizan.

    AMSI entrega los scripts en UTF-16 (el formato interno de Windows), pero las firmas
    y las reglas YARA están escritas para texto de 1 byte por carácter. Se analiza el
    contenido tal cual y, si parece UTF-16, también convertido a UTF-8.
    """
    variants = [content]
    if _looks_like_utf16le(content):
        text = content.decode("utf-16-le", errors="replace").removeprefix("﻿")
        converted = text.encode("utf-8")
        if converted != content:
            variants.append(converted)
    return variants


def _looks_like_utf16le(data: bytes) -> bool:
    if len(data) < 2 or len(data) % 2 or data.startswith(b"MZ"):  # MZ: ejecutable (.NET)
        return False
    if data.startswith(b"\xff\xfe"):
        return True
    high_bytes = data[1:4096:2]  # en texto latino UTF-16LE, casi todos son 0
    return high_bytes.count(0) * 2 >= len(high_bytes)


class VerdictCache:
    """Caché LRU de resultados.

    Para archivos, la clave incluye tamaño y fecha: si el archivo cambia, se vuelve a
    analizar. Para scripts, la clave es el SHA-256 del contenido.
    """

    def __init__(self, max_size: int = DEFAULT_CACHE_SIZE) -> None:
        self._max_size = max_size
        self._items: OrderedDict[Hashable, DetectionResult] = OrderedDict()

    @staticmethod
    def key_for(long_path: str) -> tuple[str, int, int]:
        st = os.stat(long_path)
        return (os.path.normcase(long_path), st.st_size, st.st_mtime_ns)

    def get(self, key: Hashable) -> DetectionResult | None:
        result = self._items.get(key)
        if result is not None:
            self._items.move_to_end(key)  # usado recientemente
        return result

    def put(self, key: Hashable, result: DetectionResult) -> None:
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
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._engine = engine
        self._quarantine = quarantine
        self._policy = policy or ResponsePolicy()
        self._on_event = on_event
        self._cache = VerdictCache(cache_size)
        self._script_cache = VerdictCache(cache_size)
        self._recent_script_events: OrderedDict[tuple[str, int | None], float] = OrderedDict()
        self._clock = clock
        self._lock = threading.Lock()
        self.files_scanned = 0
        self.scripts_scanned = 0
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
        if self._policy.is_protected(exe):
            actions.append(ThreatAction.REPORTED)
            error = SYSTEM_FILE_NOTE
            can_quarantine = False
        elif result.verdict is Verdict.MALICIOUS and self._policy.terminate_malicious_processes:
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
        elif ThreatAction.REPORTED not in actions:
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

    # ---------------------------------------------------------------- scripts (AMSI)

    def scan_script(self, content: bytes, label: str) -> DetectionResult:
        """Analiza contenido en memoria (usando la caché si ya se vio)."""
        key = ("script", hashlib.sha256(content).hexdigest())
        with self._lock:
            cached = self._script_cache.get(key)
            if cached is not None:
                self.cache_hits += 1
                return dataclasses.replace(cached, path=label)
            result = self._analyze_script(content, label)
            self.scripts_scanned += 1
            self._script_cache.put(key, result)
            return result

    def handle_script(self, sample: ScriptSample) -> ScriptVerdict:
        """Decide si un script puede ejecutarse. Lo MALICIOSO se bloquea (si la política
        lo permite); lo SOSPECHOSO solo se avisa."""
        result = self.scan_script(sample.content, sample.label)
        if not result.is_threat:
            return ScriptVerdict(result, blocked=False, event=None)
        blocked = result.verdict is Verdict.MALICIOUS and self._policy.block_malicious_scripts
        event: ThreatEvent | None = None
        if self._first_report(result.sha256, sample.pid):
            event = self._emit(
                ThreatEvent(
                    source=ThreatSource.AMSI,
                    path=result.path,
                    result=result,
                    actions=(ThreatAction.BLOCKED if blocked else ThreatAction.REPORTED,),
                    timestamp=datetime.now(UTC),
                    pid=sample.pid,
                    process_name=sample.process_name,
                )
            )
        return ScriptVerdict(result, blocked=blocked, event=event)

    def _analyze_script(self, content: bytes, label: str) -> DetectionResult:
        """Analiza cada variante (original y UTF-8) y se queda con la más grave."""
        best: DetectionResult | None = None
        for data in script_variants(content):
            sample = FileSample(
                sha256=hashlib.sha256(data).hexdigest(),
                size=len(data),
                head=data[:DEFAULT_HEAD_SIZE],
                data=data,
            )
            result = self._engine.analyze_sample(label, sample)
            if best is None or result.verdict.severity > best.verdict.severity:
                best = result
        assert best is not None  # script_variants siempre devuelve al menos una
        return best

    def _first_report(self, sha256: str, pid: int | None) -> bool:
        now = self._clock()
        key = (sha256, pid)
        with self._lock:
            while self._recent_script_events:  # olvidar los avisos antiguos
                oldest_key, oldest_time = next(iter(self._recent_script_events.items()))
                if now - oldest_time < SCRIPT_EVENT_WINDOW:
                    break
                del self._recent_script_events[oldest_key]
            if key in self._recent_script_events:
                return False
            self._recent_script_events[key] = now
            return True

    # ---------------------------------------------------------------- ransomware

    def report(self, event: ThreatEvent) -> ThreatEvent:
        """Registra y avisa de un evento construido fuera (guardián anti-ransomware)."""
        return self._emit(event)

    def quarantine_path(
        self, path: str, threat_name: str, details: str = ""
    ) -> tuple[tuple[ThreatAction, ...], str | None, str | None]:
        """Aísla un archivo concreto si la política lo permite.

        Devuelve (acciones, id_cuarentena, error), como ``_respond``.
        """
        if not self._policy.quarantine_malicious or self._quarantine is None:
            return (), None, None
        if self._policy.is_protected(path):
            return (ThreatAction.REPORTED,), None, SYSTEM_FILE_NOTE
        try:
            with self._lock:
                entry = self._quarantine.quarantine_file(path, threat_name, details=details)
        except QuarantineError as exc:
            logger.error("No se pudo aislar %s: %s", path, exc)
            return (ThreatAction.FAILED,), None, str(exc)
        return (ThreatAction.QUARANTINED,), entry.id, None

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
        if self._policy.is_protected(result.path):
            return (ThreatAction.REPORTED,), None, SYSTEM_FILE_NOTE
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
