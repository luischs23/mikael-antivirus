"""Vigilancia de carpetas con watchdog.

Flujo:

1. watchdog avisa de cada archivo creado, modificado o movido/renombrado (en Windows
   usa ``ReadDirectoryChangesW``: el sistema operativo nos notifica, no hay sondeo).
2. El evento no se analiza al momento: se registra en un :class:`Debouncer`.
   Un archivo que se está descargando genera cientos de eventos "modificado"; solo
   cuando pasa ``settle_seconds`` sin cambios se considera terminado.
3. Un hilo trabajador recoge los archivos "asentados" y los pasa al ThreatHandler.
4. Si el archivo está bloqueado (otro programa aún lo escribe), se reintenta más
   tarde con espera creciente, hasta ``max_retries`` veces.

Los callbacks de watchdog se ejecutan en el hilo del observador y deben ser rápidos:
por eso solo anotan la ruta y nunca analizan directamente.
"""

from __future__ import annotations

import logging
import os
import stat
import threading
import time
from collections.abc import Callable, Sequence

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer
from watchdog.observers.api import BaseObserver

from engine.exclusions import ExclusionRules
from engine.hash_analyzer import AccessErrorKind, FileAccessError, to_long_path
from protection.handler import ThreatHandler

logger = logging.getLogger(__name__)

DEFAULT_SETTLE_SECONDS = 1.0
DEFAULT_MAX_RETRIES = 5
WORKER_TICK = 0.2
_RETRYABLE = {AccessErrorKind.LOCKED, AccessErrorKind.PERMISSION_DENIED}

Clock = Callable[[], float]


class Debouncer:
    """Agrupa eventos repetidos de un mismo archivo.

    ``touch(ruta)`` (re)inicia la espera; ``pop_due()`` devuelve las rutas cuya espera
    terminó. Es seguro entre hilos. El reloj es inyectable para probarlo sin esperar.
    """

    def __init__(self, settle_seconds: float, clock: Clock = time.monotonic) -> None:
        self._settle = settle_seconds
        self._clock = clock
        self._due: dict[str, float] = {}
        self._lock = threading.Lock()

    def touch(self, path: str) -> None:
        with self._lock:
            self._due[path] = self._clock() + self._settle

    def schedule(self, path: str, delay: float) -> None:
        """Programa una ruta para dentro de ``delay`` segundos (reintentos)."""
        with self._lock:
            self._due[path] = self._clock() + delay

    def pop_due(self) -> list[str]:
        now = self._clock()
        with self._lock:
            ready = [p for p, due in self._due.items() if due <= now]
            for path in ready:
                del self._due[path]
        return ready

    def __len__(self) -> int:
        with self._lock:
            return len(self._due)


class _WatchdogBridge(FileSystemEventHandler):
    """Traduce eventos de watchdog a llamadas a ``on_path`` (solo archivos)."""

    def __init__(self, on_path: Callable[[str], None]) -> None:
        self._on_path = on_path

    def on_created(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._on_path(os.fsdecode(event.src_path))

    def on_modified(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._on_path(os.fsdecode(event.src_path))

    def on_moved(self, event: FileSystemEvent) -> None:
        # Al renombrar "x.crdownload" -> "x.exe" lo que importa es el destino.
        if not event.is_directory:
            self._on_path(os.fsdecode(event.dest_path))


class FileMonitor:
    def __init__(
        self,
        paths: Sequence[str],
        handler: ThreatHandler,
        exclusions: ExclusionRules | None = None,
        settle_seconds: float = DEFAULT_SETTLE_SECONDS,
        max_file_size: int | None = None,
        max_retries: int = DEFAULT_MAX_RETRIES,
        observer_factory: Callable[[], BaseObserver] = Observer,
        clock: Clock = time.monotonic,
    ) -> None:
        self._paths = list(dict.fromkeys(paths))
        self._handler = handler
        self._exclusions = exclusions or ExclusionRules()
        self._max_file_size = max_file_size
        self._max_retries = max_retries
        self._observer_factory = observer_factory
        self._debouncer = Debouncer(settle_seconds, clock)
        self._attempts: dict[str, int] = {}
        self._observer: BaseObserver | None = None
        self._worker: threading.Thread | None = None
        self._stop = threading.Event()
        self.watched: list[str] = []
        self.events_received = 0

    @property
    def is_running(self) -> bool:
        return self._worker is not None and self._worker.is_alive()

    # ---------------------------------------------------------------- ciclo de vida

    def start(self) -> None:
        if self.is_running:
            return
        self._stop.clear()
        observer = self._observer_factory()
        bridge = _WatchdogBridge(self.notify)
        self.watched = []
        for path in self._paths:
            if not os.path.isdir(path):
                logger.warning("No se vigila (no existe): %s", path)
                continue
            try:
                observer.schedule(bridge, path, recursive=True)
            except OSError as exc:
                logger.error("No se pudo vigilar %s: %s", path, exc)
                continue
            self.watched.append(path)
        observer.start()
        self._observer = observer
        self._worker = threading.Thread(target=self._run, name="file-monitor", daemon=True)
        self._worker.start()
        logger.info("Vigilando %d carpeta(s)", len(self.watched))

    def stop(self, timeout: float = 5.0) -> None:
        self._stop.set()
        if self._observer is not None:
            self._observer.stop()
            self._observer.join(timeout)
            self._observer = None
        if self._worker is not None:
            self._worker.join(timeout)
            self._worker = None

    # ---------------------------------------------------------------- eventos

    def notify(self, path: str) -> None:
        """Punto de entrada de los eventos (público para poder probarlo sin watchdog)."""
        if self._exclusions.is_excluded(path):
            return
        self.events_received += 1
        self._attempts.pop(path, None)  # un cambio nuevo reinicia los reintentos
        self._debouncer.touch(path)

    def process_pending(self) -> int:
        """Analiza los archivos ya asentados. Devuelve cuántos procesó."""
        ready = self._debouncer.pop_due()
        for path in ready:
            self._process(path)
        return len(ready)

    def _run(self) -> None:
        while not self._stop.wait(WORKER_TICK):
            try:
                self.process_pending()
            except Exception:  # el hilo nunca debe morir por un archivo raro
                logger.exception("Error inesperado en el monitor de archivos")

    def _process(self, path: str) -> None:
        long_path = to_long_path(path)
        try:
            st = os.stat(long_path)
        except OSError:
            return  # ya no existe (archivo temporal borrado al instante)
        if not stat.S_ISREG(st.st_mode):
            return
        if self._max_file_size is not None and st.st_size > self._max_file_size:
            logger.debug("Demasiado grande para tiempo real: %s", path)
            return
        try:
            self._handler.handle_file(path)
        except FileAccessError as exc:
            attempts = self._attempts.get(path, 0) + 1
            if exc.kind in _RETRYABLE and attempts <= self._max_retries:
                self._attempts[path] = attempts
                delay = min(2.0**attempts * 0.25, 10.0)  # 0.5 s, 1 s, 2 s, 4 s, 8 s...
                logger.debug("Bloqueado, reintento %d en %.1fs: %s", attempts, delay, path)
                self._debouncer.schedule(path, delay)
            else:
                self._attempts.pop(path, None)
                logger.info("No se pudo analizar %s: %s", path, exc)
        else:
            self._attempts.pop(path, None)
