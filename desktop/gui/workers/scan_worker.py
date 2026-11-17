"""Escaneo en segundo plano con QThread.

¿Por qué un hilo? Si el escaneo corriera en el hilo de la interfaz, la ventana se
"congelaría" (no se repinta ni responde a clics) hasta que terminara.

Patrón *worker object*: un ``QObject`` con el trabajo se mueve a un ``QThread``.
El worker emite señales (progreso, fin, error) y Qt las entrega en el hilo de la
interfaz de forma segura. La interfaz NUNCA toca el worker directamente salvo para
pedir la cancelación (un ``threading.Event``, seguro entre hilos).
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Sequence
from dataclasses import dataclass, field

from PySide6.QtCore import QObject, QThread, Signal, Slot

from config.settings import Settings
from core import factory
from database.db import connect
from engine.detection import Verdict
from engine.history import History
from engine.quarantine import QuarantineEntry, QuarantineError, QuarantineManager
from engine.scan_targets import ScanType
from engine.scanner import Scanner, ScanReport
from engine.signatures import SignatureStore

logger = logging.getLogger(__name__)

PROGRESS_INTERVAL = 0.1  # como mucho 10 actualizaciones de la barra por segundo


@dataclass(slots=True)
class ScanOutcome:
    report: ScanReport
    quarantined: list[QuarantineEntry] = field(default_factory=list)
    quarantine_errors: list[tuple[str, str]] = field(default_factory=list)
    history_id: int | None = None
    warnings: list[str] = field(default_factory=list)


class ScanWorker(QObject):
    progress = Signal(object)  # ScanProgress
    finished = Signal(object)  # ScanOutcome
    failed = Signal(str)

    def __init__(
        self,
        settings: Settings,
        scan_type: ScanType,
        paths: Sequence[str] = (),
        auto_quarantine: bool = True,
    ) -> None:
        super().__init__()
        self._settings = settings
        self._scan_type = scan_type
        self._paths = list(paths)
        self._auto_quarantine = auto_quarantine
        self._cancel = threading.Event()

    def cancel(self) -> None:
        self._cancel.set()

    @Slot()
    def run(self) -> None:
        """Se ejecuta en el hilo de trabajo."""
        try:
            outcome = self._scan()
        except Exception as exc:  # cualquier fallo se informa a la interfaz
            logger.exception("Error durante el escaneo")
            self.failed.emit(str(exc))
            return
        self.finished.emit(outcome)

    def _scan(self) -> ScanOutcome:
        s = self._settings
        targets = factory.targets_for(self._scan_type, s, self._paths)
        if not targets:
            raise ValueError("No hay ubicaciones que escanear")
        # Conexión propia de este hilo (SQLite no admite compartirla entre hilos).
        conn = connect(s.db_path)
        try:
            engine, warnings = factory.build_detection_engine(s, SignatureStore(conn))
            options = factory.build_scan_options(
                s, self._scan_type, factory.build_exclusions(s), progress_interval=PROGRESS_INTERVAL
            )
            report = Scanner(engine, options).scan(
                targets,
                on_progress=self.progress.emit,
                cancel=self._cancel,
                scan_type=self._scan_type,
            )
            outcome = ScanOutcome(report=report, warnings=warnings)
            if self._auto_quarantine:
                manager = QuarantineManager.open(conn, s.quarantine_dir, s.quarantine_key_file)
                for threat in report.threats:
                    if threat.verdict is not Verdict.MALICIOUS:
                        continue
                    try:
                        outcome.quarantined.append(manager.quarantine_result(threat))
                    except QuarantineError as exc:
                        outcome.quarantine_errors.append((threat.path, str(exc)))
            actions = {e.original_path: "quarantined" for e in outcome.quarantined}
            outcome.history_id = History(conn).record_scan(report, actions)
            return outcome
        finally:
            conn.close()


class ScanController(QObject):
    """Crea, arranca y limpia el hilo de cada escaneo. Solo uno a la vez."""

    progress = Signal(object)  # ScanProgress
    finished = Signal(object)  # ScanOutcome
    failed = Signal(str)
    running_changed = Signal(bool)

    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._thread: QThread | None = None
        self._worker: ScanWorker | None = None

    @property
    def is_running(self) -> bool:
        return self._thread is not None

    def start(
        self,
        settings: Settings,
        scan_type: ScanType,
        paths: Sequence[str] = (),
        auto_quarantine: bool = True,
    ) -> bool:
        if self.is_running:
            return False
        thread = QThread()
        worker = ScanWorker(settings, scan_type, paths, auto_quarantine)
        worker.moveToThread(thread)
        thread.started.connect(worker.run)
        # Señal -> señal: el controlador vive en el hilo de la interfaz, así que Qt
        # encola la entrega y estas señales llegan siempre en ese hilo.
        worker.progress.connect(self.progress)
        worker.finished.connect(self._on_finished)
        worker.failed.connect(self._on_failed)
        self._thread, self._worker = thread, worker
        thread.start()
        self.running_changed.emit(True)
        return True

    def cancel(self) -> None:
        if self._worker is not None:
            self._worker.cancel()

    def wait(self, timeout_ms: int = 30000) -> None:
        """Espera a que termine el hilo (al cerrar la aplicación)."""
        if self._thread is not None:
            self._thread.wait(timeout_ms)

    @Slot(object)
    def _on_finished(self, outcome: ScanOutcome) -> None:
        self._cleanup()
        self.finished.emit(outcome)

    @Slot(str)
    def _on_failed(self, message: str) -> None:
        self._cleanup()
        self.failed.emit(message)

    def _cleanup(self) -> None:
        thread, worker = self._thread, self._worker
        self._thread = self._worker = None
        if thread is not None:
            thread.quit()
            thread.wait()
            thread.deleteLater()
        if worker is not None:
            worker.deleteLater()
        self.running_changed.emit(False)
