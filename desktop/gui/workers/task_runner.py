"""Ejecuta una función cualquiera en un QThread y entrega el resultado por señales.

Para tareas cortas en segundo plano (buscar actualizaciones, enviar telemetría) que
no necesitan progreso ni cancelación. El escaneo, que sí los necesita, usa su propio
``ScanController``.
"""

from __future__ import annotations

import logging
from collections.abc import Callable

from PySide6.QtCore import QObject, QThread, Signal, Slot

logger = logging.getLogger(__name__)


class _Worker(QObject):
    finished = Signal(object)
    failed = Signal(str)

    def __init__(self, fn: Callable[[], object]) -> None:
        super().__init__()
        self._fn = fn

    @Slot()
    def run(self) -> None:
        try:
            result = self._fn()
        except Exception as exc:  # se informa a la interfaz, nunca se pierde
            logger.exception("Tarea en segundo plano fallida")
            self.failed.emit(str(exc))
            return
        self.finished.emit(result)


class TaskRunner(QObject):
    """Una tarea a la vez. Las señales llegan siempre en el hilo de la interfaz."""

    finished = Signal(object)
    failed = Signal(str)

    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._thread: QThread | None = None
        self._worker: _Worker | None = None

    @property
    def is_running(self) -> bool:
        return self._thread is not None

    def start(self, fn: Callable[[], object]) -> bool:
        if self.is_running:
            return False
        thread = QThread()
        worker = _Worker(fn)
        worker.moveToThread(thread)
        thread.started.connect(worker.run)
        worker.finished.connect(self._on_finished)
        worker.failed.connect(self._on_failed)
        self._thread, self._worker = thread, worker
        thread.start()
        return True

    def wait(self, timeout_ms: int = 30000) -> None:
        if self._thread is not None:
            self._thread.wait(timeout_ms)

    @Slot(object)
    def _on_finished(self, result: object) -> None:
        self._cleanup()
        self.finished.emit(result)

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
