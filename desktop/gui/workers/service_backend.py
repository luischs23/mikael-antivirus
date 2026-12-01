"""La app como panel del servicio de Windows (Fase 19).

Tiene la misma "forma" que ``RealtimeService`` (señales ``threat_detected``,
``state_changed`` y ``error``; ``start``/``stop``/``restart``/``resolve_ransomware``),
así que la ventana principal funciona igual con o sin servicio. La diferencia:

* La protección de archivos, procesos y ransomware la hace el servicio (SYSTEM). La app
  le pregunta cada pocos segundos por su estado y por los avisos nuevos.
* La protección de scripts (AMSI) sigue en la app: su tubería es de cada usuario.
* Si el servicio deja de responder (alguien lo detuvo o se cayó), se emite ``tampered``
  (aviso grave) y se intenta arrancarlo de nuevo: cualquier usuario puede arrancarlo,
  solo un administrador puede pararlo.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from typing import Any

from PySide6.QtCore import QObject, QTimer, Signal, Slot

from gui.services import AppServices
from gui.workers.realtime_service import RealtimeService
from gui.workers.task_runner import TaskRunner
from protection.handler import ThreatEvent
from protection.ransomware import GuardError
from service.client import ServiceClient
from service.protocol import ServiceError

logger = logging.getLogger(__name__)

POLL_INTERVAL_MS = 2000

Poll = tuple[dict[str, Any], str, int, list[ThreatEvent]]


def start_windows_service() -> None:
    from service.winservice import ServiceControlError, start

    try:
        start(timeout=20)
    except ServiceControlError as exc:
        logger.warning("No se pudo volver a arrancar el servicio: %s", exc)


class ServiceProtection(QObject):
    threat_detected = Signal(object)  # ThreatEvent
    state_changed = Signal(bool)
    error = Signal(str)
    tampered = Signal(str)  # el servicio dejó de responder

    def __init__(
        self,
        services: AppServices,
        parent: QObject | None = None,
        *,
        restart_service: Callable[[], None] = start_windows_service,
        poll_interval_ms: int = POLL_INTERVAL_MS,
    ) -> None:
        super().__init__(parent)
        if services.service is None:
            raise ValueError("ServiceProtection necesita el servicio de Windows")
        self._services = services
        self._client: ServiceClient = services.service
        self._restart_service = restart_service
        self._status: dict[str, Any] = {}
        self._boot_id = ""
        self._last = 0
        self._connected: bool | None = None  # None = aún no se sabe
        self._synced = False
        self.watched_paths: list[str] = []

        self.scripts = RealtimeService(services, self, scripts_only=True)
        self.scripts.threat_detected.connect(self.threat_detected)
        self.scripts.error.connect(self.error)

        self.poller = TaskRunner(self)
        self.poller.finished.connect(self._on_poll)
        self.poller.failed.connect(self._on_poll_failed)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.poll)
        self.timer.start(poll_interval_ms)
        QTimer.singleShot(0, self.poll)
        QTimer.singleShot(0, self.scripts.start)

    # ------------------------------------------------------------ estado

    @property
    def is_running(self) -> bool:
        return bool(self._status.get("protecting"))

    @property
    def connected(self) -> bool:
        return bool(self._connected)

    @property
    def status(self) -> dict[str, Any]:
        return dict(self._status)

    @Slot()
    def poll(self) -> bool:
        client, since, boot_id = self._client, self._last, self._boot_id

        def fetch() -> Poll:
            status = client.status()
            boot, last, events = client.events(since, boot_id)
            return status, boot, last, events

        return self.poller.start(fetch)

    @Slot(object)
    def _on_poll(self, result: Poll) -> None:
        status, boot_id, last, events = result
        was_running = self.is_running
        changed_connection = self._connected is not True
        self._status, self._boot_id, self._last = status, boot_id, last
        self._connected = True
        self.watched_paths = [str(p) for p in status.get("watched") or []]
        if not self._synced:
            self._synced = True
            self._services.sync_protection_config()  # la app muestra lo que hace el servicio
        if changed_connection or was_running != self.is_running:
            self.state_changed.emit(self.is_running)
        for event in events:
            self.threat_detected.emit(event)

    @Slot(str)
    def _on_poll_failed(self, message: str) -> None:
        if self._connected is False:
            return  # ya se avisó
        first = self._connected is None
        self._connected = False
        self._status = {}
        self.watched_paths = []
        self.state_changed.emit(False)
        if not first:
            self.tampered.emit(message)
        # Cualquier usuario puede arrancar el servicio (no pararlo): se intenta.
        threading.Thread(target=self._restart_service, daemon=True).start()

    # ------------------------------------------------------------ acciones

    def start(self) -> bool:
        """Reanudar la protección (cualquiera puede: nunca la debilita)."""
        try:
            result = self._client.resume()
        except ServiceError as exc:
            self.error.emit(str(exc))
            return False
        if result.get("error"):
            self.error.emit(str(result["error"]))
        self.poll()
        return True

    def stop(self) -> None:
        """Pausar la protección: el servicio pide un administrador (pantalla de UAC)."""
        try:
            self._services.pause_service()
        except ServiceError as exc:
            self.error.emit(str(exc))
            self.state_changed.emit(self.is_running)  # el interruptor vuelve a su sitio
            return
        self._status["protecting"] = False
        self.state_changed.emit(False)
        self.poll()

    def restart(self) -> None:
        """Las preferencias del servicio se envían aparte; aquí solo cambia AMSI."""
        self.scripts.restart()

    def resolve_ransomware(self, incident_id: str, terminate: bool) -> str:
        try:
            return self._services.resolve_in_service(incident_id, terminate)
        except ServiceError as exc:
            raise GuardError(str(exc)) from exc

    def shutdown(self) -> None:
        """Al cerrar la app: dejar de preguntar. El servicio SIGUE protegiendo."""
        self.timer.stop()
        self.poller.wait()
        self.scripts.stop()
