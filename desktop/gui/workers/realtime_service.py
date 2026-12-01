"""Puente entre la protección en tiempo real (hilos de Python) y la interfaz (Qt).

Los monitores llaman al callback desde SUS hilos. Aquí ese callback solo emite una
señal de Qt; como el ``RealtimeService`` vive en el hilo de la interfaz, Qt entrega
la señal en ese hilo y la interfaz puede actualizarse sin riesgos.
"""

from __future__ import annotations

import logging
import sqlite3

from PySide6.QtCore import QObject, Signal

from core import factory
from engine.quarantine import QuarantineError, QuarantineManager
from engine.signatures import SignatureStore
from gui.services import AppServices
from protection.handler import ThreatEvent, ThreatHandler
from protection.ransomware import GuardError
from protection.realtime import RealtimeProtection

logger = logging.getLogger(__name__)


class RealtimeService(QObject):
    threat_detected = Signal(object)  # ThreatEvent
    state_changed = Signal(bool)
    error = Signal(str)

    def __init__(
        self, services: AppServices, parent: QObject | None = None, *, scripts_only: bool = False
    ) -> None:
        super().__init__(parent)
        self._services = services
        # Con el servicio de Windows instalado, la app solo atiende AMSI (scripts): su
        # tubería es de cada usuario. Archivos, procesos y ransomware son del servicio.
        self._scripts_only = scripts_only
        self._protection: RealtimeProtection | None = None
        self._conn: sqlite3.Connection | None = None
        self.watched_paths: list[str] = []

    @property
    def is_running(self) -> bool:
        return self._protection is not None

    def start(self) -> bool:
        if self.is_running:
            return True
        settings = self._services.settings
        if self._scripts_only and not settings.amsi_enabled:
            return False
        try:
            # Conexión propia, compartida por los hilos de los monitores bajo el
            # candado del ThreatHandler.
            conn = self._services.open_connection(check_same_thread=False)
            engine, warnings = factory.build_detection_engine(settings, SignatureStore(conn))
            for warning in warnings:
                logger.warning(warning)
            policy = factory.build_response_policy(settings)
            manager = (
                QuarantineManager.open(conn, settings.quarantine_dir, settings.quarantine_key_file)
                if policy.quarantine_malicious
                else None
            )
            handler = ThreatHandler(engine, manager, policy, on_event=self._from_worker_thread)
            everything = not self._scripts_only
            config = factory.build_realtime_config(
                settings,
                watch_files=everything,
                watch_processes=everything,
                watch_ransomware=everything,
            )
            protection = RealtimeProtection(handler, config)
            protection.start()
        except (OSError, sqlite3.Error, QuarantineError) as exc:
            logger.exception("No se pudo iniciar la protección en tiempo real")
            self.error.emit(str(exc))
            return False
        self._conn, self._protection = conn, protection
        self.watched_paths = (
            list(protection.file_monitor.watched) if protection.file_monitor else []
        )
        self.state_changed.emit(True)
        return True

    def stop(self) -> None:
        if self._protection is None:
            return
        self._protection.stop()
        self._protection = None
        if self._conn is not None:
            self._conn.close()
            self._conn = None
        self.watched_paths = []
        self.state_changed.emit(False)

    def restart(self) -> None:
        """Aplica una configuración nueva (p. ej. tras guardar preferencias)."""
        if self.is_running or self._scripts_only:
            self.stop()
            self.start()

    def shutdown(self) -> None:
        """Al cerrar la app (aquí, la protección vive en la app: se detiene)."""
        self.stop()

    def resolve_ransomware(self, incident_id: str, terminate: bool) -> str:
        """Decisión del usuario sobre un proceso congelado. Devuelve el mensaje a mostrar.

        Raises:
            GuardError: si el incidente ya no existe o la acción falló.
        """
        guard = self._protection.ransomware if self._protection is not None else None
        if guard is None:
            raise GuardError("La protección anti-ransomware no está activa")
        return guard.resolve(incident_id, terminate).message

    def _from_worker_thread(self, event: ThreatEvent) -> None:
        # Se ejecuta en un hilo de los monitores: solo emitir, nada de widgets.
        self.threat_detected.emit(event)
