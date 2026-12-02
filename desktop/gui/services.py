"""Fachada entre la interfaz y el motor.

La GUI nunca arma el motor por su cuenta: pide todo a ``AppServices``, que a su vez
usa ``core.factory`` (lo mismo que la CLI).

Regla de hilos: la conexión ``self.conn`` es SOLO del hilo de la interfaz. Los hilos
de trabajo (escaneo, tiempo real) abren su propia conexión con ``open_connection()``.
"""

from __future__ import annotations

import contextlib
import dataclasses
import json
import os
import sqlite3
import tempfile
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

from config.settings import Settings
from core import factory
from core.elevation import ElevatedResult, ElevationError, run_elevated_cli
from database.db import PACKAGE_SCHEMA, attach_active_package, connect
from database.preferences import Preferences, PreferencesStore
from engine.history import History
from engine.quarantine import QuarantineManager
from engine.signatures import SignatureStore
from gui.quarantine_sources import CombinedQuarantine, QuarantineStore
from network.devices import DeviceStore
from network.inspector import DeviceCheck, NetworkInspector, NetworkReport
from privacy import devices as privacy_devices
from privacy import sensitive
from service.client import ServiceClient
from service.paths import PIPE_NAME
from service.protocol import ServiceError, apply_protection_config, protection_config
from tools import pwned, shredder
from updater.app_updater import AppUpdateStatus, RemoteRelease, is_installed_build
from updater.signature_updater import UpdateResult
from updater.telemetry import TelemetryReport, new_install_id, os_description
from version import LICENSE_NAME, SOURCE_URL, __version__

APP_NAME = "Mikael Antivirus"
APP_VERSION = __version__  # única fuente: desktop/version.py
APP_LICENSE = LICENSE_NAME
APP_SOURCE_URL = SOURCE_URL


AUTO = "auto"


def detect_service() -> ServiceClient | None:
    """Cliente del servicio de Windows si está instalado (``MIKAEL_NO_SERVICE`` lo ignora:
    lo usan las pruebas para no depender del equipo donde se ejecutan)."""
    if os.environ.get("MIKAEL_NO_SERVICE"):
        return None
    from service.winservice import is_installed

    return ServiceClient() if is_installed() else None


class AppServices:
    def __init__(
        self, base_settings: Settings, *, service: ServiceClient | str | None = AUTO
    ) -> None:
        self.base_settings = base_settings
        self.conn = connect(base_settings.db_path)
        self._prefs_store = PreferencesStore(self.conn)
        self.preferences = self._prefs_store.load()
        self.history = History(self.conn)
        self._quarantine: QuarantineManager | None = None
        # Servicio de Windows (Fase 19): si está instalado, la protección en tiempo real
        # la hace él y la app es su panel de control.
        self.service: ServiceClient | None = (
            detect_service() if isinstance(service, str) else service
        )
        # Se puede sustituir en las pruebas (no se abre ninguna pantalla de UAC).
        self.run_elevated: Callable[[list[str]], ElevatedResult] = run_elevated_cli

    @property
    def settings(self) -> Settings:
        """Configuración efectiva: ``settings.toml`` + preferencias del usuario."""
        return factory.apply_preferences(self.base_settings, self.preferences)

    def save_preferences(self, prefs: Preferences) -> None:
        self._prefs_store.save(prefs)
        self.preferences = prefs

    def reset_preferences(self) -> Preferences:
        self._prefs_store.reset()
        self.preferences = Preferences()
        return self.preferences

    def open_connection(self, *, check_same_thread: bool = True) -> sqlite3.Connection:
        return connect(self.base_settings.db_path, check_same_thread=check_same_thread)

    def local_quarantine(self) -> QuarantineManager:
        """Cuarentena de la app (escaneos del usuario), del hilo de la interfaz."""
        if self._quarantine is None:
            s = self.base_settings
            self._quarantine = QuarantineManager.open(
                self.conn, s.quarantine_dir, s.quarantine_key_file, s.chunk_size
            )
        return self._quarantine

    def quarantine(self) -> QuarantineStore:
        """Lo que muestra la pantalla de Cuarentena: con servicio, las dos juntas."""
        local = self.local_quarantine()
        if self.service is None:
            return local
        return CombinedQuarantine(local, self.service, self.elevate, self.service_cli_args())

    # ---------------------------------------------------------------- servicio de Windows

    @property
    def service_mode(self) -> bool:
        return self.service is not None

    def service_cli_args(self) -> list[str]:
        """Argumentos extra para la CLI elevada (una tubería de prueba, si la hay)."""
        if self.service is None or self.service.pipe_name == PIPE_NAME:
            return []
        return ["--pipe", self.service.pipe_name]

    def elevate(self, args: list[str]) -> str:
        """Repite una orden con la CLI como administrador (pantalla de UAC).

        Raises:
            ServiceError: si se canceló o la orden falló.
        """
        try:
            result = self.run_elevated(args)
        except ElevationError as exc:
            raise ServiceError(str(exc)) from exc
        if not result.ok:
            raise ServiceError(result.message)
        return result.message

    def _with_admin(self, action: Callable[[], object], cli: list[str]) -> str | None:
        """Intenta ``action``; si el servicio pide administrador, la repite elevada."""
        try:
            action()
            return None
        except ServiceError as exc:
            if not exc.needs_admin:
                raise
        return self.elevate([*cli, *self.service_cli_args()])

    def push_protection_config(self, prefs: Preferences) -> str | None:
        """Envía al servicio la configuración de la protección. Si la reduce, pide UAC."""
        if self.service is None:
            return None
        client = self.service
        data = protection_config(prefs)
        descriptor, name = tempfile.mkstemp(prefix="mikael-config-", suffix=".json")
        os.close(descriptor)
        path = Path(name)
        try:
            path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
            return self._with_admin(
                lambda: client.set_config(data), ["service", "config", "--set", str(path)]
            )
        finally:
            path.unlink(missing_ok=True)

    def sync_protection_config(self) -> bool:
        """Copia en las preferencias locales la configuración real del servicio."""
        if self.service is None:
            return False
        try:
            current = self.service.get_config()
        except ServiceError:
            return False
        updated = apply_protection_config(self.preferences, current)
        if updated == self.preferences:
            return False
        self.save_preferences(updated)
        return True

    def pause_service(self) -> str | None:
        client = self.service
        if client is None:
            return None
        return self._with_admin(client.pause, ["service", "pause"])

    def resolve_in_service(self, incident_id: str, terminate: bool) -> str:
        client = self.service
        if client is None:
            raise ServiceError("El servicio no está instalado")
        if terminate:
            return client.resolve(incident_id, terminate=True)
        message: list[str] = []
        elevated = self._with_admin(
            lambda: message.append(client.resolve(incident_id, terminate=False)),
            ["service", "resolve", incident_id, "--resume"],
        )
        return elevated or (message[0] if message else "Hecho.")

    def signature_count(self) -> int:
        return SignatureStore(self.conn).count()

    def signature_package_version(self) -> int | None:
        return SignatureStore(self.conn).package_version()

    def threats_last_days(self, days: int = 7) -> int:
        return self.history.count_threats_since(datetime.now(UTC) - timedelta(days=days))

    # ---------------------------------------------------------------- actualizaciones

    @property
    def updates_configured(self) -> bool:
        """``True`` si hay un proyecto de Firebase configurado en ``desktop/.env``."""
        s = self.base_settings
        return s.updates_enabled and bool(s.firebase_project_id)

    def reload_signatures(self) -> None:
        """Vuelve a adjuntar el paquete activo a la conexión de la interfaz (tras actualizar)."""
        with contextlib.suppress(sqlite3.Error):
            self.conn.execute(f"DETACH DATABASE {PACKAGE_SCHEMA}")
        attach_active_package(self.conn, Path(self.base_settings.db_path))

    @property
    def can_install_app_updates(self) -> bool:
        """Solo la app instalada se actualiza a sí misma (no la carpeta de desarrollo)."""
        return self.updates_configured and is_installed_build()

    def check_app_update(self) -> AppUpdateStatus:
        """Consulta ``releases/latest`` (hilo de trabajo: hace una petición de red)."""
        return factory.build_app_updater(self.base_settings, APP_VERSION).check()

    def download_app_update(self, remote: RemoteRelease) -> Path:
        """Descarga y verifica (SHA-256 + firma Ed25519) el instalador nuevo."""
        return factory.build_app_updater(self.base_settings, APP_VERSION).download(remote)

    def run_signature_update(self, force: bool = False) -> UpdateResult:
        """Busca e instala firmas nuevas. Pensado para ejecutarse en un hilo de trabajo:
        abre (y cierra) su propia conexión."""
        if self.service is not None:
            # El servicio tiene su propia base de firmas: que busque también (sin esperar).
            with contextlib.suppress(ServiceError):
                self.service.update()
        conn = connect(self.base_settings.db_path, attach_package=False)
        try:
            return factory.build_signature_updater(self.base_settings, conn).update(force)
        finally:
            conn.close()

    # ---------------------------------------------------------------- red

    def run_network_scan(self) -> NetworkReport:
        """Inspector de red (hilo de trabajo: usa su propia conexión a la base)."""
        conn = connect(self.base_settings.db_path, attach_package=False)
        try:
            return NetworkInspector(conn).scan()
        finally:
            conn.close()

    def run_device_watch(self) -> DeviceCheck:
        """Vigilancia periódica de dispositivos nuevos (hilo de trabajo, conexión propia)."""
        conn = connect(self.base_settings.db_path, attach_package=False)
        try:
            return NetworkInspector(conn).check_devices()
        finally:
            conn.close()

    def rename_network_device(self, mac: str, name: str, network: str | None = None) -> int:
        return DeviceStore(self.conn).rename(mac, name, network)

    # ---------------------------------------------------------------- herramientas

    def protected_paths(self) -> list[Path]:
        """Carpetas de Mikael que el destructor nunca debe tocar (base, cuarentena, app)."""
        return factory.app_protected_paths(self.base_settings)

    def shred_problems(self, paths: list[Path]) -> list[str]:
        return shredder.check_targets(paths, self.protected_paths())

    def shred_paths(
        self,
        paths: list[Path],
        passes: int = 1,
        progress: shredder.Progress | None = None,
        should_stop: shredder.StopCheck | None = None,
    ) -> shredder.ShredResult:
        """Destructor de archivos (hilo de trabajo)."""
        return shredder.shred(
            paths,
            passes=passes,
            extra_protected=self.protected_paths(),
            progress=progress,
            should_stop=should_stop,
        )

    # ---------------------------------------------------------------- privacidad

    def camera_access(self) -> list[privacy_devices.AppAccess]:
        """Programas que usan o usaron la cámara y el micrófono (lectura del registro)."""
        return privacy_devices.read_access()

    def scan_sensitive(
        self,
        paths: list[Path] | None = None,
        progress: sensitive.Progress | None = None,
        should_stop: sensitive.StopCheck | None = None,
    ) -> list[sensitive.Finding]:
        """Busca datos sensibles en documentos (hilo de trabajo)."""
        targets = paths or sensitive.default_folders()
        return sensitive.scan([p for p in targets if p.exists()], progress, should_stop)

    def check_password(self, password: str) -> int:
        """Veces que aparece en filtraciones (hilo de trabajo: consulta Internet)."""
        return pwned.times_leaked(password)

    # ---------------------------------------------------------------- telemetría

    def telemetry_report(self) -> TelemetryReport:
        """Datos anónimos que se enviarían (solo si el usuario activó la telemetría)."""
        since = datetime.now(UTC) - timedelta(days=7)
        scans = sum(1 for s in self.history.list_scans(limit=10000) if s.started_at >= since)
        return TelemetryReport(
            install_id=self.preferences.install_id or new_install_id(),
            app_version=APP_VERSION,
            os=os_description(),
            signatures_version=self.signature_package_version() or 0,
            scans_7d=scans,
            threats_7d=self.history.count_threats_since(since),
        )

    def telemetry_due(self, now: datetime | None = None) -> bool:
        """Como mucho un envío al día, y solo con la telemetría activada."""
        prefs = self.preferences
        if not prefs.telemetry_enabled or not self.base_settings.firebase_project_id:
            return False
        if not prefs.telemetry_last_sent:
            return True
        try:
            last = datetime.fromisoformat(prefs.telemetry_last_sent)
        except ValueError:
            return True
        return (now or datetime.now(UTC)) - last >= timedelta(hours=24)

    def mark_telemetry_sent(self, when: datetime | None = None) -> None:
        stamp = (when or datetime.now(UTC)).isoformat()
        self.save_preferences(dataclasses.replace(self.preferences, telemetry_last_sent=stamp))

    def close(self) -> None:
        self.conn.close()
