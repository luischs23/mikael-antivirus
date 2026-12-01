"""La protección que ejecuta el servicio y las órdenes que acepta.

``ProtectionHost`` no sabe nada de Windows Services ni de tuberías: recibe órdenes
(``handle``) y gestiona la protección en tiempo real con los datos del equipo
(``ProgramData``). Así se puede probar entero sin instalar nada.

Quién puede hacer qué (ver ``service.protocol``):

* **Cualquier usuario:** estado, avisos, reforzar la configuración, reanudar la
  protección, terminar un proceso congelado, ver/verificar/borrar la cuarentena y
  buscar firmas nuevas.
* **Administrador (elevado):** pausar la protección, debilitar la configuración,
  reanudar un proceso congelado y restaurar desde la cuarentena.
"""

from __future__ import annotations

import dataclasses
import logging
import sqlite3
import sys
import threading
import uuid
from collections import deque
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from config.settings import DESKTOP_DIR, Settings, is_frozen, load_settings
from core import factory
from database.db import connect
from database.preferences import PreferencesStore
from engine.history import History
from engine.quarantine import QuarantineError, QuarantineManager
from engine.signatures import SignatureStore
from engine.system_safety import system_roots
from protection.handler import ThreatEvent, ThreatHandler
from protection.ransomware import GuardError
from protection.realtime import RealtimeConfig, RealtimeProtection
from service import protocol
from service.paths import UserProfile, expand_for_profiles, machine_data_dir, user_profiles
from service.pipe import ClientInfo
from service.protocol import NEEDS_ADMIN, ServiceError
from updater.signature_updater import UpdateError
from version import __version__

logger = logging.getLogger(__name__)

MAX_EVENTS = 500
FIRST_UPDATE_DELAY = 120.0  # segundos tras arrancar (no competir con el inicio de Windows)

ProtectionFactory = Callable[[ThreatHandler, RealtimeConfig], RealtimeProtection]
Command = Callable[["ProtectionHost", dict[str, Any], ClientInfo], dict[str, Any]]


def machine_settings(data_dir: Path | None = None) -> Settings:
    """``settings.toml`` con los datos en ``ProgramData`` (o en ``data_dir``)."""
    root = data_dir or machine_data_dir()
    return dataclasses.replace(
        load_settings(),
        db_path=root / "mikael.db",
        quarantine_dir=root / "quarantine",
        quarantine_key_file=root / "quarantine.key",
        decoy_manifest=root / "decoys.json",
    )


def program_dir() -> Path:
    return Path(sys.executable).parent if is_frozen() else DESKTOP_DIR


class ProtectionHost:
    def __init__(
        self,
        settings: Settings,
        *,
        system_mode: bool = True,
        profiles: Callable[[], list[UserProfile]] = user_profiles,
        protection_factory: ProtectionFactory = RealtimeProtection,
        auto_updates: bool = True,
    ) -> None:
        self._base = settings
        self._system_mode = system_mode
        self._profiles = profiles
        self._factory = protection_factory
        self._auto_updates = auto_updates
        self._lock = threading.RLock()
        self._db_lock = threading.Lock()
        self._conn = connect(settings.db_path, check_same_thread=False)
        self._prefs_store = PreferencesStore(self._conn)
        self.preferences = self._prefs_store.load()
        self._history = History(self._conn)
        self._protection: RealtimeProtection | None = None
        self._protection_conn: sqlite3.Connection | None = None
        self._events: deque[tuple[int, dict[str, Any]]] = deque(maxlen=MAX_EVENTS)
        self._seq = 0
        self.boot_id = uuid.uuid4().hex
        self.started_at = datetime.now(UTC)
        self.last_error = ""
        self.last_update = ""
        self.self_protection: dict[str, bool] = {}
        self._stop = threading.Event()
        self._update_now = threading.Event()
        self._manual_update = False
        self._updater: threading.Thread | None = None

    # ------------------------------------------------------------ ciclo de vida

    def start(self) -> None:
        if self.preferences.realtime_enabled:
            with self._lock:
                self._start_protection()
        if self._auto_updates:
            self._updater = threading.Thread(target=self._update_loop, name="updates", daemon=True)
            self._updater.start()

    def stop(self) -> None:
        self._stop.set()
        self._update_now.set()
        with self._lock:
            self._stop_protection()
        if self._updater is not None:
            self._updater.join(10)
        with self._db_lock:
            self._conn.close()

    @property
    def is_protecting(self) -> bool:
        return self._protection is not None

    @property
    def protection(self) -> RealtimeProtection | None:
        return self._protection

    def settings(self) -> Settings:
        return factory.apply_preferences(self._base, self.preferences)

    def realtime_config(self, settings: Settings) -> RealtimeConfig:
        """Como en la app, pero con las carpetas de TODOS los usuarios del equipo. AMSI
        (scripts) sigue en la app de cada usuario: su tubería es por usuario."""
        config = factory.build_realtime_config(settings, watch_scripts=False)
        profiles = self._profiles()
        return dataclasses.replace(
            config,
            watch_paths=tuple(expand_for_profiles(settings.realtime_watch, profiles)),
            ransomware_folders=tuple(expand_for_profiles(settings.ransomware_folders, profiles)),
            system_mode=self._system_mode,
        )

    def _start_protection(self) -> None:
        if self._protection is not None:
            return
        settings = self.settings()
        conn = connect(settings.db_path, check_same_thread=False)
        try:
            engine, warnings = factory.build_detection_engine(settings, SignatureStore(conn))
            for warning in warnings:
                logger.warning(warning)
            policy = factory.build_response_policy(settings)
            if self._system_mode:
                roots = (*system_roots(), str(program_dir()))
                policy = dataclasses.replace(policy, protected_roots=roots)
            manager = (
                QuarantineManager.open(
                    conn,
                    settings.quarantine_dir,
                    settings.quarantine_key_file,
                    verified_delete=self._system_mode,
                )
                if policy.quarantine_malicious
                else None
            )
            handler = ThreatHandler(engine, manager, policy, on_event=self._on_event)
            protection = self._factory(handler, self.realtime_config(settings))
            protection.start()
        except Exception as exc:
            conn.close()
            self.last_error = f"No se pudo iniciar la protección: {exc}"
            logger.exception("No se pudo iniciar la protección")
            return
        self.last_error = ""
        self._protection, self._protection_conn = protection, conn
        logger.info("Protección activa")

    def _stop_protection(self) -> None:
        if self._protection is None:
            return
        self._protection.stop()
        self._protection = None
        if self._protection_conn is not None:
            self._protection_conn.close()
            self._protection_conn = None
        logger.info("Protección detenida")

    def _restart_protection(self) -> None:
        with self._lock:
            self._stop_protection()
            if self.preferences.realtime_enabled:
                self._start_protection()

    # ------------------------------------------------------------ eventos

    def _on_event(self, event: ThreatEvent) -> None:
        """Lo llaman los hilos de los monitores: guardar y poner en la cola de avisos."""
        try:
            with self._db_lock:
                self._history.record_threat(
                    event.result,
                    event.origin,
                    action=",".join(a.value for a in event.actions),
                    detected_at=event.timestamp,
                )
        except sqlite3.Error:
            logger.exception("No se pudo guardar el evento en el historial")
        with self._lock:
            self._seq += 1
            self._events.append((self._seq, protocol.event_to_dict(event)))

    def events_since(self, since: int, boot_id: str = "") -> dict[str, Any]:
        """Avisos posteriores a ``since``. Si el servicio se reinició (``boot_id``
        distinto), se envían todos los que tenga."""
        with self._lock:
            start = since if boot_id == self.boot_id else 0
            events = [{"seq": seq, **data} for seq, data in self._events if seq > start]
            return {"boot_id": self.boot_id, "last": self._seq, "events": events}

    # ------------------------------------------------------------ actualizaciones

    @property
    def updates_configured(self) -> bool:
        return self._base.updates_enabled and bool(self._base.firebase_project_id)

    def _update_loop(self) -> None:
        interval = self._base.update_interval_hours * 3600
        self._update_now.wait(FIRST_UPDATE_DELAY)
        while not self._stop.is_set():
            self._update_now.clear()
            if self.preferences.auto_update or self._manual_update:
                self.update_signatures()
            self._update_now.wait(interval)

    def update_signatures(self) -> str:
        """Busca e instala firmas nuevas; si hay, reinicia la protección para usarlas."""
        self._manual_update = False
        if not self.updates_configured:
            return "Las actualizaciones no están configuradas."
        conn = connect(self._base.db_path, attach_package=False)
        try:
            result = factory.build_signature_updater(self._base, conn).update()
        except UpdateError as exc:
            self.last_update = f"No se pudo actualizar: {exc}"
            return self.last_update
        finally:
            conn.close()
        self.last_update = result.message
        if result.installed:
            self._restart_protection()
        return result.message

    # ------------------------------------------------------------ órdenes

    def handle(self, request: dict[str, Any], client: ClientInfo) -> dict[str, Any]:
        command = COMMANDS.get(str(request.get("cmd")))
        if command is None:
            return protocol.error(f"Orden desconocida: {request.get('cmd')!r}", "bad_request")
        return command(self, request, client)

    @staticmethod
    def require_admin(client: ClientInfo, what: str) -> None:
        if not client.admin:
            raise ServiceError(
                f"{what} requiere permisos de administrador (así un virus no puede hacerlo "
                "en tu nombre).",
                NEEDS_ADMIN,
            )

    def status(self, _request: dict[str, Any], _client: ClientInfo) -> dict[str, Any]:
        protection = self._protection
        monitor = protection.file_monitor if protection is not None else None
        with self._db_lock:
            store = SignatureStore(self._conn)
            signatures, package = store.count(), store.package_version()
        return protocol.ok(
            version=__version__,
            boot_id=self.boot_id,
            started_at=self.started_at.isoformat(),
            protecting=protection is not None,
            paused=not self.preferences.realtime_enabled,
            files=monitor is not None,
            processes=protection is not None and protection.process_monitor is not None,
            ransomware=protection is not None and protection.ransomware_protected,
            watched=list(monitor.watched) if monitor is not None else [],
            signatures=signatures,
            package=package,
            last_error=self.last_error,
            last_update=self.last_update,
            self_protection=self.self_protection,
            system_mode=self._system_mode,
        )

    def events(self, request: dict[str, Any], _client: ClientInfo) -> dict[str, Any]:
        since = request.get("since", 0)
        boot_id = str(request.get("boot_id", ""))
        return protocol.ok(**self.events_since(since if isinstance(since, int) else 0, boot_id))

    def _set_realtime(self, enabled: bool) -> None:
        with self._lock:
            self.preferences = dataclasses.replace(self.preferences, realtime_enabled=enabled)
            with self._db_lock:
                self._prefs_store.save(self.preferences)
            if enabled:
                self._start_protection()
            else:
                self._stop_protection()

    def pause(self, _request: dict[str, Any], client: ClientInfo) -> dict[str, Any]:
        self.require_admin(client, "Pausar la protección")
        self._set_realtime(False)
        logger.warning("Protección PAUSADA por %s", client.sid)
        return protocol.ok(protecting=False)

    def resume(self, _request: dict[str, Any], _client: ClientInfo) -> dict[str, Any]:
        self._set_realtime(True)
        return protocol.ok(protecting=self.is_protecting, error=self.last_error)

    def resolve(self, request: dict[str, Any], client: ClientInfo) -> dict[str, Any]:
        terminate = request.get("terminate") is not False  # por defecto, lo seguro
        if not terminate:
            self.require_admin(client, "Reanudar un proceso congelado")
        guard = self._protection.ransomware if self._protection is not None else None
        if guard is None:
            raise ServiceError("La protección anti-ransomware no está activa")
        try:
            resolution = guard.resolve(str(request.get("incident_id", "")), terminate)
        except GuardError as exc:
            raise ServiceError(str(exc)) from exc
        return protocol.ok(message=resolution.message, quarantine_id=resolution.quarantine_id)

    def get_config(self, _request: dict[str, Any], _client: ClientInfo) -> dict[str, Any]:
        return protocol.ok(config=protocol.protection_config(self.preferences))

    def set_config(self, request: dict[str, Any], client: ClientInfo) -> dict[str, Any]:
        data = request.get("config")
        if not isinstance(data, dict):
            raise ServiceError("Falta la configuración", protocol.BAD_REQUEST)
        with self._lock:
            old = self.preferences
            new = protocol.apply_protection_config(old, data)
            reasons = protocol.weakens(old, new)
            if reasons:
                self.require_admin(client, "Reducir la protección (" + ", ".join(reasons) + ")")
            if new == old:
                return protocol.ok(changed=False, config=protocol.protection_config(old))
            self.preferences = new
            with self._db_lock:
                self._prefs_store.save(new)
        self._restart_protection()
        if reasons:
            logger.warning("Protección reducida por %s: %s", client.sid, ", ".join(reasons))
        return protocol.ok(changed=True, config=protocol.protection_config(new))

    def quarantine(self, request: dict[str, Any], client: ClientInfo) -> dict[str, Any]:
        action = request.get("action")
        if action == "restore":
            self.require_admin(client, "Restaurar desde la cuarentena")
        s = self._base
        conn = connect(s.db_path, attach_package=False)
        try:
            manager = QuarantineManager.open(conn, s.quarantine_dir, s.quarantine_key_file)
            if action == "list":
                return protocol.ok(
                    entries=[protocol.entry_to_dict(e) for e in manager.list_entries()]
                )
            entry_id = str(request.get("id", ""))
            if action == "verify":
                return protocol.ok(entry=protocol.entry_to_dict(manager.verify(entry_id)))
            if action == "delete":
                return protocol.ok(entry=protocol.entry_to_dict(manager.delete(entry_id)))
            if action == "restore":
                destination = request.get("destination")
                path = manager.restore(
                    entry_id, destination=str(destination) if destination else None
                )
                return protocol.ok(path=str(path))
            raise ServiceError(f"Acción de cuarentena desconocida: {action!r}", "bad_request")
        except QuarantineError as exc:
            raise ServiceError(str(exc)) from exc
        finally:
            conn.close()

    def update(self, _request: dict[str, Any], _client: ClientInfo) -> dict[str, Any]:
        if not self.updates_configured:
            raise ServiceError("Las actualizaciones no están configuradas en este equipo.")
        self._manual_update = True
        if self._updater is not None and self._updater.is_alive():
            self._update_now.set()  # el hilo de actualizaciones se encarga
        else:
            threading.Thread(target=self.update_signatures, daemon=True).start()
        return protocol.ok(started=True)


COMMANDS: dict[str, Command] = {
    "status": ProtectionHost.status,
    "events": ProtectionHost.events,
    "pause": ProtectionHost.pause,
    "resume": ProtectionHost.resume,
    "resolve": ProtectionHost.resolve,
    "get_config": ProtectionHost.get_config,
    "set_config": ProtectionHost.set_config,
    "quarantine": ProtectionHost.quarantine,
    "update": ProtectionHost.update,
}
