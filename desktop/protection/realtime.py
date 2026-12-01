"""Orquestador de la protección en tiempo real.

Une el monitor de archivos, el de procesos y el servidor AMSI (scripts) con un único
:class:`ThreatHandler`. La GUI solo necesita: crear ``RealtimeProtection``, pasarle un
callback para los eventos y llamar a ``start()`` / ``stop()``.

Si el servidor AMSI no puede arrancar (p. ej. otra ventana de Mikael ya lo tiene), se
registra el motivo en ``amsi_error`` y el resto de la protección sigue funcionando.
"""

from __future__ import annotations

import logging
import os
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import TracebackType

import psutil

from engine.exclusions import ExclusionRules
from engine.scan_targets import expand_env
from engine.system_safety import guarded
from protection.amsi_protocol import AmsiAction, AmsiRequest
from protection.amsi_server import AmsiServer, AmsiServerError
from protection.decoys import DecoyManager
from protection.file_monitor import DEFAULT_SETTLE_SECONDS, FileMonitor
from protection.handler import ScriptSample, ThreatHandler
from protection.process_monitor import DEFAULT_INTERVAL, ProcessMonitor, terminate_process
from protection.ransomware import RansomwareGuard, suspend_process
from protection.ransomware_signals import DEFAULT_THRESHOLD, DEFAULT_WINDOW_SECONDS

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class RealtimeConfig:
    watch_paths: tuple[str, ...] = ()
    watch_files: bool = True
    watch_processes: bool = True
    settle_seconds: float = DEFAULT_SETTLE_SECONDS
    process_interval: float = DEFAULT_INTERVAL
    scan_running_on_start: bool = True
    max_file_size: int | None = None
    exclusions: ExclusionRules = field(default_factory=ExclusionRules)
    # Scripts por AMSI (PowerShell, macros...). La DLL debe estar registrada en Windows
    # ("amsi install"); sin ella, el servidor escucha pero nadie le pregunta.
    watch_scripts: bool = False
    amsi_pipe_name: str | None = None  # None = la del usuario actual (pruebas: otra)
    # Anti-ransomware por comportamiento (desactivado salvo que se pida: crea señuelos).
    watch_ransomware: bool = False
    ransomware_folders: tuple[str, ...] = ()
    ransomware_decoys: bool = True
    ransomware_threshold: int = DEFAULT_THRESHOLD
    ransomware_window: float = DEFAULT_WINDOW_SECONDS
    decoy_manifest: Path | None = None  # sin manifiesto no hay señuelos
    # Servicio de Windows (SYSTEM): nunca congelar ni terminar procesos del sistema y no
    # escribir ni borrar señuelos a través de enlaces (ver engine/system_safety.py).
    system_mode: bool = False


def process_name(pid: int | None) -> str | None:
    if pid is None:
        return None
    try:
        return str(psutil.Process(pid).name())
    except (psutil.Error, OSError):
        return None


def expand_watch_paths(templates: Iterable[str], env: Mapping[str, str] | None = None) -> list[str]:
    """Expande ``%VARIABLES%`` y descarta duplicados (sin importar mayúsculas)."""
    environment = os.environ if env is None else env
    result: dict[str, str] = {}
    for template in templates:
        path = expand_env(template, environment) if "%" in template else template
        if path:
            result.setdefault(os.path.normcase(os.path.abspath(path)), path)
    return list(result.values())


class RealtimeProtection:
    def __init__(self, handler: ThreatHandler, config: RealtimeConfig) -> None:
        self.handler = handler
        self.config = config
        self.file_monitor: FileMonitor | None = None
        self.process_monitor: ProcessMonitor | None = None
        system = config.system_mode
        terminate = guarded(terminate_process, "terminar") if system else terminate_process
        if config.watch_files:
            self.file_monitor = FileMonitor(
                config.watch_paths,
                handler,
                exclusions=config.exclusions,
                settle_seconds=config.settle_seconds,
                max_file_size=config.max_file_size,
            )
        if config.watch_processes:
            self.process_monitor = ProcessMonitor(
                handler,
                interval=config.process_interval,
                scan_existing=config.scan_running_on_start,
                exclusions=config.exclusions,
                terminator=terminate,
            )
        self.amsi_server: AmsiServer | None = None
        self.amsi_error: str | None = None
        if config.watch_scripts:
            self.amsi_server = AmsiServer(self._on_script, pipe_name=config.amsi_pipe_name)
        self.ransomware: RansomwareGuard | None = None
        if config.watch_ransomware:
            decoys = (
                DecoyManager(config.decoy_manifest, config.ransomware_folders, strict=system)
                if config.ransomware_decoys and config.decoy_manifest is not None
                else None
            )
            self.ransomware = RansomwareGuard(
                handler,
                config.ransomware_folders,
                decoys=decoys,
                threshold=config.ransomware_threshold,
                window=config.ransomware_window,
                exclusions=config.exclusions,
                suspend=guarded(suspend_process, "congelar") if system else suspend_process,
                terminate=terminate,
            )

    @property
    def is_running(self) -> bool:
        return any(
            m is not None and m.is_running
            for m in (self.file_monitor, self.process_monitor, self.amsi_server, self.ransomware)
        )

    @property
    def scripts_protected(self) -> bool:
        return self.amsi_server is not None and self.amsi_server.is_running

    @property
    def ransomware_protected(self) -> bool:
        return self.ransomware is not None and self.ransomware.is_running

    def start(self) -> None:
        if self.file_monitor is not None:
            self.file_monitor.start()
        if self.process_monitor is not None:
            self.process_monitor.start()
        if self.amsi_server is not None:
            try:
                self.amsi_server.start()
            except AmsiServerError as exc:
                self.amsi_error = str(exc)
                logger.warning("Protección de scripts (AMSI) desactivada: %s", exc)
        if self.ransomware is not None:
            self.ransomware.start()
        logger.info("Protección en tiempo real activada")

    def _on_script(self, request: AmsiRequest, pid: int | None) -> AmsiAction:
        if not request.content:  # "amsi status" comprueba así que el servidor responde
            return AmsiAction.ALLOW
        verdict = self.handler.handle_script(
            ScriptSample(
                content=request.content,
                app_name=request.app_name,
                content_name=request.content_name,
                pid=pid,
                process_name=process_name(pid),
            )
        )
        if verdict.blocked:
            return AmsiAction.BLOCK
        return AmsiAction.REPORTED if verdict.result.is_threat else AmsiAction.ALLOW

    def stop(self) -> None:
        if self.ransomware is not None:
            self.ransomware.stop()
        if self.amsi_server is not None:
            self.amsi_server.stop()
        if self.process_monitor is not None:
            self.process_monitor.stop()
        if self.file_monitor is not None:
            self.file_monitor.stop()
        logger.info("Protección en tiempo real detenida")

    def __enter__(self) -> RealtimeProtection:
        self.start()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.stop()
