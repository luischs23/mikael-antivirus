"""Orquestador de la protección en tiempo real.

Une el monitor de archivos y el de procesos con un único :class:`ThreatHandler`.
La GUI (Fase 6) solo necesitará: crear ``RealtimeProtection``, pasarle un callback
para los eventos y llamar a ``start()`` / ``stop()``.
"""

from __future__ import annotations

import logging
import os
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from types import TracebackType

from engine.exclusions import ExclusionRules
from engine.scan_targets import expand_env
from protection.file_monitor import DEFAULT_SETTLE_SECONDS, FileMonitor
from protection.handler import ThreatHandler
from protection.process_monitor import DEFAULT_INTERVAL, ProcessMonitor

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
            )

    @property
    def is_running(self) -> bool:
        return any(
            m is not None and m.is_running for m in (self.file_monitor, self.process_monitor)
        )

    def start(self) -> None:
        if self.file_monitor is not None:
            self.file_monitor.start()
        if self.process_monitor is not None:
            self.process_monitor.start()
        logger.info("Protección en tiempo real activada")

    def stop(self) -> None:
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
