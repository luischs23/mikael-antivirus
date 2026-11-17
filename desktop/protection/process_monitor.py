"""Vigilancia de procesos con psutil.

Cada ``interval`` segundos se toma la lista de procesos y se analizan los ejecutables
de los procesos **nuevos**. Un proceso se identifica por ``(pid, create_time)``:
Windows reutiliza los PID, así que el PID solo no basta.

Si el ejecutable es MALICIOSO: se termina el proceso (primero con ``terminate`` y, si
no responde, con ``kill``) y después se aísla el ``.exe`` (con el proceso vivo,
Windows no deja borrarlo).

Salvaguardas: nunca se termina el propio antivirus, su proceso padre, ni los procesos
especiales del sistema (PID 0 "Idle" y PID 4 "System").

¿Por qué sondeo y no eventos? Recibir eventos de creación de procesos en Windows
requiere WMI o un driver de kernel. El sondeo cada 2 s es simple y suficiente para
esta fase; un antivirus comercial usa un driver para *bloquear* el proceso antes de
que llegue a ejecutarse.
"""

from __future__ import annotations

import logging
import os
import threading
from collections.abc import Callable
from dataclasses import dataclass

import psutil

from engine.exclusions import ExclusionRules
from engine.hash_analyzer import FileAccessError
from protection.handler import ThreatEvent, ThreatHandler

logger = logging.getLogger(__name__)

DEFAULT_INTERVAL = 2.0
PROTECTED_PIDS = frozenset({0, 4})


@dataclass(frozen=True, slots=True)
class ProcessInfo:
    pid: int
    create_time: float
    name: str
    exe: str | None  # None si no hay permiso para verlo (procesos del sistema)

    @property
    def key(self) -> tuple[int, float]:
        return (self.pid, self.create_time)


def list_processes() -> list[ProcessInfo]:
    """Procesos actuales. Los datos inaccesibles quedan como ``None``/vacío."""
    processes: list[ProcessInfo] = []
    for proc in psutil.process_iter(["pid", "name", "exe", "create_time"], ad_value=None):
        info = proc.info
        processes.append(
            ProcessInfo(
                pid=int(info["pid"]),
                create_time=float(info["create_time"] or 0.0),
                name=str(info["name"] or "?"),
                exe=info["exe"] or None,
            )
        )
    return processes


def terminate_process(pid: int, timeout: float = 3.0) -> bool:
    """Termina un proceso. ``True`` si ya no está en ejecución."""
    try:
        proc = psutil.Process(pid)
        proc.terminate()
        try:
            proc.wait(timeout)
        except psutil.TimeoutExpired:
            proc.kill()  # no respondió: forzar
            proc.wait(timeout)
    except psutil.NoSuchProcess:
        return True  # ya había terminado
    except (psutil.AccessDenied, psutil.TimeoutExpired) as exc:
        logger.error("No se pudo terminar el PID %d: %s", pid, exc)
        return False
    return True


Lister = Callable[[], list[ProcessInfo]]
Terminator = Callable[[int], bool]


class ProcessMonitor:
    def __init__(
        self,
        handler: ThreatHandler,
        interval: float = DEFAULT_INTERVAL,
        scan_existing: bool = True,
        exclusions: ExclusionRules | None = None,
        lister: Lister = list_processes,
        terminator: Terminator = terminate_process,
    ) -> None:
        self._handler = handler
        self._interval = interval
        self._scan_existing = scan_existing
        self._exclusions = exclusions or ExclusionRules()
        self._lister = lister
        self._terminator = terminator
        self._seen: set[tuple[int, float]] = set()
        self._first_poll = True
        self._own_pids = {os.getpid(), os.getppid()}
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.processes_checked = 0

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        if self.is_running:
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="process-monitor", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout)
            self._thread = None

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                self.poll_once()
            except Exception:  # el hilo nunca debe morir
                logger.exception("Error inesperado en el monitor de procesos")
            self._stop.wait(self._interval)

    def poll_once(self) -> list[ThreatEvent]:
        """Revisa los procesos nuevos desde la última llamada."""
        current = self._lister()
        new = [p for p in current if p.key not in self._seen]
        self._seen = {p.key for p in current}  # olvidar los que ya terminaron

        if self._first_poll:
            self._first_poll = False
            if not self._scan_existing:
                return []

        events: list[ThreatEvent] = []
        for proc in new:
            if self._stop.is_set():
                break
            if not self._should_check(proc):
                continue
            assert proc.exe is not None
            self.processes_checked += 1
            try:
                event = self._handler.handle_process(
                    proc.pid, proc.name, proc.exe, self._terminator
                )
            except FileAccessError as exc:
                logger.debug("No se pudo analizar %s (PID %d): %s", proc.exe, proc.pid, exc)
                continue
            if event is not None:
                events.append(event)
        return events

    def _should_check(self, proc: ProcessInfo) -> bool:
        if proc.pid in PROTECTED_PIDS or proc.pid in self._own_pids:
            return False
        if not proc.exe:
            return False
        return not self._exclusions.is_excluded(proc.exe)
