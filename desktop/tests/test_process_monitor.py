from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from engine.detection import DetectionEngine
from engine.exclusions import ExclusionRules
from engine.quarantine import QuarantineManager
from protection.handler import ThreatAction, ThreatEvent, ThreatHandler
from protection.process_monitor import (
    ProcessInfo,
    ProcessMonitor,
    list_processes,
    terminate_process,
)
from tests.conftest import FAKE_MALWARE_BYTES


class FakeSystem:
    """Lista de procesos y terminador simulados (nunca toca procesos reales)."""

    def __init__(self) -> None:
        self.processes: list[ProcessInfo] = []
        self.terminated: list[int] = []
        self.can_terminate = True

    def lister(self) -> list[ProcessInfo]:
        return list(self.processes)

    def terminator(self, pid: int) -> bool:
        self.terminated.append(pid)
        if self.can_terminate:
            self.processes = [p for p in self.processes if p.pid != pid]
        return self.can_terminate


@pytest.fixture
def system() -> FakeSystem:
    return FakeSystem()


@pytest.fixture
def events() -> list[ThreatEvent]:
    return []


@pytest.fixture
def handler(
    rt_engine: DetectionEngine, rt_quarantine: QuarantineManager, events: list[ThreatEvent]
) -> ThreatHandler:
    return ThreatHandler(rt_engine, rt_quarantine, on_event=events.append)


def monitor_for(
    handler: ThreatHandler,
    system: FakeSystem,
    scan_existing: bool = True,
    exclusions: ExclusionRules | None = None,
) -> ProcessMonitor:
    return ProcessMonitor(
        handler,
        scan_existing=scan_existing,
        exclusions=exclusions,
        lister=system.lister,
        terminator=system.terminator,
    )


def exe(tmp_path: Path, name: str, data: bytes) -> str:
    path = tmp_path / name
    path.write_bytes(data)
    return str(path)


def test_malicious_process_is_killed_and_quarantined(
    handler: ThreatHandler, system: FakeSystem, tmp_path: Path
) -> None:
    bad = exe(tmp_path, "malo.exe", FAKE_MALWARE_BYTES)
    system.processes = [ProcessInfo(1000, 1.0, "malo.exe", bad)]
    [event] = monitor_for(handler, system).poll_once()
    assert system.terminated == [1000]
    assert event.actions == (ThreatAction.PROCESS_TERMINATED, ThreatAction.QUARANTINED)
    assert not os.path.exists(bad)


def test_existing_processes_can_be_skipped_on_start(
    handler: ThreatHandler, system: FakeSystem, tmp_path: Path
) -> None:
    bad = exe(tmp_path, "malo.exe", FAKE_MALWARE_BYTES)
    system.processes = [ProcessInfo(1000, 1.0, "viejo.exe", bad)]
    monitor = monitor_for(handler, system, scan_existing=False)
    assert monitor.poll_once() == []  # el que ya estaba se ignora
    assert monitor.processes_checked == 0

    system.processes.append(ProcessInfo(2000, 2.0, "nuevo.exe", bad))
    [event] = monitor.poll_once()  # el nuevo sí se analiza
    assert event.pid == 2000


def test_processes_are_checked_once(
    handler: ThreatHandler, system: FakeSystem, tmp_path: Path
) -> None:
    good = exe(tmp_path, "bueno.exe", b"programa normal")
    system.processes = [ProcessInfo(10, 1.0, "bueno.exe", good)]
    monitor = monitor_for(handler, system)
    monitor.poll_once()
    monitor.poll_once()
    assert monitor.processes_checked == 1


def test_reused_pid_is_checked_again(
    handler: ThreatHandler, system: FakeSystem, tmp_path: Path
) -> None:
    good = exe(tmp_path, "bueno.exe", b"programa normal")
    system.processes = [ProcessInfo(10, 1.0, "bueno.exe", good)]
    monitor = monitor_for(handler, system)
    monitor.poll_once()
    system.processes = [ProcessInfo(10, 99.0, "otro.exe", good)]  # mismo PID, otro proceso
    monitor.poll_once()
    assert monitor.processes_checked == 2
    assert handler.cache_hits == 1  # mismo ejecutable: se usa la caché


def test_protected_and_unknown_processes_are_skipped(
    handler: ThreatHandler, system: FakeSystem, tmp_path: Path
) -> None:
    bad = exe(tmp_path, "malo.exe", FAKE_MALWARE_BYTES)
    system.processes = [
        ProcessInfo(0, 0.0, "System Idle Process", bad),
        ProcessInfo(4, 0.0, "System", bad),
        ProcessInfo(os.getpid(), 1.0, "python.exe", bad),  # el propio antivirus
        ProcessInfo(os.getppid(), 1.0, "padre", bad),
        ProcessInfo(500, 1.0, "sin-permiso", None),  # exe no visible
    ]
    monitor = monitor_for(handler, system)
    assert monitor.poll_once() == []
    assert monitor.processes_checked == 0
    assert system.terminated == []


def test_excluded_executables_are_skipped(
    handler: ThreatHandler, system: FakeSystem, tmp_path: Path
) -> None:
    bad = exe(tmp_path, "malo.exe", FAKE_MALWARE_BYTES)
    system.processes = [ProcessInfo(1000, 1.0, "malo.exe", bad)]
    monitor = monitor_for(handler, system, exclusions=ExclusionRules.build(paths=[str(tmp_path)]))
    assert monitor.poll_once() == []
    assert os.path.exists(bad)


def test_unreadable_executable_does_not_crash(
    handler: ThreatHandler, system: FakeSystem, tmp_path: Path
) -> None:
    system.processes = [ProcessInfo(1000, 1.0, "fantasma.exe", str(tmp_path / "no-existe.exe"))]
    assert monitor_for(handler, system).poll_once() == []


def test_failed_termination(handler: ThreatHandler, system: FakeSystem, tmp_path: Path) -> None:
    bad = exe(tmp_path, "malo.exe", FAKE_MALWARE_BYTES)
    system.processes = [ProcessInfo(1000, 1.0, "malo.exe", bad)]
    system.can_terminate = False
    [event] = monitor_for(handler, system).poll_once()
    assert ThreatAction.FAILED in event.actions
    assert os.path.exists(bad)  # sigue en ejecución: no se puede aislar


def test_background_thread_polls(
    handler: ThreatHandler, system: FakeSystem, tmp_path: Path, events: list[ThreatEvent]
) -> None:
    bad = exe(tmp_path, "malo.exe", FAKE_MALWARE_BYTES)
    monitor = ProcessMonitor(
        handler, interval=0.05, lister=system.lister, terminator=system.terminator
    )
    monitor.start()
    try:
        assert monitor.is_running
        system.processes = [ProcessInfo(1000, 1.0, "malo.exe", bad)]
        deadline = time.monotonic() + 5
        while not events and time.monotonic() < deadline:
            time.sleep(0.05)
    finally:
        monitor.stop()
    assert not monitor.is_running
    assert len(events) == 1


# ------------------------------------------------------------------ psutil real


def test_list_processes_includes_this_process() -> None:
    me = [p for p in list_processes() if p.pid == os.getpid()]
    assert len(me) == 1
    assert me[0].exe is not None
    assert os.path.normcase(me[0].exe) == os.path.normcase(os.path.realpath(sys.executable)) or me[
        0
    ].name.lower().startswith("python")


def test_terminate_real_child_process() -> None:
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        assert terminate_process(child.pid) is True
        assert child.wait(timeout=5) is not None
    finally:
        if child.poll() is None:
            child.kill()


def test_terminate_missing_process_counts_as_done() -> None:
    assert terminate_process(2**22 + 3) is True  # PID que no existe
