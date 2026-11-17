from __future__ import annotations

import errno
import threading
import time
from pathlib import Path

import pytest

from engine.detection import DetectionEngine
from engine.exclusions import ExclusionRules
from engine.hash_analyzer import AccessErrorKind, FileAccessError
from engine.quarantine import QuarantineManager
from protection.file_monitor import Debouncer, FileMonitor
from protection.handler import ThreatAction, ThreatEvent, ThreatHandler
from tests.conftest import FAKE_MALWARE_BYTES

WAIT = 10.0  # segundos máximos para eventos reales del sistema de archivos


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def events() -> list[ThreatEvent]:
    return []


@pytest.fixture
def handler(
    rt_engine: DetectionEngine, rt_quarantine: QuarantineManager, events: list[ThreatEvent]
) -> ThreatHandler:
    return ThreatHandler(rt_engine, rt_quarantine, on_event=events.append)


def make_monitor(
    handler: ThreatHandler,
    clock: FakeClock,
    folder: Path,
    exclusions: ExclusionRules | None = None,
    max_file_size: int | None = None,
    max_retries: int = 5,
) -> FileMonitor:
    return FileMonitor(
        [str(folder)],
        handler,
        exclusions=exclusions,
        settle_seconds=1.0,
        max_file_size=max_file_size,
        max_retries=max_retries,
        clock=clock,
    )


# ------------------------------------------------------------------ debouncer


def test_debouncer_waits_for_quiet_period(clock: FakeClock) -> None:
    d = Debouncer(1.0, clock)
    d.touch("a")
    assert d.pop_due() == []
    clock.advance(0.6)
    d.touch("a")  # sigue escribiéndose: la espera se reinicia
    clock.advance(0.6)
    assert d.pop_due() == []
    clock.advance(0.5)
    assert d.pop_due() == ["a"]
    assert d.pop_due() == []  # no se entrega dos veces
    assert len(d) == 0


def test_debouncer_groups_many_events(clock: FakeClock) -> None:
    d = Debouncer(1.0, clock)
    for _ in range(500):  # p. ej. una descarga grande
        d.touch("descarga.exe")
    clock.advance(1.0)
    assert d.pop_due() == ["descarga.exe"]


def test_debouncer_schedule(clock: FakeClock) -> None:
    d = Debouncer(1.0, clock)
    d.schedule("a", 5.0)
    clock.advance(4.9)
    assert d.pop_due() == []
    clock.advance(0.2)
    assert d.pop_due() == ["a"]


# ------------------------------------------------------------------ lógica (sin watchdog)


def test_file_is_analyzed_after_settling(
    handler: ThreatHandler, clock: FakeClock, tmp_path: Path, events: list[ThreatEvent]
) -> None:
    monitor = make_monitor(handler, clock, tmp_path)
    f = tmp_path / "malo.bin"
    f.write_bytes(FAKE_MALWARE_BYTES)
    monitor.notify(str(f))
    assert monitor.process_pending() == 0  # aún no se asentó
    clock.advance(1.0)
    assert monitor.process_pending() == 1
    assert [e.actions for e in events] == [(ThreatAction.QUARANTINED,)]
    assert not f.exists()


def test_excluded_and_ignored_paths(
    handler: ThreatHandler, clock: FakeClock, tmp_path: Path
) -> None:
    rules = ExclusionRules.build(paths=[str(tmp_path / "propio")], patterns=["*.crdownload"])
    monitor = make_monitor(handler, clock, tmp_path, exclusions=rules)
    monitor.notify(str(tmp_path / "propio" / "base.db-wal"))
    monitor.notify(str(tmp_path / "descarga.exe.crdownload"))
    assert monitor.events_received == 0


def test_vanished_and_oversized_files_are_skipped(
    handler: ThreatHandler, clock: FakeClock, tmp_path: Path
) -> None:
    monitor = make_monitor(handler, clock, tmp_path, max_file_size=10)
    big = tmp_path / "grande.bin"
    big.write_bytes(FAKE_MALWARE_BYTES)  # 49 bytes > 10
    monitor.notify(str(big))
    monitor.notify(str(tmp_path / "temporal-ya-borrado.tmp"))
    monitor.notify(str(tmp_path))  # una carpeta
    clock.advance(1.0)
    assert monitor.process_pending() == 3
    assert handler.files_scanned == 0
    assert big.exists()


def test_locked_file_is_retried(
    handler: ThreatHandler,
    clock: FakeClock,
    tmp_path: Path,
    events: list[ThreatEvent],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    f = tmp_path / "malo.bin"
    f.write_bytes(FAKE_MALWARE_BYTES)
    real = handler.handle_file
    calls = {"n": 0}

    def flaky(path: str) -> ThreatEvent | None:
        calls["n"] += 1
        if calls["n"] < 3:  # bloqueado las dos primeras veces
            raise FileAccessError(path, AccessErrorKind.LOCKED, "en uso")
        return real(path)

    monkeypatch.setattr(handler, "handle_file", flaky)
    monitor = make_monitor(handler, clock, tmp_path)
    monitor.notify(str(f))
    clock.advance(1.0)
    monitor.process_pending()  # 1.er intento: bloqueado -> reintento en 0.5 s
    clock.advance(0.5)
    monitor.process_pending()  # 2.º intento: bloqueado -> reintento en 1 s
    clock.advance(0.5)
    assert monitor.process_pending() == 0  # todavía no toca
    clock.advance(0.5)
    monitor.process_pending()  # 3.er intento: éxito
    assert calls["n"] == 3
    assert len(events) == 1


def test_retries_are_limited(
    handler: ThreatHandler, clock: FakeClock, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    f = tmp_path / "a.bin"
    f.write_bytes(b"x")
    calls = {"n": 0}

    def always_locked(path: str) -> None:
        calls["n"] += 1
        raise FileAccessError(path, AccessErrorKind.LOCKED, "en uso")

    monkeypatch.setattr(handler, "handle_file", always_locked)
    monitor = make_monitor(handler, clock, tmp_path, max_retries=2)
    monitor.notify(str(f))
    for _ in range(10):
        clock.advance(20)
        monitor.process_pending()
    assert calls["n"] == 3  # intento inicial + 2 reintentos


def test_non_retryable_errors_are_dropped(
    handler: ThreatHandler, clock: FakeClock, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    f = tmp_path / "a.bin"
    f.write_bytes(b"x")
    calls = {"n": 0}

    def io_error(path: str) -> None:
        calls["n"] += 1
        raise FileAccessError(path, AccessErrorKind.IO_ERROR, str(errno.EIO))

    monkeypatch.setattr(handler, "handle_file", io_error)
    monitor = make_monitor(handler, clock, tmp_path)
    monitor.notify(str(f))
    for _ in range(3):
        clock.advance(20)
        monitor.process_pending()
    assert calls["n"] == 1


# ------------------------------------------------------------------ watchdog real

LiveSetup = tuple[FileMonitor, Path, list[ThreatEvent], threading.Event]


def _wait_for(condition: threading.Event) -> None:
    assert condition.wait(WAIT), "no llegó el evento a tiempo"


@pytest.fixture
def live(rt_engine: DetectionEngine, rt_quarantine: QuarantineManager, tmp_path: Path) -> LiveSetup:
    watched = tmp_path / "vigilada"
    watched.mkdir()
    events: list[ThreatEvent] = []
    arrived = threading.Event()

    def on_event(event: ThreatEvent) -> None:
        events.append(event)
        arrived.set()

    handler = ThreatHandler(rt_engine, rt_quarantine, on_event=on_event)
    monitor = FileMonitor(
        [str(watched), str(tmp_path / "no-existe")],
        handler,
        exclusions=ExclusionRules.build(patterns=["*.crdownload"]),
        settle_seconds=0.3,
    )
    return monitor, watched, events, arrived


def test_live_new_file_is_quarantined(live: LiveSetup) -> None:
    monitor, watched, events, arrived = live
    monitor.start()
    try:
        assert monitor.watched == [str(watched)]  # la carpeta inexistente se ignoró
        assert monitor.is_running
        sub = watched / "sub" / "dir"
        sub.mkdir(parents=True)  # la vigilancia es recursiva
        (sub / "malo.bin").write_bytes(FAKE_MALWARE_BYTES)
        _wait_for(arrived)
    finally:
        monitor.stop()
    assert not monitor.is_running
    assert events[0].actions == (ThreatAction.QUARANTINED,)
    assert not (sub / "malo.bin").exists()


def test_live_completed_download_is_detected_on_rename(live: LiveSetup) -> None:
    monitor, watched, events, arrived = live
    monitor.start()
    try:
        partial = watched / "factura.exe.crdownload"
        partial.write_bytes(FAKE_MALWARE_BYTES)  # se ignora mientras "se descarga"
        time.sleep(0.8)
        assert events == []
        partial.rename(watched / "factura.exe")  # el navegador termina la descarga
        _wait_for(arrived)
    finally:
        monitor.stop()
    assert events[0].path.endswith("factura.exe")


def test_stop_is_idempotent(live: LiveSetup) -> None:
    monitor = live[0]
    monitor.stop()  # sin haber arrancado
    monitor.start()
    monitor.start()  # arrancar dos veces no crea dos hilos
    monitor.stop()
    monitor.stop()
    assert not monitor.is_running
