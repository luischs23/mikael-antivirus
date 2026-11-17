from __future__ import annotations

import os
import threading
from collections.abc import Callable
from pathlib import Path

import pytest

from engine.detection import DetectionEngine, DetectionResult, Verdict
from engine.hash_analyzer import FileAccessError
from engine.quarantine import QuarantineError, QuarantineManager
from protection.handler import (
    ResponsePolicy,
    ThreatAction,
    ThreatEvent,
    ThreatHandler,
    ThreatSource,
    VerdictCache,
)
from tests.conftest import FAKE_MALWARE_BYTES, FAKE_MALWARE_NAME


@pytest.fixture
def events() -> list[ThreatEvent]:
    return []


@pytest.fixture
def handler(
    rt_engine: DetectionEngine, rt_quarantine: QuarantineManager, events: list[ThreatEvent]
) -> ThreatHandler:
    return ThreatHandler(rt_engine, rt_quarantine, on_event=events.append)


def recorder(killed: list[int]) -> Callable[[int], bool]:
    """Terminador falso que anota los PID que se le piden terminar."""

    def terminate(pid: int) -> bool:
        killed.append(pid)
        return True

    return terminate


def write(path: Path, data: bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


# ------------------------------------------------------------------ caché


def _result(name: str) -> DetectionResult:
    return DetectionResult(path=name, sha256="0" * 64, verdict=Verdict.CLEAN)


def test_cache_lru_eviction() -> None:
    cache = VerdictCache(max_size=2)
    a, b, c = ("a", 1, 1), ("b", 1, 1), ("c", 1, 1)
    cache.put(a, _result("a"))
    cache.put(b, _result("b"))
    assert cache.get(a) is not None  # "a" pasa a ser el más reciente
    cache.put(c, _result("c"))  # expulsa "b", el menos usado
    assert cache.get(b) is None
    assert cache.get(a) is not None and cache.get(c) is not None
    assert len(cache) == 2


def test_cache_key_changes_when_file_changes(tmp_path: Path) -> None:
    f = write(tmp_path / "a.txt", b"uno")
    key1 = VerdictCache.key_for(str(f))
    f.write_bytes(b"uno mas largo")
    assert VerdictCache.key_for(str(f)) != key1


def test_scan_uses_cache_until_file_changes(handler: ThreatHandler, tmp_path: Path) -> None:
    f = write(tmp_path / "notas.txt", b"hola")
    handler.scan(str(f))
    handler.scan(str(f))
    assert (handler.files_scanned, handler.cache_hits) == (1, 1)
    f.write_bytes(b"hola, contenido distinto")
    handler.scan(str(f))
    assert handler.files_scanned == 2


def test_scan_missing_file_raises(handler: ThreatHandler, tmp_path: Path) -> None:
    with pytest.raises(FileAccessError):
        handler.scan(str(tmp_path / "no-existe.exe"))


# ------------------------------------------------------------------ archivos


def test_clean_file_produces_no_event(
    handler: ThreatHandler, events: list[ThreatEvent], tmp_path: Path
) -> None:
    assert handler.handle_file(str(write(tmp_path / "a.txt", b"hola"))) is None
    assert events == []


def test_malicious_file_is_quarantined(
    handler: ThreatHandler,
    rt_quarantine: QuarantineManager,
    events: list[ThreatEvent],
    tmp_path: Path,
) -> None:
    f = write(tmp_path / "malo.bin", FAKE_MALWARE_BYTES)
    event = handler.handle_file(str(f))
    assert event is not None
    assert event.source is ThreatSource.FILE
    assert event.verdict is Verdict.MALICIOUS
    assert event.actions == (ThreatAction.QUARANTINED,)
    assert event.result.threat_names == [FAKE_MALWARE_NAME]
    assert event.quarantine_id is not None
    assert not f.exists()
    assert [e.id for e in rt_quarantine.list_entries()] == [event.quarantine_id]
    assert events == [event]


def test_suspicious_file_is_only_reported(handler: ThreatHandler, tmp_path: Path) -> None:
    f = write(tmp_path / "cv.pdf.exe", b"x")
    event = handler.handle_file(str(f))
    assert event is not None
    assert event.verdict is Verdict.SUSPICIOUS
    assert event.actions == (ThreatAction.REPORTED,)
    assert f.exists()


def test_policy_without_quarantine(
    rt_engine: DetectionEngine, rt_quarantine: QuarantineManager, tmp_path: Path
) -> None:
    handler = ThreatHandler(rt_engine, rt_quarantine, ResponsePolicy(quarantine_malicious=False))
    f = write(tmp_path / "malo.bin", FAKE_MALWARE_BYTES)
    event = handler.handle_file(str(f))
    assert event is not None and event.actions == (ThreatAction.REPORTED,)
    assert f.exists()


def test_without_quarantine_manager(rt_engine: DetectionEngine, tmp_path: Path) -> None:
    handler = ThreatHandler(rt_engine, quarantine=None)
    f = write(tmp_path / "malo.bin", FAKE_MALWARE_BYTES)
    event = handler.handle_file(str(f))
    assert event is not None and event.actions == (ThreatAction.REPORTED,)


def test_quarantine_failure_is_reported(
    handler: ThreatHandler,
    rt_quarantine: QuarantineManager,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def broken(_result: DetectionResult) -> None:
        raise QuarantineError("disco lleno")

    monkeypatch.setattr(rt_quarantine, "quarantine_result", broken)
    f = write(tmp_path / "malo.bin", FAKE_MALWARE_BYTES)
    event = handler.handle_file(str(f))
    assert event is not None
    assert event.actions == (ThreatAction.FAILED,)
    assert event.error == "disco lleno"
    assert f.exists()


def test_broken_callback_does_not_break_protection(
    rt_engine: DetectionEngine, tmp_path: Path
) -> None:
    def explode(_event: ThreatEvent) -> None:
        raise RuntimeError("fallo de la GUI")

    handler = ThreatHandler(rt_engine, on_event=explode)
    event = handler.handle_file(str(write(tmp_path / "cv.pdf.exe", b"x")))
    assert event is not None


def test_concurrent_use_from_many_threads(handler: ThreatHandler, tmp_path: Path) -> None:
    files = [write(tmp_path / f"f{i}.bin", FAKE_MALWARE_BYTES + bytes([i])) for i in range(20)]
    files.append(write(tmp_path / "malo.bin", FAKE_MALWARE_BYTES))
    errors: list[BaseException] = []

    def work(path: Path) -> None:
        try:
            handler.handle_file(str(path))
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=work, args=(f,)) for f in files]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    assert handler.files_scanned == len(files)
    assert not (tmp_path / "malo.bin").exists()


# ------------------------------------------------------------------ procesos


def test_malicious_process_is_terminated_then_quarantined(
    handler: ThreatHandler, tmp_path: Path
) -> None:
    exe = write(tmp_path / "malo.exe", FAKE_MALWARE_BYTES)
    killed: list[int] = []

    def terminate(pid: int) -> bool:
        killed.append(pid)
        return True

    event = handler.handle_process(1234, "malo.exe", str(exe), terminate)
    assert event is not None
    assert event.source is ThreatSource.PROCESS
    assert (event.pid, event.process_name) == (1234, "malo.exe")
    assert event.actions == (ThreatAction.PROCESS_TERMINATED, ThreatAction.QUARANTINED)
    assert killed == [1234]
    assert not exe.exists()


def test_failed_termination_skips_quarantine(handler: ThreatHandler, tmp_path: Path) -> None:
    exe = write(tmp_path / "malo.exe", FAKE_MALWARE_BYTES)
    event = handler.handle_process(99, "malo.exe", str(exe), lambda _pid: False)
    assert event is not None
    assert event.actions == (ThreatAction.FAILED, ThreatAction.REPORTED)
    assert event.error is not None and "PID 99" in event.error
    assert exe.exists()


def test_suspicious_process_is_not_terminated(handler: ThreatHandler, tmp_path: Path) -> None:
    exe = write(tmp_path / "foto.jpg.exe", b"x")
    killed: list[int] = []
    event = handler.handle_process(5, "foto.jpg.exe", str(exe), recorder(killed))
    assert event is not None
    assert event.actions == (ThreatAction.REPORTED,)
    assert killed == []


def test_clean_process(handler: ThreatHandler, tmp_path: Path) -> None:
    exe = write(tmp_path / "bueno.exe", b"programa normal")
    assert handler.handle_process(5, "bueno.exe", str(exe), lambda _p: True) is None


def test_no_termination_when_policy_disables_it(
    rt_engine: DetectionEngine, rt_quarantine: QuarantineManager, tmp_path: Path
) -> None:
    handler = ThreatHandler(
        rt_engine, rt_quarantine, ResponsePolicy(terminate_malicious_processes=False)
    )
    exe = write(tmp_path / "malo.exe", FAKE_MALWARE_BYTES)
    killed: list[int] = []
    event = handler.handle_process(7, "malo.exe", str(exe), recorder(killed))
    assert killed == []
    assert event is not None and ThreatAction.QUARANTINED in event.actions
    assert not os.path.exists(exe)
