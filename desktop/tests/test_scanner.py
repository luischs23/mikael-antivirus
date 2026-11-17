from __future__ import annotations

import errno
import os
import sys
import threading
from pathlib import Path
from typing import Any

import pytest

from engine import hash_analyzer
from engine.detection import DetectionEngine
from engine.exclusions import ExclusionRules
from engine.hash_analyzer import to_long_path
from engine.scan_targets import ScanTarget, ScanType
from engine.scanner import IssueKind, Scanner, ScanOptions, ScanPhase, ScanProgress
from tests.conftest import FAKE_MALWARE_BYTES, FAKE_MALWARE_NAME


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    """Carpeta con 3 archivos limpios y 1 'malware' falso anidado."""
    root = tmp_path / "escaneo"
    (root / "docs" / "sub").mkdir(parents=True)
    (root / "a.txt").write_text("a", encoding="utf-8")
    (root / "docs" / "b.txt").write_text("b", encoding="utf-8")
    (root / "docs" / "sub" / "c.txt").write_text("c", encoding="utf-8")
    (root / "docs" / "sub" / "malo.exe").write_bytes(FAKE_MALWARE_BYTES)
    return root


def test_scan_folder_finds_nested_threat(engine: DetectionEngine, tree: Path) -> None:
    report = Scanner(engine).scan([tree])
    assert report.files_scanned == 4
    assert len(report.threats) == 1
    assert report.threats[0].path == str(tree / "docs" / "sub" / "malo.exe")
    assert report.threats[0].threat_names == [FAKE_MALWARE_NAME]
    assert report.issues == []
    assert report.finished_at is not None
    assert not report.cancelled


def test_scan_single_file(engine: DetectionEngine, fake_malware: Path) -> None:
    report = Scanner(engine).scan([fake_malware])
    assert report.files_scanned == 1
    assert len(report.threats) == 1


def test_scan_multiple_targets(engine: DetectionEngine, tree: Path, fake_malware: Path) -> None:
    report = Scanner(engine).scan([tree, fake_malware])
    assert report.files_scanned == 5
    assert len(report.threats) == 2


def test_scan_empty_folder(engine: DetectionEngine, tmp_path: Path) -> None:
    report = Scanner(engine).scan([tmp_path])
    assert report.files_scanned == 0
    assert report.threats == []


def test_missing_target_is_reported_not_raised(engine: DetectionEngine, tmp_path: Path) -> None:
    report = Scanner(engine).scan([tmp_path / "no-existe"])
    assert report.files_scanned == 0
    assert [i.kind for i in report.issues] == [IssueKind.NOT_FOUND]


def test_too_large_files_are_skipped(engine: DetectionEngine, tree: Path) -> None:
    (tree / "grande.bin").write_bytes(b"x" * 100)
    report = Scanner(engine, ScanOptions(max_file_size=64)).scan([tree])  # malo.exe = 49 B
    assert report.files_scanned == 4
    assert [i.kind for i in report.skipped] == [IssueKind.TOO_LARGE]
    assert report.errors == []


def test_unreadable_file_does_not_stop_scan(
    engine: DetectionEngine, tree: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_open = open

    def flaky_open(file: Any, *args: Any, **kwargs: Any) -> Any:
        if str(file).endswith("b.txt"):
            raise PermissionError(errno.EACCES, "Acceso denegado")
        return real_open(file, *args, **kwargs)

    monkeypatch.setattr(hash_analyzer, "open", flaky_open, raising=False)
    report = Scanner(engine).scan([tree])
    assert report.files_scanned == 3
    assert len(report.threats) == 1
    assert len(report.errors) == 1
    assert report.errors[0].kind is IssueKind.PERMISSION_DENIED
    assert report.errors[0].path.endswith("b.txt")


def test_unreadable_directory_does_not_stop_scan(
    engine: DetectionEngine, tree: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_scandir = os.scandir

    def flaky_scandir(path: Any) -> Any:
        if str(path).endswith("docs"):
            raise PermissionError(errno.EACCES, "Acceso denegado")
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", flaky_scandir)
    report = Scanner(engine).scan([tree])
    assert report.files_scanned == 1  # solo a.txt
    assert [i.kind for i in report.errors] == [IssueKind.PERMISSION_DENIED]


def test_progress_callback(engine: DetectionEngine, tree: Path) -> None:
    events: list[ScanProgress] = []
    Scanner(engine).scan([tree], on_progress=events.append)
    assert [e.files_done for e in events] == [1, 2, 3, 4]
    assert {e.phase for e in events} == {ScanPhase.SCANNING}
    assert events[-1].threats_found == 1
    assert events[-1].files_total is None  # sin estimate_total no hay total
    assert events[-1].percent is None


def test_progress_with_estimate_reaches_100_percent(engine: DetectionEngine, tree: Path) -> None:
    events: list[ScanProgress] = []
    report = Scanner(engine, ScanOptions(estimate_total=True)).scan(
        [tree], on_progress=events.append
    )
    phases = [e.phase for e in events]
    # Primero todas las de conteo, luego todas las de escaneo.
    assert phases == [ScanPhase.COUNTING] * 4 + [ScanPhase.SCANNING] * 4
    assert events[3].files_total == 4
    scanning = events[4:]
    assert all(e.files_total == 4 for e in scanning)
    assert scanning[-1].percent == pytest.approx(100.0)
    assert scanning[-1].bytes_done == scanning[-1].bytes_total == report.bytes_processed
    assert report.files_total == 4


def test_progress_interval_throttles_but_flushes_last(engine: DetectionEngine, tree: Path) -> None:
    events: list[ScanProgress] = []
    Scanner(engine, ScanOptions(progress_interval=3600)).scan([tree], on_progress=events.append)
    # El primero se envía de inmediato; el último se garantiza con flush().
    assert [e.files_done for e in events] == [1, 4]


def test_bytes_processed(engine: DetectionEngine, tree: Path) -> None:
    report = Scanner(engine).scan([tree])
    expected = sum(p.stat().st_size for p in tree.rglob("*") if p.is_file())
    assert report.bytes_processed == expected


def test_cancel_during_counting(engine: DetectionEngine, tree: Path) -> None:
    cancel = threading.Event()

    def stop(p: ScanProgress) -> None:
        if p.phase is ScanPhase.COUNTING:
            cancel.set()

    report = Scanner(engine, ScanOptions(estimate_total=True)).scan(
        [tree], on_progress=stop, cancel=cancel
    )
    assert report.cancelled
    assert report.files_scanned == 0


# ------------------------------------------------------------------ exclusiones


def test_excluded_folder_is_pruned(
    engine: DetectionEngine, tree: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    visited: list[str] = []
    real_scandir = os.scandir

    def spy_scandir(path: Any) -> Any:
        visited.append(str(path))
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", spy_scandir)
    rules = ExclusionRules.build(paths=[str(tree / "docs")])
    report = Scanner(engine, ScanOptions(exclusions=rules)).scan([tree])
    assert report.files_scanned == 1  # solo a.txt
    assert report.threats == []
    assert report.excluded_count == 1  # la carpeta, no cada archivo
    assert not any(v.endswith("docs") or "sub" in v for v in visited)  # no entró


def test_excluded_by_pattern(engine: DetectionEngine, tree: Path) -> None:
    rules = ExclusionRules.build(patterns=["*.exe"])
    report = Scanner(engine, ScanOptions(exclusions=rules)).scan([tree])
    assert report.files_scanned == 3
    assert report.threats == []
    assert report.excluded_count == 1


def test_excluded_target_itself(engine: DetectionEngine, tree: Path) -> None:
    rules = ExclusionRules.build(paths=[str(tree)])
    report = Scanner(engine, ScanOptions(exclusions=rules)).scan([tree])
    assert report.files_scanned == 0
    assert report.excluded_count == 1


def test_estimate_respects_exclusions(engine: DetectionEngine, tree: Path) -> None:
    rules = ExclusionRules.build(patterns=["*.txt"])
    report = Scanner(engine, ScanOptions(exclusions=rules, estimate_total=True)).scan([tree])
    assert report.files_total == 1
    assert report.files_scanned == 1
    assert report.excluded_count == 3  # contados una sola vez, no en el conteo previo


# ------------------------------------------------------------------ profundidad y solapes


@pytest.mark.parametrize(("depth", "expected"), [(0, 1), (1, 2), (2, 4), (None, 4)])
def test_max_depth(engine: DetectionEngine, tree: Path, depth: int | None, expected: int) -> None:
    report = Scanner(engine).scan([ScanTarget(str(tree), depth)])
    assert report.files_scanned == expected


def test_nested_target_under_unlimited_is_dropped(engine: DetectionEngine, tree: Path) -> None:
    report = Scanner(engine).scan([tree, tree / "docs", str(tree).upper()])
    assert report.files_scanned == 4
    assert len(report.targets) == 1


def test_overlapping_targets_do_not_scan_twice(engine: DetectionEngine, tree: Path) -> None:
    targets = [ScanTarget(str(tree), 2), ScanTarget(str(tree / "docs"))]
    report = Scanner(engine).scan(targets)
    assert len(report.targets) == 2
    assert report.files_scanned == 4
    assert len(report.threats) == 1


def test_scan_type_is_recorded(engine: DetectionEngine, tree: Path) -> None:
    report = Scanner(engine).scan([tree], scan_type=ScanType.QUICK)
    assert report.scan_type is ScanType.QUICK


def test_cancel_stops_scan(engine: DetectionEngine, tree: Path) -> None:
    cancel = threading.Event()

    def cancel_after_first(_: ScanProgress) -> None:
        cancel.set()

    report = Scanner(engine).scan([tree], on_progress=cancel_after_first, cancel=cancel)
    assert report.cancelled
    assert report.files_scanned == 1
    assert report.finished_at is not None


def _make_symlink(link: Path, target: Path) -> None:
    try:
        link.symlink_to(target, target_is_directory=target.is_dir())
    except OSError as exc:  # en Windows requiere modo desarrollador o admin
        pytest.skip(f"No se pueden crear symlinks aquí: {exc}")


def test_symlinks_are_skipped_by_default(engine: DetectionEngine, tree: Path) -> None:
    _make_symlink(tree / "enlace.exe", tree / "docs" / "sub" / "malo.exe")
    report = Scanner(engine).scan([tree])
    assert report.files_scanned == 4
    assert [i.kind for i in report.skipped] == [IssueKind.SYMLINK_SKIPPED]


def test_symlink_loop_is_safe_when_following(engine: DetectionEngine, tree: Path) -> None:
    _make_symlink(tree / "docs" / "bucle", tree)  # apunta a su propio ancestro
    report = Scanner(engine, ScanOptions(follow_symlinks=True)).scan([tree])
    assert report.files_scanned == 4  # termina y no repite archivos


@pytest.mark.skipif(sys.platform != "win32", reason="junctions solo existen en Windows")
def test_junctions_are_skipped(engine: DetectionEngine, tree: Path) -> None:
    import _winapi  # crear junctions no requiere privilegios de administrador

    _winapi.CreateJunction(str(tree / "docs"), str(tree / "junction"))
    report = Scanner(engine).scan([tree])
    assert report.files_scanned == 4
    assert [i.kind for i in report.skipped] == [IssueKind.SYMLINK_SKIPPED]


@pytest.mark.skipif(sys.platform != "win32", reason="solo Windows")
def test_scan_folder_with_long_paths(engine: DetectionEngine, tmp_path: Path) -> None:
    deep = tmp_path
    while len(str(deep)) < 300:
        deep = deep / ("nivel_" + "y" * 30)
    os.makedirs(to_long_path(deep))
    with open(to_long_path(deep / "malo.exe"), "wb") as fh:
        fh.write(FAKE_MALWARE_BYTES)

    report = Scanner(engine).scan([tmp_path])
    assert report.files_scanned == 1
    assert len(report.threats) == 1
    assert not report.threats[0].path.startswith("\\\\?\\")
