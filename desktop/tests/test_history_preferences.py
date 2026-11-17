from __future__ import annotations

import dataclasses
import json
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from config.settings import load_settings
from core import factory
from database.preferences import Preferences, PreferencesStore
from engine.detection import Detection, DetectionResult, Verdict
from engine.history import History, ThreatOrigin
from engine.scan_targets import ScanType
from engine.scanner import ScanReport

T0 = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)


def _threat(path: str, verdict: Verdict = Verdict.MALICIOUS) -> DetectionResult:
    return DetectionResult(
        path=path,
        sha256="a" * 64,
        verdict=verdict,
        detections=(Detection("hash", "Test.X", verdict, "firma"),),
    )


def _report(threats: list[DetectionResult], start: datetime = T0) -> ScanReport:
    return ScanReport(
        targets=["C:\\Datos"],
        started_at=start,
        scan_type=ScanType.QUICK,
        finished_at=start + timedelta(seconds=42),
        files_scanned=100,
        threats=threats,
    )


# ------------------------------------------------------------------ historial


def test_record_and_list_scans(db_conn: sqlite3.Connection) -> None:
    history = History(db_conn)
    assert history.last_scan() is None
    first = history.record_scan(_report([]))
    second = history.record_scan(
        _report(
            [_threat("C:\\a.exe"), _threat("C:\\b.exe", Verdict.SUSPICIOUS)],
            T0 + timedelta(hours=1),
        ),
        actions={"C:\\a.exe": "quarantined"},
    )
    scans = history.list_scans()
    assert [s.id for s in scans] == [second, first]  # más reciente primero
    last = history.last_scan()
    assert last is not None
    assert (last.scan_type, last.files_scanned, last.threats_found) == ("quick", 100, 2)
    assert last.targets == ("C:\\Datos",)
    assert last.duration_seconds == 42

    threats = history.list_threats(scan_id=second)
    assert {(t.path, t.action) for t in threats} == {
        ("C:\\a.exe", "quarantined"),
        ("C:\\b.exe", "reported"),
    }
    assert all(t.source is ThreatOrigin.SCAN for t in threats)
    assert threats[0].threat_names == ("Test.X",)


def test_realtime_threats_and_counts(db_conn: sqlite3.Connection) -> None:
    history = History(db_conn)
    old = T0 - timedelta(days=30)
    history.record_threat(_threat("C:\\viejo.exe"), ThreatOrigin.REALTIME_FILE, detected_at=old)
    tid = history.record_threat(
        _threat("C:\\nuevo.exe"),
        ThreatOrigin.REALTIME_PROCESS,
        "process_terminated,quarantined",
        T0,
    )
    assert history.count_threats_since(T0 - timedelta(days=7)) == 1
    history.update_threat_action(tid, "quarantined")
    latest = history.list_threats(limit=1)[0]
    assert (latest.id, latest.action, latest.scan_id) == (tid, "quarantined", None)
    assert latest.source is ThreatOrigin.REALTIME_PROCESS


def test_clear_history(db_conn: sqlite3.Connection) -> None:
    history = History(db_conn)
    history.record_scan(_report([_threat("C:\\a.exe")]))
    history.clear()
    assert history.list_scans() == [] and history.list_threats() == []


# ------------------------------------------------------------------ preferencias


def test_preferences_default_and_roundtrip(db_conn: sqlite3.Connection) -> None:
    store = PreferencesStore(db_conn)
    assert store.load() == Preferences()
    prefs = Preferences(
        theme="dark",
        realtime_enabled=False,
        heuristics_threshold=80,
        extra_exclusions=("C:\\Juegos", "*.iso"),
    )
    store.save(prefs)
    assert store.load() == prefs
    store.save(dataclasses.replace(prefs, theme="light"))  # actualizar no duplica
    assert store.load().theme == "light"
    store.reset()
    assert store.load() == Preferences()


@pytest.mark.parametrize(
    ("key", "raw"),
    [
        ("theme", '"morado"'),  # valor no permitido
        ("heuristics_threshold", '"alto"'),  # tipo incorrecto
        ("heuristics_threshold", "true"),  # bool no es int
        ("realtime_enabled", "{no es json"),
        ("extra_exclusions", '"no es lista"'),
        ("clave_desconocida", "1"),
    ],
)
def test_bad_preferences_fall_back_to_defaults(
    db_conn: sqlite3.Connection, key: str, raw: str
) -> None:
    with db_conn:
        db_conn.execute("INSERT INTO preferences (key, value) VALUES (?, ?)", (key, raw))
    assert PreferencesStore(db_conn).load() == Preferences()


def test_preferences_validation() -> None:
    with pytest.raises(ValueError):
        Preferences(theme="neon")
    with pytest.raises(ValueError):
        Preferences(heuristics_threshold=0)


def test_preferences_are_stored_as_json(db_conn: sqlite3.Connection) -> None:
    PreferencesStore(db_conn).save(Preferences(extra_exclusions=("*.iso",)))
    raw = db_conn.execute("SELECT value FROM preferences WHERE key = 'extra_exclusions'").fetchone()
    assert json.loads(raw[0]) == ["*.iso"]


# ------------------------------------------------------------------ fábrica


def test_apply_preferences(tmp_path: Path) -> None:
    base = load_settings()
    prefs = Preferences(
        heuristics_enabled=False,
        heuristics_threshold=90,
        watch_processes=False,
        auto_quarantine=False,
        extra_exclusions=(str(tmp_path), "*.iso", "  "),
    )
    s = factory.apply_preferences(base, prefs)
    assert (s.heuristics_enabled, s.heuristics_threshold) == (False, 90)
    assert s.realtime_watch_processes is False
    assert s.realtime_quarantine_malicious is False and s.realtime_terminate_malicious is False
    assert str(tmp_path) in s.exclude_paths
    assert "*.iso" in s.exclude_patterns
    assert base.exclude_patterns == s.exclude_patterns[: len(base.exclude_patterns)]


def test_own_paths_and_exclusions(tmp_path: Path) -> None:
    s = dataclasses.replace(load_settings(), db_path=tmp_path / "data" / "x.db")
    assert str(tmp_path / "data") not in factory.own_paths(s)
    assert str(tmp_path / "data") in factory.own_paths(s, include_data_dir=True)
    scan_rules = factory.build_exclusions(s)
    rt_rules = factory.build_exclusions(s, realtime=True)
    assert scan_rules.is_excluded(str(s.yara_rules_dir / "eicar.yar"))
    assert not scan_rules.is_excluded(str(tmp_path / "data" / "x.db"))
    assert rt_rules.is_excluded(str(tmp_path / "data" / "x.db-wal"))
    assert rt_rules.is_excluded(str(tmp_path / "descarga.exe.crdownload"))
    assert not scan_rules.is_excluded(str(tmp_path / "descarga.exe.crdownload"))


def test_targets_for_custom() -> None:
    s = load_settings()
    assert [t.path for t in factory.targets_for(ScanType.CUSTOM, s, ["C:\\a"])] == ["C:\\a"]
