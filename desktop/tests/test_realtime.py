from __future__ import annotations

import json
import sys
import threading
from pathlib import Path

import pytest
from typer.testing import CliRunner

from engine.detection import DetectionEngine
from engine.hash_analyzer import sha256_bytes
from engine.quarantine import QuarantineManager
from main import EXIT_ERROR, app
from protection.handler import ThreatAction, ThreatEvent, ThreatHandler
from protection.realtime import RealtimeConfig, RealtimeProtection, expand_watch_paths
from tests.conftest import FAKE_MALWARE_BYTES

runner = CliRunner()
windows_only = pytest.mark.skipif(sys.platform != "win32", reason="rutas de Windows")


@windows_only
def test_expand_watch_paths() -> None:
    env = {"USERPROFILE": "C:\\Users\\ana"}
    paths = expand_watch_paths(
        [
            "%USERPROFILE%\\Downloads",
            "%userprofile%\\downloads",  # duplicado con otras mayúsculas
            "%NO_EXISTE%\\x",  # variable inexistente: se descarta
            "D:\\Datos",
        ],
        env,
    )
    assert paths == ["C:\\Users\\ana\\Downloads", "D:\\Datos"]


def test_monitors_are_optional(rt_engine: DetectionEngine) -> None:
    handler = ThreatHandler(rt_engine)
    nothing = RealtimeProtection(handler, RealtimeConfig(watch_files=False, watch_processes=False))
    assert nothing.file_monitor is None and nothing.process_monitor is None
    nothing.start()
    assert not nothing.is_running
    nothing.stop()


def test_end_to_end_with_context_manager(
    rt_engine: DetectionEngine, rt_quarantine: QuarantineManager, tmp_path: Path
) -> None:
    watched = tmp_path / "descargas"
    watched.mkdir()
    arrived = threading.Event()
    events: list[ThreatEvent] = []

    def on_event(event: ThreatEvent) -> None:
        events.append(event)
        arrived.set()

    handler = ThreatHandler(rt_engine, rt_quarantine, on_event=on_event)
    config = RealtimeConfig(watch_paths=(str(watched),), watch_processes=False, settle_seconds=0.2)
    with RealtimeProtection(handler, config) as protection:
        assert protection.is_running
        (watched / "malo.bin").write_bytes(FAKE_MALWARE_BYTES)
        assert arrived.wait(10)
    assert not protection.is_running
    assert events[0].actions == (ThreatAction.QUARANTINED,)


# ------------------------------------------------------------------ CLI


@pytest.fixture
def rt_cli(tmp_path: Path) -> tuple[list[str], Path]:
    watched = tmp_path / "vigilada"
    watched.mkdir()
    config = tmp_path / "settings.toml"
    config.write_text(
        "[quarantine]\n"
        f'dir = "{(tmp_path / "data" / "vault").as_posix()}"\n'
        f'key_file = "{(tmp_path / "data" / "q.key").as_posix()}"\n'
        "[realtime]\n"
        f'watch = ["{watched.as_posix()}"]\n'
        "settle_seconds = 0.2\n"
        "watch_processes = false\n"
        # Sin AMSI: no abrir la tubería real del usuario (la prueban tests/test_amsi.py).
        "[amsi]\n"
        "enabled = false\n"
        # Sin anti-ransomware: no crear señuelos en las carpetas reales del usuario.
        "[ransomware]\n"
        "enabled = false\n",
        encoding="utf-8",
    )
    return ["--config", str(config), "--db", str(tmp_path / "data" / "rt.db")], watched


def test_cli_realtime_detects_and_quarantines(rt_cli: tuple[list[str], Path]) -> None:
    args, watched = rt_cli
    sha = sha256_bytes(FAKE_MALWARE_BYTES)
    assert runner.invoke(app, [*args, "signatures", "add", sha, "Test.Fake"]).exit_code == 0

    def drop_file() -> None:
        (watched / "malo.bin").write_bytes(FAKE_MALWARE_BYTES)

    timer = threading.Timer(0.5, drop_file)
    timer.start()
    result = runner.invoke(app, [*args, "realtime", "--duration", "4"])
    timer.join()
    assert result.exit_code == 0, result.output
    assert "Protección en tiempo real activada" in result.output
    assert "aislado en cuarentena" in result.output
    assert "amenazas: 1" in result.output
    assert not (watched / "malo.bin").exists()

    listed = runner.invoke(app, [*args, "quarantine", "list", "--json"])
    assert json.loads(listed.output)[0]["threat_name"] == "Test.Fake"


def test_cli_realtime_report_only(rt_cli: tuple[list[str], Path]) -> None:
    args, watched = rt_cli
    sha = sha256_bytes(FAKE_MALWARE_BYTES)
    runner.invoke(app, [*args, "signatures", "add", sha, "Test.Fake"])
    timer = threading.Timer(0.5, lambda: (watched / "malo.bin").write_bytes(FAKE_MALWARE_BYTES))
    timer.start()
    result = runner.invoke(app, [*args, "realtime", "--report-only", "--duration", "4"])
    timer.join()
    assert result.exit_code == 0, result.output
    assert "solo avisar" in result.output
    assert "notificado" in result.output
    assert (watched / "malo.bin").exists()


def test_cli_realtime_nothing_to_watch(rt_cli: tuple[list[str], Path]) -> None:
    args, _ = rt_cli
    result = runner.invoke(app, [*args, "realtime", "--no-files", "--no-processes", "--no-scripts"])
    assert result.exit_code == EXIT_ERROR
