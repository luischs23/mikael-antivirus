"""Fase 13: la interfaz muestra y guarda las detecciones de scripts (AMSI)."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from pytestqt.qtbot import QtBot

from engine.detection import Detection, DetectionResult, Verdict
from engine.history import ThreatOrigin
from gui.main_window import MainWindow
from gui.services import AppServices
from gui.views.history_view import ORIGIN_LABELS
from gui.widgets.common import format_actions
from protection.handler import ThreatAction, ThreatEvent, ThreatSource


def _amsi_event() -> ThreatEvent:
    result = DetectionResult(
        path="[powershell.exe] script en memoria",
        sha256="a" * 64,
        verdict=Verdict.MALICIOUS,
        detections=(Detection("yara", "EICAR-Test-File", Verdict.MALICIOUS),),
    )
    return ThreatEvent(
        source=ThreatSource.AMSI,
        path=result.path,
        result=result,
        actions=(ThreatAction.BLOCKED,),
        timestamp=datetime.now(UTC),
        pid=1234,
        process_name="powershell.exe",
    )


def test_amsi_threat_is_recorded_and_notified(
    qtbot: QtBot, services: AppServices, monkeypatch: pytest.MonkeyPatch
) -> None:
    window = MainWindow(services, use_tray=False)
    qtbot.addWidget(window)
    notices: list[tuple[str, str]] = []

    def notify(title: str, message: str, critical: bool = False) -> None:
        notices.append((title, message))

    monkeypatch.setattr(window, "notify", notify)

    window._on_realtime_threat(_amsi_event())

    threat = services.history.list_threats()[0]
    assert threat.source is ThreatOrigin.AMSI
    assert threat.action == "blocked"
    assert notices and notices[0][0] == "Amenaza detectada"
    assert "Se bloqueó su ejecución." in notices[0][1]


def test_labels_cover_every_origin_and_action() -> None:
    assert set(ORIGIN_LABELS) == set(ThreatOrigin)
    assert format_actions("blocked") == "Ejecución bloqueada"


def test_settings_checkbox_saves_the_preference(qtbot: QtBot, services: AppServices) -> None:
    window = MainWindow(services, use_tray=False)
    qtbot.addWidget(window)
    view = window.settings_view
    assert not view.scripts_check.isChecked()  # las pruebas lo guardan desactivado
    view.scripts_check.setChecked(True)
    assert view.collect().scan_scripts
