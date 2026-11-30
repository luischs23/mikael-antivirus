"""Fase 14: la interfaz pregunta qué hacer con un proceso congelado por ransomware."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from pytestqt.qtbot import QtBot

from engine.detection import Detection, DetectionResult, Verdict
from engine.history import ThreatOrigin
from gui.main_window import MainWindow
from gui.services import AppServices
from gui.views.history_view import ORIGIN_LABELS
from gui.widgets import common
from gui.widgets.common import format_actions
from protection.handler import ThreatAction, ThreatEvent, ThreatSource
from protection.ransomware import GuardError


def _event(actions: tuple[ThreatAction, ...], pid: int | None = 4321) -> ThreatEvent:
    result = DetectionResult(
        path=r"C:\Users\x\Downloads\factura.exe",
        sha256="b" * 64,
        verdict=Verdict.MALICIOUS,
        detections=(
            Detection("ransomware", "Behavior.Ransomware", Verdict.MALICIOUS, "notas (3)"),
        ),
    )
    return ThreatEvent(
        source=ThreatSource.RANSOMWARE,
        path=result.path,
        result=result,
        actions=actions,
        timestamp=datetime.now(UTC),
        pid=pid,
        process_name="factura.exe" if pid else None,
        incident_id="abc123",
        error=None if pid else "No se pudo identificar el proceso",
    )


class Notices(list[tuple[str, str]]):
    def __call__(self, title: str, message: str, critical: bool = False) -> None:
        self.append((title, message))


@pytest.fixture
def notices() -> Notices:
    return Notices()


@pytest.fixture
def window(
    qtbot: QtBot, services: AppServices, monkeypatch: pytest.MonkeyPatch, notices: Notices
) -> MainWindow:
    win = MainWindow(services, use_tray=False)
    qtbot.addWidget(win)
    monkeypatch.setattr(win, "notify", notices)
    return win


def test_user_decides_to_terminate(
    window: MainWindow, notices: Notices, monkeypatch: pytest.MonkeyPatch
) -> None:
    asked: list[str] = []
    decisions: list[tuple[str, bool]] = []

    def ask(_parent: object, text: str) -> bool:
        asked.append(text)
        return True

    def resolve(incident_id: str, terminate: bool) -> str:
        decisions.append((incident_id, terminate))
        return "factura.exe se terminó."

    monkeypatch.setattr(common, "ask_ransomware", ask)
    monkeypatch.setattr(window.realtime, "resolve_ransomware", resolve)
    window._on_realtime_threat(_event((ThreatAction.PROCESS_SUSPENDED,)))
    assert "factura.exe" in asked[0] and "PID 4321" in asked[0]
    assert decisions == [("abc123", True)]
    assert notices[-1] == ("Anti-ransomware", "factura.exe se terminó.")
    stored = window.services.history.list_threats()[0]
    assert stored.source is ThreatOrigin.RANSOMWARE
    assert stored.action == "process_suspended"


def test_closing_the_dialog_keeps_it_frozen(
    window: MainWindow,
    notices: Notices,
    monkeypatch: pytest.MonkeyPatch,
    auto_confirm: list[str],
) -> None:
    monkeypatch.setattr(common, "ask_ransomware", lambda _p, _t: None)
    window._on_realtime_threat(_event((ThreatAction.PROCESS_SUSPENDED,)))
    assert "sigue congelado" in notices[-1][1]

    def fails(_incident: str, terminate: bool) -> str:
        raise GuardError("El proceso ya no existe")

    monkeypatch.setattr(common, "ask_ransomware", lambda _p, _t: False)
    monkeypatch.setattr(window.realtime, "resolve_ransomware", fails)
    window._on_realtime_threat(_event((ThreatAction.PROCESS_SUSPENDED,)))
    assert auto_confirm == ["El proceso ya no existe"]  # se muestra el error


def test_unidentified_activity_is_only_notified(
    window: MainWindow, notices: Notices, monkeypatch: pytest.MonkeyPatch
) -> None:
    def never(*_args: object) -> bool:
        raise AssertionError("no debe preguntar")

    monkeypatch.setattr(common, "ask_ransomware", never)
    window._on_realtime_threat(_event((ThreatAction.REPORTED,), pid=None))
    assert notices[-1][0] == "Posible ransomware"
    window._on_realtime_threat(_event((ThreatAction.PROCESS_TERMINATED,)))  # ya decidido
    assert len(notices) == 1


def test_labels_and_settings(window: MainWindow) -> None:
    assert ORIGIN_LABELS[ThreatOrigin.RANSOMWARE] == "Tiempo real · ransomware"
    assert format_actions("process_suspended") == "Proceso congelado"
    view = window.settings_view
    assert not view.ransomware_check.isChecked()  # las pruebas la guardan desactivada
    view.ransomware_check.setChecked(True)
    assert view.collect().ransomware_protection
