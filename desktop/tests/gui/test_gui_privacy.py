"""GUI: pantalla «Privacidad» y aviso de uso de la cámara/micrófono."""

from __future__ import annotations

import dataclasses
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from pytestqt.qtbot import QtBot

from gui.main_window import MainWindow
from gui.services import AppServices
from privacy.devices import AppAccess

TIMEOUT_MS = 20000
NOW = datetime(2026, 12, 2, 10, 0, tzinfo=UTC)


def using(path: str, start: datetime, device: str = "webcam") -> AppAccess:
    return AppAccess(device, path.replace("\\", "#"), False, start, None)


@pytest.fixture
def accesses(services: AppServices, monkeypatch: pytest.MonkeyPatch) -> list[AppAccess]:
    current: list[AppAccess] = [
        AppAccess("webcam", r"C:#Program Files#Zoom#Zoom.exe", False, NOW, NOW + timedelta(1))
    ]
    monkeypatch.setattr(services, "camera_access", lambda: list(current))
    return current


@pytest.fixture
def window(qtbot: QtBot, services: AppServices, accesses: list[AppAccess]) -> Iterator[MainWindow]:
    win = MainWindow(services, use_tray=False)
    qtbot.addWidget(win)
    yield win
    win.shutdown()


def test_privacy_page_lists_devices(window: MainWindow) -> None:
    window.navigate("privacy")
    view = window.privacy_view
    assert view.devices_table.rowCount() == 1
    assert "nadie usa" in view.devices_summary.text()


def test_camera_watch_notifies_new_use(
    window: MainWindow,
    services: AppServices,
    accesses: list[AppAccess],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    notes: list[tuple[str, bool]] = []
    monkeypatch.setattr(window, "notify", lambda t, m, critical=False: notes.append((t, critical)))
    monkeypatch.setenv("USERPROFILE", r"C:\Users\ana")
    window.start_background_tasks(first_check_delay_ms=600_000)
    assert window.camera_timer.isActive() and notes == []  # lo anterior no se avisa

    accesses.append(using(r"C:\Program Files\Grabador\rec.exe", NOW, "microphone"))
    assert [a.name for a in window.watch_camera()] == ["rec.exe"]
    assert notes == [("rec.exe está usando el micrófono", False)]
    accesses.append(using(r"C:\Users\ana\Downloads\espia.exe", NOW))
    window.watch_camera()
    assert notes[-1] == ("espia.exe está usando la cámara", True)  # carpeta sospechosa
    assert window.watch_camera() == []  # una sola vez

    services.save_preferences(dataclasses.replace(services.preferences, watch_camera=False))
    window.apply_preferences(services.preferences)
    assert not window.camera_timer.isActive()


def test_sensitive_scan_and_shred(qtbot: QtBot, window: MainWindow, tmp_path: Path) -> None:
    folder = tmp_path / "docs"
    folder.mkdir()
    secret = folder / "claves.txt"
    secret.write_text("contraseña: Hola1234!\nTarjeta 4111 1111 1111 1111", encoding="utf-8")
    (folder / "lista.txt").write_text("pan, leche", encoding="utf-8")
    view = window.privacy_view
    with qtbot.waitSignal(view.scan_runner.finished, timeout=TIMEOUT_MS):
        assert view.start_scan([folder])
    assert {f.kind.value for f in view.findings} == {"card", "password"}
    assert "Hola1234" not in "".join(f.sample for f in view.findings)
    assert "1 archivo(s)" in view.scan_status.text()

    view.findings_table.selectRow(0)
    assert view.shred_selected()
    assert not secret.exists() and view.findings == []


def test_settings_camera_checkbox(window: MainWindow, services: AppServices) -> None:
    view = window.settings_view
    window.navigate("settings")
    assert view.camera_check.isChecked()
    view.camera_check.setChecked(False)
    view.save_button.click()
    assert not services.preferences.watch_camera
