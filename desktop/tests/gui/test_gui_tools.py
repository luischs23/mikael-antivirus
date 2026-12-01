"""GUI: pantalla «Herramientas» y modo no molestar."""

from __future__ import annotations

import dataclasses
from collections.abc import Iterator
from pathlib import Path

import pytest
from pytestqt.qtbot import QtBot

from gui.main_window import MainWindow
from gui.services import AppServices

TIMEOUT_MS = 20000


@pytest.fixture
def window(qtbot: QtBot, services: AppServices) -> Iterator[MainWindow]:
    win = MainWindow(services, use_tray=False)
    qtbot.addWidget(win)
    yield win
    win.shutdown()


def test_shred_from_gui(qtbot: QtBot, window: MainWindow, tmp_path: Path) -> None:
    window.navigate("tools")
    view = window.tools_view
    assert not view.shred_button.isEnabled()  # lista vacía
    files = []
    for i in range(3):
        f = tmp_path / f"privado-{i}.txt"
        f.write_bytes(b"secreto" * 1000)
        files.append(f)
    view.add_targets(files)
    view.add_targets(files[:1])  # repetido: no se duplica
    assert view.targets_list.count() == 3
    with qtbot.waitSignal(view.shred_runner.finished, timeout=TIMEOUT_MS):
        assert view.start_shred()
    assert not any(f.exists() for f in files)
    assert "3 archivo(s) destruido(s)" in view.shred_status.text()
    assert view.targets == []


def test_shred_refuses_mikael_data(
    window: MainWindow, services: AppServices, auto_confirm: list[str]
) -> None:
    view = window.tools_view
    data_dir = services.base_settings.db_path.parent
    view.add_targets([data_dir])
    assert view.start_shred() is False
    assert auto_confirm and "protegida" in auto_confirm[0]
    assert services.base_settings.db_path.exists()


def test_password_check_from_gui(
    qtbot: QtBot, window: MainWindow, services: AppServices, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(services, "check_password", lambda pw: 42 if pw == "qwerty" else 0)
    view = window.tools_view
    view.password_edit.setText("qwerty")
    with qtbot.waitSignal(view.password_runner.finished, timeout=TIMEOUT_MS):
        assert view.check_password()
    assert view.password_edit.text() == ""  # no se queda escrita
    assert "42 veces" in view.password_result.text()
    assert view.check_password() is False  # campo vacío: nada que hacer


def test_quiet_mode_holds_light_notifications(
    window: MainWindow, monkeypatch: pytest.MonkeyPatch
) -> None:
    shown: list[tuple[str, bool]] = []
    monkeypatch.setattr(
        window, "_show_notification", lambda t, m, critical=False: shown.append((t, critical))
    )
    busy = True
    window.is_busy = lambda: busy
    window.notify("Firmas actualizadas", "100 nuevas")
    window.notify("Amenaza detectada", "virus.exe", critical=True)
    assert shown == [("Amenaza detectada", True)]  # las amenazas, siempre
    assert window.quiet_timer.isActive()

    assert window.release_quiet_notifications() is False  # sigue jugando
    busy = False
    assert window.release_quiet_notifications() is True
    assert shown[-1] == ("Firmas actualizadas", False)
    assert not window.quiet_timer.isActive()


def test_quiet_mode_preference(
    window: MainWindow, services: AppServices, monkeypatch: pytest.MonkeyPatch
) -> None:
    window.is_busy = lambda: True
    services.save_preferences(dataclasses.replace(services.preferences, quiet_mode=False))
    shown: list[str] = []
    monkeypatch.setattr(window, "_show_notification", lambda t, m, critical=False: shown.append(t))
    window.notify("Versión nueva", "1.1.0")
    assert shown == ["Versión nueva"]  # desactivado: se avisa al momento

    view = window.settings_view
    view.load(services.preferences)
    assert not view.quiet_check.isChecked()
    view.quiet_check.setChecked(True)
    view.save_button.click()
    assert services.preferences.quiet_mode
