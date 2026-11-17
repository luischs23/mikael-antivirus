"""GUI: actualización de firmas y telemetría (contra el Firebase falso)."""

from __future__ import annotations

import dataclasses
import re
from collections.abc import Iterator
from pathlib import Path

import pytest
from pytestqt.qtbot import QtBot

from config.settings import Settings
from database.preferences import Preferences
from engine.hash_analyzer import sha256_bytes
from engine.signatures import Signature
from gui.main_window import MainWindow
from gui.services import AppServices
from tests.fake_firebase import PROJECT, FakeFirebase
from updater.package import build_package

TIMEOUT_MS = 20000


@pytest.fixture
def firebase() -> Iterator[FakeFirebase]:
    fake = FakeFirebase().start()
    yield fake
    fake.stop()


@pytest.fixture
def connected(gui_settings: Settings, firebase: FakeFirebase) -> Iterator[AppServices]:
    settings = dataclasses.replace(
        gui_settings, firebase_project_id=PROJECT, firestore_url=firebase.firestore_url
    )
    svc = AppServices(settings)
    svc.save_preferences(Preferences(watch_processes=False, notifications=False))
    yield svc
    svc.close()


@pytest.fixture
def window(qtbot: QtBot, connected: AppServices) -> Iterator[MainWindow]:
    win = MainWindow(connected, use_tray=False)
    qtbot.addWidget(win)
    yield win
    win.shutdown()


def publish(firebase: FakeFirebase, tmp_path: Path, version: int) -> None:
    out = tmp_path / f"signatures-{version}.db"
    sigs = [
        Signature(sha256=sha256_bytes(f"v{version}-{i}".encode()), name="Pkg") for i in range(5)
    ]
    manifest = build_package(out, version, sigs)
    url = firebase.add_file(out.name, out.read_bytes())
    firebase.publish(
        "signatures/latest",
        {"version": version, "url": url, "sha256": manifest.sha256, "size": manifest.size},
    )


def test_without_firebase_updates_are_disabled(qtbot: QtBot, services: AppServices) -> None:
    win = MainWindow(services, use_tray=False)
    qtbot.addWidget(win)
    view = win.settings_view
    assert not view.update_button.isEnabled()
    assert "no configuradas" in view.update_status.text()
    assert win.check_for_updates(manual=False) is False
    win.shutdown()


def test_update_from_gui(
    qtbot: QtBot, window: MainWindow, connected: AppServices, firebase: FakeFirebase, tmp_path: Path
) -> None:
    before = connected.signature_count()
    publish(firebase, tmp_path, 1)
    window.navigate("settings")
    with qtbot.waitSignal(window.update_runner.finished, timeout=TIMEOUT_MS):
        window.settings_view.update_button.click()
        assert not window.settings_view.update_button.isEnabled()  # "Buscando…"
    assert connected.signature_package_version() == 1
    assert connected.signature_count() == before + 5  # la conexión de la GUI ya ve el paquete
    assert "Instalada la versión 1" in window.settings_view.update_status.text()
    assert window.settings_view.update_button.isEnabled()

    with qtbot.waitSignal(window.update_runner.finished, timeout=TIMEOUT_MS):
        assert window.check_for_updates(manual=True)
    assert "ya están actualizadas" in window.settings_view.update_status.text()


def test_update_failure_is_reported(
    qtbot: QtBot, window: MainWindow, firebase: FakeFirebase, auto_confirm: list[str]
) -> None:
    firebase.document_status = 403
    with qtbot.waitSignal(window.update_runner.failed, timeout=TIMEOUT_MS):
        window.check_for_updates(manual=True)
    assert "No se pudo actualizar" in window.settings_view.update_status.text()
    assert auto_confirm and "reglas de seguridad" in auto_confirm[0]  # manual: se avisa


def test_automatic_update_respects_preference(window: MainWindow, connected: AppServices) -> None:
    connected.save_preferences(dataclasses.replace(connected.preferences, auto_update=False))
    assert window.check_for_updates(manual=False) is False


def test_telemetry_opt_in(
    qtbot: QtBot, window: MainWindow, connected: AppServices, firebase: FakeFirebase
) -> None:
    assert not connected.telemetry_due()  # desactivada por defecto
    assert window.maybe_send_telemetry() is False

    view = window.settings_view
    view.telemetry_check.setChecked(True)
    view.save_button.click()
    prefs = connected.preferences
    assert prefs.telemetry_enabled
    assert re.fullmatch(r"[0-9a-f]{32}", prefs.install_id)

    view.theme_combo.setCurrentIndex(view.theme_combo.findData("dark"))
    view.save_button.click()
    assert connected.preferences.install_id == prefs.install_id  # se conserva al guardar

    assert connected.telemetry_due()
    with qtbot.waitSignal(window.telemetry_runner.finished, timeout=TIMEOUT_MS):
        assert window.maybe_send_telemetry()
    [(_path, body)] = firebase.posts
    assert body["fields"]["install_id"]["stringValue"] == prefs.install_id
    assert connected.preferences.telemetry_last_sent
    assert not connected.telemetry_due()  # como mucho una vez al día
