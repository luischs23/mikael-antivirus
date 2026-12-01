"""GUI: aviso de versión nueva del programa, descarga verificada e instalación."""

from __future__ import annotations

import dataclasses
import hashlib
from collections.abc import Iterator
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pytestqt.qtbot import QtBot

from config.settings import Settings
from database.preferences import Preferences
from gui import services as services_module
from gui.main_window import MainWindow
from gui.services import AppServices
from tests.fake_firebase import PROJECT, FakeFirebase
from updater.app_updater import installer_file_name, sign_release
from updater.package import generate_keypair, load_private_key

TIMEOUT_MS = 20000
INSTALLER = b"MZ" + b"nuevo " * 1000


@pytest.fixture
def firebase() -> Iterator[FakeFirebase]:
    fake = FakeFirebase().start()
    yield fake
    fake.stop()


@pytest.fixture
def signing(tmp_path: Path) -> tuple[Ed25519PrivateKey, str]:
    private_pem, public_b64 = generate_keypair()
    key_file = tmp_path / "clave.pem"
    key_file.write_bytes(private_pem)
    return load_private_key(key_file), public_b64


@pytest.fixture
def installed(monkeypatch: pytest.MonkeyPatch) -> None:
    """Simula la app instalada (empaquetada), la única que se actualiza a sí misma."""
    monkeypatch.setattr(services_module, "is_installed_build", lambda: True)


@pytest.fixture
def connected(
    gui_settings: Settings, firebase: FakeFirebase, signing: tuple[Ed25519PrivateKey, str]
) -> Iterator[AppServices]:
    settings = dataclasses.replace(
        gui_settings,
        firebase_project_id=PROJECT,
        firestore_url=firebase.firestore_url,
        update_public_key=signing[1],
    )
    svc = AppServices(settings)
    svc.save_preferences(Preferences(watch_processes=False, notifications=False))
    yield svc
    svc.close()


@pytest.fixture
def launched() -> list[Path]:
    """Instaladores "ejecutados" y cierres de la app (no se ejecuta nada de verdad)."""
    return []


@pytest.fixture
def window(qtbot: QtBot, connected: AppServices, launched: list[Path]) -> Iterator[MainWindow]:
    win = MainWindow(connected, use_tray=False)
    qtbot.addWidget(win)
    win.launch_installer = launched.append
    win.quit_app = lambda: launched.append(Path("salir"))  # type: ignore[method-assign]
    yield win
    win.shutdown()


def publish(
    firebase: FakeFirebase, key: Ed25519PrivateKey, version: str = "9.0.0", sign: bool = True
) -> None:
    sha = hashlib.sha256(INSTALLER).hexdigest()
    fields: dict[str, object] = {
        "version": version,
        "url": firebase.add_file(installer_file_name(version), INSTALLER),
        "sha256": sha,
        "size": len(INSTALLER),
        "notes": "Arreglos",
    }
    if sign:
        fields["signature"] = sign_release(key, version, sha, len(INSTALLER))
    firebase.publish("releases/latest", fields)


def check(qtbot: QtBot, window: MainWindow) -> None:
    with qtbot.waitSignal(window.app_check_runner.finished, timeout=TIMEOUT_MS):
        assert window.check_app_update()


def test_no_new_version_shows_nothing(
    qtbot: QtBot,
    window: MainWindow,
    firebase: FakeFirebase,
    signing: tuple[Ed25519PrivateKey, str],
) -> None:
    publish(firebase, signing[0], version="1.0.0")
    check(qtbot, window)
    assert not window.settings_view.app_update_status.isVisibleTo(window.settings_view)
    assert window.install_app_update() is False


def test_from_source_only_announces(
    qtbot: QtBot,
    window: MainWindow,
    firebase: FakeFirebase,
    signing: tuple[Ed25519PrivateKey, str],
) -> None:
    publish(firebase, signing[0])
    check(qtbot, window)
    view = window.settings_view
    assert "9.0.0" in view.app_update_status.text()
    assert "página web" in view.app_update_status.text()
    assert not view.app_update_button.isVisibleTo(view)
    assert window.install_app_update() is False


def test_update_downloads_verifies_and_launches(
    qtbot: QtBot,
    window: MainWindow,
    firebase: FakeFirebase,
    signing: tuple[Ed25519PrivateKey, str],
    installed: None,
    connected: AppServices,
    launched: list[Path],
) -> None:
    publish(firebase, signing[0])
    check(qtbot, window)
    view = window.settings_view
    assert view.app_update_button.isVisibleTo(view)
    assert "Arreglos" in view.app_update_status.text()

    with qtbot.waitSignal(window.app_download_runner.finished, timeout=TIMEOUT_MS):
        view.app_update_button.click()
    installer, quit_marker = launched
    assert installer.name == "MikaelAntivirus-9.0.0.exe"
    assert installer.read_bytes() == INSTALLER
    assert installer.parent == connected.base_settings.db_path.parent / "updates"
    assert quit_marker == Path("salir")  # la app se cierra para que el instalador trabaje


def test_unsigned_release_is_refused(
    qtbot: QtBot,
    window: MainWindow,
    firebase: FakeFirebase,
    signing: tuple[Ed25519PrivateKey, str],
    installed: None,
    auto_confirm: list[str],
    launched: list[Path],
) -> None:
    publish(firebase, signing[0], sign=False)
    check(qtbot, window)
    with qtbot.waitSignal(window.app_download_runner.failed, timeout=TIMEOUT_MS):
        assert window.install_app_update()
    assert auto_confirm and "no está firmada" in auto_confirm[0]
    assert launched == []  # nunca se ejecuta un instalador sin firma válida
    view = window.settings_view
    assert view.app_update_button.isEnabled()  # se puede reintentar
