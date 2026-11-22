"""Fase 10: rutas de la app instalada, inicio con Windows y versión."""

from __future__ import annotations

import contextlib
import os
import re
import subprocess
import sys
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest

import version
from config.settings import DESKTOP_DIR, load_settings, user_data_root
from core import autostart

windows_only = pytest.mark.skipif(sys.platform != "win32", reason="solo Windows")


def test_single_version_source() -> None:
    from gui.services import APP_VERSION

    assert re.fullmatch(r"\d+\.\d+\.\d+", version.__version__)
    assert version.__version__ == APP_VERSION


# ------------------------------------------------------------------ rutas


def test_development_paths_stay_in_desktop(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MIKAEL_DATA_DIR", raising=False)
    assert user_data_root() == DESKTOP_DIR
    s = load_settings(env_path=None)
    assert s.db_path == DESKTOP_DIR / "data" / "mikael.db"


def test_installed_app_writes_to_localappdata(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("MIKAEL_DATA_DIR", raising=False)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setattr(sys, "frozen", True, raising=False)  # así se ve la app empaquetada
    s = load_settings(env_path=None)
    root = tmp_path / "MikaelAntivirus"
    assert s.db_path == root / "data" / "mikael.db"
    assert s.quarantine_dir == root / "data" / "quarantine"
    assert s.quarantine_key_file == root / "data" / "quarantine.key"
    # Los recursos de solo lectura siguen saliendo del paquete.
    assert s.yara_rules_dir == DESKTOP_DIR / "database" / "rules"


def test_data_dir_override(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("MIKAEL_DATA_DIR", str(tmp_path / "portable"))
    assert load_settings(env_path=None).db_path == tmp_path / "portable" / "data" / "mikael.db"


# ------------------------------------------------------------------ inicio con Windows


@pytest.fixture
def test_run_key() -> Iterator[str]:
    """Clave del registro SOLO para pruebas (nunca la Run real), borrada al terminar."""
    import winreg

    key_path = rf"Software\MikaelAntivirusTests\{uuid.uuid4().hex}"
    yield key_path
    for path in (key_path, r"Software\MikaelAntivirusTests"):
        with contextlib.suppress(OSError):  # puede que ya no exista
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, path)


def test_command_quotes_paths_with_spaces() -> None:
    exe = Path(r"C:\Users\Ana\AppData\Local\Programs\Mikael Antivirus\MikaelAntivirus.exe")
    assert autostart.command_for(exe) == f'"{exe}" --minimized'


@windows_only
def test_enable_and_disable(test_run_key: str) -> None:
    exe = Path(r"C:\Program Files\Mikael Antivirus\MikaelAntivirus.exe")
    assert not autostart.is_enabled(test_run_key)
    autostart.enable(exe, test_run_key)
    assert autostart.is_enabled(test_run_key)
    assert autostart.registered_command(test_run_key) == f'"{exe}" --minimized'
    autostart.disable(test_run_key)
    assert not autostart.is_enabled(test_run_key)
    autostart.disable(test_run_key)  # desactivar dos veces no falla


def test_not_supported_in_development() -> None:
    assert not autostart.is_supported()  # aquí el ejecutable es python.exe


# ------------------------------------------------------------------ autocomprobación de la GUI


def test_gui_self_test(tmp_path: Path) -> None:
    """La misma comprobación que se ejecuta sobre el .exe empaquetado."""
    env = {
        **os.environ,
        "QT_QPA_PLATFORM": "offscreen",
        "MIKAEL_DATA_DIR": str(tmp_path),
        "FIREBASE_PROJECT_ID": "",
    }
    result = subprocess.run(
        [sys.executable, "-m", "gui.app", "--self-test"],
        cwd=DESKTOP_DIR,
        env=env,
        capture_output=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stderr.decode(errors="replace")
    assert (tmp_path / "data" / "mikael.db").is_file()
