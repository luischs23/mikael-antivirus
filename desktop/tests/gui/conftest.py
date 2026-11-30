"""Fixtures para probar la interfaz con pytest-qt.

``QT_QPA_PLATFORM=offscreen`` hace que Qt dibuje en memoria: las pruebas no abren
ventanas ni necesitan pantalla (también funcionan en un servidor de CI).
"""

from __future__ import annotations

import dataclasses
import os
from collections.abc import Iterator
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest

from config.settings import Settings, load_settings
from database.preferences import Preferences
from engine.hash_analyzer import sha256_bytes
from engine.signatures import Signature, SignatureStore
from gui.services import AppServices
from gui.widgets import common
from tests.conftest import FAKE_MALWARE_BYTES, FAKE_MALWARE_NAME


@pytest.fixture
def gui_settings(tmp_path: Path) -> Settings:
    """Configuración aislada: datos, cuarentena y carpetas vigiladas en tmp_path."""
    data = tmp_path / "data"
    watched = tmp_path / "vigilada"
    watched.mkdir()
    return dataclasses.replace(
        load_settings(),
        db_path=data / "mikael.db",
        quarantine_dir=data / "quarantine",
        quarantine_key_file=data / "quarantine.key",
        realtime_watch=(str(watched),),
        realtime_settle_seconds=0.2,
        realtime_scan_running_on_start=False,
        # Nunca contactar el Firebase real desde las pruebas (las que lo necesitan usan
        # el Firebase falso de tests/fake_firebase.py).
        firebase_project_id="",
        # Independiente de la clave pública real de settings.toml (las pruebas de firma
        # digital configuran la suya).
        update_public_key="",
    )


@pytest.fixture
def services(gui_settings: Settings) -> Iterator[AppServices]:
    svc = AppServices(gui_settings)
    SignatureStore(svc.conn).add(
        Signature(sha256=sha256_bytes(FAKE_MALWARE_BYTES), name=FAKE_MALWARE_NAME)
    )
    # En las pruebas no se vigilan procesos reales del equipo, ni se abre la tubería AMSI
    # real del usuario, ni se crean señuelos anti-ransomware en sus carpetas.
    svc.save_preferences(
        Preferences(
            watch_processes=False,
            scan_scripts=False,
            ransomware_protection=False,
            notifications=False,
        )
    )
    yield svc
    svc.close()


@pytest.fixture(autouse=True)
def auto_confirm(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Responde "Sí" a todas las confirmaciones y registra los mensajes de error."""
    errors: list[str] = []
    monkeypatch.setattr(common, "confirm", lambda *_args: True)
    monkeypatch.setattr(common, "show_error", lambda _p, _t, text: errors.append(text))
    monkeypatch.setattr(common, "show_info", lambda *_args: None)
    return errors
