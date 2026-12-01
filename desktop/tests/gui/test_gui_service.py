"""GUI con el servicio de Windows: la ventana como panel del servicio.

El servicio es uno de prueba (tests/service_helpers.py) y la pantalla de UAC se simula:
``run_elevated`` repite la orden directamente en el servicio como administrador.
"""

from __future__ import annotations

import dataclasses
import json
from collections.abc import Iterator
from pathlib import Path

import pytest
from pytestqt.qtbot import QtBot

from core.elevation import ElevatedResult, ElevationError
from gui.main_window import MainWindow
from gui.quarantine_sources import CombinedQuarantine
from gui.services import AppServices
from gui.workers.service_backend import ServiceProtection
from service.client import ServiceClient
from tests.conftest import FAKE_MALWARE_BYTES
from tests.service_helpers import ADMIN, FakeService, running_service, wait_for

TIMEOUT_MS = 20000


class FakeUac:
    """Simula aceptar (o cancelar) la pantalla de UAC: la orden llega como administrador."""

    def __init__(self, service: FakeService) -> None:
        self.service = service
        self.calls: list[list[str]] = []
        self.cancel = False

    def __call__(self, args: list[str]) -> ElevatedResult:
        self.calls.append(args)
        if self.cancel:
            raise ElevationError("Cancelado: no se dieron permisos.", cancelled=True)
        host = self.service.host
        if args[:2] == ["service", "pause"]:
            host.handle({"cmd": "pause"}, ADMIN)
        elif args[:2] == ["service", "config"]:
            data = json.loads(Path(args[args.index("--set") + 1]).read_text(encoding="utf-8"))
            host.handle({"cmd": "set_config", "config": data}, ADMIN)
        elif args[:3] == ["service", "quarantine", "restore"]:
            answer = host.handle({"cmd": "quarantine", "action": "restore", "id": args[3]}, ADMIN)
            return ElevatedResult(True, "Restaurado en " + str(answer["path"]), 0)
        return ElevatedResult(True, "Hecho.", 0)


@pytest.fixture
def svc(tmp_path: Path) -> Iterator[FakeService]:
    with running_service(tmp_path / "servicio") as service:
        yield service


@pytest.fixture
def uac(svc: FakeService, services: AppServices) -> FakeUac:
    fake = FakeUac(svc)
    services.service = ServiceClient(svc.pipe_name, verify=None)
    services.run_elevated = fake
    return fake


@pytest.fixture
def window(qtbot: QtBot, services: AppServices, uac: FakeUac) -> Iterator[MainWindow]:
    win = MainWindow(services, use_tray=False)
    qtbot.addWidget(win)
    realtime = win.realtime
    assert isinstance(realtime, ServiceProtection)
    qtbot.waitUntil(lambda: realtime.connected, timeout=TIMEOUT_MS)
    yield win
    win.shutdown()


def backend(window: MainWindow) -> ServiceProtection:
    assert isinstance(window.realtime, ServiceProtection)
    return window.realtime


def test_window_shows_service_protection_and_events(
    qtbot: QtBot, window: MainWindow, svc: FakeService, services: AppServices
) -> None:
    assert window.realtime.is_running
    assert [Path(p).name for p in window.realtime.watched_paths] == ["Downloads"]
    with qtbot.waitSignal(window.realtime.threat_detected, timeout=TIMEOUT_MS) as signal:
        (svc.downloads / "malo.exe").write_bytes(FAKE_MALWARE_BYTES)
    event = signal.args[0]
    assert Path(event.path).name == "malo.exe"
    # Queda en el historial del usuario (lo que ve en la pantalla Historial).
    wait_for(lambda: services.history.count_threats_since(event.timestamp) >= 1)


def test_pause_asks_for_admin(
    qtbot: QtBot, window: MainWindow, svc: FakeService, uac: FakeUac, auto_confirm: list[str]
) -> None:
    uac.cancel = True
    window.set_protection(False)
    assert svc.host.is_protecting  # sin permiso, nada cambia
    assert auto_confirm and "Cancelado" in auto_confirm[-1]

    uac.cancel = False
    window.set_protection(False)
    assert uac.calls[-1][:2] == ["service", "pause"]
    assert "--pipe" in uac.calls[-1]
    assert not svc.host.is_protecting
    assert not window.realtime.is_running
    window.set_protection(True)  # reanudar: sin pedir nada
    assert svc.host.is_protecting and len(uac.calls) == 2


def test_weakening_settings_go_through_uac(
    window: MainWindow, svc: FakeService, services: AppServices, uac: FakeUac
) -> None:
    stronger = dataclasses.replace(services.preferences, heuristics_threshold=40)
    services.save_preferences(stronger)
    window.apply_preferences(stronger)
    assert svc.host.preferences.heuristics_threshold == 40 and uac.calls == []

    weaker = dataclasses.replace(stronger, extra_exclusions=(r"C:\juegos",))
    services.save_preferences(weaker)
    window.apply_preferences(weaker)
    assert uac.calls and uac.calls[-1][:2] == ["service", "config"]
    assert svc.host.preferences.extra_exclusions == (r"C:\juegos",)


def test_cancelled_uac_restores_service_settings(
    window: MainWindow, svc: FakeService, services: AppServices, uac: FakeUac
) -> None:
    uac.cancel = True
    weaker = dataclasses.replace(services.preferences, auto_quarantine=False)
    services.save_preferences(weaker)
    window.apply_preferences(weaker)
    assert svc.host.preferences.auto_quarantine  # el servicio no cambió
    assert services.preferences.auto_quarantine  # y la app vuelve a mostrar lo real


def test_combined_quarantine(
    qtbot: QtBot, window: MainWindow, svc: FakeService, services: AppServices, uac: FakeUac
) -> None:
    with qtbot.waitSignal(window.realtime.threat_detected, timeout=TIMEOUT_MS):
        (svc.downloads / "malo.exe").write_bytes(FAKE_MALWARE_BYTES)
    store = services.quarantine()
    assert isinstance(store, CombinedQuarantine)
    wait_for(store.list_entries)
    [entry] = store.list_entries()
    assert store.is_service_entry(entry.id)
    restored = store.restore(entry.id)  # pide administrador (UAC simulada)
    assert uac.calls[-1][:3] == ["service", "quarantine", "restore"]
    assert restored.name == "malo.exe"


def test_service_stopped_is_reported_as_tampering(
    qtbot: QtBot, window: MainWindow, svc: FakeService, monkeypatch: pytest.MonkeyPatch
) -> None:
    notes: list[tuple[str, bool]] = []
    monkeypatch.setattr(window, "notify", lambda t, m, critical=False: notes.append((t, critical)))
    with qtbot.waitSignal(backend(window).tampered, timeout=TIMEOUT_MS):
        svc.server.stop()  # como si alguien hubiera detenido el servicio
    assert ("La protección se ha detenido", True) in notes
    assert not window.realtime.is_running


def test_closing_the_app_keeps_the_service_protecting(window: MainWindow, svc: FakeService) -> None:
    window.shutdown()
    assert svc.host.is_protecting
