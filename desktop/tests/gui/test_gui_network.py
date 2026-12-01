"""GUI: pantalla «Red» (inspector de red con datos simulados)."""

from __future__ import annotations

import dataclasses
from collections.abc import Iterator

import pytest
from pytestqt.qtbot import QtBot

from database.db import connect
from gui.main_window import MainWindow
from gui.services import AppServices
from network.devices import Device, DeviceStore
from network.inspector import DeviceCheck, NetworkReport
from tests.test_network import make_inspector

TIMEOUT_MS = 20000


@pytest.fixture
def window(
    qtbot: QtBot, services: AppServices, monkeypatch: pytest.MonkeyPatch
) -> Iterator[MainWindow]:
    def fake_scan() -> NetworkReport:
        conn = connect(services.base_settings.db_path, attach_package=False)
        try:
            return make_inspector(conn).scan()
        finally:
            conn.close()

    monkeypatch.setattr(services, "run_network_scan", fake_scan)
    win = MainWindow(services, use_tray=False)
    qtbot.addWidget(win)
    yield win
    win.shutdown()


def scan(qtbot: QtBot, window: MainWindow) -> NetworkReport:
    with qtbot.waitSignal(window.network_runner.finished, timeout=TIMEOUT_MS):
        window.network_view.scan_button.click()
    report = window.network_view.report
    assert report is not None
    return report


def cell(table: object, row: int, column: int) -> str:
    item = table.item(row, column)  # type: ignore[attr-defined]
    return str(item.text()) if item is not None else ""


def test_network_page_shows_findings_and_devices(qtbot: QtBot, window: MainWindow) -> None:
    window.navigate("network")
    view = window.network_view
    report = scan(qtbot, window)
    assert view.scan_button.isEnabled()
    assert "grave" in view.summary.text()
    assert view.findings_table.rowCount() == len(report.findings)
    assert cell(view.findings_table, 0, 0) == "Peligro"  # lo más grave arriba
    assert view.devices_table.rowCount() == 2

    view.findings_table.selectRow(0)
    assert "Qué hacer" in view.details.text()


def test_rename_device_from_gui(qtbot: QtBot, window: MainWindow, services: AppServices) -> None:
    report = scan(qtbot, window)
    view = window.network_view
    phone = next(d for d in report.devices if not d.is_gateway)
    view.rename_device(phone.mac, "Móvil de Ana")
    names = [cell(view.devices_table, r, 0) for r in range(view.devices_table.rowCount())]
    assert "Móvil de Ana" in names
    saved = DeviceStore(services.conn).all_devices(report.network_id)
    assert any(d.name == "Móvil de Ana" for d in saved)


def test_device_watch_notifies_new_devices(
    window: MainWindow, services: AppServices, monkeypatch: pytest.MonkeyPatch
) -> None:
    notes: list[tuple[str, str]] = []
    monkeypatch.setattr(window, "notify", lambda t, m, critical=False: notes.append((t, m)))
    phone = Device("3a:11:22:33:44:55", "192.168.1.20", hostname="movil", is_new=True)
    router = Device("a4:43:8c:fc:a1:d6", "192.168.1.254", is_gateway=True)

    window._on_devices_checked(DeviceCheck((router,), first_time=False, network_id="r"))
    assert notes == []  # nada nuevo, nada que avisar
    window._on_devices_checked(DeviceCheck((router, phone), first_time=False, network_id="r"))
    [(title, message)] = notes
    assert "nuevo" in title and "movil (192.168.1.20)" in message


def test_device_watch_follows_preference(
    qtbot: QtBot, window: MainWindow, services: AppServices
) -> None:
    calls: list[int] = []

    def fake_watch() -> DeviceCheck:
        calls.append(1)
        return DeviceCheck((), first_time=False, network_id="")

    services.run_device_watch = fake_watch  # type: ignore[method-assign]
    with qtbot.waitSignal(window.device_watch_runner.finished, timeout=TIMEOUT_MS):
        assert window.watch_network_devices()
    assert calls == [1]

    view = window.settings_view
    window.navigate("settings")
    assert view.network_watch_check.isChecked()  # activada por defecto
    view.network_watch_check.setChecked(False)
    view.save_button.click()
    assert not services.preferences.watch_network_devices
    assert window.watch_network_devices() is False
    assert not window.device_watch_timer.isActive()


def test_background_tasks_start_device_watch(window: MainWindow, services: AppServices) -> None:
    window.start_background_tasks(first_check_delay_ms=600_000)
    assert window.device_watch_timer.isActive()
    services.save_preferences(
        dataclasses.replace(services.preferences, watch_network_devices=False)
    )
    window.apply_preferences(services.preferences)
    assert not window.device_watch_timer.isActive()
