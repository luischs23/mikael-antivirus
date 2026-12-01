"""GUI: pantalla «Red» (inspector de red con datos simulados)."""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from pytestqt.qtbot import QtBot

from database.db import connect
from gui.main_window import MainWindow
from gui.services import AppServices
from network.devices import DeviceStore
from network.inspector import NetworkReport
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
