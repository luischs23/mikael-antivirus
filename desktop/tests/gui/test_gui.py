from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path

import pytest
from PySide6.QtCore import QItemSelectionModel, Qt
from pytestqt.qtbot import QtBot

from config.settings import Settings
from database.preferences import Preferences
from engine.scan_targets import ScanType
from gui.icons import ShieldState, shield_icon, shield_pixmap
from gui.main_window import PAGES, MainWindow
from gui.services import AppServices
from gui.theme import PALETTES, build_stylesheet, resolve_theme
from gui.widgets.common import DataTable
from gui.workers.realtime_service import RealtimeService
from gui.workers.scan_worker import ScanOutcome, ScanWorker
from protection.handler import ThreatAction, ThreatEvent
from tests.conftest import FAKE_MALWARE_BYTES, FAKE_MALWARE_NAME

TIMEOUT_MS = 20000


@pytest.fixture
def window(qtbot: QtBot, services: AppServices) -> Iterator[MainWindow]:
    win = MainWindow(services, use_tray=False)
    qtbot.addWidget(win)
    yield win
    win.shutdown()


def cell(table: DataTable, row: int, column: int) -> str:
    item = table.item(row, column)
    assert item is not None, f"celda vacía ({row}, {column})"
    return item.text()


def select_row(table: DataTable, row: int) -> None:
    index = table.model().index(row, 0)
    table.selectionModel().select(
        index, QItemSelectionModel.SelectionFlag.Select | QItemSelectionModel.SelectionFlag.Rows
    )


def make_scan_folder(tmp_path: Path) -> Path:
    folder = tmp_path / "escanear"
    folder.mkdir()
    (folder / "malo.bin").write_bytes(FAKE_MALWARE_BYTES)  # malicioso (hash)
    (folder / "cv.pdf.exe").write_bytes(b"x")  # sospechoso (heurística)
    (folder / "notas.txt").write_text("hola", encoding="utf-8")  # limpio
    return folder


# ------------------------------------------------------------------ tema e iconos


@pytest.mark.parametrize("theme", ["dark", "light"])
def test_stylesheet_has_no_unresolved_variables(theme: str) -> None:
    qss = build_stylesheet(theme)
    assert "$" not in qss
    assert PALETTES[theme]["accent"] in qss


def test_resolve_theme(qtbot: QtBot) -> None:
    assert resolve_theme("dark") == "dark"
    assert resolve_theme("light") == "light"
    assert resolve_theme("system") in {"dark", "light"}


@pytest.mark.parametrize("state", list(ShieldState))
def test_shield_icons(qtbot: QtBot, state: ShieldState) -> None:
    assert not shield_pixmap(state, 32).isNull()
    assert not shield_icon(state).isNull()


# ------------------------------------------------------------------ ventana


def test_navigation_between_pages(window: MainWindow) -> None:
    for key, _label in PAGES:
        window.navigate(key)
        assert window.current_page() == key
        assert window.nav_buttons[key].isChecked()


def test_dashboard_initial_state(window: MainWindow) -> None:
    window.navigate("dashboard")
    dash = window.dashboard
    assert dash.card_last_scan.value_label.text() == "Nunca"
    assert dash.card_quarantine.value_label.text() == "0"
    assert int(dash.card_signatures.value_label.text()) >= 2  # EICAR + la de prueba
    assert not dash.is_protected
    assert dash.banner.property("state") == "warning"


# ------------------------------------------------------------------ escaneo


def test_scan_from_gui(qtbot: QtBot, window: MainWindow, tmp_path: Path) -> None:
    folder = make_scan_folder(tmp_path)
    view = window.scan_view
    with qtbot.waitSignal(view.scan_completed, timeout=TIMEOUT_MS) as blocker:
        assert view.start_scan(ScanType.CUSTOM, [str(folder)])
        assert not view.quick_button.isEnabled()  # botones bloqueados durante el escaneo
        assert not view.start_scan(ScanType.CUSTOM, [str(folder)])  # solo uno a la vez
    outcome: ScanOutcome = blocker.args[0]

    assert outcome.report.files_scanned == 3
    assert len(outcome.report.threats) == 2
    assert [e.threat_name for e in outcome.quarantined] == [FAKE_MALWARE_NAME]
    assert not (folder / "malo.bin").exists()  # malicioso: aislado automáticamente
    assert (folder / "cv.pdf.exe").exists()  # sospechoso: espera revisión
    assert view.results.rowCount() == 2
    assert "2 amenaza(s)" in view.status_label.text()
    assert view.quick_button.isEnabled()
    assert view.progress_bar.value() == 100

    # Queda en el historial y el panel lo refleja.
    assert window.services.history.last_scan() is not None
    assert window.dashboard.card_quarantine.value_label.text() == "1"


def test_quarantine_suspicious_from_results(
    qtbot: QtBot, window: MainWindow, tmp_path: Path
) -> None:
    folder = make_scan_folder(tmp_path)
    view = window.scan_view
    with qtbot.waitSignal(view.scan_completed, timeout=TIMEOUT_MS):
        view.start_scan(ScanType.CUSTOM, [str(folder)])
    row = next(
        r for r in range(view.results.rowCount()) if cell(view.results, r, 0).endswith(".exe")
    )
    select_row(view.results, row)
    view.quarantine_button.click()
    assert not (folder / "cv.pdf.exe").exists()
    assert len(window.services.quarantine().list_entries()) == 2


def test_scan_worker_cancel_and_errors(gui_settings: Settings, tmp_path: Path) -> None:
    folder = make_scan_folder(tmp_path)
    worker = ScanWorker(gui_settings, ScanType.CUSTOM, [str(folder)], auto_quarantine=False)
    results: list[ScanOutcome] = []
    worker.finished.connect(results.append)
    worker.cancel()  # cancelado antes de empezar
    worker.run()  # se ejecuta en este hilo: determinista
    assert results[0].report.cancelled
    assert results[0].report.files_scanned == 0

    failures: list[str] = []
    empty = ScanWorker(gui_settings, ScanType.CUSTOM, [])
    empty.failed.connect(failures.append)
    empty.run()
    assert failures and "No hay ubicaciones" in failures[0]


# ------------------------------------------------------------------ cuarentena


def test_quarantine_view_restore_and_delete(
    window: MainWindow, services: AppServices, tmp_path: Path
) -> None:
    files = []
    for name in ("a.exe", "b.exe"):
        f = tmp_path / name
        f.write_bytes(name.encode())
        services.quarantine().quarantine_file(f, threat_name=f"Test.{name}")
        files.append(f)

    window.navigate("quarantine")
    view = window.quarantine_view
    assert view.table.rowCount() == 2
    assert not view.restore_button.isEnabled()  # nada seleccionado

    paths = [cell(view.table, r, 0) for r in range(2)]
    select_row(view.table, paths.index(str(files[0])))
    view.verify_button.click()
    assert "1 archivo(s) íntegro(s)" in view.status.text()
    view.restore_button.click()
    assert files[0].read_bytes() == b"a.exe"
    assert view.table.rowCount() == 1

    select_row(view.table, 0)
    view.delete_button.click()
    assert view.table.rowCount() == 0
    assert not files[1].exists()
    assert view.empty_hint.isVisibleTo(view)


def test_restore_conflict_is_reported(
    window: MainWindow, services: AppServices, tmp_path: Path, auto_confirm: list[str]
) -> None:
    f = tmp_path / "a.exe"
    f.write_bytes(b"1")
    services.quarantine().quarantine_file(f, threat_name="Test")
    f.write_bytes(b"nuevo")  # ya existe otro archivo con ese nombre
    window.navigate("quarantine")
    select_row(window.quarantine_view.table, 0)
    window.quarantine_view.restore_button.click()
    assert auto_confirm and "ya existe" in auto_confirm[0]
    assert f.read_bytes() == b"nuevo"


# ------------------------------------------------------------------ historial


def test_history_view(qtbot: QtBot, window: MainWindow, tmp_path: Path) -> None:
    folder = make_scan_folder(tmp_path)
    with qtbot.waitSignal(window.scan_view.scan_completed, timeout=TIMEOUT_MS):
        window.scan_view.start_scan(ScanType.CUSTOM, [str(folder)])
    window.navigate("history")
    view = window.history_view
    assert view.scans_table.rowCount() == 1
    assert cell(view.scans_table, 0, 1) == "Personalizado"
    assert view.threats_table.rowCount() == 2
    actions = {cell(view.threats_table, r, 5) for r in range(2)}
    assert actions == {"En cuarentena", "Notificado"}
    view.clear_button.click()
    assert view.scans_table.rowCount() == 0
    assert window.dashboard.card_last_scan.value_label.text() == "Nunca"


# ------------------------------------------------------------------ configuración


def test_settings_view_save_and_reset(window: MainWindow, services: AppServices) -> None:
    window.navigate("settings")
    view = window.settings_view
    view.theme_combo.setCurrentIndex(view.theme_combo.findData("dark"))
    view.threshold_spin.setValue(85)
    view.heuristics_check.setChecked(False)
    assert not view.threshold_spin.isEnabled()
    view.add_exclusion("*.iso")
    view.add_exclusion("*.iso")  # sin duplicados
    view.save_button.click()

    assert services.preferences.theme == "dark"
    assert services.preferences.heuristics_threshold == 85
    assert services.preferences.extra_exclusions == ("*.iso",)
    assert services.settings.heuristics_enabled is False
    assert "*.iso" in services.settings.exclude_patterns
    reopened = AppServices(services.base_settings)  # persistido en SQLite
    assert reopened.preferences == services.preferences
    reopened.close()

    view.reset_button.click()
    assert services.preferences == Preferences()
    assert view.theme_combo.currentData() == "system"


# ------------------------------------------------------------------ tiempo real


def test_realtime_service_detects_and_reports(
    qtbot: QtBot, services: AppServices, gui_settings: Settings
) -> None:
    service = RealtimeService(services)
    watched = Path(gui_settings.realtime_watch[0])
    with qtbot.waitSignal(service.state_changed, timeout=TIMEOUT_MS):
        assert service.start()
    try:
        assert service.watched_paths == [str(watched)]
        with qtbot.waitSignal(service.threat_detected, timeout=TIMEOUT_MS) as blocker:
            (watched / "malo.bin").write_bytes(FAKE_MALWARE_BYTES)
        event: ThreatEvent = blocker.args[0]
        assert event.actions == (ThreatAction.QUARANTINED,)
        assert not (watched / "malo.bin").exists()
    finally:
        service.stop()
    assert not service.is_running


def test_window_protection_toggle_and_history(
    qtbot: QtBot, window: MainWindow, gui_settings: Settings
) -> None:
    with qtbot.waitSignal(window.realtime.state_changed, timeout=TIMEOUT_MS):
        window.dashboard.toggle_button.click()  # activar desde el panel
    assert window.dashboard.is_protected
    assert window.dashboard.banner.property("state") == "ok"

    watched = Path(gui_settings.realtime_watch[0])
    with qtbot.waitSignal(window.realtime.threat_detected, timeout=TIMEOUT_MS):
        (watched / "malo.bin").write_bytes(FAKE_MALWARE_BYTES)
    qtbot.waitUntil(lambda: bool(window.services.history.list_threats()), timeout=TIMEOUT_MS)
    threat = window.services.history.list_threats()[0]
    assert threat.action == "quarantined"
    assert threat.source.value == "realtime-file"

    with qtbot.waitSignal(window.realtime.state_changed, timeout=TIMEOUT_MS):
        window.dashboard.toggle_button.click()  # desactivar
    assert not window.dashboard.is_protected


def test_close_without_tray_shuts_down(qtbot: QtBot, services: AppServices) -> None:
    win = MainWindow(services, use_tray=False)
    qtbot.addWidget(win)
    win.set_protection(True)
    assert win.realtime.is_running
    win.close()
    assert not win.realtime.is_running


def test_cli_has_gui_command() -> None:
    from typer.testing import CliRunner

    from main import app

    result = CliRunner().invoke(app, ["gui", "--help"])
    assert result.exit_code == 0
    assert "--minimized" in result.output
    assert os.environ["QT_QPA_PLATFORM"] == "offscreen"
    assert Qt.AlignmentFlag.AlignLeft  # Qt importado correctamente
