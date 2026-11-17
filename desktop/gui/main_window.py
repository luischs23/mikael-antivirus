"""Ventana principal: barra lateral de navegación + páginas.

Es el "director de orquesta" de la interfaz: conecta las señales de las vistas,
del escaneo y de la protección en tiempo real. No contiene lógica de detección.
"""

from __future__ import annotations

from PySide6.QtCore import Qt, Slot
from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import (
    QApplication,
    QButtonGroup,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QPushButton,
    QStackedWidget,
    QSystemTrayIcon,
    QVBoxLayout,
    QWidget,
)

from database.preferences import Preferences
from engine.detection import Verdict
from engine.history import ThreatOrigin
from engine.scan_targets import ScanType
from gui.icons import ShieldState, shield_icon, shield_pixmap
from gui.services import APP_NAME, APP_VERSION, AppServices
from gui.theme import apply_theme
from gui.tray import TrayIcon
from gui.views.dashboard_view import DashboardView
from gui.views.history_view import HistoryView
from gui.views.quarantine_view import QuarantineView
from gui.views.scan_view import ScanView
from gui.views.settings_view import SettingsView
from gui.widgets import common
from gui.workers.realtime_service import RealtimeService
from gui.workers.scan_worker import ScanController, ScanOutcome
from protection.handler import ThreatAction, ThreatEvent, ThreatSource

PAGES = (
    ("dashboard", "Panel"),
    ("scan", "Escaneo"),
    ("quarantine", "Cuarentena"),
    ("history", "Historial"),
    ("settings", "Configuración"),
)


class MainWindow(QMainWindow):
    def __init__(self, services: AppServices, use_tray: bool = True) -> None:
        super().__init__()
        self.services = services
        self._quitting = False
        self._tray_hint_shown = False
        self.setWindowTitle(APP_NAME)
        self.setWindowIcon(shield_icon(ShieldState.OK))
        self.resize(1100, 720)
        self.setMinimumSize(900, 600)

        self.scan_controller = ScanController(self)
        self.realtime = RealtimeService(services, self)

        self.dashboard = DashboardView(services)
        self.scan_view = ScanView(services, self.scan_controller)
        self.quarantine_view = QuarantineView(services)
        self.history_view = HistoryView(services)
        self.settings_view = SettingsView(services)
        self._pages: dict[str, QWidget] = {
            "dashboard": self.dashboard,
            "scan": self.scan_view,
            "quarantine": self.quarantine_view,
            "history": self.history_view,
            "settings": self.settings_view,
        }

        self._build_layout()
        self._connect_signals()

        self.tray: TrayIcon | None = None
        if use_tray and QSystemTrayIcon.isSystemTrayAvailable():
            self.tray = TrayIcon(self)
            self.tray.open_requested.connect(self.show_and_raise)
            self.tray.quick_scan_requested.connect(lambda: self.request_scan(ScanType.QUICK))
            self.tray.protection_toggled.connect(self.set_protection)
            self.tray.quit_requested.connect(self.quit_app)
            self.tray.show()

        self.navigate("dashboard")

    # ------------------------------------------------------------------ construcción

    def _build_layout(self) -> None:
        central = QWidget()
        root = QHBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        sidebar = QWidget()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(220)
        side = QVBoxLayout(sidebar)
        side.setContentsMargins(14, 20, 14, 16)
        side.setSpacing(4)

        brand = QHBoxLayout()
        logo = QLabel()
        logo.setPixmap(shield_pixmap(ShieldState.OK, 36))
        logo.setStyleSheet("background: transparent;")
        names = QVBoxLayout()
        names.setSpacing(0)
        title = QLabel("Mikael")
        title.setObjectName("Brand")
        subtitle = QLabel("Antivirus")
        subtitle.setObjectName("BrandSub")
        names.addWidget(title)
        names.addWidget(subtitle)
        brand.addWidget(logo)
        brand.addLayout(names, 1)
        side.addLayout(brand)
        side.addSpacing(18)

        self.nav_group = QButtonGroup(self)
        self.nav_group.setExclusive(True)
        self.nav_buttons: dict[str, QPushButton] = {}
        for key, label in PAGES:
            button = QPushButton(label)
            button.setObjectName("NavButton")
            button.setCheckable(True)
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            button.clicked.connect(lambda _checked=False, k=key: self.navigate(k))
            self.nav_group.addButton(button)
            self.nav_buttons[key] = button
            side.addWidget(button)
        side.addStretch(1)
        version = QLabel(f"Versión {APP_VERSION}")
        version.setObjectName("BrandSub")
        side.addWidget(version)

        self.stack = QStackedWidget()
        for page in self._pages.values():
            self.stack.addWidget(page)

        root.addWidget(sidebar)
        root.addWidget(self.stack, 1)
        self.setCentralWidget(central)

    def _connect_signals(self) -> None:
        self.dashboard.scan_requested.connect(self.request_scan)
        self.dashboard.protection_toggle_requested.connect(self.set_protection)
        self.scan_controller.running_changed.connect(self.dashboard.set_scan_running)
        self.scan_view.scan_completed.connect(self._on_scan_completed)
        self.quarantine_view.changed.connect(self.dashboard.refresh)
        self.history_view.cleared.connect(self.dashboard.refresh)
        self.settings_view.preferences_saved.connect(self.apply_preferences)
        self.realtime.state_changed.connect(self._on_protection_state)
        self.realtime.threat_detected.connect(self._on_realtime_threat)
        self.realtime.error.connect(
            lambda msg: common.show_error(self, "Protección en tiempo real", msg)
        )

    # ------------------------------------------------------------------ navegación

    def navigate(self, key: str) -> None:
        page = self._pages[key]
        self.nav_buttons[key].setChecked(True)
        self.stack.setCurrentWidget(page)
        refresh = getattr(page, "refresh", None)
        if callable(refresh):
            refresh()  # datos siempre al día al entrar a la página

    def current_page(self) -> str:
        current = self.stack.currentWidget()
        return next(k for k, w in self._pages.items() if w is current)

    @Slot()
    def show_and_raise(self) -> None:
        self.showNormal()
        self.raise_()
        self.activateWindow()

    # ------------------------------------------------------------------ acciones

    @Slot(object)
    def request_scan(self, scan_type: ScanType) -> None:
        self.navigate("scan")
        self.scan_view.start_scan(scan_type)

    @Slot(bool)
    def set_protection(self, enabled: bool) -> None:
        if enabled:
            self.realtime.start()
        else:
            self.realtime.stop()

    @Slot(bool)
    def _on_protection_state(self, running: bool) -> None:
        self.dashboard.set_protection_state(running, len(self.realtime.watched_paths))
        if self.tray is not None:
            self.tray.set_state(protected=running)

    @Slot(object)
    def _on_realtime_threat(self, event: ThreatEvent) -> None:
        origin = (
            ThreatOrigin.REALTIME_FILE
            if event.source is ThreatSource.FILE
            else ThreatOrigin.REALTIME_PROCESS
        )
        self.services.history.record_threat(
            event.result,
            origin,
            action=",".join(a.value for a in event.actions),
            detected_at=event.timestamp,
        )
        self._refresh_visible()
        malicious = event.verdict is Verdict.MALICIOUS
        if ThreatAction.QUARANTINED in event.actions:
            what = "Se aisló en cuarentena."
        elif ThreatAction.FAILED in event.actions:
            what = "No se pudo aislar: revisa la pantalla de Cuarentena."
        else:
            what = "Revísalo: podría ser un falso positivo."
        self.notify(
            "Amenaza detectada" if malicious else "Archivo sospechoso",
            f"{', '.join(event.result.threat_names)}\n{event.path}\n{what}",
            critical=malicious,
        )

    @Slot(object)
    def _on_scan_completed(self, outcome: ScanOutcome) -> None:
        self.dashboard.refresh()
        report = outcome.report
        if report.threats:
            self.notify(
                "Escaneo terminado",
                f"Se encontraron {len(report.threats)} amenaza(s); "
                f"{len(outcome.quarantined)} aislada(s).",
                critical=True,
            )

    @Slot(object)
    def apply_preferences(self, prefs: Preferences) -> None:
        app = QApplication.instance()
        if isinstance(app, QApplication):
            apply_theme(app, prefs.theme)
        self.realtime.restart()  # aplica umbral, exclusiones, procesos...

    def notify(self, title: str, message: str, critical: bool = False) -> None:
        if self.tray is not None and self.services.preferences.notifications:
            self.tray.notify(title, message, critical)
            if critical:
                self.tray.set_state(protected=self.realtime.is_running, alert=True)

    def _refresh_visible(self) -> None:
        refresh = getattr(self.stack.currentWidget(), "refresh", None)
        if callable(refresh):
            refresh()

    # ------------------------------------------------------------------ cierre

    def closeEvent(self, event: QCloseEvent) -> None:
        keep_in_tray = (
            self.tray is not None
            and self.services.preferences.minimize_to_tray
            and not self._quitting
        )
        if keep_in_tray:
            event.ignore()
            self.hide()
            if not self._tray_hint_shown and self.tray is not None:
                self._tray_hint_shown = True
                self.tray.notify(
                    APP_NAME, "Sigue protegiéndote desde la bandeja del sistema.", critical=False
                )
            return
        self.shutdown()
        event.accept()

    @Slot()
    def quit_app(self) -> None:
        self._quitting = True
        self.close()
        app = QApplication.instance()
        if app is not None:
            app.quit()

    def shutdown(self) -> None:
        """Detiene todo de forma ordenada (escaneo en curso y tiempo real)."""
        self.scan_controller.cancel()
        self.scan_controller.wait()
        self.realtime.stop()
        if self.tray is not None:
            self.tray.hide()
