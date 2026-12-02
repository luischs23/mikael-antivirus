"""Ventana principal: barra lateral de navegación + páginas.

Es el "director de orquesta" de la interfaz: conecta las señales de las vistas,
del escaneo y de la protección en tiempo real. No contiene lógica de detección.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from pathlib import Path

from PySide6.QtCore import Qt, QTimer, Slot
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
from engine.scan_targets import ScanType
from gui.icons import ShieldState, shield_icon, shield_pixmap
from gui.services import APP_NAME, APP_VERSION, AppServices
from gui.theme import apply_theme
from gui.tray import TrayIcon
from gui.views.dashboard_view import DashboardView
from gui.views.history_view import HistoryView
from gui.views.network_view import NetworkView
from gui.views.privacy_view import PrivacyView
from gui.views.quarantine_view import QuarantineView
from gui.views.scan_view import ScanView
from gui.views.settings_view import SettingsView
from gui.views.tools_view import ToolsView
from gui.widgets import common
from gui.workers.realtime_service import RealtimeService
from gui.workers.scan_worker import ScanController, ScanOutcome
from gui.workers.service_backend import ServiceProtection
from gui.workers.task_runner import TaskRunner
from network.devices import Device
from network.inspector import DeviceCheck, NetworkReport
from privacy.devices import AccessWatcher, AppAccess
from protection.handler import ThreatAction, ThreatEvent, ThreatSource
from protection.ransomware import GuardError
from service.protocol import ServiceError
from tools.quiet_mode import QuietQueue, user_is_busy
from updater.app_updater import AppUpdateStatus, RemoteRelease, launch_installer
from updater.signature_updater import UpdateError, UpdateResult
from updater.telemetry import send_report

logger = logging.getLogger(__name__)

DEVICE_WATCH_INTERVAL_MS = 5 * 60 * 1000  # leer la tabla ARP tarda milisegundos
CAMERA_WATCH_INTERVAL_MS = 5 * 1000  # leer el registro tarda milisegundos
QUIET_CHECK_INTERVAL_MS = 30 * 1000  # cada cuánto se mira si terminó la pantalla completa

PAGES = (
    ("dashboard", "Panel"),
    ("scan", "Escaneo"),
    ("quarantine", "Cuarentena"),
    ("history", "Historial"),
    ("network", "Red"),
    ("privacy", "Privacidad"),
    ("tools", "Herramientas"),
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
        # Con el servicio de Windows instalado, la protección la hace él (SYSTEM) y la
        # ventana es su panel de control; si no, la protección vive en la app.
        self.realtime: RealtimeService | ServiceProtection = (
            ServiceProtection(services, self)
            if services.service_mode
            else RealtimeService(services, self)
        )
        self.update_runner = TaskRunner(self)
        self.telemetry_runner = TaskRunner(self)
        self.app_check_runner = TaskRunner(self)
        self.app_download_runner = TaskRunner(self)
        self._manual_update = False
        self._app_release: RemoteRelease | None = None
        self._notified_app_version: str | None = None
        # Se puede sustituir en las pruebas (no se ejecuta ningún instalador de verdad).
        self.launch_installer: Callable[[Path], None] = launch_installer
        self.update_timer = QTimer(self)
        self.update_timer.timeout.connect(lambda: self.check_for_updates(manual=False))

        self.dashboard = DashboardView(services)
        self.scan_view = ScanView(services, self.scan_controller)
        self.quarantine_view = QuarantineView(services)
        self.history_view = HistoryView(services)
        self.settings_view = SettingsView(services)
        self.network_view = NetworkView(services)
        self.tools_view = ToolsView(services)
        self.privacy_view = PrivacyView(services)
        # Aviso cuando un programa empieza a usar la cámara o el micrófono (Fase 20).
        self.camera_watcher = AccessWatcher()
        self.camera_timer = QTimer(self)
        self.camera_timer.timeout.connect(self.watch_camera)
        # Modo no molestar: los avisos leves se guardan mientras el usuario juega o ve algo
        # a pantalla completa. ``is_busy`` se puede sustituir en las pruebas.
        self.is_busy: Callable[[], bool] = user_is_busy
        self.quiet_queue = QuietQueue()
        self.quiet_timer = QTimer(self)
        self.quiet_timer.timeout.connect(self.release_quiet_notifications)
        self.network_runner = TaskRunner(self)
        # Vigilancia de dispositivos nuevos en la red (cada pocos minutos, muy ligera).
        self.device_watch_runner = TaskRunner(self)
        self.device_watch_timer = QTimer(self)
        self.device_watch_timer.timeout.connect(self.watch_network_devices)
        self._background_started = False  # lo pone a True start_background_tasks()
        self._pages: dict[str, QWidget] = {
            "dashboard": self.dashboard,
            "scan": self.scan_view,
            "quarantine": self.quarantine_view,
            "history": self.history_view,
            "network": self.network_view,
            "privacy": self.privacy_view,
            "tools": self.tools_view,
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
        self.settings_view.update_requested.connect(lambda: self.check_for_updates(manual=True))
        self.update_runner.finished.connect(self._on_update_finished)
        self.update_runner.failed.connect(self._on_update_failed)
        self.settings_view.app_update_requested.connect(self.install_app_update)
        self.network_view.scan_requested.connect(self.scan_network)
        self.network_runner.finished.connect(self._on_network_scanned)
        self.network_runner.failed.connect(self.network_view.show_error)
        self.device_watch_runner.finished.connect(self._on_devices_checked)
        self.device_watch_runner.failed.connect(
            lambda msg: logger.info("No se pudo revisar los dispositivos de la red: %s", msg)
        )
        self.app_check_runner.finished.connect(self._on_app_check_finished)
        self.app_check_runner.failed.connect(
            lambda msg: logger.info("No se pudo buscar una versión nueva del programa: %s", msg)
        )
        self.app_download_runner.finished.connect(self._on_app_download_finished)
        self.app_download_runner.failed.connect(self._on_app_download_failed)
        self.telemetry_runner.finished.connect(self._on_telemetry_sent)
        self.realtime.state_changed.connect(self._on_protection_state)
        self.realtime.threat_detected.connect(self._on_realtime_threat)
        self.realtime.error.connect(
            lambda msg: common.show_error(self, "Protección en tiempo real", msg)
        )
        if isinstance(self.realtime, ServiceProtection):
            self.realtime.tampered.connect(self._on_tampered)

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
        self.services.history.record_threat(
            event.result,
            event.origin,
            action=",".join(a.value for a in event.actions),
            detected_at=event.timestamp,
        )
        self._refresh_visible()
        if event.source is ThreatSource.RANSOMWARE:
            self._on_ransomware(event)
            return
        malicious = event.verdict is Verdict.MALICIOUS
        kind = "Script" if event.source is ThreatSource.AMSI else "Archivo"
        if ThreatAction.QUARANTINED in event.actions:
            what = "Se aisló en cuarentena."
        elif ThreatAction.BLOCKED in event.actions:
            what = "Se bloqueó su ejecución."
        elif ThreatAction.FAILED in event.actions:
            what = "No se pudo aislar: revisa la pantalla de Cuarentena."
        else:
            what = "Revísalo: podría ser un falso positivo."
        self.notify(
            "Amenaza detectada" if malicious else f"{kind} sospechoso",
            f"{', '.join(event.result.threat_names)}\n{event.path}\n{what}",
            critical=malicious,
        )

    def _on_ransomware(self, event: ThreatEvent) -> None:
        """Proceso congelado: avisar y preguntar qué hacer con él."""
        if ThreatAction.PROCESS_SUSPENDED not in event.actions or event.incident_id is None:
            # Sin culpable identificado, o Windows no dejó congelarlo: solo avisar. (Los
            # eventos de "terminado"/"reanudado" son el resultado de una decisión ya tomada.)
            if event.pid is None or ThreatAction.FAILED in event.actions:
                self.notify(
                    "Posible ransomware",
                    f"{event.result.detections[0].details}\n{event.error or ''}",
                    critical=True,
                )
            return
        details = event.result.detections[0].details if event.result.detections else ""
        self.notify(
            "Posible ransomware detenido",
            f"{event.process_name} (PID {event.pid}) se congeló.",
            critical=True,
        )
        decision = common.ask_ransomware(
            self,
            f"Mikael congeló <b>{event.process_name}</b> (PID {event.pid}) porque estaba "
            f"modificando tus documentos como lo hace un ransomware.<br><br>{details}"
            f"<br><br>Programa: {event.path}<br><br>"
            "Si no lo reconoces, termínalo. Si es tuyo (una copia de seguridad, un "
            "compresor, un programa que cifra a propósito), reanúdalo.",
        )
        if decision is None:
            self.notify(
                "Proceso congelado",
                f"{event.process_name} sigue congelado. Decide con: mikael-cli ransomware "
                f"kill {event.pid}  o  resume {event.pid}",
            )
            return
        try:
            message = self.realtime.resolve_ransomware(event.incident_id, terminate=decision)
        except GuardError as exc:
            common.show_error(self, "Anti-ransomware", str(exc))
            return
        self.notify("Anti-ransomware", message)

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
        if self.services.service_mode:
            self._push_service_config(prefs)
        self.realtime.restart()  # aplica umbral, exclusiones, procesos...
        if self._background_started:
            self.update_device_watch()  # encender o apagar la vigilancia de la red
            self.update_camera_watch()

    def _push_service_config(self, prefs: Preferences) -> None:
        """La configuración de la protección la guarda el servicio. Si se reduce, Windows
        pide permiso de administrador; si no se da, se vuelve a lo que tiene el servicio."""
        try:
            message = self.services.push_protection_config(prefs)
        except ServiceError as exc:
            self.services.sync_protection_config()
            self.settings_view.load(self.services.preferences)
            common.show_error(
                self,
                "Configuración de la protección",
                f"No se aplicaron los cambios de protección: {exc}",
            )
            return
        if message:
            logger.info("Configuración del servicio (como administrador): %s", message)

    @Slot(str)
    def _on_tampered(self, message: str) -> None:
        """El servicio dejó de responder: alguien lo detuvo o se cayó."""
        self.notify(
            "La protección se ha detenido",
            "El servicio de Mikael no responde. Se está intentando reiniciar; si un "
            f"programa lo ha detenido sin tu permiso, analiza el equipo. ({message})",
            critical=True,
        )

    def notify(self, title: str, message: str, critical: bool = False) -> None:
        if not critical and self.services.preferences.quiet_mode and self.is_busy():
            # Las amenazas (critical) se avisan siempre; lo demás, al terminar el juego.
            self.quiet_queue.hold(title, message)
            if not self.quiet_timer.isActive():
                self.quiet_timer.start(QUIET_CHECK_INTERVAL_MS)
            return
        self._show_notification(title, message, critical)

    @Slot()
    def release_quiet_notifications(self) -> bool:
        """Muestra los avisos guardados si el usuario ya no está ocupado."""
        if self.services.preferences.quiet_mode and self.is_busy():
            return False
        self.quiet_timer.stop()
        held = self.quiet_queue.release()
        if held is not None:
            self._show_notification(*held)
        return held is not None

    def _show_notification(self, title: str, message: str, critical: bool = False) -> None:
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

    # ------------------------------------------------------------------ Firebase (secundario)

    def start_background_tasks(self, first_check_delay_ms: int = 60_000) -> None:
        """Programa la búsqueda periódica de firmas y la telemetría (si están activas).

        Se llama al arrancar la aplicación (no en las pruebas). La primera búsqueda se
        retrasa un minuto para no competir con el arranque.
        """
        if self.services.updates_configured and self.services.preferences.auto_update:
            hours = self.services.base_settings.update_interval_hours
            self.update_timer.start(int(hours * 3600 * 1000))
            QTimer.singleShot(first_check_delay_ms, lambda: self.check_for_updates(manual=False))
        QTimer.singleShot(first_check_delay_ms, self.maybe_send_telemetry)
        self._background_started = True
        self.update_device_watch()
        self.update_camera_watch()
        QTimer.singleShot(first_check_delay_ms, self.watch_network_devices)

    @Slot()
    def check_for_updates(self, manual: bool = False) -> bool:
        if not self.services.updates_configured:
            if manual:
                common.show_error(
                    self, "Actualizaciones", "Falta configurar FIREBASE_PROJECT_ID en desktop/.env"
                )
            return False
        if not manual and not self.services.preferences.auto_update:
            return False
        started = self.update_runner.start(self.services.run_signature_update)
        if started:
            self._manual_update = manual
            self.settings_view.set_updating(True)
        self.check_app_update()  # y, de paso, si hay versión nueva del programa
        return started

    # ------------------------------------------------------------------ red

    @Slot()
    def scan_network(self) -> bool:
        started = self.network_runner.start(self.services.run_network_scan)
        if started:
            self.network_view.set_scanning(True)
        return started

    @Slot(object)
    def _on_network_scanned(self, report: NetworkReport) -> None:
        self.network_view.show_report(report)
        self._notify_new_devices(report.new_devices)

    def _notify_new_devices(self, new: list[Device]) -> None:
        if not new:
            return
        names = ", ".join(f"{d.label} ({d.ip})" for d in new[:3])
        more = f" y {len(new) - 3} más" if len(new) > 3 else ""
        self.notify(
            "Dispositivo nuevo en tu red",
            f"{names}{more}. Si no lo reconoces, revísalo en la pantalla Red.",
            critical=True,
        )

    def update_device_watch(self) -> None:
        """Enciende o apaga la vigilancia según la preferencia del usuario."""
        if self.services.preferences.watch_network_devices:
            if not self.device_watch_timer.isActive():
                self.device_watch_timer.start(DEVICE_WATCH_INTERVAL_MS)
        else:
            self.device_watch_timer.stop()

    @Slot()
    def watch_network_devices(self) -> bool:
        if not self.services.preferences.watch_network_devices:
            return False
        if self.network_runner.is_running:  # ya hay un análisis completo en marcha
            return False
        return self.device_watch_runner.start(self.services.run_device_watch)

    @Slot(object)
    def _on_devices_checked(self, check: DeviceCheck) -> None:
        self._notify_new_devices(check.new_devices)

    # ------------------------------------------------------------------ cámara y micrófono

    def update_camera_watch(self) -> None:
        """Enciende o apaga la vigilancia de la cámara según la preferencia."""
        if self.services.preferences.watch_camera:
            if not self.camera_timer.isActive():
                self.watch_camera()  # punto de partida: lo que ya se usó no se avisa
                self.camera_timer.start(CAMERA_WATCH_INTERVAL_MS)
        else:
            self.camera_timer.stop()

    @Slot()
    def watch_camera(self) -> list[AppAccess]:
        if not self.services.preferences.watch_camera:
            return []
        try:
            accesses = self.services.camera_access()
        except OSError as exc:
            logger.info("No se pudo leer quién usa la cámara: %s", exc)
            return []
        new = self.camera_watcher.check(accesses)
        for access in new:
            suspicious = access.suspicious()
            what = "la cámara" if access.device == "webcam" else "el micrófono"
            advice = (
                "¡Ojo! Se ejecuta desde una carpeta sospechosa."
                if suspicious
                else "Si no lo estás usando tú, revísalo en la pantalla Privacidad."
            )
            where = f"\n{access.path}" if access.path else ""
            self.notify(f"{access.name} está usando {what}", advice + where, critical=suspicious)
        if new and self.current_page() == "privacy":
            self.privacy_view.show_accesses(accesses)
        return new

    # ------------------------------------------------------------------ versión nueva del programa

    @Slot()
    def check_app_update(self) -> bool:
        if not self.services.updates_configured:
            return False
        return self.app_check_runner.start(self.services.check_app_update)

    @Slot(object)
    def _on_app_check_finished(self, status: AppUpdateStatus) -> None:
        remote = status.remote if status.update_available else None
        self._app_release = remote
        self.settings_view.show_app_update(remote, self.services.can_install_app_updates)
        if remote is not None and self._notified_app_version != remote.version:
            self._notified_app_version = remote.version  # un aviso por versión
            self.notify(
                "Versión nueva disponible",
                f"{APP_NAME} {remote.version} está lista. Actualízala desde Configuración.",
            )

    @Slot()
    def install_app_update(self) -> bool:
        """Descarga, verifica y ejecuta el instalador nuevo (siempre preguntando antes)."""
        remote = self._app_release
        if remote is None or not self.services.can_install_app_updates:
            return False
        if self.app_download_runner.is_running:
            return False
        if not common.confirm(
            self,
            "Actualizar el programa",
            f"Se descargará {APP_NAME} {remote.version}, se comprobará su firma digital y "
            "se instalará. Mikael se cerrará unos segundos y volverá a abrirse solo.\n\n"
            "¿Continuar?",
        ):
            return False
        self.settings_view.show_app_update(remote, can_install=True, busy=True)
        return self.app_download_runner.start(lambda: self.services.download_app_update(remote))

    @Slot(object)
    def _on_app_download_finished(self, installer: Path) -> None:
        try:
            self.launch_installer(installer)
        except UpdateError as exc:
            self._on_app_download_failed(str(exc))
            return
        # El instalador espera a que la app se cierre para reemplazar sus archivos.
        self.quit_app()

    @Slot(str)
    def _on_app_download_failed(self, message: str) -> None:
        self.settings_view.show_app_update(self._app_release, self.services.can_install_app_updates)
        common.show_error(self, "Actualizar el programa", message)

    @Slot(object)
    def _on_update_finished(self, result: UpdateResult) -> None:
        self.settings_view.set_updating(False)
        if result.installed:
            self.services.reload_signatures()
            self.realtime.restart()  # que la protección use las firmas nuevas
            self.notify("Firmas actualizadas", result.message)
        self.settings_view.refresh_update_info(result.message)
        self._refresh_visible()

    @Slot(str)
    def _on_update_failed(self, message: str) -> None:
        self.settings_view.set_updating(False)
        self.settings_view.refresh_update_info(f"No se pudo actualizar: {message}")
        if self._manual_update:
            common.show_error(self, "Actualizaciones", message)

    @Slot()
    def maybe_send_telemetry(self) -> bool:
        if not self.services.telemetry_due():
            return False
        report = self.services.telemetry_report()
        s = self.services.base_settings
        return self.telemetry_runner.start(
            lambda: send_report(report, s.firebase_project_id, s.firestore_url)
        )

    @Slot(object)
    def _on_telemetry_sent(self, sent: object) -> None:
        if sent is True:
            self.services.mark_telemetry_sent()

    def shutdown(self) -> None:
        """Detiene todo de forma ordenada (escaneo en curso y tiempo real)."""
        self.update_timer.stop()
        self.update_runner.wait()
        self.telemetry_runner.wait()
        self.app_check_runner.wait()
        self.app_download_runner.wait()
        self.network_runner.wait()
        self.device_watch_timer.stop()
        self.device_watch_runner.wait()
        self.quiet_timer.stop()
        self.camera_timer.stop()
        self.tools_view.shutdown()
        self.privacy_view.shutdown()
        self.scan_controller.cancel()
        self.scan_controller.wait()
        self.realtime.shutdown()  # con servicio, la protección SIGUE (solo se cierra la app)
        if self.tray is not None:
            self.tray.hide()
