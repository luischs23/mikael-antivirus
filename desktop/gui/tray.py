"""Icono en la bandeja del sistema (junto al reloj de Windows) con menú y notificaciones."""

from __future__ import annotations

from PySide6.QtCore import Signal
from PySide6.QtGui import QAction
from PySide6.QtWidgets import QMenu, QSystemTrayIcon, QWidget

from gui.icons import ShieldState, shield_icon
from gui.services import APP_NAME


class TrayIcon(QSystemTrayIcon):
    open_requested = Signal()
    quick_scan_requested = Signal()
    protection_toggled = Signal(bool)
    quit_requested = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._menu = QMenu(parent)
        self.open_action = QAction("Abrir Mikael Antivirus", self._menu)
        self.scan_action = QAction("Escaneo rápido", self._menu)
        self.protection_action = QAction("Protección en tiempo real", self._menu)
        self.protection_action.setCheckable(True)
        self.quit_action = QAction("Salir", self._menu)
        self.open_action.triggered.connect(self.open_requested)
        self.scan_action.triggered.connect(self.quick_scan_requested)
        self.protection_action.triggered.connect(self.protection_toggled)
        self.quit_action.triggered.connect(self.quit_requested)
        self._menu.addAction(self.open_action)
        self._menu.addAction(self.scan_action)
        self._menu.addSeparator()
        self._menu.addAction(self.protection_action)
        self._menu.addSeparator()
        self._menu.addAction(self.quit_action)
        self.setContextMenu(self._menu)
        self.activated.connect(self._on_activated)
        self.set_state(protected=False)

    def set_state(self, protected: bool, alert: bool = False) -> None:
        if alert:
            state, text = ShieldState.DANGER, "amenaza detectada"
        elif protected:
            state, text = ShieldState.OK, "protegido"
        else:
            state, text = ShieldState.WARNING, "protección desactivada"
        self.setIcon(shield_icon(state))
        self.setToolTip(f"{APP_NAME}: {text}")
        self.protection_action.setChecked(protected)

    def notify(self, title: str, message: str, critical: bool = False) -> None:
        icon = (
            QSystemTrayIcon.MessageIcon.Critical
            if critical
            else QSystemTrayIcon.MessageIcon.Information
        )
        self.showMessage(title, message, icon, 8000)

    def _on_activated(self, reason: QSystemTrayIcon.ActivationReason) -> None:
        if reason in (
            QSystemTrayIcon.ActivationReason.Trigger,
            QSystemTrayIcon.ActivationReason.DoubleClick,
        ):
            self.open_requested.emit()
