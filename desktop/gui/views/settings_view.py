"""Configuración: preferencias del usuario (se guardan en SQLite)."""

from __future__ import annotations

import dataclasses

from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QListWidget,
    QScrollArea,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from core import autostart
from database.preferences import Preferences
from gui.services import APP_LICENSE, APP_NAME, APP_SOURCE_URL, APP_VERSION, AppServices
from gui.widgets import common
from gui.widgets.common import button_row, make_button, muted, page_header
from updater.app_updater import RemoteRelease
from updater.telemetry import new_install_id

THEME_CHOICES = (("system", "Igual que Windows"), ("dark", "Oscuro"), ("light", "Claro"))


class SettingsView(QWidget):
    preferences_saved = Signal(object)  # Preferences
    update_requested = Signal()
    app_update_requested = Signal()

    def __init__(self, services: AppServices) -> None:
        super().__init__()
        self._services = services
        self._last_update_message = ""

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        outer.addWidget(scroll)
        content = QWidget()
        scroll.setWidget(content)
        layout = QVBoxLayout(content)
        layout.setContentsMargins(28, 24, 28, 24)
        layout.setSpacing(14)
        layout.addWidget(page_header("Configuración"))

        # --- apariencia ---
        appearance = QGroupBox("Apariencia")
        form = QFormLayout(appearance)
        self.theme_combo = QComboBox()
        self.theme_combo.setMaximumWidth(240)
        for value, label in THEME_CHOICES:
            self.theme_combo.addItem(label, value)
        form.addRow("Tema", self.theme_combo)
        self.notifications_check = QCheckBox("Mostrar notificaciones al detectar amenazas")
        self.tray_check = QCheckBox("Al cerrar la ventana, seguir en la bandeja del sistema")
        form.addRow(self.notifications_check)
        self.quiet_check = QCheckBox(
            "Modo no molestar: guardar los avisos leves mientras juego o veo algo a pantalla "
            "completa"
        )
        self.quiet_check.setToolTip(
            "Las amenazas se avisan siempre. Los demás avisos (firmas actualizadas, versión "
            "nueva…) se muestran juntos al salir de la pantalla completa."
        )
        form.addRow(self.quiet_check)
        form.addRow(self.tray_check)
        self.autostart_check = QCheckBox("Iniciar Mikael Antivirus con Windows")
        if not autostart.is_supported():
            self.autostart_check.setEnabled(False)
            self.autostart_check.setToolTip("Disponible en la versión instalada de la app.")
        form.addRow(self.autostart_check)
        layout.addWidget(appearance)

        # --- protección ---
        protection = QGroupBox("Protección")
        form = QFormLayout(protection)
        self.realtime_check = QCheckBox("Activar la protección en tiempo real al iniciar")
        self.processes_check = QCheckBox("Vigilar procesos nuevos")
        self.scripts_check = QCheckBox(
            "Analizar scripts de PowerShell y macros antes de ejecutarse (AMSI)"
        )
        self.scripts_check.setToolTip(
            "Requiere registrar el proveedor en Windows una vez, como administrador "
            "(opción del instalador o 'mikael-cli amsi install')."
        )
        self.auto_quarantine_check = QCheckBox(
            "Aislar automáticamente lo malicioso (y terminar su proceso)"
        )
        form.addRow(self.realtime_check)
        form.addRow(self.processes_check)
        form.addRow(self.scripts_check)
        self.ransomware_check = QCheckBox(
            "Detener programas que cifren mis documentos (anti-ransomware)"
        )
        self.ransomware_check.setToolTip(
            "Vigila Documentos, Escritorio e Imágenes y deja archivos señuelo ocultos. "
            "Si un programa empieza a cifrar, se congela y te pregunta qué hacer."
        )
        form.addRow(self.ransomware_check)
        self.network_watch_check = QCheckBox("Avisarme si se conecta un dispositivo nuevo a mi red")
        self.network_watch_check.setToolTip(
            "Cada 5 minutos revisa, sin escanear a nadie, qué equipos conoce tu PC en la red. "
            "Avisa una sola vez por dispositivo."
        )
        form.addRow(self.network_watch_check)
        self.camera_check = QCheckBox(
            "Avisarme cuando un programa empiece a usar la cámara o el micrófono"
        )
        self.camera_check.setToolTip(
            "Mikael mira cada pocos segundos lo que Windows anota sobre la cámara y el "
            "micrófono. El aviso es grave si el programa está en una carpeta sospechosa."
        )
        form.addRow(self.camera_check)
        form.addRow(self.auto_quarantine_check)
        layout.addWidget(protection)

        # --- detección ---
        detection = QGroupBox("Detección heurística")
        form = QFormLayout(detection)
        self.heuristics_check = QCheckBox("Usar heurística (detecta amenazas desconocidas)")
        self.threshold_spin = QSpinBox()
        self.threshold_spin.setMaximumWidth(120)
        self.threshold_spin.setRange(20, 200)
        self.threshold_spin.setSingleStep(5)
        self.threshold_spin.setToolTip(
            "Puntos necesarios para marcar un archivo como sospechoso. "
            "Más bajo = más sensible (y más falsos positivos)."
        )
        self.heuristics_check.toggled.connect(self.threshold_spin.setEnabled)
        form.addRow(self.heuristics_check)
        form.addRow("Umbral (puntos)", self.threshold_spin)
        layout.addWidget(detection)

        # --- exclusiones ---
        exclusions = QGroupBox("Exclusiones")
        box = QVBoxLayout(exclusions)
        box.addWidget(muted("Carpetas, archivos o patrones (p. ej. *.iso) que nunca se analizan."))
        self.exclusions_list = QListWidget()
        self.exclusions_list.setMinimumHeight(90)
        self.exclusions_list.setMaximumHeight(150)
        box.addWidget(self.exclusions_list)
        self.add_folder_button = make_button("Añadir carpeta…")
        self.add_pattern_button = make_button("Añadir patrón…")
        self.remove_exclusion_button = make_button("Quitar")
        self.add_folder_button.clicked.connect(self._add_folder)
        self.add_pattern_button.clicked.connect(self._add_pattern)
        self.remove_exclusion_button.clicked.connect(self._remove_exclusion)
        box.addLayout(
            button_row(
                self.add_folder_button, self.add_pattern_button, self.remove_exclusion_button
            )
        )
        layout.addWidget(exclusions)

        # --- actualizaciones y privacidad ---
        updates = QGroupBox("Actualizaciones y privacidad")
        box = QVBoxLayout(updates)
        self.update_status = QLabel("")
        self.update_status.setWordWrap(True)
        box.addWidget(self.update_status)
        self.update_button = make_button("Buscar actualizaciones")
        self.update_button.clicked.connect(self.update_requested)
        box.addLayout(button_row(self.update_button))
        # Versión nueva del PROGRAMA (no de las firmas): solo se muestra si la hay.
        self.app_update_status = QLabel("")
        self.app_update_status.setWordWrap(True)
        self.app_update_status.setVisible(False)
        box.addWidget(self.app_update_status)
        self.app_update_button = make_button("Actualizar el programa", "primary")
        self.app_update_button.clicked.connect(self.app_update_requested)
        self.app_update_button.setVisible(False)
        box.addLayout(button_row(self.app_update_button))
        self.auto_update_check = QCheckBox(
            "Buscar actualizaciones automáticamente (las firmas se instalan solas; "
            "las versiones nuevas del programa te las pregunto antes)"
        )
        box.addWidget(self.auto_update_check)
        self.telemetry_check = QCheckBox("Enviar estadísticas anónimas de uso (opcional)")
        box.addWidget(self.telemetry_check)
        box.addWidget(
            muted(
                "Si la activas, una vez al día se envía: versión de la app y de Windows, "
                "versión de firmas y cuántos escaneos y amenazas hubo en 7 días, junto a un "
                "identificador aleatorio. Nunca rutas, nombres de archivo ni datos personales."
            )
        )
        layout.addWidget(updates)

        # --- acciones ---
        self.save_button = make_button("Guardar cambios", "primary")
        self.reset_button = make_button("Restablecer valores de fábrica")
        self.save_button.clicked.connect(self.save)
        self.reset_button.clicked.connect(self._reset)
        layout.addLayout(button_row(self.save_button, self.reset_button))
        self.status = QLabel("")
        self.status.setObjectName("Muted")
        layout.addWidget(self.status)

        # --- información ---
        about = QGroupBox("Acerca de")
        about_layout = QHBoxLayout(about)
        s = services.base_settings
        about_layout.addWidget(
            muted(
                f"{APP_NAME} {APP_VERSION}\nBase de datos: {s.db_path}\n"
                f"Cuarentena: {s.quarantine_dir}\nReglas YARA: {s.yara_rules_dir}"
            )
        )
        # La GPL exige poder obtener el código: enlace visible desde la propia app.
        source = QLabel(
            f"Software libre con licencia {APP_LICENSE} y sin ninguna garantía.<br>"
            f'Código fuente: <a href="{APP_SOURCE_URL}">{APP_SOURCE_URL}</a>'
        )
        source.setObjectName("Muted")
        source.setWordWrap(True)
        source.setOpenExternalLinks(True)
        about_layout.addWidget(source)
        layout.addWidget(about)
        layout.addStretch(1)

        self.load(services.preferences)

    # ------------------------------------------------------------------ datos

    def load(self, prefs: Preferences) -> None:
        self.theme_combo.setCurrentIndex(max(0, self.theme_combo.findData(prefs.theme)))
        self.notifications_check.setChecked(prefs.notifications)
        self.quiet_check.setChecked(prefs.quiet_mode)
        self.tray_check.setChecked(prefs.minimize_to_tray)
        # El inicio con Windows vive en el registro (fuente real), no en las preferencias:
        # si el usuario lo quita desde el Administrador de tareas, aquí se refleja.
        try:
            self.autostart_check.setChecked(autostart.is_supported() and autostart.is_enabled())
        except autostart.AutostartError:
            self.autostart_check.setChecked(False)
        self.realtime_check.setChecked(prefs.realtime_enabled)
        self.processes_check.setChecked(prefs.watch_processes)
        self.scripts_check.setChecked(prefs.scan_scripts)
        self.ransomware_check.setChecked(prefs.ransomware_protection)
        self.network_watch_check.setChecked(prefs.watch_network_devices)
        self.camera_check.setChecked(prefs.watch_camera)
        self.auto_quarantine_check.setChecked(prefs.auto_quarantine)
        self.heuristics_check.setChecked(prefs.heuristics_enabled)
        self.threshold_spin.setValue(prefs.heuristics_threshold)
        self.threshold_spin.setEnabled(prefs.heuristics_enabled)
        self.exclusions_list.clear()
        self.exclusions_list.addItems(list(prefs.extra_exclusions))
        self.auto_update_check.setChecked(prefs.auto_update)
        self.telemetry_check.setChecked(prefs.telemetry_enabled)
        self.refresh_update_info()

    def refresh(self) -> None:
        self.refresh_update_info()

    def refresh_update_info(self, message: str | None = None) -> None:
        """Muestra la versión de firmas instalada y el resultado de la última búsqueda.

        El mensaje se recuerda: refrescar la pantalla no debe borrarlo.
        """
        if message is not None:
            self._last_update_message = message
        message = self._last_update_message
        version = self._services.signature_package_version()
        installed = f"versión {version}" if version is not None else "solo firmas incorporadas"
        lines = [f"Firmas: {installed} · {self._services.signature_count()} en total."]
        if not self._services.updates_configured:
            lines.append("Actualizaciones no configuradas (falta FIREBASE_PROJECT_ID en .env).")
            self.update_button.setEnabled(False)
        if message:
            lines.append(message)
        self.update_status.setText("\n".join(lines))

    def show_app_update(
        self, remote: RemoteRelease | None, can_install: bool, busy: bool = False
    ) -> None:
        """Muestra (u oculta) el aviso de versión nueva del programa."""
        if remote is None:
            self.app_update_status.setVisible(False)
            self.app_update_button.setVisible(False)
            return
        text = f"Hay una versión nueva del programa: {APP_NAME} {remote.version}."
        if remote.notes:
            text += f"\nNovedades: {remote.notes}"
        if not can_install:
            text += "\n(Esta copia no está instalada: descárgala desde la página web.)"
        self.app_update_status.setText(text)
        self.app_update_status.setVisible(True)
        self.app_update_button.setVisible(can_install)
        self.app_update_button.setEnabled(not busy)
        self.app_update_button.setText(
            "Descargando y verificando…" if busy else f"Actualizar a la versión {remote.version}"
        )

    def set_updating(self, running: bool) -> None:
        self.update_button.setEnabled(not running and self._services.updates_configured)
        self.update_button.setText("Buscando…" if running else "Buscar actualizaciones")

    def collect(self) -> Preferences:
        exclusions = tuple(
            self.exclusions_list.item(i).text() for i in range(self.exclusions_list.count())
        )
        current = self._services.preferences
        telemetry = self.telemetry_check.isChecked()
        # Se parte de las preferencias actuales: así se conservan los campos que no se
        # ven en pantalla (identificador de telemetría, fecha del último envío...).
        return dataclasses.replace(
            current,
            auto_update=self.auto_update_check.isChecked(),
            telemetry_enabled=telemetry,
            install_id=current.install_id or (new_install_id() if telemetry else ""),
            theme=str(self.theme_combo.currentData()),
            realtime_enabled=self.realtime_check.isChecked(),
            watch_processes=self.processes_check.isChecked(),
            scan_scripts=self.scripts_check.isChecked(),
            ransomware_protection=self.ransomware_check.isChecked(),
            watch_network_devices=self.network_watch_check.isChecked(),
            watch_camera=self.camera_check.isChecked(),
            auto_quarantine=self.auto_quarantine_check.isChecked(),
            notifications=self.notifications_check.isChecked(),
            quiet_mode=self.quiet_check.isChecked(),
            minimize_to_tray=self.tray_check.isChecked(),
            heuristics_enabled=self.heuristics_check.isChecked(),
            heuristics_threshold=self.threshold_spin.value(),
            extra_exclusions=exclusions,
        )

    def save(self) -> None:
        prefs = self.collect()
        self._services.save_preferences(prefs)
        message = "Cambios guardados."
        if autostart.is_supported():
            try:
                if self.autostart_check.isChecked():
                    autostart.enable(autostart.current_executable())
                else:
                    autostart.disable()
            except autostart.AutostartError as exc:
                message = f"Cambios guardados, pero no se pudo cambiar el inicio con Windows: {exc}"
        self.status.setText(message)
        self.preferences_saved.emit(prefs)

    def _reset(self) -> None:
        if common.confirm(
            self, "Restablecer", "¿Volver a la configuración de fábrica? Se perderán tus ajustes."
        ):
            prefs = self._services.reset_preferences()
            self.load(prefs)
            self.status.setText("Configuración restablecida.")
            self.preferences_saved.emit(prefs)

    # ------------------------------------------------------------------ exclusiones

    def add_exclusion(self, value: str) -> None:
        value = value.strip()
        existing = {
            self.exclusions_list.item(i).text() for i in range(self.exclusions_list.count())
        }
        if value and value not in existing:
            self.exclusions_list.addItem(value)

    def _add_folder(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Carpeta a excluir")
        if folder:
            self.add_exclusion(folder)

    def _add_pattern(self) -> None:
        text, ok = QInputDialog.getText(
            self, "Añadir patrón", "Patrón (p. ej. *.iso o node_modules):"
        )
        if ok:
            self.add_exclusion(text)

    def _remove_exclusion(self) -> None:
        for item in self.exclusions_list.selectedItems():
            self.exclusions_list.takeItem(self.exclusions_list.row(item))
