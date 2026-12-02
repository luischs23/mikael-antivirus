"""Pantalla «Privacidad»: cámara y micrófono, y documentos con datos sensibles."""

from __future__ import annotations

import threading
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import QUrl, Signal, Slot
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import QFileDialog, QGroupBox, QLabel, QVBoxLayout, QWidget

from gui.services import AppServices
from gui.widgets import common
from gui.widgets.common import DataTable, button_row, make_button, muted, page_header
from gui.workers.task_runner import TaskRunner
from privacy.devices import AppAccess
from privacy.sensitive import Finding


def _when(moment: datetime | None) -> str:
    return moment.astimezone().strftime("%d/%m/%Y %H:%M") if moment else "—"


def access_state(access: AppAccess) -> str:
    if access.in_use:
        return "EN USO AHORA"
    if not access.exists:
        return "Ya no está instalado"
    return "Sin usar"


class PrivacyView(QWidget):
    scan_progress = Signal(int, str)  # desde el hilo de trabajo

    def __init__(self, services: AppServices) -> None:
        super().__init__()
        self._services = services
        self._accesses: list[AppAccess] = []
        self._findings: list[Finding] = []
        self._stop = threading.Event()
        self.scan_runner = TaskRunner(self)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 24, 28, 24)
        layout.setSpacing(14)
        layout.addWidget(
            page_header(
                "Privacidad",
                "Qué programas usan tu cámara y tu micrófono, y qué documentos guardan datos "
                "que no deberían estar a la vista. Todo se revisa en tu equipo.",
            )
        )
        layout.addWidget(self._build_devices(), 2)
        layout.addWidget(self._build_sensitive(), 3)

        self.scan_progress.connect(self._on_progress)
        self.scan_runner.finished.connect(self._on_scanned)
        self.scan_runner.failed.connect(self._on_scan_failed)
        self._update_buttons()

    # ------------------------------------------------------------------ construcción

    def _build_devices(self) -> QGroupBox:
        box = QGroupBox("Cámara y micrófono")
        form = QVBoxLayout(box)
        self.devices_summary = QLabel("")
        self.devices_summary.setObjectName("CardTitle")
        self.devices_summary.setWordWrap(True)
        form.addWidget(self.devices_summary)
        self.devices_table = DataTable(
            ["Dispositivo", "Programa", "Estado", "Último uso", "Ubicación"], 4
        )
        form.addWidget(self.devices_table)
        self.refresh_button = make_button("Actualizar")
        self.refresh_button.clicked.connect(self.refresh)
        form.addLayout(button_row(self.refresh_button))
        note = muted(
            "Mikael avisa cuando un programa empieza a usarlos (Configuración). Si no "
            "reconoces alguno, desinstálalo o quítale el permiso en Configuración de Windows "
            "→ Privacidad."
        )
        note.setWordWrap(True)
        form.addWidget(note)
        return box

    def _build_sensitive(self) -> QGroupBox:
        box = QGroupBox("Documentos con datos sensibles")
        form = QVBoxLayout(box)
        info = muted(
            "Busca números de tarjeta, cédulas, cuentas bancarias, contraseñas escritas y "
            "claves privadas en Documentos, Escritorio y Descargas (texto, Word, Excel, "
            "PowerPoint y LibreOffice). Los datos se muestran ocultos y nada sale de tu equipo."
        )
        info.setWordWrap(True)
        form.addWidget(info)
        self.scan_button = make_button("Buscar en mis documentos", "primary")
        self.scan_button.clicked.connect(lambda: self.start_scan())
        self.folder_button = make_button("Elegir carpeta…")
        self.folder_button.clicked.connect(self._pick_folder)
        self.cancel_button = make_button("Cancelar")
        self.cancel_button.clicked.connect(self._stop.set)
        form.addLayout(button_row(self.scan_button, self.folder_button, self.cancel_button))
        self.scan_status = QLabel("")
        self.scan_status.setWordWrap(True)
        form.addWidget(self.scan_status)
        self.findings_table = DataTable(["Dato", "Archivo", "Cuántos", "Ejemplo (oculto)"], 1)
        self.findings_table.itemSelectionChanged.connect(self._update_buttons)
        form.addWidget(self.findings_table)
        self.open_button = make_button("Abrir su carpeta")
        self.open_button.clicked.connect(self._open_folder)
        self.shred_button = make_button("Destruir el archivo…", "danger")
        self.shred_button.clicked.connect(self.shred_selected)
        form.addLayout(button_row(self.open_button, self.shred_button))
        return box

    # ------------------------------------------------------------------ cámara y micrófono

    @Slot()
    def refresh(self) -> None:
        try:
            accesses = self._services.camera_access()
        except OSError as exc:
            self.devices_summary.setText(f"No se pudo leer el registro: {exc}")
            return
        self.show_accesses(accesses)

    def show_accesses(self, accesses: list[AppAccess]) -> None:
        self._accesses = list(accesses)
        in_use = [a for a in accesses if a.in_use]
        if in_use:
            names = ", ".join(f"{a.name} ({a.device_label.lower()})" for a in in_use)
            self.devices_summary.setText(f"En uso ahora: {names}")
        elif accesses:
            self.devices_summary.setText("Ahora mismo nadie usa la cámara ni el micrófono.")
        else:
            self.devices_summary.setText("Ningún programa ha usado la cámara ni el micrófono.")
        self.devices_table.set_rows(
            [
                (
                    a.device_label,
                    a.name + ("  ⚠ ubicación sospechosa" if a.suspicious() else ""),
                    access_state(a),
                    _when(a.last_start),
                    a.path or "App de la Tienda de Microsoft",
                )
                for a in accesses
            ]
        )

    # ------------------------------------------------------------------ datos sensibles

    def _pick_folder(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Carpeta a revisar")
        if folder:
            self.start_scan([Path(folder)])

    def start_scan(self, paths: list[Path] | None = None) -> bool:
        if self.scan_runner.is_running:
            return False
        self._stop.clear()
        services, stop, emit = self._services, self._stop, self.scan_progress.emit
        started = self.scan_runner.start(
            lambda: services.scan_sensitive(paths, progress=emit, should_stop=stop.is_set)
        )
        if started:
            self.scan_status.setText("Buscando…")
            self._update_buttons()
        return started

    @Slot(int, str)
    def _on_progress(self, count: int, path: str) -> None:
        self.scan_status.setText(f"Revisados {count} archivos… {Path(path).name}")

    @Slot(object)
    def _on_scanned(self, findings: list[Finding]) -> None:
        self.show_findings(findings)
        stopped = " (cancelado)" if self._stop.is_set() else ""
        if findings:
            files = len({f.path for f in findings})
            self.scan_status.setText(
                f"{files} archivo(s) con datos sensibles{stopped}. Bórralos si ya no los "
                "necesitas, o guárdalos en un lugar cifrado (un gestor de contraseñas, "
                "BitLocker…)."
            )
        else:
            self.scan_status.setText(f"No se encontraron datos sensibles{stopped}.")
        self._update_buttons()

    @Slot(str)
    def _on_scan_failed(self, message: str) -> None:
        self.scan_status.setText(f"No se pudo terminar la búsqueda: {message}")
        self._update_buttons()

    def show_findings(self, findings: list[Finding]) -> None:
        self._findings = list(findings)
        self.findings_table.set_rows(
            [(f.label, f.path, str(f.count), f.sample) for f in findings],
            keys=list(range(len(findings))),
        )

    @property
    def findings(self) -> list[Finding]:
        return list(self._findings)

    def _selected(self) -> Finding | None:
        keys = self.findings_table.selected_keys()
        if not keys or not isinstance(keys[0], int):
            return None
        return self._findings[keys[0]]

    def _update_buttons(self) -> None:
        busy = self.scan_runner.is_running
        self.scan_button.setEnabled(not busy)
        self.folder_button.setEnabled(not busy)
        self.cancel_button.setVisible(busy)
        selected = self._selected() is not None
        self.open_button.setEnabled(selected and not busy)
        self.shred_button.setEnabled(selected and not busy)

    def _open_folder(self) -> None:
        finding = self._selected()
        if finding is not None:
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(Path(finding.path).parent)))

    @Slot()
    def shred_selected(self) -> bool:
        """Destruye el archivo seleccionado (sobrescribiéndolo, como el destructor)."""
        finding = self._selected()
        if finding is None:
            return False
        path = Path(finding.path)
        problems = self._services.shred_problems([path])
        if problems:
            common.show_error(self, "Destruir el archivo", "\n".join(problems))
            return False
        if not common.confirm(
            self,
            "Destruir el archivo",
            f"Se destruirá para siempre:\n\n{path}\n\nContiene: {finding.label.lower()}. "
            "No se podrá recuperar. ¿Continuar?",
        ):
            return False
        result = self._services.shred_paths([path])
        if not result.ok:
            common.show_error(self, "Destruir el archivo", result.summary)
            return False
        self.show_findings([f for f in self._findings if f.path != finding.path])
        self.scan_status.setText(f"Destruido: {path.name}")
        self._update_buttons()
        return True

    def shutdown(self) -> None:
        self._stop.set()
        self.scan_runner.wait()
