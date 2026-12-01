"""Pantalla «Herramientas»: destructor de archivos y comprobación de contraseñas filtradas."""

from __future__ import annotations

import threading
from pathlib import Path

from PySide6.QtCore import Signal, Slot
from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QGroupBox,
    QLabel,
    QLineEdit,
    QListWidget,
    QProgressBar,
    QVBoxLayout,
    QWidget,
)

from gui.services import AppServices
from gui.widgets import common
from gui.widgets.common import button_row, format_bytes, make_button, muted, page_header
from gui.workers.task_runner import TaskRunner
from tools.pwned import verdict
from tools.shredder import ShredResult

PASSES = ((1, "1 pasada (suficiente en discos modernos)"), (3, "3 pasadas (más lento)"))


class ToolsView(QWidget):
    # Se emite desde el hilo de trabajo; Qt la entrega en el hilo de la interfaz.
    shred_progress = Signal(int, int)

    def __init__(self, services: AppServices) -> None:
        super().__init__()
        self._services = services
        self._targets: list[Path] = []
        self._stop = threading.Event()
        self.shred_runner = TaskRunner(self)
        self.password_runner = TaskRunner(self)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 24, 28, 24)
        layout.setSpacing(14)
        layout.addWidget(page_header("Herramientas", "Utilidades de privacidad y seguridad."))
        layout.addWidget(self._build_shredder())
        layout.addWidget(self._build_password())
        layout.addStretch(1)

        self.shred_progress.connect(self._on_progress)
        self.shred_runner.finished.connect(self._on_shredded)
        self.shred_runner.failed.connect(self._on_shred_failed)
        self.password_runner.finished.connect(self._on_password_checked)
        self.password_runner.failed.connect(self._on_password_failed)
        self._update_shred_buttons()

    # ------------------------------------------------------------------ construcción

    def _build_shredder(self) -> QGroupBox:
        box = QGroupBox("Destructor de archivos")
        form = QVBoxLayout(box)
        info = muted(
            "Sobrescribe el contenido con datos aleatorios antes de borrarlo, para que no "
            "se pueda recuperar. No pasa por la Papelera: no hay vuelta atrás.\n"
            "En discos SSD no se puede garantizar al 100 % (el disco guarda copias internas); "
            "para ellos lo más seguro es tener el disco cifrado con BitLocker."
        )
        info.setWordWrap(True)
        form.addWidget(info)
        self.add_files_button = make_button("Añadir archivos…")
        self.add_files_button.clicked.connect(self._pick_files)
        self.add_folder_button = make_button("Añadir carpeta…")
        self.add_folder_button.clicked.connect(self._pick_folder)
        self.clear_button = make_button("Vaciar lista")
        self.clear_button.clicked.connect(self.clear_targets)
        form.addLayout(button_row(self.add_files_button, self.add_folder_button, self.clear_button))
        self.targets_list = QListWidget()
        self.targets_list.setMaximumHeight(130)
        form.addWidget(self.targets_list)
        self.passes_combo = QComboBox()
        for value, label in PASSES:
            self.passes_combo.addItem(label, value)
        self.passes_combo.setMinimumWidth(340)
        self.passes_combo.setMaximumWidth(420)
        form.addWidget(self.passes_combo)
        self.shred_button = make_button("Destruir para siempre", "danger")
        self.shred_button.clicked.connect(self.start_shred)
        self.cancel_button = make_button("Cancelar")
        self.cancel_button.clicked.connect(self._stop.set)
        form.addLayout(button_row(self.shred_button, self.cancel_button))
        self.progress = QProgressBar()
        self.progress.setVisible(False)
        form.addWidget(self.progress)
        self.shred_status = QLabel("")
        self.shred_status.setWordWrap(True)
        form.addWidget(self.shred_status)
        return box

    def _build_password(self) -> QGroupBox:
        box = QGroupBox("¿Se ha filtrado tu contraseña?")
        form = QVBoxLayout(box)
        info = muted(
            "Busca la contraseña entre miles de millones filtradas en ataques a webs "
            "(servicio Have I Been Pwned). Tu contraseña NO sale del equipo: solo se envían "
            "los 5 primeros caracteres de su huella cifrada, y la comparación se hace aquí."
        )
        info.setWordWrap(True)
        form.addWidget(info)
        self.password_edit = QLineEdit()
        self.password_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.password_edit.setPlaceholderText("Escribe la contraseña")
        self.password_edit.setMaximumWidth(360)
        self.password_edit.returnPressed.connect(self.check_password)
        self.password_button = make_button("Comprobar", "primary")
        self.password_button.clicked.connect(self.check_password)
        form.addLayout(button_row(self.password_edit, self.password_button))
        self.password_result = QLabel("")
        self.password_result.setWordWrap(True)
        form.addWidget(self.password_result)
        return box

    # ------------------------------------------------------------------ destructor

    @property
    def targets(self) -> list[Path]:
        return list(self._targets)

    def add_targets(self, paths: list[Path]) -> None:
        for p in paths:
            if p not in self._targets:
                self._targets.append(p)
                self.targets_list.addItem(str(p))
        self._update_shred_buttons()

    @Slot()
    def clear_targets(self) -> None:
        self._targets.clear()
        self.targets_list.clear()
        self._update_shred_buttons()

    def _pick_files(self) -> None:
        files, _ = QFileDialog.getOpenFileNames(self, "Archivos a destruir")
        self.add_targets([Path(f) for f in files])

    def _pick_folder(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Carpeta a destruir")
        if folder:
            self.add_targets([Path(folder)])

    def _update_shred_buttons(self) -> None:
        busy = self.shred_runner.is_running
        for button in (self.add_files_button, self.add_folder_button, self.clear_button):
            button.setEnabled(not busy)
        self.shred_button.setEnabled(bool(self._targets) and not busy)
        self.cancel_button.setVisible(busy)

    @Slot()
    def start_shred(self) -> bool:
        if not self._targets or self.shred_runner.is_running:
            return False
        problems = self._services.shred_problems(self._targets)
        if problems:
            common.show_error(self, "Destructor de archivos", "\n".join(problems))
            return False
        names = "\n".join(f"• {p}" for p in self._targets[:8])
        if len(self._targets) > 8:
            names += f"\n• y {len(self._targets) - 8} más"
        if not common.confirm(
            self,
            "Destruir para siempre",
            f"Se destruirá lo siguiente (con todo su contenido, si es una carpeta):\n\n{names}"
            "\n\nNo se podrá recuperar de ninguna forma. ¿Continuar?",
        ):
            return False
        targets, passes = list(self._targets), int(self.passes_combo.currentData())
        self._stop.clear()

        def work() -> ShredResult:
            return self._services.shred_paths(
                targets, passes, progress=self.shred_progress.emit, should_stop=self._stop.is_set
            )

        started = self.shred_runner.start(work)
        if started:
            self.progress.setRange(0, 0)  # indeterminada hasta el primer avance
            self.progress.setVisible(True)
            self.shred_status.setText("Destruyendo…")
            self._update_shred_buttons()
        return started

    @Slot(int, int)
    def _on_progress(self, done: int, total: int) -> None:
        if total <= 0:
            return
        self.progress.setRange(0, 1000)
        self.progress.setValue(int(done * 1000 / total))
        self.shred_status.setText(f"Destruyendo… {format_bytes(done)} de {format_bytes(total)}")

    @Slot(object)
    def _on_shredded(self, result: ShredResult) -> None:
        self.progress.setVisible(False)
        text = result.summary
        if result.failed:
            text += "\n" + "\n".join(f"{path}: {why}" for path, why in result.failed[:5])
        self.shred_status.setText(text)
        self.clear_targets()

    @Slot(str)
    def _on_shred_failed(self, message: str) -> None:
        self.progress.setVisible(False)
        self.shred_status.setText(f"No se pudo terminar: {message}")
        self._update_shred_buttons()

    # ------------------------------------------------------------------ contraseñas

    @Slot()
    def check_password(self) -> bool:
        password = self.password_edit.text()
        if not password or self.password_runner.is_running:
            return False
        self.password_edit.clear()  # que no se quede escrita en pantalla
        self.password_button.setEnabled(False)
        self.password_result.setText("Comprobando…")
        return self.password_runner.start(lambda: self._services.check_password(password))

    @Slot(object)
    def _on_password_checked(self, count: object) -> None:
        self.password_button.setEnabled(True)
        self.password_result.setText(verdict(count if isinstance(count, int) else 0))

    @Slot(str)
    def _on_password_failed(self, message: str) -> None:
        self.password_button.setEnabled(True)
        self.password_result.setText(message)

    def shutdown(self) -> None:
        self._stop.set()
        self.shred_runner.wait()
        self.password_runner.wait()
