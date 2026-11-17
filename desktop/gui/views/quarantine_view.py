"""Pantalla de cuarentena: ver, verificar, restaurar y eliminar archivos aislados."""

from __future__ import annotations

from PySide6.QtCore import Signal
from PySide6.QtWidgets import QFileDialog, QLabel, QVBoxLayout, QWidget

from engine.quarantine import QuarantineEntry, QuarantineError, RestoreConflictError
from gui.services import AppServices
from gui.widgets import common
from gui.widgets.common import (
    VERDICT_LABELS,
    DataTable,
    button_row,
    format_bytes,
    make_button,
    muted,
    page_header,
)


class QuarantineView(QWidget):
    changed = Signal()

    def __init__(self, services: AppServices) -> None:
        super().__init__()
        self._services = services
        self._entries: dict[str, QuarantineEntry] = {}

        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 24, 28, 24)
        layout.setSpacing(14)
        layout.addWidget(
            page_header(
                "Cuarentena",
                "Archivos aislados y cifrados: no pueden ejecutarse. Restaura solo lo que "
                "estés seguro de que es un falso positivo.",
            )
        )
        self.table = DataTable(["Ruta original", "Amenaza", "Tipo", "Tamaño", "Fecha", "Id"])
        self.table.itemSelectionChanged.connect(self._update_buttons)
        layout.addWidget(self.table, 1)
        self.empty_hint = muted("La cuarentena está vacía.")
        layout.addWidget(self.empty_hint)

        self.restore_button = make_button("Restaurar")
        self.restore_to_button = make_button("Restaurar en…")
        self.verify_button = make_button("Verificar integridad")
        self.delete_button = make_button("Eliminar definitivamente", "danger")
        self.refresh_button = make_button("Actualizar")
        self.restore_button.clicked.connect(lambda: self._restore(choose_destination=False))
        self.restore_to_button.clicked.connect(lambda: self._restore(choose_destination=True))
        self.verify_button.clicked.connect(self._verify)
        self.delete_button.clicked.connect(self._delete)
        self.refresh_button.clicked.connect(self.refresh)
        layout.addLayout(
            button_row(
                self.restore_button,
                self.restore_to_button,
                self.verify_button,
                self.delete_button,
                self.refresh_button,
            )
        )
        self.status = QLabel("")
        self.status.setObjectName("Muted")
        layout.addWidget(self.status)
        self._update_buttons()

    def refresh(self) -> None:
        try:
            entries = self._services.quarantine().list_entries()
        except QuarantineError as exc:
            self.status.setText(f"No se pudo abrir la cuarentena: {exc}")
            entries = []
        self._entries = {e.id: e for e in entries}
        self.table.set_rows(
            [
                (
                    e.original_path,
                    e.threat_name,
                    VERDICT_LABELS.get(e.verdict, e.verdict),
                    format_bytes(e.size),
                    e.quarantined_at.astimezone().strftime("%d/%m/%Y %H:%M"),
                    e.short_id,
                )
                for e in entries
            ],
            keys=[e.id for e in entries],
        )
        self.empty_hint.setVisible(not entries)
        self._update_buttons()

    def _selected(self) -> list[QuarantineEntry]:
        return [
            self._entries[str(k)] for k in self.table.selected_keys() if str(k) in self._entries
        ]

    def _update_buttons(self) -> None:
        selected = len(self._selected())
        self.restore_button.setEnabled(selected > 0)
        self.restore_to_button.setEnabled(selected == 1)
        self.verify_button.setEnabled(selected > 0)
        self.delete_button.setEnabled(selected > 0)

    # ------------------------------------------------------------------ acciones

    def _restore(self, choose_destination: bool) -> None:
        entries = self._selected()
        if not entries:
            return
        destination: str | None = None
        if choose_destination:
            destination = QFileDialog.getExistingDirectory(self, "Restaurar en la carpeta")
            if not destination:
                return
        names = "\n".join(f"• {e.original_path}" for e in entries[:5])
        if not common.confirm(
            self,
            "Restaurar",
            f"¿Restaurar {len(entries)} archivo(s)?\n\n{names}\n\n"
            "Si siguen siendo detectados, el próximo escaneo los volverá a marcar.",
        ):
            return
        manager = self._services.quarantine()
        done, problems = 0, []
        for entry in entries:
            try:
                manager.restore(entry.id, destination=destination)
                done += 1
            except RestoreConflictError:
                problems.append(f"{entry.original_path}: ya existe un archivo con ese nombre")
            except QuarantineError as exc:
                problems.append(f"{entry.original_path}: {exc}")
        self._finish(f"{done} archivo(s) restaurado(s).", problems)

    def _verify(self) -> None:
        manager = self._services.quarantine()
        ok, problems = 0, []
        for entry in self._selected():
            try:
                manager.verify(entry.id)
                ok += 1
            except QuarantineError as exc:
                problems.append(f"{entry.original_path}: {exc}")
        self._finish(f"{ok} archivo(s) íntegro(s).", problems, changed=False)

    def _delete(self) -> None:
        entries = self._selected()
        if not entries or not common.confirm(
            self,
            "Eliminar definitivamente",
            f"¿Eliminar {len(entries)} archivo(s) para siempre? Esta acción no se puede deshacer.",
        ):
            return
        manager = self._services.quarantine()
        done, problems = 0, []
        for entry in entries:
            try:
                manager.delete(entry.id)
                done += 1
            except QuarantineError as exc:
                problems.append(f"{entry.original_path}: {exc}")
        self._finish(f"{done} archivo(s) eliminado(s).", problems)

    def _finish(self, message: str, problems: list[str], changed: bool = True) -> None:
        self.status.setText(message + (f" {len(problems)} con problemas." if problems else ""))
        if problems:
            common.show_error(self, "Algunas acciones fallaron", "\n".join(problems))
        if changed:
            self.refresh()
            self.changed.emit()
