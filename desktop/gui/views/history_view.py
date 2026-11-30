"""Historial de escaneos y de amenazas detectadas."""

from __future__ import annotations

from PySide6.QtCore import Signal
from PySide6.QtWidgets import QTabWidget, QVBoxLayout, QWidget

from engine.history import ThreatOrigin
from gui.services import AppServices
from gui.widgets import common
from gui.widgets.common import (
    SCAN_TYPE_LABELS,
    VERDICT_LABELS,
    DataTable,
    button_row,
    format_actions,
    make_button,
    page_header,
)

ORIGIN_LABELS = {
    ThreatOrigin.SCAN: "Escaneo",
    ThreatOrigin.REALTIME_FILE: "Tiempo real · archivo",
    ThreatOrigin.REALTIME_PROCESS: "Tiempo real · proceso",
    ThreatOrigin.AMSI: "Tiempo real · script (AMSI)",
    ThreatOrigin.RANSOMWARE: "Tiempo real · ransomware",
    ThreatOrigin.WEB: "Navegador · sitio web",
}


class HistoryView(QWidget):
    cleared = Signal()

    def __init__(self, services: AppServices) -> None:
        super().__init__()
        self._services = services
        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 24, 28, 24)
        layout.setSpacing(14)
        layout.addWidget(page_header("Historial", "Escaneos realizados y amenazas detectadas."))

        self.tabs = QTabWidget()
        self.scans_table = DataTable(
            ["Fecha", "Tipo", "Archivos", "Amenazas", "Errores", "Duración", "Ubicaciones"],
            stretch_column=6,
        )
        self.threats_table = DataTable(
            ["Fecha", "Origen", "Archivo", "Veredicto", "Amenaza", "Acción"], stretch_column=2
        )
        self.tabs.addTab(self.scans_table, "Escaneos")
        self.tabs.addTab(self.threats_table, "Amenazas")
        layout.addWidget(self.tabs, 1)

        self.refresh_button = make_button("Actualizar")
        self.clear_button = make_button("Borrar historial", "danger")
        self.refresh_button.clicked.connect(self.refresh)
        self.clear_button.clicked.connect(self._clear)
        layout.addLayout(button_row(self.refresh_button, self.clear_button))

    def refresh(self) -> None:
        scans = self._services.history.list_scans(limit=200)
        rows = []
        for s in scans:
            duration = s.duration_seconds
            state = " (cancelado)" if s.cancelled else ""
            rows.append(
                (
                    s.started_at.astimezone().strftime("%d/%m/%Y %H:%M"),
                    SCAN_TYPE_LABELS.get(s.scan_type, s.scan_type) + state,
                    str(s.files_scanned),
                    str(s.threats_found),
                    str(s.errors),
                    f"{duration:.1f} s" if duration is not None else "—",
                    "; ".join(s.targets),
                )
            )
        self.scans_table.set_rows(rows, keys=[s.id for s in scans])

        threats = self._services.history.list_threats(limit=500)
        self.threats_table.set_rows(
            [
                (
                    t.detected_at.astimezone().strftime("%d/%m/%Y %H:%M"),
                    ORIGIN_LABELS[t.source],
                    t.path,
                    VERDICT_LABELS.get(t.verdict, t.verdict),
                    ", ".join(t.threat_names),
                    format_actions(t.action),
                )
                for t in threats
            ],
            keys=[t.id for t in threats],
        )

    def _clear(self) -> None:
        if common.confirm(
            self,
            "Borrar historial",
            "¿Borrar todo el historial de escaneos y detecciones? (La cuarentena no se toca.)",
        ):
            self._services.history.clear()
            self.refresh()
            self.cleared.emit()
