"""Pantalla «Red»: inspector de red defensivo (Wi-Fi, DNS, dispositivos, puertos, UPnP)."""

from __future__ import annotations

import dataclasses
from datetime import datetime

from PySide6.QtCore import Signal
from PySide6.QtWidgets import QInputDialog, QLabel, QVBoxLayout, QWidget

from gui.services import AppServices
from gui.widgets.common import DataTable, button_row, make_button, muted, page_header
from network.inspector import NetworkReport
from network.models import SEVERITY_LABELS

AREA_LABELS = {
    "wifi": "Wi-Fi",
    "dns": "DNS",
    "devices": "Dispositivos",
    "ports": "Puertos de este equipo",
    "upnp": "Router (UPnP)",
}


def _date(stamp: str) -> str:
    try:
        return datetime.fromisoformat(stamp).astimezone().strftime("%d/%m/%Y %H:%M")
    except ValueError:
        return stamp


class NetworkView(QWidget):
    scan_requested = Signal()

    def __init__(self, services: AppServices) -> None:
        super().__init__()
        self._services = services
        self._report: NetworkReport | None = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 24, 28, 24)
        layout.setSpacing(14)
        layout.addWidget(
            page_header(
                "Red",
                "Revisa tu Wi-Fi, tus DNS, los dispositivos conectados y los puertos abiertos. "
                "Solo mira tu equipo y tu router: nunca ataca a otros dispositivos.",
            )
        )
        self.scan_button = make_button("Analizar mi red", "primary")
        self.scan_button.clicked.connect(self.scan_requested)
        layout.addLayout(button_row(self.scan_button))
        self.summary = QLabel("Pulsa «Analizar mi red» para empezar (tarda unos segundos).")
        self.summary.setObjectName("CardTitle")
        self.summary.setWordWrap(True)
        layout.addWidget(self.summary)

        self.findings_table = DataTable(["Estado", "Revisión", "Resultado", "Qué hacer"], 2)
        self.findings_table.itemSelectionChanged.connect(self._show_detail)
        layout.addWidget(self.findings_table, 3)
        self.details = muted("")
        self.details.setWordWrap(True)
        layout.addWidget(self.details)

        layout.addWidget(muted("Dispositivos que tu equipo ha visto en esta red:"))
        self.devices_table = DataTable(["Nombre", "Estado", "IP", "MAC", "Visto desde"])
        self.devices_table.itemSelectionChanged.connect(self._update_buttons)
        layout.addWidget(self.devices_table, 2)
        self.rename_button = make_button("Ponerle nombre…")
        self.rename_button.clicked.connect(self._ask_name)
        layout.addLayout(button_row(self.rename_button))
        self._update_buttons()

    # ------------------------------------------------------------------ estado

    @property
    def report(self) -> NetworkReport | None:
        return self._report

    def set_scanning(self, running: bool) -> None:
        self.scan_button.setEnabled(not running)
        self.scan_button.setText("Analizando…" if running else "Analizar mi red")
        if running:
            self.summary.setText("Analizando tu red…")

    def show_error(self, message: str) -> None:
        self.set_scanning(False)
        self.summary.setText(f"No se pudo analizar la red: {message}")

    def show_report(self, report: NetworkReport) -> None:
        self._report = report
        self.set_scanning(False)
        self.summary.setText(report.summary)
        self.findings_table.set_rows(
            [
                (
                    SEVERITY_LABELS[f.severity],
                    AREA_LABELS.get(f.area, f.area),
                    f.title,
                    f.advice,
                )
                for f in report.findings
            ],
            keys=list(range(len(report.findings))),
        )
        self.details.setText("Selecciona un resultado para ver los detalles.")
        self._fill_devices()

    def _fill_devices(self) -> None:
        devices = self._report.devices if self._report else ()
        self.devices_table.set_rows(
            [
                (
                    d.label,
                    "Nuevo" if d.is_new else ("Router" if d.is_gateway else "Conocido"),
                    d.ip,
                    d.mac + (" (privada)" if d.randomized_mac else ""),
                    _date(d.first_seen),
                )
                for d in devices
            ],
            keys=[d.mac for d in devices],
        )
        self._update_buttons()

    def _show_detail(self) -> None:
        keys = self.findings_table.selected_keys()
        if not keys or self._report is None:
            return
        finding = self._report.findings[int(str(keys[0]))]
        text = finding.detail
        if finding.advice:
            text += f"\nQué hacer: {finding.advice}"
        self.details.setText(text)

    def _update_buttons(self) -> None:
        self.rename_button.setEnabled(len(self.devices_table.selected_keys()) == 1)

    # ------------------------------------------------------------------ nombres

    def _ask_name(self) -> None:
        keys = self.devices_table.selected_keys()
        if len(keys) != 1 or self._report is None:
            return
        mac = str(keys[0])
        device = next(d for d in self._report.devices if d.mac == mac)
        name, ok = QInputDialog.getText(
            self, "Ponerle nombre", f"Nombre para {device.ip} ({mac}):", text=device.name
        )
        if ok:
            self.rename_device(mac, name)

    def rename_device(self, mac: str, name: str) -> None:
        report = self._report
        if report is None:
            return
        self._services.rename_network_device(mac, name, report.network_id or None)
        clean = name.strip()[:60]
        devices = tuple(
            dataclasses.replace(d, name=clean) if d.mac == mac else d for d in report.devices
        )
        self._report = dataclasses.replace(report, devices=devices)
        self._fill_devices()
