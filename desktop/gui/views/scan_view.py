"""Pantalla de escaneo: rápido, completo o personalizado, con progreso en vivo."""

from __future__ import annotations

from collections.abc import Sequence

from PySide6.QtCore import Signal, Slot
from PySide6.QtWidgets import QFileDialog, QLabel, QProgressBar, QVBoxLayout, QWidget

from engine.detection import DetectionResult, Verdict
from engine.quarantine import QuarantineError
from engine.scan_targets import ScanType
from engine.scanner import ScanPhase, ScanProgress
from gui.services import AppServices
from gui.widgets import common
from gui.widgets.common import (
    SCAN_TYPE_LABELS,
    VERDICT_LABELS,
    DataTable,
    button_row,
    make_button,
    muted,
    page_header,
)
from gui.workers.scan_worker import ScanController, ScanOutcome


class ScanView(QWidget):
    scan_completed = Signal(object)  # ScanOutcome

    def __init__(self, services: AppServices, controller: ScanController) -> None:
        super().__init__()
        self._services = services
        self._controller = controller
        self._threats: list[DetectionResult] = []
        self._quarantined_paths: set[str] = set()

        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 24, 28, 24)
        layout.setSpacing(14)
        layout.addWidget(
            page_header(
                "Escaneo",
                "Rápido: carpetas donde suele llegar el malware (~1 min). "
                "Completo: todos los discos. Personalizado: lo que tú elijas.",
            )
        )

        self.quick_button = make_button("Escaneo rápido", "primary")
        self.full_button = make_button("Escaneo completo")
        self.folder_button = make_button("Elegir carpeta…")
        self.file_button = make_button("Elegir archivo…")
        self.cancel_button = make_button("Cancelar", "danger")
        self.cancel_button.setEnabled(False)
        self.quick_button.clicked.connect(lambda: self.start_scan(ScanType.QUICK))
        self.full_button.clicked.connect(lambda: self.start_scan(ScanType.FULL))
        self.folder_button.clicked.connect(self._choose_folder)
        self.file_button.clicked.connect(self._choose_file)
        self.cancel_button.clicked.connect(self._cancel)
        layout.addLayout(
            button_row(
                self.quick_button,
                self.full_button,
                self.folder_button,
                self.file_button,
                self.cancel_button,
            )
        )

        self.status_label = QLabel("Listo para escanear.")
        self.status_label.setObjectName("SectionTitle")
        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_bar.setTextVisible(True)
        self.detail_label = muted("")
        layout.addWidget(self.status_label)
        layout.addWidget(self.progress_bar)
        layout.addWidget(self.detail_label)

        self.results = DataTable(["Archivo", "Veredicto", "Detección", "Motivo", "Estado"])
        layout.addWidget(self.results, 1)
        self.quarantine_button = make_button(
            "Aislar seleccionados",
            tooltip="Pone en cuarentena los archivos seleccionados (p. ej. los sospechosos).",
        )
        self.quarantine_button.setEnabled(False)
        self.quarantine_button.clicked.connect(self._quarantine_selected)
        layout.addLayout(button_row(self.quarantine_button))

        controller.progress.connect(self._on_progress)
        controller.finished.connect(self._on_finished)
        controller.failed.connect(self._on_failed)
        controller.running_changed.connect(self._set_running)

    # ------------------------------------------------------------------ acciones

    def start_scan(self, scan_type: ScanType, paths: Sequence[str] = ()) -> bool:
        started = self._controller.start(
            self._services.settings,
            scan_type,
            paths,
            auto_quarantine=self._services.preferences.auto_quarantine,
        )
        if started:
            self._threats = []
            self._quarantined_paths = set()
            self.results.set_rows([])
            self.progress_bar.setRange(0, 0)  # modo "ocupado" hasta conocer el total
            label = SCAN_TYPE_LABELS[scan_type.value]
            self.status_label.setText(f"Escaneo {label.lower()} en curso…")
            self.detail_label.setText("Preparando…")
        return started

    def _choose_folder(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Carpeta a escanear")
        if folder:
            self.start_scan(ScanType.CUSTOM, [folder])

    def _choose_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Archivo a escanear")
        if path:
            self.start_scan(ScanType.CUSTOM, [path])

    def _cancel(self) -> None:
        self._controller.cancel()
        self.status_label.setText("Cancelando… (termina el archivo actual)")

    # ------------------------------------------------------------------ señales del worker

    @Slot(object)
    def _on_progress(self, p: ScanProgress) -> None:
        if p.phase is ScanPhase.COUNTING:
            self.detail_label.setText(f"Contando archivos… {p.files_total or 0}")
            return
        percent = p.percent
        if percent is not None:
            self.progress_bar.setRange(0, 100)
            self.progress_bar.setValue(int(percent))
        total = f" de {p.files_total}" if p.files_total is not None else ""
        self.detail_label.setText(
            f"{p.files_done}{total} archivos · {p.threats_found} amenazas · {p.current_path}"
        )

    @Slot(object)
    def _on_finished(self, outcome: ScanOutcome) -> None:
        report = outcome.report
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(100 if not report.cancelled else self.progress_bar.value())
        self._threats = list(report.threats)
        self._quarantined_paths = {e.original_path for e in outcome.quarantined}
        self._render_results(dict(outcome.quarantine_errors))

        state = "cancelado" if report.cancelled else "terminado"
        verdict = f"{len(report.threats)} amenaza(s)" if report.threats else "sin amenazas"
        self.status_label.setText(f"Escaneo {state}: {verdict}.")
        extra = f" · {len(outcome.quarantined)} en cuarentena" if outcome.quarantined else ""
        self.detail_label.setText(
            f"{report.files_scanned} archivos en {report.duration_seconds:.1f} s · "
            f"{len(report.errors)} con error · {len(report.skipped)} omitidos"
            f" · {report.excluded_count} excluidos{extra}"
        )
        self.scan_completed.emit(outcome)

    @Slot(str)
    def _on_failed(self, message: str) -> None:
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.status_label.setText("El escaneo falló.")
        self.detail_label.setText(message)

    @Slot(bool)
    def _set_running(self, running: bool) -> None:
        for button in (self.quick_button, self.full_button, self.folder_button, self.file_button):
            button.setEnabled(not running)
        self.cancel_button.setEnabled(running)
        self.quarantine_button.setEnabled(not running and bool(self._threats))

    # ------------------------------------------------------------------ resultados

    def _render_results(self, errors: dict[str, str] | None = None) -> None:
        errors = errors or {}
        rows = []
        for t in self._threats:
            if t.path in self._quarantined_paths:
                status = "En cuarentena"
            elif t.path in errors:
                status = f"No se pudo aislar: {errors[t.path]}"
            else:
                status = "Pendiente de revisión"
            rows.append(
                (
                    t.path,
                    VERDICT_LABELS.get(t.verdict.value, t.verdict.value),
                    ", ".join(f"{d.threat_name} ({d.engine})" for d in t.detections),
                    " · ".join(d.details for d in t.detections),
                    status,
                )
            )
        self.results.set_rows(rows, keys=[t.path for t in self._threats])
        pending = [t for t in self._threats if t.path not in self._quarantined_paths]
        self.quarantine_button.setEnabled(bool(pending))

    def _quarantine_selected(self) -> None:
        selected = {str(k) for k in self.results.selected_keys()}
        targets = [
            t for t in self._threats if t.path in selected and t.path not in self._quarantined_paths
        ]
        if not targets:
            return
        suspicious = sum(1 for t in targets if t.verdict is Verdict.SUSPICIOUS)
        note = (
            f"\n\n{suspicious} son solo sospechosos (podrían ser falsos positivos). "
            "Podrás restaurarlos desde Cuarentena."
            if suspicious
            else ""
        )
        if not common.confirm(self, "Aislar archivos", f"¿Aislar {len(targets)} archivo(s)?{note}"):
            return
        errors: dict[str, str] = {}
        manager = self._services.local_quarantine()
        for threat in targets:
            try:
                manager.quarantine_result(threat)
                self._quarantined_paths.add(threat.path)
            except QuarantineError as exc:
                errors[threat.path] = str(exc)
        self._render_results(errors)

    @property
    def threats(self) -> list[DetectionResult]:
        return list(self._threats)
