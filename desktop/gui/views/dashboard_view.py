"""Panel principal: estado de la protección, cifras clave y accesos rápidos."""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QFrame, QGridLayout, QHBoxLayout, QLabel, QVBoxLayout, QWidget

from engine.scan_targets import ScanType
from gui.icons import ShieldState, shield_pixmap
from gui.services import AppServices
from gui.widgets.common import (
    SCAN_TYPE_LABELS,
    VERDICT_LABELS,
    DataTable,
    StatCard,
    format_actions,
    make_button,
    muted,
    page_header,
)


class DashboardView(QWidget):
    scan_requested = Signal(object)  # ScanType
    protection_toggle_requested = Signal(bool)

    def __init__(self, services: AppServices) -> None:
        super().__init__()
        self._services = services
        self._protected = False

        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 24, 28, 24)
        layout.setSpacing(16)
        layout.addWidget(page_header("Panel", "Estado de la protección de este equipo."))

        # --- estado ---
        self.banner = QFrame()
        self.banner.setObjectName("Banner")
        banner_layout = QHBoxLayout(self.banner)
        banner_layout.setContentsMargins(20, 18, 20, 18)
        banner_layout.setSpacing(18)
        self.shield = QLabel()
        self.shield.setFixedSize(72, 72)
        banner_layout.addWidget(self.shield)
        texts = QVBoxLayout()
        self.banner_title = QLabel()
        self.banner_title.setObjectName("BannerTitle")
        self.banner_detail = QLabel()
        self.banner_detail.setWordWrap(True)
        texts.addWidget(self.banner_title)
        texts.addWidget(self.banner_detail)
        banner_layout.addLayout(texts, 1)
        self.toggle_button = make_button("", "primary")
        self.toggle_button.clicked.connect(
            lambda: self.protection_toggle_requested.emit(not self._protected)
        )
        banner_layout.addWidget(self.toggle_button, 0, Qt.AlignmentFlag.AlignVCenter)
        layout.addWidget(self.banner)

        # --- cifras ---
        grid = QGridLayout()
        grid.setSpacing(12)
        self.card_last_scan = StatCard("Último escaneo")
        self.card_threats = StatCard("Amenazas (7 días)")
        self.card_quarantine = StatCard("En cuarentena")
        self.card_signatures = StatCard("Firmas")
        for i, card in enumerate(
            (self.card_last_scan, self.card_threats, self.card_quarantine, self.card_signatures)
        ):
            grid.addWidget(card, 0, i)
        layout.addLayout(grid)

        # --- acciones ---
        actions = QHBoxLayout()
        self.quick_button = make_button("Escaneo rápido", "primary")
        self.full_button = make_button("Escaneo completo")
        self.quick_button.clicked.connect(lambda: self.scan_requested.emit(ScanType.QUICK))
        self.full_button.clicked.connect(lambda: self.scan_requested.emit(ScanType.FULL))
        actions.addWidget(self.quick_button)
        actions.addWidget(self.full_button)
        actions.addStretch(1)
        layout.addLayout(actions)

        # --- últimas amenazas ---
        title = QLabel("Detecciones recientes")
        title.setObjectName("SectionTitle")
        layout.addWidget(title)
        self.recent = DataTable(["Archivo", "Veredicto", "Amenaza", "Acción", "Fecha"])
        self.recent.setMinimumHeight(160)
        layout.addWidget(self.recent, 1)
        self.empty_hint = muted("No hay detecciones. ¡Todo en orden!")
        layout.addWidget(self.empty_hint)

        self.set_protection_state(False)

    # ------------------------------------------------------------------ estado

    def set_protection_state(self, enabled: bool, watched: int = 0) -> None:
        self._protected = enabled
        if enabled:
            state, title = "ok", "Estás protegido"
            detail = (
                f"La protección en tiempo real vigila {watched} carpeta(s) y los procesos nuevos."
            )
            shield = ShieldState.OK
            self.toggle_button.setText("Desactivar protección")
            self.toggle_button.setProperty("variant", "")
        else:
            state, title = "warning", "Protección en tiempo real desactivada"
            detail = (
                "Los archivos nuevos no se analizan automáticamente. Actívala para estar protegido."
            )
            shield = ShieldState.WARNING
            self.toggle_button.setText("Activar protección")
            self.toggle_button.setProperty("variant", "primary")
        self.banner.setProperty("state", state)
        self.banner_title.setText(title)
        self.banner_detail.setText(detail)
        self.shield.setPixmap(shield_pixmap(shield, 72))
        # Re-aplicar el estilo: las propiedades dinámicas no se re-evalúan solas.
        for widget in (self.banner, self.toggle_button):
            widget.style().unpolish(widget)
            widget.style().polish(widget)

    @property
    def is_protected(self) -> bool:
        return self._protected

    def set_scan_running(self, running: bool) -> None:
        self.quick_button.setEnabled(not running)
        self.full_button.setEnabled(not running)

    # ------------------------------------------------------------------ datos

    def refresh(self) -> None:
        last = self._services.history.last_scan()
        if last is None:
            self.card_last_scan.set_value("Nunca", "Haz tu primer escaneo rápido.")
        else:
            when = last.started_at.astimezone().strftime("%d/%m %H:%M")
            kind = SCAN_TYPE_LABELS.get(last.scan_type, last.scan_type)
            self.card_last_scan.set_value(
                when, f"{kind} · {last.files_scanned} archivos · {last.threats_found} amenazas"
            )
        self.card_threats.set_value(str(self._services.threats_last_days(7)), "detectadas")
        try:
            in_quarantine = len(self._services.quarantine().list_entries())
        except Exception:  # p. ej. clave ilegible: el panel no debe romperse
            in_quarantine = 0
        self.card_quarantine.set_value(str(in_quarantine), "archivos aislados")
        self.card_signatures.set_value(str(self._services.signature_count()), "hash + reglas YARA")

        threats = self._services.history.list_threats(limit=8)
        self.recent.set_rows(
            [
                (
                    t.path,
                    VERDICT_LABELS.get(t.verdict, t.verdict),
                    ", ".join(t.threat_names),
                    format_actions(t.action),
                    t.detected_at.astimezone().strftime("%d/%m %H:%M"),
                )
                for t in threats
            ]
        )
        self.empty_hint.setVisible(not threats)
