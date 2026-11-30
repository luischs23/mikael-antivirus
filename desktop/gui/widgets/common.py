"""Widgets y utilidades comunes a todas las pantallas."""

from __future__ import annotations

from collections.abc import Sequence

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QAbstractItemView,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from engine.detection import Verdict

VERDICT_LABELS = {
    Verdict.MALICIOUS.value: "Malicioso",
    Verdict.SUSPICIOUS.value: "Sospechoso",
    Verdict.CLEAN.value: "Limpio",
    "manual": "Manual",
}
ACTION_LABELS = {
    "reported": "Notificado",
    "quarantined": "En cuarentena",
    "process_terminated": "Proceso terminado",
    "blocked": "Ejecución bloqueada",
    "process_suspended": "Proceso congelado",
    "process_resumed": "Proceso reanudado",
    "allowed_by_user": "Abierto por el usuario",
    "failed": "Acción fallida",
}
SCAN_TYPE_LABELS = {"quick": "Rápido", "full": "Completo", "custom": "Personalizado"}


def format_bytes(size: int) -> str:
    value = float(size)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024:
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} TB"


def format_actions(raw: str) -> str:
    return ", ".join(ACTION_LABELS.get(a, a) for a in raw.split(",") if a)


def make_button(text: str, variant: str | None = None, tooltip: str = "") -> QPushButton:
    button = QPushButton(text)
    if variant:
        button.setProperty("variant", variant)  # lo usa el QSS: QPushButton[variant="..."]
    if tooltip:
        button.setToolTip(tooltip)
    button.setCursor(Qt.CursorShape.PointingHandCursor)
    return button


def page_header(title: str, subtitle: str = "") -> QWidget:
    box = QWidget()
    layout = QVBoxLayout(box)
    layout.setContentsMargins(0, 0, 0, 8)
    layout.setSpacing(2)
    title_label = QLabel(title)
    title_label.setObjectName("PageTitle")
    layout.addWidget(title_label)
    if subtitle:
        sub = QLabel(subtitle)
        sub.setObjectName("Muted")
        sub.setWordWrap(True)
        layout.addWidget(sub)
    return box


def muted(text: str) -> QLabel:
    label = QLabel(text)
    label.setObjectName("Muted")
    label.setWordWrap(True)
    return label


class StatCard(QFrame):
    """Tarjeta con un título pequeño y un valor grande."""

    def __init__(self, title: str, value: str = "—", hint: str = "") -> None:
        super().__init__()
        self.setObjectName("Card")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(4)
        self.title_label = QLabel(title)
        self.title_label.setObjectName("CardTitle")
        self.value_label = QLabel(value)
        self.value_label.setObjectName("CardValue")
        self.hint_label = QLabel(hint)
        self.hint_label.setObjectName("Muted")
        self.hint_label.setWordWrap(True)
        layout.addWidget(self.title_label)
        layout.addWidget(self.value_label)
        layout.addWidget(self.hint_label)

    def set_value(self, value: str, hint: str | None = None) -> None:
        self.value_label.setText(value)
        if hint is not None:
            self.hint_label.setText(hint)


class DataTable(QTableWidget):
    """Tabla de solo lectura, con selección por filas.

    Las columnas se ajustan al contenido pero sin pasar de ``max_column_width``: así una
    ruta larguísima no empuja las demás columnas fuera de la vista. El texto que no
    cabe se recorta por el medio (se conserva el nombre del archivo) y el contenido
    completo se ve en el tooltip.
    """

    def __init__(
        self, headers: Sequence[str], stretch_column: int = 0, max_column_width: int = 260
    ) -> None:
        super().__init__(0, len(headers))
        self._stretch_column = stretch_column
        self._max_column_width = max_column_width
        self.setHorizontalHeaderLabels(list(headers))
        self.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.setAlternatingRowColors(True)
        self.verticalHeader().setVisible(False)
        self.setShowGrid(False)
        self.setWordWrap(False)
        self.setTextElideMode(Qt.TextElideMode.ElideMiddle)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        header = self.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(stretch_column, QHeaderView.ResizeMode.Stretch)
        header.setMinimumSectionSize(60)

    def _fit_columns(self) -> None:
        for column in range(self.columnCount()):
            if column == self._stretch_column:
                continue
            self.resizeColumnToContents(column)
            if self.columnWidth(column) > self._max_column_width:
                self.setColumnWidth(column, self._max_column_width)

    def set_rows(self, rows: Sequence[Sequence[str]], keys: Sequence[object] = ()) -> None:
        """Rellena la tabla. ``keys[i]`` se guarda en la fila i (columna 0, UserRole)."""
        self.setRowCount(0)
        self.setRowCount(len(rows))
        for r, row in enumerate(rows):
            for c, text in enumerate(row):
                item = QTableWidgetItem(text)
                item.setToolTip(text)
                if c == 0 and r < len(keys):
                    item.setData(Qt.ItemDataRole.UserRole, keys[r])
                self.setItem(r, c, item)
        self._fit_columns()

    def selected_keys(self) -> list[object]:
        rows = sorted({index.row() for index in self.selectionModel().selectedRows()})
        keys = []
        for row in rows:
            item = self.item(row, 0)
            if item is not None:
                keys.append(item.data(Qt.ItemDataRole.UserRole))
        return keys


def button_row(*buttons: QWidget, stretch_first: bool = False) -> QHBoxLayout:
    row = QHBoxLayout()
    row.setSpacing(8)
    if stretch_first:
        row.addStretch(1)
    for button in buttons:
        row.addWidget(button)
    if not stretch_first:
        row.addStretch(1)
    return row


def confirm(parent: QWidget, title: str, text: str) -> bool:
    """Pregunta Sí/No. Las pruebas reemplazan esta función para no abrir ventanas."""
    answer = QMessageBox.question(
        parent,
        title,
        text,
        QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        QMessageBox.StandardButton.No,
    )
    return answer == QMessageBox.StandardButton.Yes


def ask_ransomware(parent: QWidget, text: str) -> bool | None:
    """Proceso congelado por el anti-ransomware: ``True`` = terminar y aislar,
    ``False`` = reanudar, ``None`` = cerrar sin decidir (sigue congelado).

    Las pruebas reemplazan esta función para no abrir ventanas.
    """
    box = QMessageBox(parent)
    box.setIcon(QMessageBox.Icon.Critical)
    box.setWindowTitle("Posible ransomware detenido")
    box.setText(text)
    terminate = box.addButton("Terminar y aislar", QMessageBox.ButtonRole.DestructiveRole)
    resume = box.addButton("Es mío: reanudar", QMessageBox.ButtonRole.RejectRole)
    box.setDefaultButton(terminate)
    box.exec()
    clicked = box.clickedButton()
    if clicked is terminate:
        return True
    if clicked is resume:
        return False
    return None


def show_error(parent: QWidget, title: str, text: str) -> None:
    QMessageBox.warning(parent, title, text)


def show_info(parent: QWidget, title: str, text: str) -> None:
    QMessageBox.information(parent, title, text)
