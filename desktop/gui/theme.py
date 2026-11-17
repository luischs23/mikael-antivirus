"""Temas claro y oscuro.

Una sola plantilla QSS (``resources/style.qss``) con variables ``$nombre`` y dos
paletas. ``"system"`` sigue el modo de color de Windows (Qt 6.5+).
"""

from __future__ import annotations

from pathlib import Path
from string import Template

from PySide6.QtCore import Qt
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import QApplication

STYLE_TEMPLATE = Path(__file__).parent / "resources" / "style.qss"

DARK: dict[str, str] = {
    "bg": "#0f1419",
    "surface": "#161c23",
    "surface2": "#1e262f",
    "border": "#2a3440",
    "text": "#e6edf3",
    "muted": "#8b98a5",
    "accent": "#3fb68b",
    "accent_hover": "#4cc79a",
    "accent_soft": "#1d3a31",
    "on_accent": "#08130f",
    "success": "#3fb68b",
    "success_soft": "#13291f",
    "warning": "#f5a524",
    "warning_soft": "#33270f",
    "danger": "#f0556a",
    "danger_soft": "#3a1820",
}

LIGHT: dict[str, str] = {
    "bg": "#f4f6f9",
    "surface": "#ffffff",
    "surface2": "#eef2f6",
    "border": "#d8dee6",
    "text": "#1b2733",
    "muted": "#5b6b7b",
    "accent": "#1f9d72",
    "accent_hover": "#18875f",
    "accent_soft": "#dcf3ea",
    "on_accent": "#ffffff",
    "success": "#1f9d72",
    "success_soft": "#e3f6ee",
    "warning": "#c98100",
    "warning_soft": "#fdf1dc",
    "danger": "#d93a4f",
    "danger_soft": "#fde7ea",
}

PALETTES = {"dark": DARK, "light": LIGHT}


def resolve_theme(theme: str) -> str:
    """Convierte ``"system"`` en ``"dark"`` o ``"light"`` según Windows."""
    if theme in PALETTES:
        return theme
    app = QGuiApplication.instance()
    is_dark = (
        isinstance(app, QGuiApplication) and app.styleHints().colorScheme() == Qt.ColorScheme.Dark
    )
    return "dark" if is_dark else "light"


CHECK_ICON = Path(__file__).parent / "resources" / "check.svg"


def build_stylesheet(theme: str) -> str:
    values = dict(PALETTES[resolve_theme(theme)])
    # Qt resuelve url() relativas al directorio de trabajo: se usa la ruta absoluta.
    values["check_icon"] = CHECK_ICON.as_posix()
    return Template(STYLE_TEMPLATE.read_text(encoding="utf-8")).substitute(values)


def palette_for(theme: str) -> dict[str, str]:
    return PALETTES[resolve_theme(theme)]


def apply_theme(app: QApplication, theme: str) -> str:
    """Aplica el tema y devuelve el nombre real usado (``dark``/``light``)."""
    resolved = resolve_theme(theme)
    app.setStyle("Fusion")  # estilo neutro y consistente que respeta bien el QSS
    app.setStyleSheet(build_stylesheet(resolved))
    return resolved
