"""Punto de entrada de la interfaz gráfica.

Uso (desde desktop/):
    python main.py gui                # recomendado
    python -m gui.app                 # equivalente
    python -m gui.app --minimized     # arrancar oculto en la bandeja (inicio con Windows)
    python -m gui.app --self-test     # construir la ventana y salir (comprobar un build)
"""

from __future__ import annotations

import logging
import sys
from collections.abc import Sequence
from logging.handlers import RotatingFileHandler

from PySide6.QtWidgets import QApplication

from config.settings import Settings, SettingsError, is_frozen, load_settings, user_data_root
from gui.icons import ShieldState, shield_icon
from gui.main_window import MainWindow
from gui.services import APP_NAME, APP_VERSION, AppServices
from gui.theme import apply_theme

logger = logging.getLogger(__name__)
LOG_FORMAT = "%(asctime)s %(levelname)s %(name)s: %(message)s"


def _setup_logging(settings: Settings) -> None:
    """En la app instalada no hay consola: el log va a un archivo (útil para soporte)."""
    if is_frozen():
        log_dir = user_data_root() / "logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        handler = RotatingFileHandler(
            log_dir / "mikael.log", maxBytes=1_000_000, backupCount=3, encoding="utf-8"
        )
        handler.setFormatter(logging.Formatter(LOG_FORMAT))
        logging.basicConfig(level=settings.log_level, handlers=[handler])
    else:
        logging.basicConfig(level=settings.log_level, format=LOG_FORMAT)


def run(settings: Settings | None = None, argv: Sequence[str] | None = None) -> int:
    args = list(argv if argv is not None else sys.argv)
    if settings is None:
        try:
            settings = load_settings()
        except SettingsError as exc:
            if sys.stderr is not None:  # en la app de ventana no hay consola
                print(f"Error de configuración: {exc}", file=sys.stderr)
            return 2
    _setup_logging(settings)
    logger.info("Iniciando %s %s", APP_NAME, APP_VERSION)

    app = QApplication(args)
    app.setApplicationName(APP_NAME)
    app.setApplicationVersion(APP_VERSION)
    app.setWindowIcon(shield_icon(ShieldState.OK))
    # Con bandeja, cerrar la ventana no debe terminar la aplicación.
    app.setQuitOnLastWindowClosed(False)

    services = AppServices(settings)
    apply_theme(app, services.preferences.theme)
    self_test = "--self-test" in args
    window = MainWindow(services, use_tray=not self_test)

    if self_test:
        # Comprobación de un build: si la ventana completa se construye y muestra, el
        # ejecutable trae todos sus módulos y recursos.
        for page in ("dashboard", "scan", "quarantine", "history", "settings"):
            window.navigate(page)
        window.show()
        app.processEvents()
        window.shutdown()
        services.close()
        logger.info("Autocomprobación correcta")
        return 0

    if window.tray is None:
        app.setQuitOnLastWindowClosed(True)  # sin bandeja: cerrar = salir
    if "--minimized" not in args or window.tray is None:
        window.show()
    if services.preferences.realtime_enabled:
        window.set_protection(True)
    window.start_background_tasks()  # firmas desde Firebase y telemetría (si está activada)

    try:
        return app.exec()
    finally:
        window.shutdown()
        services.close()


if __name__ == "__main__":
    sys.exit(run())
