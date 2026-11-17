"""Punto de entrada de la interfaz gráfica.

Uso (desde desktop/):
    python main.py gui                # recomendado
    python -m gui.app                 # equivalente
    python -m gui.app --minimized     # arrancar oculto en la bandeja (inicio con Windows)
"""

from __future__ import annotations

import logging
import sys
from collections.abc import Sequence

from PySide6.QtWidgets import QApplication

from config.settings import Settings, SettingsError, load_settings
from gui.icons import ShieldState, shield_icon
from gui.main_window import MainWindow
from gui.services import APP_NAME, APP_VERSION, AppServices
from gui.theme import apply_theme

logger = logging.getLogger(__name__)


def run(settings: Settings | None = None, argv: Sequence[str] | None = None) -> int:
    args = list(argv if argv is not None else sys.argv)
    if settings is None:
        try:
            settings = load_settings()
        except SettingsError as exc:
            print(f"Error de configuración: {exc}", file=sys.stderr)
            return 2
    logging.basicConfig(
        level=settings.log_level, format="%(asctime)s %(levelname)s %(name)s: %(message)s"
    )

    app = QApplication(args)
    app.setApplicationName(APP_NAME)
    app.setApplicationVersion(APP_VERSION)
    app.setWindowIcon(shield_icon(ShieldState.OK))
    # Con bandeja, cerrar la ventana no debe terminar la aplicación.
    app.setQuitOnLastWindowClosed(False)

    services = AppServices(settings)
    apply_theme(app, services.preferences.theme)
    window = MainWindow(services)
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
