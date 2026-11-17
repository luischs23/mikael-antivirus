"""Fachada entre la interfaz y el motor.

La GUI nunca arma el motor por su cuenta: pide todo a ``AppServices``, que a su vez
usa ``core.factory`` (lo mismo que la CLI).

Regla de hilos: la conexión ``self.conn`` es SOLO del hilo de la interfaz. Los hilos
de trabajo (escaneo, tiempo real) abren su propia conexión con ``open_connection()``.
"""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime, timedelta

from config.settings import Settings
from core import factory
from database.db import connect
from database.preferences import Preferences, PreferencesStore
from engine.history import History
from engine.quarantine import QuarantineManager
from engine.signatures import SignatureStore

APP_NAME = "Mikael Antivirus"
APP_VERSION = "0.6.0"


class AppServices:
    def __init__(self, base_settings: Settings) -> None:
        self.base_settings = base_settings
        self.conn = connect(base_settings.db_path)
        self._prefs_store = PreferencesStore(self.conn)
        self.preferences = self._prefs_store.load()
        self.history = History(self.conn)
        self._quarantine: QuarantineManager | None = None

    @property
    def settings(self) -> Settings:
        """Configuración efectiva: ``settings.toml`` + preferencias del usuario."""
        return factory.apply_preferences(self.base_settings, self.preferences)

    def save_preferences(self, prefs: Preferences) -> None:
        self._prefs_store.save(prefs)
        self.preferences = prefs

    def reset_preferences(self) -> Preferences:
        self._prefs_store.reset()
        self.preferences = Preferences()
        return self.preferences

    def open_connection(self, *, check_same_thread: bool = True) -> sqlite3.Connection:
        return connect(self.base_settings.db_path, check_same_thread=check_same_thread)

    def quarantine(self) -> QuarantineManager:
        """Gestor de cuarentena del hilo de la interfaz (se crea la primera vez)."""
        if self._quarantine is None:
            s = self.base_settings
            self._quarantine = QuarantineManager.open(
                self.conn, s.quarantine_dir, s.quarantine_key_file, s.chunk_size
            )
        return self._quarantine

    def signature_count(self) -> int:
        return SignatureStore(self.conn).count()

    def threats_last_days(self, days: int = 7) -> int:
        return self.history.count_threats_since(datetime.now(UTC) - timedelta(days=days))

    def close(self) -> None:
        self.conn.close()
