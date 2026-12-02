"""Preferencias del usuario guardadas en SQLite.

``config/settings.toml`` contiene los valores **por defecto** de la aplicación (los
define el desarrollador). Lo que el usuario cambia desde la pantalla de configuración
se guarda aquí, en la tabla ``preferences`` (clave → valor JSON), y se aplica encima.

Ventaja: al actualizar la aplicación, ``settings.toml`` se puede reemplazar sin
perder las preferencias del usuario.
"""

from __future__ import annotations

import dataclasses
import json
import logging
import sqlite3
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger(__name__)

THEMES = ("system", "dark", "light")


@dataclass(frozen=True, slots=True)
class Preferences:
    theme: str = "system"
    realtime_enabled: bool = True
    watch_processes: bool = True
    scan_scripts: bool = True  # AMSI: PowerShell, macros...
    ransomware_protection: bool = True
    auto_quarantine: bool = True
    # Avisar si se conecta un dispositivo nuevo a la red (lectura pasiva de la tabla ARP).
    watch_network_devices: bool = True
    # Avisar cuando un programa empiece a usar la cámara o el micrófono (Fase 20).
    watch_camera: bool = True
    notifications: bool = True
    # Modo no molestar: guardar los avisos leves durante juegos o pantalla completa.
    quiet_mode: bool = True
    minimize_to_tray: bool = True
    heuristics_enabled: bool = True
    heuristics_threshold: int = 60
    extra_exclusions: tuple[str, ...] = field(default_factory=tuple)
    auto_update: bool = True
    # Telemetría anónima: DESACTIVADA por defecto (el usuario debe aceptarla).
    telemetry_enabled: bool = False
    install_id: str = ""  # aleatorio, se genera la primera vez que se activa la telemetría
    telemetry_last_sent: str = ""  # fecha ISO del último envío (como mucho uno al día)

    def __post_init__(self) -> None:
        if self.theme not in THEMES:
            raise ValueError(f"Tema desconocido: {self.theme!r}")
        if self.heuristics_threshold <= 0:
            raise ValueError("El umbral heurístico debe ser mayor que 0")


_FIELDS = {f.name: f for f in dataclasses.fields(Preferences)}


class PreferencesStore:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def load(self) -> Preferences:
        """Lee las preferencias. Claves desconocidas o valores inválidos se ignoran
        (con un aviso en el log) en lugar de impedir que la aplicación arranque."""
        defaults = Preferences()
        values: dict[str, Any] = {}
        for key, raw in self._conn.execute("SELECT key, value FROM preferences"):
            if key not in _FIELDS:
                logger.warning("Preferencia desconocida ignorada: %s", key)
                continue
            try:
                value = json.loads(raw)
            except json.JSONDecodeError:
                logger.warning("Preferencia con valor ilegible ignorada: %s", key)
                continue
            if key == "extra_exclusions":
                value = tuple(str(v) for v in value) if isinstance(value, list) else None
            default = getattr(defaults, key)
            if value is None or type(value) is not type(default):
                logger.warning("Preferencia con tipo incorrecto ignorada: %s", key)
                continue
            values[key] = value
        try:
            return dataclasses.replace(defaults, **values)
        except ValueError as exc:
            logger.warning("Preferencias inválidas, se usan las de fábrica: %s", exc)
            return defaults

    def save(self, prefs: Preferences) -> None:
        rows = []
        for name in _FIELDS:
            value = getattr(prefs, name)
            if isinstance(value, tuple):
                value = list(value)
            rows.append((name, json.dumps(value, ensure_ascii=False)))
        with self._conn:
            self._conn.executemany(
                "INSERT INTO preferences (key, value) VALUES (?, ?)"
                " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                rows,
            )

    def reset(self) -> None:
        with self._conn:
            self._conn.execute("DELETE FROM preferences")
