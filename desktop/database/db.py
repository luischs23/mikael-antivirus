"""Conexión a SQLite y aplicación del esquema.

La base de datos es 100 % local: el motor nunca consulta la nube durante un escaneo.
"""

from __future__ import annotations

import logging
import sqlite3
from pathlib import Path

logger = logging.getLogger(__name__)

SCHEMA_PATH = Path(__file__).with_name("schema.sql")
SCHEMA_VERSION = 3  # v2: quarantine · v3: scan_history, threat_log, preferences
MEMORY_DB = ":memory:"


class DatabaseError(Exception):
    """No se pudo abrir o inicializar la base de datos."""


def connect(db_path: str | Path, *, check_same_thread: bool = True) -> sqlite3.Connection:
    """Abre (o crea) la base de datos y garantiza que el esquema exista.

    ``db_path`` puede ser ``":memory:"`` para pruebas.

    ``check_same_thread=False`` permite crear la conexión en un hilo y usarla en otro
    (p. ej. un hilo de escaneo). Es seguro solo si un único hilo la usa a la vez.
    """
    is_memory = str(db_path) == MEMORY_DB
    try:
        if not is_memory:
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(db_path, check_same_thread=check_same_thread)
    except (OSError, sqlite3.Error) as exc:
        raise DatabaseError(f"No se pudo abrir la base de datos {db_path}: {exc}") from exc

    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA foreign_keys = ON")
        if not is_memory:
            # WAL permite leer mientras otro proceso escribe (útil con la GUI).
            conn.execute("PRAGMA journal_mode = WAL")
        init_schema(conn)
    except sqlite3.Error as exc:
        conn.close()
        raise DatabaseError(f"No se pudo inicializar el esquema: {exc}") from exc
    return conn


def init_schema(conn: sqlite3.Connection) -> None:
    """Ejecuta ``schema.sql`` (idempotente) y registra la versión del esquema."""
    script = SCHEMA_PATH.read_text(encoding="utf-8")
    conn.executescript(script)
    conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
    conn.commit()
    logger.debug("Esquema v%s aplicado", SCHEMA_VERSION)
