"""Conexión a SQLite y aplicación del esquema.

La base de datos es 100 % local: el motor nunca consulta la nube durante un escaneo.

Dos archivos:

* ``data/mikael.db`` (principal): datos del usuario (historial, cuarentena,
  preferencias, firmas propias). Nunca se reemplaza.
* ``data/signatures/signatures-<versión>.db``: paquete de firmas descargado de
  Firebase. Al conectar se adjunta como esquema ``pkg`` (``ATTACH``), así una sola
  consulta puede buscar en las firmas locales y en las del paquete.
"""

from __future__ import annotations

import contextlib
import logging
import sqlite3
from pathlib import Path

logger = logging.getLogger(__name__)

SCHEMA_PATH = Path(__file__).with_name("schema.sql")
# v2 quarantine · v3 historial/preferencias · v4 signature_package · v5 network_devices
SCHEMA_VERSION = 5
MEMORY_DB = ":memory:"
PACKAGE_SCHEMA = "pkg"
PACKAGES_DIRNAME = "signatures"


class DatabaseError(Exception):
    """No se pudo abrir o inicializar la base de datos."""


def packages_dir(db_path: str | Path) -> Path:
    """Carpeta de los paquetes de firmas descargados (junto a la base principal)."""
    return Path(db_path).parent / PACKAGES_DIRNAME


def connect(
    db_path: str | Path,
    *,
    check_same_thread: bool = True,
    attach_package: bool = True,
) -> sqlite3.Connection:
    """Abre (o crea) la base de datos y garantiza que el esquema exista.

    ``db_path`` puede ser ``":memory:"`` para pruebas.

    ``check_same_thread=False`` permite crear la conexión en un hilo y usarla en otro
    (p. ej. un hilo de escaneo). Es seguro solo si un único hilo la usa a la vez.

    ``attach_package``: adjuntar el paquete de firmas activo (si hay uno instalado).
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

    if attach_package and not is_memory:
        attach_active_package(conn, Path(db_path))
    return conn


def init_schema(conn: sqlite3.Connection) -> None:
    """Ejecuta ``schema.sql`` (idempotente) y registra la versión del esquema."""
    script = SCHEMA_PATH.read_text(encoding="utf-8")
    conn.executescript(script)
    conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
    conn.commit()
    logger.debug("Esquema v%s aplicado", SCHEMA_VERSION)


def active_package_file(conn: sqlite3.Connection, db_path: Path) -> Path | None:
    row = conn.execute("SELECT file_name FROM signature_package WHERE id = 1").fetchone()
    if row is None:
        return None
    return packages_dir(db_path) / str(row[0])


def attach_active_package(conn: sqlite3.Connection, db_path: Path) -> bool:
    """Adjunta el paquete activo como esquema ``pkg``. Devuelve si se adjuntó.

    Si el archivo falta o está dañado se registra el problema y se sigue sin él:
    la app funciona igual con las firmas locales (y la próxima actualización lo repara).
    """
    path = active_package_file(conn, db_path)
    if path is None:
        return False
    if not path.is_file():
        logger.error("Falta el paquete de firmas activo: %s", path)
        return False
    try:
        conn.execute(f"ATTACH DATABASE ? AS {PACKAGE_SCHEMA}", (str(path),))
        conn.execute(f"SELECT COUNT(*) FROM {PACKAGE_SCHEMA}.signatures").fetchone()
    except sqlite3.Error as exc:
        logger.error("No se pudo adjuntar el paquete de firmas %s: %s", path, exc)
        with contextlib.suppress(sqlite3.Error):  # puede que ni siquiera se adjuntara
            conn.execute(f"DETACH DATABASE {PACKAGE_SCHEMA}")
        return False
    return True


def has_attached_package(conn: sqlite3.Connection) -> bool:
    return any(row[1] == PACKAGE_SCHEMA for row in conn.execute("PRAGMA database_list"))
