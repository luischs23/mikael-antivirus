"""Lectura de ``settings.toml`` hacia un objeto tipado e inmutable."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

DESKTOP_DIR = Path(__file__).resolve().parent.parent
DEFAULT_SETTINGS_PATH = DESKTOP_DIR / "config" / "settings.toml"

_KIB = 1024
_MIB = 1024 * 1024


class SettingsError(Exception):
    """El archivo de configuración no existe o tiene valores inválidos."""


@dataclass(frozen=True, slots=True)
class Settings:
    db_path: Path
    chunk_size: int
    max_file_size: int | None
    follow_symlinks: bool
    log_level: str


def load_settings(path: Path | None = None) -> Settings:
    """Carga la configuración. Las rutas relativas se resuelven desde ``desktop/``."""
    settings_path = path or DEFAULT_SETTINGS_PATH
    try:
        with settings_path.open("rb") as fh:
            raw: dict[str, Any] = tomllib.load(fh)
    except FileNotFoundError as exc:
        raise SettingsError(f"No existe el archivo de configuración: {settings_path}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise SettingsError(f"settings.toml inválido: {exc}") from exc

    database = raw.get("database", {})
    scan = raw.get("scan", {})
    logging_cfg = raw.get("logging", {})

    db_path = Path(database.get("path", "data/mikael.db"))
    if not db_path.is_absolute():
        db_path = DESKTOP_DIR / db_path

    chunk_kb = int(scan.get("chunk_size_kb", 1024))
    max_mb = int(scan.get("max_file_size_mb", 512))
    if chunk_kb <= 0:
        raise SettingsError("scan.chunk_size_kb debe ser mayor que 0")
    if max_mb < 0:
        raise SettingsError("scan.max_file_size_mb no puede ser negativo")

    return Settings(
        db_path=db_path,
        chunk_size=chunk_kb * _KIB,
        max_file_size=max_mb * _MIB if max_mb > 0 else None,
        follow_symlinks=bool(scan.get("follow_symlinks", False)),
        log_level=str(logging_cfg.get("level", "WARNING")).upper(),
    )
