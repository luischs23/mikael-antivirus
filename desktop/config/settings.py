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
    quick_max_file_size: int | None
    follow_symlinks: bool
    estimate_total: bool
    include_removable: bool
    exclude_paths: tuple[str, ...]
    exclude_patterns: tuple[str, ...]
    log_level: str


def _str_list(section: dict[str, Any], key: str) -> tuple[str, ...]:
    value = section.get(key, [])
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise SettingsError(f"exclusions.{key} debe ser una lista de textos")
    return tuple(value)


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
    quick_scan = raw.get("quick_scan", {})
    full_scan = raw.get("full_scan", {})
    exclusions = raw.get("exclusions", {})
    logging_cfg = raw.get("logging", {})

    db_path = Path(database.get("path", "data/mikael.db"))
    if not db_path.is_absolute():
        db_path = DESKTOP_DIR / db_path

    chunk_kb = int(scan.get("chunk_size_kb", 1024))
    max_mb = int(scan.get("max_file_size_mb", 512))
    if chunk_kb <= 0:
        raise SettingsError("scan.chunk_size_kb debe ser mayor que 0")
    quick_mb = int(quick_scan.get("max_file_size_mb", 0))
    if max_mb < 0 or quick_mb < 0:
        raise SettingsError("max_file_size_mb no puede ser negativo")

    max_file_size = max_mb * _MIB if max_mb > 0 else None
    return Settings(
        db_path=db_path,
        chunk_size=chunk_kb * _KIB,
        max_file_size=max_file_size,
        quick_max_file_size=quick_mb * _MIB if quick_mb > 0 else max_file_size,
        follow_symlinks=bool(scan.get("follow_symlinks", False)),
        estimate_total=bool(scan.get("estimate_total", True)),
        include_removable=bool(full_scan.get("include_removable", False)),
        exclude_paths=_str_list(exclusions, "paths"),
        exclude_patterns=_str_list(exclusions, "patterns"),
        log_level=str(logging_cfg.get("level", "WARNING")).upper(),
    )
