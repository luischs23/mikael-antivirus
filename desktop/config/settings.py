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
    yara_enabled: bool
    yara_rules_dir: Path
    yara_timeout: int
    heuristics_enabled: bool
    heuristics_threshold: int
    content_limit: int
    quarantine_dir: Path
    quarantine_key_file: Path
    realtime_watch: tuple[str, ...]
    realtime_ignore_patterns: tuple[str, ...]
    realtime_settle_seconds: float
    realtime_watch_processes: bool
    realtime_process_interval: float
    realtime_scan_running_on_start: bool
    realtime_quarantine_malicious: bool
    realtime_terminate_malicious: bool
    log_level: str


def _str_list(
    section: dict[str, Any], key: str, section_name: str = "exclusions"
) -> tuple[str, ...]:
    value = section.get(key, [])
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise SettingsError(f"{section_name}.{key} debe ser una lista de textos")
    return tuple(value)


def _resolve(value: str) -> Path:
    """Rutas relativas → relativas a ``desktop/``."""
    path = Path(value)
    return path if path.is_absolute() else DESKTOP_DIR / path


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
    yara_cfg = raw.get("yara", {})
    heuristics_cfg = raw.get("heuristics", {})
    detection_cfg = raw.get("detection", {})
    quarantine_cfg = raw.get("quarantine", {})
    realtime_cfg = raw.get("realtime", {})
    settle = float(realtime_cfg.get("settle_seconds", 1.0))
    process_interval = float(realtime_cfg.get("process_interval_seconds", 2.0))
    if settle < 0:
        raise SettingsError("realtime.settle_seconds no puede ser negativo")
    if process_interval <= 0:
        raise SettingsError("realtime.process_interval_seconds debe ser mayor que 0")
    logging_cfg = raw.get("logging", {})

    db_path = _resolve(database.get("path", "data/mikael.db"))
    rules_dir = _resolve(yara_cfg.get("rules_dir", "database/rules"))

    yara_timeout = int(yara_cfg.get("timeout_seconds", 10))
    threshold = int(heuristics_cfg.get("threshold", 60))
    content_mb = int(detection_cfg.get("content_limit_mb", 64))
    if yara_timeout <= 0:
        raise SettingsError("yara.timeout_seconds debe ser mayor que 0")
    if threshold <= 0:
        raise SettingsError("heuristics.threshold debe ser mayor que 0")
    if content_mb <= 0:
        raise SettingsError("detection.content_limit_mb debe ser mayor que 0")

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
        yara_enabled=bool(yara_cfg.get("enabled", True)),
        yara_rules_dir=rules_dir,
        yara_timeout=yara_timeout,
        heuristics_enabled=bool(heuristics_cfg.get("enabled", True)),
        heuristics_threshold=threshold,
        content_limit=content_mb * _MIB,
        quarantine_dir=_resolve(quarantine_cfg.get("dir", "data/quarantine")),
        quarantine_key_file=_resolve(quarantine_cfg.get("key_file", "data/quarantine.key")),
        realtime_watch=_str_list(realtime_cfg, "watch", "realtime"),
        realtime_ignore_patterns=_str_list(realtime_cfg, "ignore_patterns", "realtime"),
        realtime_settle_seconds=settle,
        realtime_watch_processes=bool(realtime_cfg.get("watch_processes", True)),
        realtime_process_interval=process_interval,
        realtime_scan_running_on_start=bool(realtime_cfg.get("scan_running_on_start", True)),
        realtime_quarantine_malicious=bool(realtime_cfg.get("quarantine_malicious", True)),
        realtime_terminate_malicious=bool(realtime_cfg.get("terminate_malicious_processes", True)),
        log_level=str(logging_cfg.get("level", "WARNING")).upper(),
    )
