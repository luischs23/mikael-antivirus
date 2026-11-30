"""Lectura de ``settings.toml`` hacia un objeto tipado e inmutable.

Dos tipos de rutas:

* **Recursos** (reglas YARA, ``settings.toml``, estilos): de solo lectura, viajan con el
  programa. Se resuelven desde ``DESKTOP_DIR`` (en la app instalada, la carpeta
  ``_internal`` que crea PyInstaller).
* **Datos del usuario** (base de datos, cuarentena, clave): se escriben. En desarrollo
  van en ``desktop/data``; en la app instalada, en ``%LOCALAPPDATA%\\MikaelAntivirus``,
  porque la carpeta del programa no debe modificarse. ``MIKAEL_DATA_DIR`` permite
  cambiarla (pruebas, instalaciones portátiles).
"""

from __future__ import annotations

import base64
import binascii
import os
import sys
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from config.env import parse_env_file

DESKTOP_DIR = Path(__file__).resolve().parent.parent
APP_DATA_FOLDER = "MikaelAntivirus"
# Licencias aceptadas por defecto para reglas de fuentes externas (ver updater/feeds.py).
DEFAULT_ALLOWED_LICENSES = (
    "MIT",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "CC0-1.0",
    "DRL-1.1",
)
# Carpetas que vigila el anti-ransomware (y donde van los señuelos).
DEFAULT_RANSOMWARE_FOLDERS = (
    r"%USERPROFILE%\Documents",
    r"%USERPROFILE%\Desktop",
    r"%USERPROFILE%\Pictures",
)


def is_frozen() -> bool:
    """``True`` si se ejecuta la app empaquetada con PyInstaller."""
    return bool(getattr(sys, "frozen", False))


def user_data_root(env: Mapping[str, str] | None = None) -> Path:
    """Carpeta base de los datos que escribe la app."""
    environ = os.environ if env is None else env
    override = environ.get("MIKAEL_DATA_DIR", "").strip()
    if override:
        return Path(override)
    if is_frozen():
        local = environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(local) / APP_DATA_FOLDER
    return DESKTOP_DIR


DEFAULT_SETTINGS_PATH = DESKTOP_DIR / "config" / "settings.toml"
DEFAULT_ENV_PATH = DESKTOP_DIR / ".env"
DEFAULT_FIRESTORE_URL = "https://firestore.googleapis.com/v1"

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
    firebase_project_id: str
    firestore_url: str
    signatures_doc: str
    updates_enabled: bool
    update_interval_hours: float
    update_max_size: int
    update_public_key: str
    feeds_yaraforge_enabled: bool
    feeds_yaraforge_tier: str
    feeds_allowed_licenses: tuple[str, ...]
    feeds_malwarebazaar_permission: bool
    feeds_abusech_key: str
    feeds_hash_lists: tuple[str, ...]
    feeds_max_signatures: int
    ml_enabled: bool
    ml_max_file_size: int
    ml_model_file: Path | None
    amsi_enabled: bool
    amsi_block_malicious: bool
    ransomware_enabled: bool
    ransomware_folders: tuple[str, ...]
    ransomware_decoys: bool
    ransomware_threshold: int
    ransomware_window: float
    decoy_manifest: Path
    web_enabled: bool
    web_check_downloads: bool
    web_allow_domains: tuple[str, ...]
    email_enabled: bool
    feeds_phishing_database: bool
    feeds_blocklistproject_confirmed: bool
    feeds_max_domains: int
    log_level: str


def _str_list(
    section: dict[str, Any], key: str, section_name: str = "exclusions"
) -> tuple[str, ...]:
    value = section.get(key, [])
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise SettingsError(f"{section_name}.{key} debe ser una lista de textos")
    return tuple(value)


def _resolve(value: str) -> Path:
    """Rutas de RECURSOS relativas → relativas a ``desktop/`` (o al paquete instalado)."""
    path = Path(value)
    return path if path.is_absolute() else DESKTOP_DIR / path


def load_settings(path: Path | None = None, env_path: Path | None = DEFAULT_ENV_PATH) -> Settings:
    """Carga la configuración. Las rutas relativas se resuelven desde ``desktop/``.

    Los datos de Firebase salen del archivo ``.env`` (o de variables de entorno del
    sistema, que tienen prioridad). ``env_path=None`` ignora el archivo ``.env``.
    """
    env: dict[str, str] = parse_env_file(env_path) if env_path is not None else {}
    env.update(os.environ)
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

    data_root = user_data_root(env)

    def _data(value: str) -> Path:
        path = Path(value)
        return path if path.is_absolute() else data_root / path

    db_path = _data(database.get("path", "data/mikael.db"))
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

    updates_cfg = raw.get("updates", {})
    try:
        interval = float(
            env.get("UPDATE_CHECK_INTERVAL_HOURS") or updates_cfg.get("check_interval_hours", 6)
        )
    except ValueError as exc:
        raise SettingsError("UPDATE_CHECK_INTERVAL_HOURS debe ser un número") from exc
    max_package_mb = int(updates_cfg.get("max_package_mb", 50))
    if interval <= 0:
        raise SettingsError("El intervalo de actualización debe ser mayor que 0")
    if max_package_mb <= 0:
        raise SettingsError("updates.max_package_mb debe ser mayor que 0")

    public_key = str(updates_cfg.get("public_key", "")).strip()
    if public_key:
        try:
            key_ok = len(base64.b64decode(public_key, validate=True)) == 32
        except binascii.Error:
            key_ok = False
        if not key_ok:
            raise SettingsError(
                "updates.public_key no es una clave Ed25519 válida (44 caracteres en base64, "
                "terminada en '='). ¿Se quedó algún carácter sin copiar?"
            )

    feeds_cfg = raw.get("feeds", {})
    max_signatures = int(feeds_cfg.get("max_signatures", 200_000))
    if max_signatures <= 0:
        raise SettingsError("feeds.max_signatures debe ser mayor que 0")

    ml_cfg = raw.get("ml", {})
    ml_max_mb = int(ml_cfg.get("max_file_size_mb", 32))
    if ml_max_mb <= 0:
        raise SettingsError("ml.max_file_size_mb debe ser mayor que 0")
    ml_model_file = str(ml_cfg.get("model_file", "")).strip()
    amsi_cfg = raw.get("amsi", {})
    web_cfg = raw.get("web", {})
    email_cfg = raw.get("email", {})
    max_domains = int(feeds_cfg.get("max_domains", 2_000_000))
    if max_domains <= 0:
        raise SettingsError("feeds.max_domains debe ser mayor que 0")
    ransom_cfg = raw.get("ransomware", {})
    ransom_threshold = int(ransom_cfg.get("threshold", 100))
    ransom_window = float(ransom_cfg.get("window_seconds", 10.0))
    if ransom_threshold <= 0 or ransom_window <= 0:
        raise SettingsError("ransomware.threshold y ransomware.window_seconds deben ser > 0")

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
        quarantine_dir=_data(quarantine_cfg.get("dir", "data/quarantine")),
        quarantine_key_file=_data(quarantine_cfg.get("key_file", "data/quarantine.key")),
        realtime_watch=_str_list(realtime_cfg, "watch", "realtime"),
        realtime_ignore_patterns=_str_list(realtime_cfg, "ignore_patterns", "realtime"),
        realtime_settle_seconds=settle,
        realtime_watch_processes=bool(realtime_cfg.get("watch_processes", True)),
        realtime_process_interval=process_interval,
        realtime_scan_running_on_start=bool(realtime_cfg.get("scan_running_on_start", True)),
        realtime_quarantine_malicious=bool(realtime_cfg.get("quarantine_malicious", True)),
        realtime_terminate_malicious=bool(realtime_cfg.get("terminate_malicious_processes", True)),
        firebase_project_id=env.get("FIREBASE_PROJECT_ID", "").strip(),
        firestore_url=env.get("MIKAEL_FIRESTORE_URL", DEFAULT_FIRESTORE_URL).rstrip("/"),
        signatures_doc=env.get("FIREBASE_SIGNATURES_DOC", "signatures/latest").strip("/"),
        updates_enabled=bool(updates_cfg.get("enabled", True)),
        update_interval_hours=interval,
        update_max_size=max_package_mb * _MIB,
        update_public_key=public_key,
        feeds_yaraforge_enabled=bool(feeds_cfg.get("yaraforge_enabled", True)),
        feeds_yaraforge_tier=str(feeds_cfg.get("yaraforge_tier", "core")),
        feeds_allowed_licenses=_str_list(feeds_cfg, "allowed_licenses", "feeds")
        or DEFAULT_ALLOWED_LICENSES,
        feeds_malwarebazaar_permission=bool(
            feeds_cfg.get("malwarebazaar_permission_confirmed", False)
        ),
        feeds_abusech_key=env.get("ABUSECH_AUTH_KEY", "").strip(),
        feeds_hash_lists=_str_list(feeds_cfg, "hash_lists", "feeds"),
        feeds_max_signatures=max_signatures,
        ml_enabled=bool(ml_cfg.get("enabled", True)),
        ml_max_file_size=ml_max_mb * _MIB,
        ml_model_file=_data(ml_model_file) if ml_model_file else None,
        amsi_enabled=bool(amsi_cfg.get("enabled", True)),
        amsi_block_malicious=bool(amsi_cfg.get("block_malicious", True)),
        ransomware_enabled=bool(ransom_cfg.get("enabled", True)),
        ransomware_folders=_str_list(ransom_cfg, "folders", "ransomware")
        or DEFAULT_RANSOMWARE_FOLDERS,
        ransomware_decoys=bool(ransom_cfg.get("decoys", True)),
        ransomware_threshold=ransom_threshold,
        ransomware_window=ransom_window,
        decoy_manifest=_data(str(ransom_cfg.get("decoy_manifest", "data/decoys.json"))),
        web_enabled=bool(web_cfg.get("enabled", True)),
        web_check_downloads=bool(web_cfg.get("check_downloads", True)),
        web_allow_domains=_str_list(web_cfg, "allow_domains", "web"),
        email_enabled=bool(email_cfg.get("enabled", True)),
        feeds_phishing_database=bool(feeds_cfg.get("phishing_database_enabled", True)),
        feeds_blocklistproject_confirmed=bool(feeds_cfg.get("blocklistproject_confirmed", False)),
        feeds_max_domains=max_domains,
        log_level=str(logging_cfg.get("level", "WARNING")).upper(),
    )
