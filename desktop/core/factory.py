"""Fábrica: convierte la configuración en objetos del motor listos para usar.

La CLI (``main.py``) y la GUI (``gui/``) llaman a estas funciones, así ambas
interfaces se comportan exactamente igual (mismas exclusiones, mismos motores,
mismas carpetas propias protegidas).
"""

from __future__ import annotations

import dataclasses
import os
import sqlite3
import sys
import urllib.parse
from collections.abc import Callable, Iterable, Sequence
from pathlib import Path
from typing import TYPE_CHECKING

from config.settings import DESKTOP_DIR, Settings
from database.db import packages_dir
from database.preferences import Preferences
from engine.detection import DetectionEngine
from engine.exclusions import ExclusionRules
from engine.heuristics import HeuristicEngine
from engine.scan_targets import ScanTarget, ScanType, full_scan_targets, quick_scan_targets
from engine.scanner import ScanOptions
from engine.signatures import SignatureLookup, SignatureStore
from engine.url_reputation import UrlReputation
from engine.yara_engine import YaraEngine, YaraUnavailableError
from protection.decoys import DecoyManager
from protection.handler import ResponsePolicy
from protection.realtime import RealtimeConfig, expand_watch_paths
from updater.app_updater import AppUpdater
from updater.signature_updater import FirestoreReader, SignatureUpdater

if TYPE_CHECKING:
    from engine.ml.model import MlDetector


def split_exclusions(values: Iterable[str]) -> tuple[list[str], list[str]]:
    """Separa exclusiones escritas por el usuario en rutas existentes y patrones."""
    paths: list[str] = []
    patterns: list[str] = []
    for value in values:
        value = value.strip()
        if not value:
            continue
        has_wildcard = any(ch in value for ch in "*?[")
        is_path = not has_wildcard and os.path.exists(os.path.expandvars(value))
        (paths if is_path else patterns).append(value)
    return paths, patterns


def apply_preferences(settings: Settings, prefs: Preferences) -> Settings:
    """Aplica las preferencias del usuario (SQLite) sobre los valores por defecto (TOML)."""
    extra_paths, extra_patterns = split_exclusions(prefs.extra_exclusions)
    return dataclasses.replace(
        settings,
        heuristics_enabled=prefs.heuristics_enabled,
        heuristics_threshold=prefs.heuristics_threshold,
        realtime_watch_processes=prefs.watch_processes,
        amsi_enabled=prefs.scan_scripts,
        ransomware_enabled=prefs.ransomware_protection,
        realtime_quarantine_malicious=prefs.auto_quarantine,
        realtime_terminate_malicious=prefs.auto_quarantine,
        exclude_paths=(*settings.exclude_paths, *extra_paths),
        exclude_patterns=(*settings.exclude_patterns, *extra_patterns),
    )


def own_paths(settings: Settings, include_data_dir: bool = False) -> list[str]:
    """Carpetas del propio antivirus que no se analizan.

    * Las reglas YARA contienen los textos que buscan (se detectarían a sí mismas).
    * La cuarentena ya está aislada y cifrada.
    * Los paquetes de firmas descargados (data/signatures) contienen el texto de miles
      de reglas YARA: también se detectarían a sí mismos.
    * En tiempo real, además, la carpeta de datos: la base SQLite y sus -wal/-shm
      cambian constantemente. (En un escaneo no se excluye, porque con ``--db`` podría
      ser una carpeta del usuario.)
    """
    paths = [
        str(settings.yara_rules_dir),
        str(settings.quarantine_dir),
        str(packages_dir(settings.db_path)),
    ]
    if include_data_dir:
        paths.append(str(settings.db_path.parent))
    return paths


def app_protected_paths(settings: Settings) -> list[Path]:
    """Lo que el destructor de archivos nunca debe tocar: los datos de Mikael (base,
    cuarentena, firmas) y la carpeta del programa."""
    paths = [Path(p) for p in own_paths(settings, include_data_dir=True)]
    program = Path(sys.executable).parent if getattr(sys, "frozen", False) else DESKTOP_DIR
    paths.append(program)
    return paths


def load_ml_detector(
    settings: Settings, signatures: SignatureLookup
) -> tuple[MlDetector | None, list[str]]:
    """Modelo de aprendizaje automático: el de ``[ml] model_file`` (para pruebas) o el del
    paquete de firmas. Sin modelo, el motor funciona igual (devuelve ``None``)."""
    if not settings.ml_enabled:
        return None, []
    try:
        if settings.ml_model_file is not None:
            blob: bytes | None = settings.ml_model_file.read_bytes()
        elif isinstance(signatures, SignatureStore):
            blob = signatures.package_ml_model()
        else:
            blob = None
    except (OSError, sqlite3.Error) as exc:
        return None, [f"Aprendizaje automático desactivado: no se pudo leer el modelo ({exc})"]
    if blob is None:
        return None, []
    try:
        from engine.ml.model import MlDetector, MlModel, MlModelError
    except ImportError as exc:  # pragma: no cover - instalación incompleta
        return None, [f"Aprendizaje automático desactivado: falta una librería ({exc})"]
    try:
        model = MlModel.from_bytes(blob)
    except MlModelError as exc:
        return None, [f"Aprendizaje automático desactivado: {exc}"]
    return MlDetector(model, max_size=settings.ml_max_file_size), []


def build_detection_engine(
    settings: Settings, signatures: SignatureLookup
) -> tuple[DetectionEngine, list[str]]:
    """Crea el motor con los módulos activados. Devuelve ``(motor, avisos)``."""
    warnings: list[str] = []
    yara_engine: YaraEngine | None = None
    # Reglas YARA que vienen en el paquete de firmas descargado (si hay uno).
    package_rules = signatures.package_rules() if isinstance(signatures, SignatureStore) else {}
    if settings.yara_enabled:
        try:
            yara_engine = YaraEngine.from_directory(
                settings.yara_rules_dir,
                timeout=settings.yara_timeout,
                extra_sources=package_rules,
            )
        except YaraUnavailableError as exc:
            warnings.append(f"YARA desactivado: {exc}")
        else:
            warnings += [
                f"Regla YARA '{name}' ignorada: {error}"
                for name, error in yara_engine.report.failed.items()
            ]
    heuristics = (
        HeuristicEngine(threshold=settings.heuristics_threshold)
        if settings.heuristics_enabled
        else None
    )
    ml, ml_warnings = load_ml_detector(settings, signatures)
    warnings += ml_warnings
    engine = DetectionEngine(
        signatures,
        yara=yara_engine,
        heuristics=heuristics,
        chunk_size=settings.chunk_size,
        content_limit=settings.content_limit,
        ml=ml,
        urls=build_url_reputation(settings, signatures) if settings.web_check_downloads else None,
        scan_email=settings.email_enabled,
    )
    return engine, warnings


def build_url_reputation(settings: Settings, signatures: SignatureLookup) -> UrlReputation:
    """Lista de dominios maliciosos del paquete de firmas + lista blanca de [web]."""
    lookup: Callable[[int], bool] = (
        signatures.has_domain_hash
        if isinstance(signatures, SignatureStore)
        else (lambda _value: False)  # sin base de datos (pruebas): ninguna lista
    )
    return UrlReputation(lookup, settings.web_allow_domains)


def build_exclusions(
    settings: Settings,
    extra_paths: Sequence[str] = (),
    extra_patterns: Sequence[str] = (),
    realtime: bool = False,
) -> ExclusionRules:
    patterns = [*settings.exclude_patterns, *extra_patterns]
    if realtime:
        patterns += settings.realtime_ignore_patterns
    return ExclusionRules.build(
        paths=[*settings.exclude_paths, *extra_paths, *own_paths(settings, realtime)],
        patterns=patterns,
    )


def build_scan_options(
    settings: Settings,
    scan_type: ScanType,
    exclusions: ExclusionRules,
    estimate_total: bool = True,
    progress_interval: float = 0.1,
) -> ScanOptions:
    max_size = (
        settings.quick_max_file_size if scan_type is ScanType.QUICK else settings.max_file_size
    )
    return ScanOptions(
        max_file_size=max_size,
        follow_symlinks=settings.follow_symlinks,
        exclusions=exclusions,
        estimate_total=settings.estimate_total and estimate_total,
        progress_interval=progress_interval,
    )


def targets_for(
    scan_type: ScanType, settings: Settings, paths: Sequence[str] = ()
) -> list[ScanTarget]:
    if scan_type is ScanType.QUICK:
        return quick_scan_targets()
    if scan_type is ScanType.FULL:
        return full_scan_targets(settings.include_removable)
    return [ScanTarget(p) for p in paths]


def _is_emulator(settings: Settings) -> bool:
    """HTTP sin cifrar solo se permite contra el emulador local de Firebase."""
    return urllib.parse.urlparse(settings.firestore_url).hostname in {"127.0.0.1", "localhost"}


def build_signature_updater(settings: Settings, conn: sqlite3.Connection) -> SignatureUpdater:
    """Actualizador de firmas configurado desde ``.env`` y ``settings.toml``.

    Raises:
        UpdateError: si falta el ID del proyecto de Firebase.
    """
    reader = FirestoreReader(settings.firebase_project_id, settings.firestore_url)
    return SignatureUpdater(
        conn,
        settings.db_path,
        reader,
        document_path=settings.signatures_doc,
        max_size=settings.update_max_size,
        public_key=settings.update_public_key,
        allow_insecure_local=_is_emulator(settings),
    )


def app_updates_dir(settings: Settings) -> Path:
    """Carpeta donde se descargan los instaladores nuevos (dentro de la de datos)."""
    return settings.db_path.parent / "updates"


def build_app_updater(settings: Settings, current_version: str) -> AppUpdater:
    """Actualizador del programa (misma clave pública que los paquetes de firmas).

    Raises:
        UpdateError: si falta el ID del proyecto de Firebase.
    """
    reader = FirestoreReader(settings.firebase_project_id, settings.firestore_url)
    return AppUpdater(
        reader,
        current_version,
        app_updates_dir(settings),
        public_key=settings.update_public_key,
        allow_insecure_local=_is_emulator(settings),
    )


def build_response_policy(settings: Settings, report_only: bool = False) -> ResponsePolicy:
    return ResponsePolicy(
        quarantine_malicious=settings.realtime_quarantine_malicious and not report_only,
        terminate_malicious_processes=settings.realtime_terminate_malicious and not report_only,
        block_malicious_scripts=settings.amsi_block_malicious and not report_only,
    )


def build_realtime_config(
    settings: Settings,
    watch_files: bool = True,
    watch_processes: bool = True,
    watch_scripts: bool = True,
    watch_ransomware: bool = True,
) -> RealtimeConfig:
    return RealtimeConfig(
        watch_paths=tuple(expand_watch_paths(settings.realtime_watch)),
        watch_files=watch_files,
        watch_processes=settings.realtime_watch_processes and watch_processes,
        watch_scripts=settings.amsi_enabled and watch_scripts,
        settle_seconds=settings.realtime_settle_seconds,
        process_interval=settings.realtime_process_interval,
        scan_running_on_start=settings.realtime_scan_running_on_start,
        max_file_size=settings.max_file_size,
        exclusions=build_exclusions(settings, realtime=True),
        watch_ransomware=settings.ransomware_enabled and watch_ransomware,
        ransomware_folders=tuple(expand_watch_paths(settings.ransomware_folders)),
        ransomware_decoys=settings.ransomware_decoys,
        ransomware_threshold=settings.ransomware_threshold,
        ransomware_window=settings.ransomware_window,
        decoy_manifest=settings.decoy_manifest,
    )


def build_decoy_manager(settings: Settings) -> DecoyManager:
    """Señuelos de las carpetas configuradas (para la CLI y el desinstalador)."""
    return DecoyManager(settings.decoy_manifest, expand_watch_paths(settings.ransomware_folders))
