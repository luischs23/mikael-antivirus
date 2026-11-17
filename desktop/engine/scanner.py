"""Recorre archivos y carpetas y analiza cada archivo con el motor de detección.

Diseño:
* Recorrido iterativo con una pila (no recursivo) para no agotar la pila de Python
  en árboles de carpetas muy profundos.
* Los enlaces simbólicos y *junctions* de Windows se omiten por defecto: seguirlos
  puede causar bucles infinitos o escanear el mismo disco dos veces.
* Las carpetas excluidas se "podan": el escáner no entra en ellas.
* Ningún error de un archivo detiene el escaneo: se registra como ``ScanIssue``.
* Progreso en dos fases: primero se **cuentan** archivos y bytes (rápido, solo lee
  metadatos) para poder mostrar un porcentaje real; luego se **escanean**.
* ``on_progress`` y ``cancel`` permiten que la GUI (Fase 6) muestre progreso y
  cancele sin que el motor sepa nada de Qt.
"""

from __future__ import annotations

import logging
import os
import stat
import threading
import time
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from functools import partial

from engine.detection import DetectionEngine, DetectionResult
from engine.exclusions import ExclusionRules
from engine.hash_analyzer import (
    FileAccessError,
    classify_os_error,
    from_long_path,
    to_long_path,
)
from engine.scan_targets import ScanTarget, ScanType, has_overlap, normalize_targets

logger = logging.getLogger(__name__)

DEFAULT_MAX_FILE_SIZE = 512 * 1024 * 1024  # 512 MiB


class IssueKind(StrEnum):
    # Errores de acceso (mismos valores que AccessErrorKind).
    NOT_FOUND = "not_found"
    PERMISSION_DENIED = "permission_denied"
    LOCKED = "locked"
    BLOCKED_BY_ANTIVIRUS = "blocked_by_antivirus"
    NOT_A_FILE = "not_a_file"
    IO_ERROR = "io_error"
    # Omisiones intencionales.
    SYMLINK_SKIPPED = "symlink_skipped"
    TOO_LARGE = "too_large"

    @property
    def is_error(self) -> bool:
        return self not in (IssueKind.SYMLINK_SKIPPED, IssueKind.TOO_LARGE)


class ScanPhase(StrEnum):
    COUNTING = "counting"
    SCANNING = "scanning"


@dataclass(frozen=True, slots=True)
class ScanIssue:
    path: str
    kind: IssueKind
    message: str = ""


@dataclass(frozen=True, slots=True)
class ScanOptions:
    max_file_size: int | None = DEFAULT_MAX_FILE_SIZE
    follow_symlinks: bool = False
    exclusions: ExclusionRules = field(default_factory=ExclusionRules)
    # Contar antes de escanear para poder mostrar porcentaje (recorre el árbol dos veces).
    estimate_total: bool = False
    # Segundos mínimos entre llamadas a on_progress (0 = en cada archivo).
    progress_interval: float = 0.0


@dataclass(frozen=True, slots=True)
class ScanProgress:
    phase: ScanPhase
    files_done: int  # procesados (analizados + con error)
    bytes_done: int
    threats_found: int
    current_path: str
    files_total: int | None = None
    bytes_total: int | None = None

    @property
    def percent(self) -> float | None:
        """Porcentaje 0-100 basado en bytes (o en archivos si no hay bytes)."""
        if self.phase is ScanPhase.COUNTING:
            return None
        if self.bytes_total:
            return min(100.0, 100.0 * self.bytes_done / self.bytes_total)
        if self.files_total:
            return min(100.0, 100.0 * self.files_done / self.files_total)
        if self.files_total == 0:
            return 100.0
        return None


@dataclass(slots=True)
class ScanReport:
    targets: list[str]
    started_at: datetime
    scan_type: ScanType = ScanType.CUSTOM
    finished_at: datetime | None = None
    files_scanned: int = 0
    bytes_processed: int = 0
    files_total: int | None = None
    excluded_count: int = 0
    threats: list[DetectionResult] = field(default_factory=list)
    issues: list[ScanIssue] = field(default_factory=list)
    cancelled: bool = False

    @property
    def duration_seconds(self) -> float:
        end = self.finished_at or datetime.now(UTC)
        return (end - self.started_at).total_seconds()

    @property
    def errors(self) -> list[ScanIssue]:
        return [i for i in self.issues if i.kind.is_error]

    @property
    def skipped(self) -> list[ScanIssue]:
        return [i for i in self.issues if not i.kind.is_error]


ProgressCallback = Callable[[ScanProgress], None]


class _Cancelled(Exception):
    pass


class _ProgressEmitter:
    """Limita la frecuencia de llamadas a ``on_progress`` (la GUI no necesita 10 000/s)."""

    def __init__(self, callback: ProgressCallback | None, interval: float) -> None:
        self._callback = callback
        self._interval = interval
        self._last = float("-inf")
        self._pending: Callable[[], ScanProgress] | None = None

    def emit(self, build: Callable[[], ScanProgress]) -> None:
        """``build`` solo se ejecuta si de verdad se notifica (evita trabajo inútil)."""
        if self._callback is None:
            return
        now = time.monotonic()
        if self._interval <= 0 or now - self._last >= self._interval:
            self._last = now
            self._pending = None
            self._callback(build())
        else:
            self._pending = build

    def flush(self) -> None:
        """Envía el último evento si quedó retenido por el límite de frecuencia."""
        if self._callback is not None and self._pending is not None:
            build, self._pending = self._pending, None
            self._callback(build())


def _is_link(path: str, st: os.stat_result) -> bool:
    return stat.S_ISLNK(st.st_mode) or os.path.isjunction(path)


@dataclass(slots=True)
class _WalkContext:
    """Estado de un recorrido. En la fase de conteo ``report`` es ``None``
    para no registrar dos veces los mismos errores."""

    report: ScanReport | None
    cancel: threading.Event | None
    seen: set[str] | None  # evita escanear dos veces si los objetivos se solapan


class Scanner:
    def __init__(self, engine: DetectionEngine, options: ScanOptions | None = None) -> None:
        self._engine = engine
        self._options = options or ScanOptions()

    def scan(
        self,
        targets: Sequence[str | os.PathLike[str] | ScanTarget],
        on_progress: ProgressCallback | None = None,
        cancel: threading.Event | None = None,
        scan_type: ScanType = ScanType.CUSTOM,
    ) -> ScanReport:
        """Escanea archivos y/o carpetas y devuelve un informe."""
        normalized = normalize_targets(ScanTarget.of(t) for t in targets)
        report = ScanReport(
            targets=[from_long_path(t.path) for t in normalized],
            started_at=datetime.now(UTC),
            scan_type=scan_type,
        )
        emitter = _ProgressEmitter(on_progress, self._options.progress_interval)
        dedupe = has_overlap(normalized)

        try:
            files_total: int | None = None
            bytes_total: int | None = None
            if self._options.estimate_total:
                files_total, bytes_total = self._count(normalized, emitter, cancel, dedupe)
                report.files_total = files_total

            ctx = _WalkContext(report=report, cancel=cancel, seen=set() if dedupe else None)
            files = self._iter_files(normalized, ctx)
            for files_done, (long_path, size) in enumerate(files, start=1):
                self._scan_file(long_path, size, report)
                # partial "congela" los valores actuales; el objeto solo se construye
                # si el emisor decide notificar.
                emitter.emit(
                    partial(
                        ScanProgress,
                        phase=ScanPhase.SCANNING,
                        files_done=files_done,
                        bytes_done=report.bytes_processed,
                        threats_found=len(report.threats),
                        current_path=from_long_path(long_path),
                        files_total=files_total,
                        bytes_total=bytes_total,
                    )
                )
            emitter.flush()
        except _Cancelled:
            report.cancelled = True
            logger.info("Escaneo cancelado por el usuario")

        report.finished_at = datetime.now(UTC)
        return report

    # ------------------------------------------------------------------ conteo

    def _count(
        self,
        targets: Sequence[ScanTarget],
        emitter: _ProgressEmitter,
        cancel: threading.Event | None,
        dedupe: bool,
    ) -> tuple[int, int]:
        ctx = _WalkContext(report=None, cancel=cancel, seen=set() if dedupe else None)
        files = 0
        total_bytes = 0
        for long_path, size in self._iter_files(targets, ctx):
            files += 1
            total_bytes += size
            emitter.emit(
                partial(
                    ScanProgress,
                    phase=ScanPhase.COUNTING,
                    files_done=0,
                    bytes_done=0,
                    threats_found=0,
                    current_path=from_long_path(long_path),
                    files_total=files,
                )
            )
        emitter.flush()
        return files, total_bytes

    # ------------------------------------------------------------------ recorrido

    def _add_issue(self, ctx: _WalkContext, path: str, kind: IssueKind, msg: str = "") -> None:
        if ctx.report is None:
            return
        issue = ScanIssue(path=from_long_path(path), kind=kind, message=msg)
        ctx.report.issues.append(issue)
        # INFO y no WARNING: un archivo bloqueado es normal y ya queda en el informe.
        log = logger.info if kind.is_error else logger.debug
        log("%s: %s %s", kind.value, issue.path, msg)

    def _add_os_error(self, ctx: _WalkContext, path: str, exc: OSError) -> None:
        kind = IssueKind(classify_os_error(exc).value)
        self._add_issue(ctx, path, kind, exc.strerror or str(exc))

    def _is_excluded(self, ctx: _WalkContext, path: str) -> bool:
        if self._options.exclusions.is_excluded(path):
            if ctx.report is not None:
                ctx.report.excluded_count += 1
            return True
        return False

    def _accept_file(self, ctx: _WalkContext, path: str, size: int) -> bool:
        """Filtros comunes a cualquier archivo encontrado."""
        if ctx.seen is not None:
            key = os.path.normcase(path)
            if key in ctx.seen:
                return False
            ctx.seen.add(key)
        max_size = self._options.max_file_size
        if max_size is not None and size > max_size:
            self._add_issue(ctx, path, IssueKind.TOO_LARGE, f"{size} bytes")
            return False
        return True

    def _iter_files(
        self, targets: Sequence[ScanTarget], ctx: _WalkContext
    ) -> Iterator[tuple[str, int]]:
        for target in targets:
            for long_path, size in self._iter_target(target, ctx):
                if ctx.cancel is not None and ctx.cancel.is_set():
                    raise _Cancelled
                if self._accept_file(ctx, long_path, size):
                    yield long_path, size

    def _iter_target(self, target: ScanTarget, ctx: _WalkContext) -> Iterator[tuple[str, int]]:
        """Produce ``(ruta_larga, tamaño)`` de cada archivo regular bajo ``target``."""
        long_target = to_long_path(target.path)
        if self._is_excluded(ctx, long_target):
            return
        try:
            st = os.lstat(long_target)
        except OSError as exc:
            self._add_os_error(ctx, long_target, exc)
            return

        if _is_link(long_target, st):
            if not self._options.follow_symlinks:
                self._add_issue(ctx, long_target, IssueKind.SYMLINK_SKIPPED)
                return
            try:
                st = os.stat(long_target)
            except OSError as exc:  # enlace roto
                self._add_os_error(ctx, long_target, exc)
                return

        if stat.S_ISDIR(st.st_mode):
            yield from self._walk(long_target, target.max_depth, ctx)
        elif stat.S_ISREG(st.st_mode):
            yield long_target, st.st_size
        else:
            self._add_issue(ctx, long_target, IssueKind.NOT_A_FILE, "no es un archivo regular")

    def _walk(
        self, root: str, max_depth: int | None, ctx: _WalkContext
    ) -> Iterator[tuple[str, int]]:
        follow = self._options.follow_symlinks
        visited: set[str] = set()  # evita bucles cuando se siguen enlaces
        stack: list[tuple[str, int]] = [(root, 0)]
        while stack:
            if ctx.cancel is not None and ctx.cancel.is_set():
                raise _Cancelled
            current, depth = stack.pop()
            if follow:
                real = os.path.normcase(os.path.realpath(current))
                if real in visited:
                    continue
                visited.add(real)
            try:
                with os.scandir(current) as it:
                    entries = list(it)
            except OSError as exc:
                self._add_os_error(ctx, current, exc)
                continue

            for entry in entries:
                try:
                    if (entry.is_symlink() or entry.is_junction()) and not follow:
                        self._add_issue(ctx, entry.path, IssueKind.SYMLINK_SKIPPED)
                    elif self._is_excluded(ctx, entry.path):
                        continue
                    elif entry.is_dir(follow_symlinks=follow):
                        if max_depth is None or depth < max_depth:
                            stack.append((entry.path, depth + 1))
                    elif entry.is_file(follow_symlinks=follow):
                        yield entry.path, entry.stat(follow_symlinks=follow).st_size
                    else:
                        self._add_issue(ctx, entry.path, IssueKind.NOT_A_FILE)
                except OSError as exc:
                    self._add_os_error(ctx, entry.path, exc)

    # ------------------------------------------------------------------ análisis

    def _scan_file(self, long_path: str, size: int, report: ScanReport) -> None:
        try:
            result = self._engine.analyze_file(long_path)
        except FileAccessError as exc:
            report.issues.append(
                ScanIssue(path=exc.path, kind=IssueKind(exc.kind.value), message=exc.message)
            )
            logger.info("%s: %s %s", exc.kind.value, exc.path, exc.message)
            return
        finally:
            # Se suma aunque falle, para que el porcentaje llegue a 100 %.
            report.bytes_processed += size

        report.files_scanned += 1
        if result.is_threat:
            report.threats.append(result)
