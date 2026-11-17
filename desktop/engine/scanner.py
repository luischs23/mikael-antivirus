"""Recorre archivos y carpetas y analiza cada archivo con el motor de detección.

Diseño:
* Recorrido iterativo con una pila (no recursivo) para no agotar la pila de Python
  en árboles de carpetas muy profundos.
* Los enlaces simbólicos y *junctions* de Windows se omiten por defecto: seguirlos
  puede causar bucles infinitos o escanear el mismo disco dos veces.
* Ningún error de un archivo detiene el escaneo: se registra como ``ScanIssue``.
* ``on_progress`` y ``cancel`` permiten que la GUI (Fase 6) muestre progreso y
  cancele sin que el motor sepa nada de Qt.
"""

from __future__ import annotations

import logging
import os
import stat
import threading
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum

from engine.detection import DetectionEngine, DetectionResult
from engine.hash_analyzer import (
    FileAccessError,
    classify_os_error,
    from_long_path,
    to_long_path,
)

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


@dataclass(frozen=True, slots=True)
class ScanIssue:
    path: str
    kind: IssueKind
    message: str = ""


@dataclass(frozen=True, slots=True)
class ScanOptions:
    max_file_size: int | None = DEFAULT_MAX_FILE_SIZE
    follow_symlinks: bool = False


@dataclass(frozen=True, slots=True)
class ScanProgress:
    files_scanned: int
    threats_found: int
    current_path: str


@dataclass(slots=True)
class ScanReport:
    targets: list[str]
    started_at: datetime
    finished_at: datetime | None = None
    files_scanned: int = 0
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


def _is_link(path: str, st: os.stat_result) -> bool:
    return stat.S_ISLNK(st.st_mode) or os.path.isjunction(path)


class Scanner:
    def __init__(self, engine: DetectionEngine, options: ScanOptions | None = None) -> None:
        self._engine = engine
        self._options = options or ScanOptions()

    def scan(
        self,
        targets: Sequence[str | os.PathLike[str]],
        on_progress: ProgressCallback | None = None,
        cancel: threading.Event | None = None,
    ) -> ScanReport:
        """Escanea una lista de archivos y/o carpetas y devuelve un informe."""
        report = ScanReport(targets=[os.fspath(t) for t in targets], started_at=datetime.now(UTC))
        try:
            for target in targets:
                for long_path, size in self._iter_target(os.fspath(target), report):
                    if cancel is not None and cancel.is_set():
                        raise _Cancelled
                    self._scan_file(long_path, size, report, on_progress)
        except _Cancelled:
            report.cancelled = True
            logger.info("Escaneo cancelado por el usuario")
        report.finished_at = datetime.now(UTC)
        return report

    # ------------------------------------------------------------------ internos

    def _add_issue(self, report: ScanReport, path: str, kind: IssueKind, msg: str = "") -> None:
        issue = ScanIssue(path=from_long_path(path), kind=kind, message=msg)
        report.issues.append(issue)
        log = logger.warning if kind.is_error else logger.debug
        log("%s: %s %s", kind.value, issue.path, msg)

    def _add_os_error(self, report: ScanReport, path: str, exc: OSError) -> None:
        kind = IssueKind(classify_os_error(exc).value)
        self._add_issue(report, path, kind, exc.strerror or str(exc))

    def _iter_target(self, target: str, report: ScanReport) -> Iterator[tuple[str, int]]:
        """Produce ``(ruta_larga, tamaño)`` de cada archivo regular bajo ``target``."""
        long_target = to_long_path(target)
        try:
            st = os.lstat(long_target)
        except OSError as exc:
            self._add_os_error(report, long_target, exc)
            return

        if _is_link(long_target, st):
            if not self._options.follow_symlinks:
                self._add_issue(report, long_target, IssueKind.SYMLINK_SKIPPED)
                return
            try:
                st = os.stat(long_target)
            except OSError as exc:  # enlace roto
                self._add_os_error(report, long_target, exc)
                return

        if stat.S_ISDIR(st.st_mode):
            yield from self._walk(long_target, report)
        elif stat.S_ISREG(st.st_mode):
            yield long_target, st.st_size
        else:
            self._add_issue(report, long_target, IssueKind.NOT_A_FILE, "no es un archivo regular")

    def _walk(self, root: str, report: ScanReport) -> Iterator[tuple[str, int]]:
        follow = self._options.follow_symlinks
        visited: set[str] = set()  # evita bucles cuando se siguen enlaces
        stack = [root]
        while stack:
            current = stack.pop()
            if follow:
                real = os.path.normcase(os.path.realpath(current))
                if real in visited:
                    continue
                visited.add(real)
            try:
                with os.scandir(current) as it:
                    entries = list(it)
            except OSError as exc:
                self._add_os_error(report, current, exc)
                continue

            for entry in entries:
                try:
                    if (entry.is_symlink() or entry.is_junction()) and not follow:
                        self._add_issue(report, entry.path, IssueKind.SYMLINK_SKIPPED)
                    elif entry.is_dir(follow_symlinks=follow):
                        stack.append(entry.path)
                    elif entry.is_file(follow_symlinks=follow):
                        yield entry.path, entry.stat(follow_symlinks=follow).st_size
                    else:
                        self._add_issue(report, entry.path, IssueKind.NOT_A_FILE)
                except OSError as exc:
                    self._add_os_error(report, entry.path, exc)

    def _scan_file(
        self,
        long_path: str,
        size: int,
        report: ScanReport,
        on_progress: ProgressCallback | None,
    ) -> None:
        max_size = self._options.max_file_size
        if max_size is not None and size > max_size:
            self._add_issue(report, long_path, IssueKind.TOO_LARGE, f"{size} bytes")
            return
        try:
            result = self._engine.analyze_file(long_path)
        except FileAccessError as exc:
            self._add_issue(report, long_path, IssueKind(exc.kind.value), exc.message)
            return

        report.files_scanned += 1
        if result.is_threat:
            report.threats.append(result)
        if on_progress is not None:
            on_progress(
                ScanProgress(
                    files_scanned=report.files_scanned,
                    threats_found=len(report.threats),
                    current_path=result.path,
                )
            )
