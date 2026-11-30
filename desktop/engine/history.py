"""Historial: escaneos realizados y amenazas detectadas.

Se guarda en la misma base SQLite local. Lo usan la CLI (cada escaneo queda
registrado) y la GUI (pantallas de historial y panel principal).
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum

from engine.detection import DetectionResult
from engine.scanner import ScanReport


class ThreatOrigin(StrEnum):
    SCAN = "scan"
    REALTIME_FILE = "realtime-file"
    REALTIME_PROCESS = "realtime-process"
    AMSI = "amsi"  # script analizado antes de ejecutarse (PowerShell, macros...)
    RANSOMWARE = "ransomware"  # proceso detenido por comportamiento de ransomware
    WEB = "web"  # página bloqueada por la extensión del navegador


@dataclass(frozen=True, slots=True)
class ScanRecord:
    id: int
    scan_type: str
    targets: tuple[str, ...]
    started_at: datetime
    finished_at: datetime | None
    files_scanned: int
    threats_found: int
    errors: int
    cancelled: bool

    @property
    def duration_seconds(self) -> float | None:
        if self.finished_at is None:
            return None
        return (self.finished_at - self.started_at).total_seconds()


@dataclass(frozen=True, slots=True)
class ThreatRecord:
    id: int
    detected_at: datetime
    source: ThreatOrigin
    scan_id: int | None
    path: str
    sha256: str
    verdict: str
    threat_names: tuple[str, ...]
    action: str


def _dt(value: object) -> datetime:
    return datetime.fromisoformat(str(value))


class History:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    # ---------------------------------------------------------------- escaneos

    def record_scan(self, report: ScanReport, actions: Mapping[str, str] | None = None) -> int:
        """Guarda un escaneo y sus amenazas. Devuelve el id del escaneo.

        ``actions``: acción tomada por ruta (p. ej. ``{"C:\\x.exe": "quarantined"}``);
        las amenazas sin entrada quedan como ``"reported"``.
        """
        actions = actions or {}
        with self._conn:
            cursor = self._conn.execute(
                "INSERT INTO scan_history (scan_type, targets, started_at, finished_at,"
                " files_scanned, threats_found, errors, cancelled)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    report.scan_type.value,
                    json.dumps(report.targets, ensure_ascii=False),
                    report.started_at.isoformat(),
                    report.finished_at.isoformat() if report.finished_at else None,
                    report.files_scanned,
                    len(report.threats),
                    len(report.errors),
                    int(report.cancelled),
                ),
            )
            scan_id = int(cursor.lastrowid or 0)
            for threat in report.threats:
                action = actions.get(threat.path, "reported")
                self._insert_threat(threat, ThreatOrigin.SCAN, scan_id, action)
        return scan_id

    def list_scans(self, limit: int = 100) -> list[ScanRecord]:
        rows = self._conn.execute(
            "SELECT id, scan_type, targets, started_at, finished_at, files_scanned,"
            " threats_found, errors, cancelled FROM scan_history"
            " ORDER BY started_at DESC, id DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [
            ScanRecord(
                id=int(r[0]),
                scan_type=str(r[1]),
                targets=tuple(json.loads(r[2])),
                started_at=_dt(r[3]),
                finished_at=_dt(r[4]) if r[4] else None,
                files_scanned=int(r[5]),
                threats_found=int(r[6]),
                errors=int(r[7]),
                cancelled=bool(r[8]),
            )
            for r in rows
        ]

    def last_scan(self) -> ScanRecord | None:
        scans = self.list_scans(limit=1)
        return scans[0] if scans else None

    # ---------------------------------------------------------------- amenazas

    def record_threat(
        self,
        result: DetectionResult,
        source: ThreatOrigin,
        action: str = "reported",
        detected_at: datetime | None = None,
    ) -> int:
        with self._conn:
            return self._insert_threat(result, source, None, action, detected_at)

    def _insert_threat(
        self,
        result: DetectionResult,
        source: ThreatOrigin,
        scan_id: int | None,
        action: str,
        detected_at: datetime | None = None,
    ) -> int:
        cursor = self._conn.execute(
            "INSERT INTO threat_log (detected_at, source, scan_id, path, sha256, verdict,"
            " threat_names, action) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                (detected_at or datetime.now(UTC)).isoformat(),
                source.value,
                scan_id,
                result.path,
                result.sha256,
                result.verdict.value,
                json.dumps(result.threat_names, ensure_ascii=False),
                action,
            ),
        )
        return int(cursor.lastrowid or 0)

    def update_threat_action(self, threat_id: int, action: str) -> None:
        with self._conn:
            self._conn.execute("UPDATE threat_log SET action = ? WHERE id = ?", (action, threat_id))

    def list_threats(self, limit: int = 200, scan_id: int | None = None) -> list[ThreatRecord]:
        query = (
            "SELECT id, detected_at, source, scan_id, path, sha256, verdict, threat_names, action"
            " FROM threat_log"
        )
        params: tuple[int, ...] = (limit,)
        if scan_id is not None:
            query += " WHERE scan_id = ?"
            params = (scan_id, limit)
        query += " ORDER BY detected_at DESC, id DESC LIMIT ?"
        rows = self._conn.execute(query, params).fetchall()
        return [
            ThreatRecord(
                id=int(r[0]),
                detected_at=_dt(r[1]),
                source=ThreatOrigin(str(r[2])),
                scan_id=int(r[3]) if r[3] is not None else None,
                path=str(r[4]),
                sha256=str(r[5]),
                verdict=str(r[6]),
                threat_names=tuple(json.loads(r[7])),
                action=str(r[8]),
            )
            for r in rows
        ]

    def count_threats_since(self, since: datetime) -> int:
        row = self._conn.execute(
            "SELECT COUNT(*) FROM threat_log WHERE detected_at >= ?", (since.isoformat(),)
        ).fetchone()
        return int(row[0])

    def clear(self) -> None:
        with self._conn:
            self._conn.execute("DELETE FROM threat_log")
            self._conn.execute("DELETE FROM scan_history")
