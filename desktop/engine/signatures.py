"""Firmas basadas en hash SHA-256, almacenadas en SQLite local."""

from __future__ import annotations

import logging
import re
import sqlite3
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from database.db import PACKAGE_SCHEMA, has_attached_package

logger = logging.getLogger(__name__)

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_IMPORT_SEPARATOR = ";"


class InvalidSignatureError(ValueError):
    """El hash o el nombre de una firma no son válidos."""


def normalize_sha256(value: str) -> str:
    """Valida un SHA-256 y lo devuelve en minúsculas y sin espacios."""
    normalized = value.strip().lower()
    if not _SHA256_RE.fullmatch(normalized):
        raise InvalidSignatureError(f"SHA-256 inválido: {value!r}")
    return normalized


@dataclass(frozen=True, slots=True)
class Signature:
    sha256: str
    name: str
    source: str = "local"

    def __post_init__(self) -> None:
        # frozen=True impide asignar normalmente; object.__setattr__ es la vía oficial
        # para normalizar campos dentro de __post_init__.
        object.__setattr__(self, "sha256", normalize_sha256(self.sha256))
        name = self.name.strip()
        if not name:
            raise InvalidSignatureError("El nombre de la firma no puede estar vacío")
        object.__setattr__(self, "name", name)


class SignatureLookup(Protocol):
    """Lo único que el motor de detección necesita: buscar un hash.

    Usar un Protocol permite cambiar SQLite por otra fuente (o un doble de prueba)
    sin tocar ``detection.py``.
    """

    def lookup(self, sha256: str) -> Signature | None: ...


@dataclass(slots=True)
class ImportResult:
    added: int = 0
    duplicates: int = 0
    invalid_lines: list[int] = field(default_factory=list)


class SignatureStore:
    """Repositorio de firmas sobre una conexión SQLite ya inicializada."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn
        # ¿Hay un paquete de firmas descargado adjunto a esta conexión? (ver database/db.py)
        self._has_package = has_attached_package(conn)
        self._domains_table: bool | None = None  # se averigua en la primera consulta

    @property
    def has_package(self) -> bool:
        return self._has_package

    def add(self, signature: Signature) -> bool:
        """Agrega una firma. Devuelve ``False`` si el hash ya existía."""
        with self._conn:  # transacción: commit automático o rollback si hay error
            cursor = self._conn.execute(
                "INSERT OR IGNORE INTO main.signatures (sha256, name, source) VALUES (?, ?, ?)",
                (signature.sha256, signature.name, signature.source),
            )
        return cursor.rowcount == 1

    def add_many(self, signatures: Iterable[Signature]) -> int:
        """Agrega varias firmas en una sola transacción. Devuelve cuántas eran nuevas."""
        before = self.count_local()
        with self._conn:
            self._conn.executemany(
                "INSERT OR IGNORE INTO main.signatures (sha256, name, source) VALUES (?, ?, ?)",
                ((s.sha256, s.name, s.source) for s in signatures),
            )
        return self.count_local() - before

    def lookup(self, sha256: str) -> Signature | None:
        """Busca primero en las firmas locales y después en el paquete descargado."""
        try:
            key = normalize_sha256(sha256)
        except InvalidSignatureError:
            return None
        schemas = ("main", PACKAGE_SCHEMA) if self._has_package else ("main",)
        for schema in schemas:
            row = self._conn.execute(
                f"SELECT sha256, name, source FROM {schema}.signatures WHERE sha256 = ?", (key,)
            ).fetchone()
            if row is not None:
                return Signature(sha256=row[0], name=row[1], source=row[2])
        return None

    def count_local(self) -> int:
        row = self._conn.execute("SELECT COUNT(*) FROM main.signatures").fetchone()
        return int(row[0])

    def count_package(self) -> int:
        if not self._has_package:
            return 0
        row = self._conn.execute(f"SELECT COUNT(*) FROM {PACKAGE_SCHEMA}.signatures").fetchone()
        return int(row[0])

    def count(self) -> int:
        """Total de firmas: locales + paquete (un hash repetido cuenta dos veces)."""
        return self.count_local() + self.count_package()

    def package_rules(self) -> dict[str, str]:
        """Reglas YARA incluidas en el paquete descargado: ``{nombre: texto}``."""
        if not self._has_package:
            return {}
        rows = self._conn.execute(f"SELECT name, source FROM {PACKAGE_SCHEMA}.yara_rules")
        return {f"pkg_{name}": str(source) for name, source in rows}

    def package_ml_model(self) -> bytes | None:
        """Modelo de aprendizaje automático del paquete (los paquetes antiguos no traen)."""
        if not self._has_package:
            return None
        has_table = self._conn.execute(
            f"SELECT 1 FROM {PACKAGE_SCHEMA}.sqlite_master WHERE type='table' AND name='ml_model'"
        ).fetchone()
        if not has_table:
            return None
        row = self._conn.execute(
            f"SELECT data FROM {PACKAGE_SCHEMA}.ml_model WHERE id = 1"
        ).fetchone()
        return bytes(row[0]) if row else None

    def _package_has_table(self, name: str) -> bool:
        if not self._has_package:
            return False
        row = self._conn.execute(
            f"SELECT 1 FROM {PACKAGE_SCHEMA}.sqlite_master WHERE type='table' AND name=?", (name,)
        ).fetchone()
        return row is not None

    def has_domain_hash(self, value: int) -> bool:
        """¿Está el dominio (por su hash, ver ``engine.url_reputation``) en la lista del
        paquete? Los paquetes anteriores a la Fase 15 no traen lista."""
        if self._domains_table is None:
            self._domains_table = self._package_has_table("url_blocklist")
        if not self._domains_table:
            return False
        row = self._conn.execute(
            f"SELECT 1 FROM {PACKAGE_SCHEMA}.url_blocklist WHERE hash = ?", (value,)
        ).fetchone()
        return row is not None

    def count_domains(self) -> int:
        if not self._package_has_table("url_blocklist"):
            return 0
        row = self._conn.execute(f"SELECT COUNT(*) FROM {PACKAGE_SCHEMA}.url_blocklist").fetchone()
        return int(row[0])

    def package_version(self) -> int | None:
        row = self._conn.execute("SELECT version FROM signature_package WHERE id = 1").fetchone()
        return int(row[0]) if row is not None and self._has_package else None

    def import_file(self, path: Path, source: str = "import") -> ImportResult:
        """Importa firmas desde un archivo de texto UTF-8.

        Formato, una por línea: ``<sha256>;<nombre>``. Las líneas vacías y las que
        empiezan por ``#`` se ignoran. Las líneas inválidas se reportan, no detienen
        la importación.
        """
        result = ImportResult()
        valid: list[Signature] = []
        with path.open(encoding="utf-8") as fh:
            for line_no, raw_line in enumerate(fh, start=1):
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                sha, sep, name = line.partition(_IMPORT_SEPARATOR)
                try:
                    if not sep:
                        raise InvalidSignatureError("falta el separador ';'")
                    valid.append(Signature(sha256=sha, name=name, source=source))
                except InvalidSignatureError as exc:
                    logger.warning("Línea %d inválida en %s: %s", line_no, path, exc)
                    result.invalid_lines.append(line_no)

        result.added = self.add_many(valid)
        result.duplicates = len(valid) - result.added
        return result
