"""Paquetes de firmas: construirlos, validarlos y firmarlos digitalmente.

Un paquete es una base SQLite pequeña e independiente con tres tablas:

* ``signatures``: hashes SHA-256 de amenazas conocidas.
* ``yara_rules``: reglas YARA (texto).
* ``package_info``: metadatos (``format_version``, ``version``, ``created_at``).
* ``ml_model`` (opcional): el modelo de aprendizaje automático (``engine/ml/model.py``).
  Las versiones antiguas de la app no la conocen y simplemente la ignoran.

Lo construye el administrador (``python main.py signatures build-package``), lo sube a
Firebase Storage y publica en Firestore su versión, URL y SHA-256. La app de
escritorio lo descarga y, ANTES de usarlo, lo valida con :func:`validate_package`.

Firma digital (Ed25519):
    El SHA-256 garantiza que el archivo no se dañó en el camino, pero si un atacante
    lograra modificar a la vez el archivo y el hash publicado, el hash no lo detectaría.
    La firma digital lo impide: solo quien tiene la clave PRIVADA (el administrador,
    fuera de la nube) puede firmar; la app verifica con la clave PÚBLICA. Se firma el
    SHA-256 del paquete (texto hexadecimal).
"""

from __future__ import annotations

import base64
import hashlib
import os
import sqlite3
import urllib.parse
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from engine.signatures import Signature
from engine.url_reputation import domain_hash, normalize_domain
from engine.yara_engine import YaraEngine, is_available

PACKAGE_FORMAT_VERSION = 1
_RESERVED_INFO = {"format_version", "version", "created_at"}

_PACKAGE_SCHEMA = """
CREATE TABLE signatures (
    sha256   TEXT PRIMARY KEY CHECK (length(sha256) = 64),
    name     TEXT NOT NULL,
    source   TEXT NOT NULL DEFAULT 'package',
    added_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
) WITHOUT ROWID;
CREATE TABLE yara_rules (
    name   TEXT PRIMARY KEY,
    source TEXT NOT NULL
);
CREATE TABLE package_info (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE ml_model (
    id   INTEGER PRIMARY KEY CHECK (id = 1),
    data BLOB NOT NULL
);
-- Dominios maliciosos (phishing, malware): el hash de 64 bits de cada dominio (ver
-- engine/url_reputation.py). Un entero como clave primaria es lo más compacto en SQLite.
CREATE TABLE url_blocklist (
    hash INTEGER PRIMARY KEY
);
"""


class PackageError(Exception):
    """El paquete no es válido (estructura, datos, reglas o firma)."""


@dataclass(frozen=True, slots=True)
class PackageInfo:
    version: int
    signature_count: int
    rule_count: int
    created_at: str
    ml_model_id: str | None = None
    domain_count: int = 0


@dataclass(frozen=True, slots=True)
class PackageManifest:
    """Lo que el administrador publica en Firestore junto con la URL del archivo."""

    version: int
    sha256: str
    size: int
    signature_count: int
    rule_count: int
    created_at: str
    signature: str | None = None  # Ed25519 en base64 (opcional)
    ml_model_id: str | None = None
    domain_count: int = 0


# =============================================================================
# Utilidades
# =============================================================================


def sha256_of_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(chunk_size):
            digest.update(chunk)
    return digest.hexdigest()


def _open_read_only(path: Path) -> sqlite3.Connection:
    """Abre una base SQLite en solo lectura (``mode=ro``): validar nunca la modifica."""
    uri = "file:" + urllib.parse.quote(path.resolve().as_posix()) + "?mode=ro"
    return sqlite3.connect(uri, uri=True)


def _compile_rules(rules: Mapping[str, str]) -> None:
    if not rules or not is_available():
        return
    engine = YaraEngine.from_sources(rules)
    if engine.report.failed:
        details = "; ".join(f"{name}: {err}" for name, err in engine.report.failed.items())
        raise PackageError(f"Reglas YARA inválidas en el paquete: {details}")


def _check_ml_model(blob: bytes) -> str:
    """Carga el modelo para comprobar que funciona. Devuelve su identificador."""
    from engine.ml.model import MlModel, MlModelError  # numpy solo si hay modelo

    try:
        model = MlModel.from_bytes(blob)
    except MlModelError as exc:
        raise PackageError(f"Modelo de aprendizaje automático inválido: {exc}") from exc
    return str(model.metadata.get("model_id", "sin-id"))


# =============================================================================
# Firma digital
# =============================================================================


def generate_keypair() -> tuple[bytes, str]:
    """Genera un par de claves Ed25519: ``(clave_privada_PEM, clave_pública_base64)``."""
    private_key = Ed25519PrivateKey.generate()
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_raw = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    return private_pem, base64.b64encode(public_raw).decode("ascii")


def load_private_key(path: Path) -> Ed25519PrivateKey:
    try:
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    except (OSError, ValueError) as exc:
        raise PackageError(f"No se pudo leer la clave privada {path}: {exc}") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise PackageError("La clave privada no es Ed25519")
    return key


def sign_digest(private_key: Ed25519PrivateKey, sha256_hex: str) -> str:
    return base64.b64encode(private_key.sign(sha256_hex.encode("ascii"))).decode("ascii")


def verify_digest_signature(public_key_b64: str, sha256_hex: str, signature_b64: str) -> bool:
    """``True`` solo si la firma corresponde a ese SHA-256 y a esa clave pública."""
    try:
        public_key = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64))
        public_key.verify(base64.b64decode(signature_b64), sha256_hex.encode("ascii"))
    except (InvalidSignature, ValueError):
        return False
    return True


# =============================================================================
# Construir y validar
# =============================================================================


def build_package(
    output: Path,
    version: int,
    signatures: Iterable[Signature],
    rules: Mapping[str, str] | None = None,
    private_key: Ed25519PrivateKey | None = None,
    extra_info: Mapping[str, str] | None = None,
    ml_model: bytes | None = None,
    domains: Iterable[str] = (),
) -> PackageManifest:
    """Crea un paquete de firmas en ``output`` y devuelve su manifiesto.

    ``extra_info``: datos adicionales para ``package_info`` (p. ej. ``sources`` con la
    atribución y licencia de cada fuente, en JSON).
    ``ml_model``: modelo de aprendizaje automático (``MlModel.to_bytes()``).
    ``domains``: dominios maliciosos (se normalizan; los inválidos se descartan).

    Raises:
        PackageError: versión inválida, reglas YARA que no compilan o modelo inválido.
    """
    if version <= 0:
        raise PackageError("La versión debe ser un entero positivo")
    rules = dict(rules or {})
    _compile_rules(rules)
    ml_model_id = _check_ml_model(ml_model) if ml_model is not None else None

    output.parent.mkdir(parents=True, exist_ok=True)
    tmp = output.with_name(output.name + ".tmp")
    tmp.unlink(missing_ok=True)
    created_at = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    conn = sqlite3.connect(tmp)
    try:
        conn.executescript(_PACKAGE_SCHEMA)
        conn.executemany(
            "INSERT OR IGNORE INTO signatures (sha256, name, source) VALUES (?, ?, 'package')",
            ((s.sha256, s.name) for s in signatures),
        )
        conn.executemany("INSERT INTO yara_rules (name, source) VALUES (?, ?)", rules.items())
        if ml_model is not None:
            conn.execute("INSERT INTO ml_model (id, data) VALUES (1, ?)", (ml_model,))
        conn.executemany(
            "INSERT OR IGNORE INTO url_blocklist (hash) VALUES (?)",
            ((domain_hash(d),) for d in (normalize_domain(x) for x in domains) if d),
        )
        conn.executemany(
            "INSERT INTO package_info (key, value) VALUES (?, ?)",
            [
                ("format_version", str(PACKAGE_FORMAT_VERSION)),
                ("version", str(version)),
                ("created_at", created_at),
                *((k, v) for k, v in (extra_info or {}).items() if k not in _RESERVED_INFO),
            ],
        )
        conn.commit()
        sig_count = int(conn.execute("SELECT COUNT(*) FROM signatures").fetchone()[0])
        domain_count = int(conn.execute("SELECT COUNT(*) FROM url_blocklist").fetchone()[0])
        conn.execute("VACUUM")  # archivo compacto
    finally:
        conn.close()
    os.replace(tmp, output)

    sha256 = sha256_of_file(output)
    return PackageManifest(
        version=version,
        sha256=sha256,
        size=output.stat().st_size,
        signature_count=sig_count,
        rule_count=len(rules),
        created_at=created_at,
        signature=sign_digest(private_key, sha256) if private_key else None,
        ml_model_id=ml_model_id,
        domain_count=domain_count,
    )


def validate_package(path: Path, expected_version: int | None = None) -> PackageInfo:
    """Comprueba a fondo un paquete ANTES de instalarlo.

    Raises:
        PackageError: si no es una base SQLite íntegra, le faltan tablas, los datos no
        son válidos, la versión no coincide o alguna regla YARA no compila.
    """
    try:
        conn = _open_read_only(path)
    except sqlite3.Error as exc:
        raise PackageError(f"No se puede abrir el paquete: {exc}") from exc
    try:
        try:
            integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
            tables = {
                r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
            }
        except sqlite3.DatabaseError as exc:
            raise PackageError(f"El paquete no es una base SQLite válida: {exc}") from exc
        if integrity != "ok":
            raise PackageError(f"El paquete está dañado: {integrity}")
        missing = {"signatures", "yara_rules", "package_info"} - tables
        if missing:
            raise PackageError(f"Al paquete le faltan tablas: {', '.join(sorted(missing))}")

        info = dict(conn.execute("SELECT key, value FROM package_info").fetchall())
        if info.get("format_version") != str(PACKAGE_FORMAT_VERSION):
            raise PackageError(f"Formato de paquete no compatible: {info.get('format_version')}")
        try:
            version = int(info["version"])
        except (KeyError, ValueError) as exc:
            raise PackageError("El paquete no indica una versión válida") from exc
        if expected_version is not None and version != expected_version:
            raise PackageError(
                f"La versión del paquete ({version}) no coincide con la publicada "
                f"({expected_version})"
            )

        bad = conn.execute(
            "SELECT COUNT(*) FROM signatures WHERE length(sha256) != 64"
            " OR sha256 GLOB '*[^0-9a-f]*' OR trim(name) = ''"
        ).fetchone()[0]
        if bad:
            raise PackageError(f"El paquete contiene {bad} firma(s) inválida(s)")
        sig_count = int(conn.execute("SELECT COUNT(*) FROM signatures").fetchone()[0])
        rules = {str(n): str(s) for n, s in conn.execute("SELECT name, source FROM yara_rules")}
        model_row = (
            conn.execute("SELECT data FROM ml_model WHERE id = 1").fetchone()
            if "ml_model" in tables
            else None
        )
        # Los paquetes anteriores a la Fase 15 no traen dominios. No hace falta validar su
        # tipo: en una columna INTEGER PRIMARY KEY, SQLite solo admite enteros.
        domain_count = (
            int(conn.execute("SELECT COUNT(*) FROM url_blocklist").fetchone()[0])
            if "url_blocklist" in tables
            else 0
        )
    finally:
        conn.close()

    _compile_rules(rules)
    return PackageInfo(
        version=version,
        signature_count=sig_count,
        rule_count=len(rules),
        created_at=str(info.get("created_at", "")),
        ml_model_id=_check_ml_model(bytes(model_row[0])) if model_row else None,
        domain_count=domain_count,
    )
