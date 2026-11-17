from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from engine.hash_analyzer import sha256_bytes
from engine.signatures import Signature
from updater.package import (
    PackageError,
    build_package,
    generate_keypair,
    load_private_key,
    sha256_of_file,
    sign_digest,
    validate_package,
    verify_digest_signature,
)

GOOD_RULE = 'rule Prueba_Paquete { strings: $a = "MIKAEL-REGLA-DE-PAQUETE" condition: $a }'
SIGS = [
    Signature(sha256=sha256_bytes(b"uno"), name="Test.Uno"),
    Signature(sha256=sha256_bytes(b"dos"), name="Test.Dos"),
    Signature(sha256=sha256_bytes(b"uno"), name="Test.Duplicada"),  # se ignora
]


def test_build_and_validate_roundtrip(tmp_path: Path) -> None:
    out = tmp_path / "pkg" / "signatures-3.db"
    manifest = build_package(out, 3, SIGS, {"prueba": GOOD_RULE})
    assert manifest.version == 3
    assert manifest.signature_count == 2
    assert manifest.rule_count == 1
    assert manifest.sha256 == sha256_of_file(out)
    assert manifest.size == out.stat().st_size
    assert manifest.signature is None
    assert not (tmp_path / "pkg" / "signatures-3.db.tmp").exists()

    info = validate_package(out, expected_version=3)
    assert (info.version, info.signature_count, info.rule_count) == (3, 2, 1)
    assert info.created_at == manifest.created_at


def test_build_rejects_bad_input(tmp_path: Path) -> None:
    with pytest.raises(PackageError):
        build_package(tmp_path / "a.db", 0, SIGS)
    with pytest.raises(PackageError, match="YARA"):
        build_package(tmp_path / "b.db", 1, SIGS, {"rota": "rule Rota { condition: "})
    assert not (tmp_path / "b.db").exists()


def test_validation_is_read_only(tmp_path: Path) -> None:
    out = tmp_path / "p.db"
    build_package(out, 1, SIGS)
    before = sha256_of_file(out)
    validate_package(out)
    assert sha256_of_file(out) == before


@pytest.mark.parametrize("content", [b"", b"esto no es sqlite" * 100])
def test_validate_rejects_non_sqlite(tmp_path: Path, content: bytes) -> None:
    f = tmp_path / "basura.db"
    f.write_bytes(content)
    with pytest.raises(PackageError):
        validate_package(f)


def _tamper(path: Path, sql: str) -> None:
    conn = sqlite3.connect(path)
    with conn:
        conn.execute(sql)
    conn.close()


@pytest.mark.parametrize(
    ("sql", "message"),
    [
        ("DROP TABLE yara_rules", "faltan tablas"),
        ("UPDATE package_info SET value = '99' WHERE key = 'format_version'", "Formato"),
        ("UPDATE package_info SET value = 'abc' WHERE key = 'version'", "versión válida"),
        ("INSERT INTO signatures (sha256, name) VALUES ('" + "Z" * 64 + "', 'Mala')", "inválida"),
        ("INSERT INTO yara_rules VALUES ('rota', 'rule { ')", "YARA"),
    ],
)
def test_validate_detects_bad_contents(tmp_path: Path, sql: str, message: str) -> None:
    out = tmp_path / "p.db"
    build_package(out, 1, SIGS)
    _tamper(out, sql)
    with pytest.raises(PackageError, match=message):
        validate_package(out)


def test_validate_version_mismatch(tmp_path: Path) -> None:
    out = tmp_path / "p.db"
    build_package(out, 2, SIGS)
    with pytest.raises(PackageError, match="no coincide"):
        validate_package(out, expected_version=5)


# ------------------------------------------------------------------ firma digital


def test_sign_and_verify(tmp_path: Path) -> None:
    private_pem, public_b64 = generate_keypair()
    key_file = tmp_path / "clave.pem"
    key_file.write_bytes(private_pem)
    key = load_private_key(key_file)

    out = tmp_path / "p.db"
    manifest = build_package(out, 1, SIGS, private_key=key)
    assert manifest.signature is not None
    assert verify_digest_signature(public_b64, manifest.sha256, manifest.signature)
    # Otro hash (paquete alterado) o la clave de otra persona: no verifica.
    assert not verify_digest_signature(public_b64, "0" * 64, manifest.signature)
    _other_private, other_public = generate_keypair()
    assert not verify_digest_signature(other_public, manifest.sha256, manifest.signature)
    assert not verify_digest_signature(public_b64, manifest.sha256, "no-es-base64!!")
    assert sign_digest(key, manifest.sha256) == manifest.signature  # Ed25519 es determinista


def test_load_private_key_errors(tmp_path: Path) -> None:
    bad = tmp_path / "mala.pem"
    bad.write_text("no es una clave", encoding="utf-8")
    with pytest.raises(PackageError):
        load_private_key(bad)
    with pytest.raises(PackageError):
        load_private_key(tmp_path / "no-existe.pem")
