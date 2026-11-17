from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from database.db import SCHEMA_VERSION, connect
from engine.signatures import (
    InvalidSignatureError,
    Signature,
    SignatureStore,
    normalize_sha256,
)
from tests.conftest import EICAR_SHA256, FIXTURES_DIR

ABC_SHA256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_normalize_sha256_accepts_upper_and_spaces() -> None:
    assert normalize_sha256(f"  {ABC_SHA256.upper()}\n") == ABC_SHA256


@pytest.mark.parametrize("bad", ["", "abc", "z" * 64, ABC_SHA256 + "0", ABC_SHA256[:-1]])
def test_normalize_sha256_rejects_invalid(bad: str) -> None:
    with pytest.raises(InvalidSignatureError):
        normalize_sha256(bad)


def test_signature_rejects_empty_name() -> None:
    with pytest.raises(InvalidSignatureError):
        Signature(sha256=ABC_SHA256, name="   ")


def test_schema_includes_builtin_eicar_signature(db_conn: sqlite3.Connection) -> None:
    sig = SignatureStore(db_conn).lookup(EICAR_SHA256)
    assert sig is not None
    assert sig.name == "EICAR-Test-File"
    assert sig.source == "builtin"


def test_schema_sets_user_version(db_conn: sqlite3.Connection) -> None:
    assert db_conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION


def test_connect_is_idempotent_and_persists(tmp_path: Path) -> None:
    db_file = tmp_path / "sub" / "mikael.db"
    conn = connect(db_file)
    SignatureStore(conn).add(Signature(sha256=ABC_SHA256, name="Test.ABC"))
    conn.close()

    conn = connect(db_file)  # reabrir no borra datos ni duplica EICAR
    store = SignatureStore(conn)
    assert store.lookup(ABC_SHA256) is not None
    assert store.count() == 2
    conn.close()


def test_add_and_lookup_case_insensitive(db_conn: sqlite3.Connection) -> None:
    store = SignatureStore(db_conn)
    assert store.add(Signature(sha256=ABC_SHA256, name="Test.ABC")) is True
    assert store.add(Signature(sha256=ABC_SHA256, name="Otro")) is False  # duplicada
    found = store.lookup(ABC_SHA256.upper())
    assert found == Signature(sha256=ABC_SHA256, name="Test.ABC")


def test_lookup_unknown_or_invalid_returns_none(db_conn: sqlite3.Connection) -> None:
    store = SignatureStore(db_conn)
    assert store.lookup("0" * 64) is None
    assert store.lookup("no-es-hash") is None


def test_import_file(db_conn: sqlite3.Connection) -> None:
    store = SignatureStore(db_conn)
    before = store.count()
    result = store.import_file(FIXTURES_DIR / "signatures_sample.txt")
    assert result.added == 2
    assert result.duplicates == 1
    assert len(result.invalid_lines) == 2
    assert store.count() == before + 2
    hello = store.lookup("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")
    assert hello is not None
    assert hello.source == "import"
