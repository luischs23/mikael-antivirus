from __future__ import annotations

import dataclasses
import sqlite3
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from config.settings import load_settings
from core import factory
from database.db import connect, has_attached_package, packages_dir
from engine.hash_analyzer import sha256_bytes
from engine.signatures import Signature, SignatureStore
from tests.fake_firebase import PROJECT, FakeFirebase
from updater.package import PackageManifest, build_package, generate_keypair, sign_digest
from updater.signature_updater import (
    FirestoreReader,
    SignatureUpdater,
    UpdateError,
    UpdateErrorKind,
    decode_document,
    parse_remote,
)

PKG_MALWARE = b"MIKAEL-MALWARE-FALSO-QUE-SOLO-CONOCE-EL-PAQUETE"
PKG_RULE = 'rule Regla_Paquete { meta: severity = "malicious" threat_name = "Pkg.Regla" strings: $a = "MIKAEL-REGLA-REMOTA" condition: $a }'  # noqa: E501
DOC = "signatures/latest"


@pytest.fixture
def firebase() -> Iterator[FakeFirebase]:
    fake = FakeFirebase().start()
    yield fake
    fake.stop()


@pytest.fixture
def db_path(tmp_path: Path) -> Path:
    return tmp_path / "data" / "mikael.db"


@pytest.fixture
def conn(db_path: Path) -> Iterator[sqlite3.Connection]:
    c = connect(db_path, attach_package=False)
    yield c
    c.close()


def make_updater(
    conn: sqlite3.Connection, db_path: Path, firebase: FakeFirebase, public_key: str = ""
) -> SignatureUpdater:
    reader = FirestoreReader(PROJECT, firebase.firestore_url, timeout=15)
    return SignatureUpdater(
        conn,
        db_path,
        reader,
        document_path=DOC,
        public_key=public_key,
        allow_insecure_local=True,  # el servidor de pruebas es HTTP en 127.0.0.1
        timeout=15,
    )


def publish_package(
    firebase: FakeFirebase,
    tmp_path: Path,
    pkg_version: int,
    sign_with: Any = None,
    **overrides: Any,
) -> PackageManifest:
    """Construye un paquete, lo "sube" al Storage falso y lo publica en Firestore."""
    out = tmp_path / "build" / f"signatures-{pkg_version}.db"
    manifest = build_package(
        out,
        pkg_version,
        [Signature(sha256=sha256_bytes(PKG_MALWARE), name=f"Pkg.Malware.v{pkg_version}")],
        {"remota": PKG_RULE},
        private_key=sign_with,
    )
    url = firebase.add_file(out.name, out.read_bytes())
    fields: dict[str, Any] = {
        "version": manifest.version,
        "url": url,
        "sha256": manifest.sha256,
        "size": manifest.size,
    }
    if manifest.signature:
        fields["signature"] = manifest.signature
    fields.update(overrides)
    firebase.publish(DOC, fields)
    return manifest


# ------------------------------------------------------------------ Firestore


def test_decode_firestore_types() -> None:
    doc = {
        "fields": {
            "i": {"integerValue": "42"},
            "s": {"stringValue": "hola"},
            "b": {"booleanValue": True},
            "d": {"doubleValue": 1.5},
            "t": {"timestampValue": "2026-01-01T00:00:00Z"},
            "n": {"nullValue": None},
            "m": {"mapValue": {"fields": {"x": {"integerValue": "1"}}}},
            "a": {"arrayValue": {"values": [{"stringValue": "y"}]}},
            "raro": {"geoPointValue": {}},
        }
    }
    assert decode_document(doc) == {
        "i": 42,
        "s": "hola",
        "b": True,
        "d": 1.5,
        "t": "2026-01-01T00:00:00Z",
        "n": None,
        "m": {"x": 1},
        "a": ["y"],
        "raro": None,
    }


def test_reader_document_and_404(firebase: FakeFirebase) -> None:
    reader = FirestoreReader(PROJECT, firebase.firestore_url, timeout=15)
    assert reader.get(DOC) is None
    firebase.publish(DOC, {"version": 1})
    assert reader.get(DOC) == {"version": 1}


@pytest.mark.parametrize(
    ("status", "kind"), [(403, UpdateErrorKind.CONFIG), (500, UpdateErrorKind.NETWORK)]
)
def test_reader_http_errors(firebase: FakeFirebase, status: int, kind: UpdateErrorKind) -> None:
    firebase.document_status = status
    with pytest.raises(UpdateError) as info:
        FirestoreReader(PROJECT, firebase.firestore_url, timeout=15).get(DOC)
    assert info.value.kind is kind


def test_reader_bad_json(firebase: FakeFirebase) -> None:
    firebase.raw_document = b"{ esto no es json"
    with pytest.raises(UpdateError) as info:
        FirestoreReader(PROJECT, firebase.firestore_url, timeout=15).get(DOC)
    assert info.value.kind is UpdateErrorKind.REMOTE_DATA


def test_reader_without_internet() -> None:
    reader = FirestoreReader(PROJECT, "http://127.0.0.1:9/v1", timeout=2)  # puerto cerrado
    with pytest.raises(UpdateError) as info:
        reader.get(DOC)
    assert info.value.kind is UpdateErrorKind.NETWORK


def test_reader_requires_project() -> None:
    with pytest.raises(UpdateError) as info:
        FirestoreReader("")
    assert info.value.kind is UpdateErrorKind.CONFIG


@pytest.mark.parametrize(
    "fields",
    [
        {"version": 0},
        {"version": True},
        {"version": "1"},
        {"sha256": "abc"},
        {"size": -1},
        {"size": 10**12},  # más que el máximo
        {"url": "http://ejemplo.com/pkg.db"},  # sin HTTPS
        {"url": "ftp://127.0.0.1/pkg.db"},
        {"url": 123},
    ],
)
def test_parse_remote_rejects_bad_documents(fields: dict[str, Any]) -> None:
    base: dict[str, Any] = {
        "version": 1,
        "url": "https://ejemplo.com/pkg.db",
        "sha256": "a" * 64,
        "size": 100,
    }
    base.update(fields)
    with pytest.raises(UpdateError) as info:
        parse_remote(base, max_size=1000, allow_insecure_local=True)
    assert info.value.kind is UpdateErrorKind.REMOTE_DATA


def test_parse_remote_local_http_only_when_allowed() -> None:
    doc = {"version": 1, "url": "http://127.0.0.1:8000/p.db", "sha256": "a" * 64, "size": 5}
    assert parse_remote(doc, 1000, allow_insecure_local=True).url.startswith("http://")
    with pytest.raises(UpdateError):
        parse_remote(doc, 1000, allow_insecure_local=False)


# ------------------------------------------------------------------ instalación


def test_full_update_cycle(
    firebase: FakeFirebase, conn: sqlite3.Connection, db_path: Path, tmp_path: Path
) -> None:
    updater = make_updater(conn, db_path, firebase)
    assert updater.current_version() is None
    assert updater.update().installed is False  # nada publicado aún

    publish_package(firebase, tmp_path, 1)
    status = updater.check()
    assert status.update_available and status.remote is not None
    result = updater.update()
    assert result.installed and result.version == 1 and result.previous_version is None
    assert "1 firmas, 1 reglas" in result.message
    assert updater.current_version() == 1
    assert (packages_dir(db_path) / "signatures-1.db").is_file()

    # Misma versión: no se vuelve a descargar.
    assert updater.update().installed is False
    assert updater.check().update_available is False

    # Una conexión nueva adjunta el paquete y el motor lo usa (firma + regla YARA).
    reader_conn = connect(db_path)
    try:
        assert has_attached_package(reader_conn)
        store = SignatureStore(reader_conn)
        assert store.package_version() == 1
        assert store.count_package() == 1
        found = store.lookup(sha256_bytes(PKG_MALWARE))
        assert found is not None and found.name == "Pkg.Malware.v1"
        settings = dataclasses.replace(load_settings(env_path=None), db_path=db_path)
        engine, _ = factory.build_detection_engine(settings, store)
        target = tmp_path / "remoto.txt"
        target.write_text("contiene MIKAEL-REGLA-REMOTA", encoding="utf-8")
        assert engine.analyze_file(target).threat_names == ["Pkg.Regla"]
    finally:
        reader_conn.close()


def test_new_version_keeps_previous_and_rollback(
    firebase: FakeFirebase, conn: sqlite3.Connection, db_path: Path, tmp_path: Path
) -> None:
    updater = make_updater(conn, db_path, firebase)
    for version in (1, 2, 3):
        publish_package(firebase, tmp_path, version)
        updater.update()
    files = sorted(p.name for p in packages_dir(db_path).iterdir())
    assert files == ["signatures-2.db", "signatures-3.db"]  # activo + anterior; el resto se limpia

    result = updater.rollback()
    assert (result.version, result.previous_version) == (2, 3)
    assert updater.current_version() == 2
    result = updater.rollback()  # y se puede volver a la 3
    assert updater.current_version() == 3


def test_rollback_without_previous(
    firebase: FakeFirebase, conn: sqlite3.Connection, db_path: Path
) -> None:
    with pytest.raises(UpdateError):
        make_updater(conn, db_path, firebase).rollback()


def _assert_nothing_installed(updater: SignatureUpdater, db_path: Path) -> None:
    assert updater.current_version() is None
    folder = packages_dir(db_path)
    assert not folder.exists() or list(folder.iterdir()) == []  # ni paquetes ni .part


@pytest.mark.parametrize(
    ("overrides", "kind"),
    [
        ({"sha256": "0" * 64}, UpdateErrorKind.INTEGRITY),  # hash publicado no coincide
        ({"size": 10}, UpdateErrorKind.INTEGRITY),  # llegan más bytes de los publicados
        ({"size": 10_000_000}, UpdateErrorKind.INTEGRITY),  # llegan menos bytes
        ({"version": 7}, UpdateErrorKind.INVALID_PACKAGE),  # versión interna distinta
    ],
)
def test_bad_downloads_are_rejected(
    firebase: FakeFirebase,
    conn: sqlite3.Connection,
    db_path: Path,
    tmp_path: Path,
    overrides: dict[str, Any],
    kind: UpdateErrorKind,
) -> None:
    updater = make_updater(conn, db_path, firebase)
    publish_package(firebase, tmp_path, 1, **overrides)
    with pytest.raises(UpdateError) as info:
        updater.update()
    assert info.value.kind is kind
    _assert_nothing_installed(updater, db_path)


def test_corrupt_package_with_matching_hash(
    firebase: FakeFirebase, conn: sqlite3.Connection, db_path: Path
) -> None:
    """Hash y tamaño coinciden, pero el contenido no es un paquete válido."""
    junk = b"no soy una base sqlite" * 50
    url = firebase.add_file("signatures-1.db", junk)
    firebase.publish(
        DOC, {"version": 1, "url": url, "sha256": sha256_bytes(junk), "size": len(junk)}
    )
    updater = make_updater(conn, db_path, firebase)
    with pytest.raises(UpdateError) as info:
        updater.update()
    assert info.value.kind is UpdateErrorKind.INVALID_PACKAGE
    _assert_nothing_installed(updater, db_path)


@pytest.mark.parametrize("problem", ["status", "cut"])
def test_network_failures_during_download(
    firebase: FakeFirebase,
    conn: sqlite3.Connection,
    db_path: Path,
    tmp_path: Path,
    problem: str,
) -> None:
    publish_package(firebase, tmp_path, 1)
    if problem == "status":
        firebase.file_status = 500
    else:
        firebase.cut_download_at = 100  # la conexión se corta a mitad de descarga
    updater = make_updater(conn, db_path, firebase)
    with pytest.raises(UpdateError) as info:
        updater.update()
    assert info.value.kind in {UpdateErrorKind.NETWORK, UpdateErrorKind.INTEGRITY}
    _assert_nothing_installed(updater, db_path)


def test_failed_update_keeps_current_version(
    firebase: FakeFirebase, conn: sqlite3.Connection, db_path: Path, tmp_path: Path
) -> None:
    updater = make_updater(conn, db_path, firebase)
    publish_package(firebase, tmp_path, 1)
    updater.update()
    publish_package(firebase, tmp_path, 2, sha256="f" * 64)  # versión 2 defectuosa
    with pytest.raises(UpdateError):
        updater.update()
    assert updater.current_version() == 1
    assert (packages_dir(db_path) / "signatures-1.db").is_file()


# ------------------------------------------------------------------ firma digital


def test_signed_packages(
    firebase: FakeFirebase, conn: sqlite3.Connection, db_path: Path, tmp_path: Path
) -> None:
    from updater.package import load_private_key

    private_pem, public_b64 = generate_keypair()
    key_file = tmp_path / "k.pem"
    key_file.write_bytes(private_pem)
    key = load_private_key(key_file)
    updater = make_updater(conn, db_path, firebase, public_key=public_b64)

    publish_package(firebase, tmp_path, 1)  # sin firma
    with pytest.raises(UpdateError, match="no está firmado"):
        updater.update()

    manifest = publish_package(firebase, tmp_path, 1, sign_with=key)
    firebase.documents[DOC]["signature"] = sign_digest(key, "0" * 64)  # firma de otro hash
    with pytest.raises(UpdateError, match="firma digital no es válida"):
        updater.update()

    firebase.documents[DOC]["signature"] = manifest.signature  # firma correcta
    assert updater.update().installed
    assert updater.current_version() == 1


# ------------------------------------------------------------------ robustez local


def test_missing_active_package_does_not_break_the_app(
    firebase: FakeFirebase, conn: sqlite3.Connection, db_path: Path, tmp_path: Path
) -> None:
    publish_package(firebase, tmp_path, 1)
    make_updater(conn, db_path, firebase).update()
    (packages_dir(db_path) / "signatures-1.db").unlink()  # alguien lo borró
    c = connect(db_path)
    try:
        store = SignatureStore(c)
        assert not store.has_package
        assert store.package_version() is None
        assert store.count_local() >= 1  # EICAR incorporada sigue ahí
    finally:
        c.close()


def test_cleanup_removes_partial_downloads(
    firebase: FakeFirebase, conn: sqlite3.Connection, db_path: Path, tmp_path: Path
) -> None:
    updater = make_updater(conn, db_path, firebase)
    publish_package(firebase, tmp_path, 1)
    updater.update()
    folder = packages_dir(db_path)
    (folder / "signatures-9.db.part").write_bytes(b"a medias")
    (folder / "notas.txt").write_text("no es mío", encoding="utf-8")
    assert updater.cleanup() == ["signatures-9.db.part"]
    assert (folder / "notas.txt").exists()  # solo se borra lo que es del actualizador
