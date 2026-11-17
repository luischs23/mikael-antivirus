from __future__ import annotations

import errno
import os
import sqlite3
import stat
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from database.db import connect
from engine import quarantine as quarantine_module
from engine.detection import Detection, DetectionResult, Verdict
from engine.hash_analyzer import AccessErrorKind, sha256_bytes, to_long_path
from engine.quarantine import (
    HEADER,
    KEY_SIZE,
    QUARANTINE_EXTENSION,
    AmbiguousIdError,
    QuarantineError,
    QuarantineIntegrityError,
    QuarantineManager,
    QuarantineNotFoundError,
    RestoreConflictError,
    load_or_create_key,
)
from tests.conftest import FAKE_MALWARE_BYTES

windows_only = pytest.mark.skipif(sys.platform != "win32", reason="solo Windows")

KEY = bytes(range(KEY_SIZE))
OTHER_KEY = bytes(reversed(range(KEY_SIZE)))


@pytest.fixture
def conn() -> Iterator[sqlite3.Connection]:
    c = connect(":memory:")
    yield c
    c.close()


@pytest.fixture
def vault_dir(tmp_path: Path) -> Path:
    return tmp_path / "cuarentena"


@pytest.fixture
def manager(conn: sqlite3.Connection, vault_dir: Path) -> QuarantineManager:
    return QuarantineManager(conn, vault_dir, KEY, chunk_size=7)  # bloque pequeño a propósito


@pytest.fixture
def victim(tmp_path: Path) -> Path:
    folder = tmp_path / "descargas"
    folder.mkdir()
    path = folder / "factura.pdf.exe"
    path.write_bytes(FAKE_MALWARE_BYTES)
    os.utime(path, (1_600_000_000, 1_600_000_000))  # fecha conocida
    return path


def vault_files(vault_dir: Path) -> list[Path]:
    return sorted(vault_dir.glob("*")) if vault_dir.exists() else []


# ------------------------------------------------------------------ aislar


def test_quarantine_moves_and_encrypts(
    manager: QuarantineManager, victim: Path, vault_dir: Path
) -> None:
    entry = manager.quarantine_file(victim, threat_name="Test.Fake", details="motivo")

    assert not victim.exists()  # el original ya no está
    [vault] = vault_files(vault_dir)
    assert vault.name == entry.id + QUARANTINE_EXTENSION
    blob = vault.read_bytes()
    assert blob.startswith(HEADER)
    assert FAKE_MALWARE_BYTES not in blob  # cifrado: el contenido no aparece en claro
    assert len(blob) == len(HEADER) + 12 + len(FAKE_MALWARE_BYTES) + 16

    assert entry.sha256 == sha256_bytes(FAKE_MALWARE_BYTES)
    assert entry.size == len(FAKE_MALWARE_BYTES)
    assert entry.original_path == str(victim)
    assert entry.threat_name == "Test.Fake"
    assert entry.details == "motivo"
    assert entry.original_mtime == 1_600_000_000
    assert manager.list_entries() == [entry]


def test_quarantine_result_from_scan(manager: QuarantineManager, victim: Path) -> None:
    result = DetectionResult(
        path=str(victim),
        sha256=sha256_bytes(FAKE_MALWARE_BYTES),
        verdict=Verdict.MALICIOUS,
        detections=(Detection("hash", "Test.Fake", Verdict.MALICIOUS, "firma"),),
    )
    entry = manager.quarantine_result(result)
    assert entry.threat_name == "Test.Fake"
    assert entry.verdict == "malicious"
    assert entry.details == "hash: firma"


def test_quarantine_empty_and_multichunk_files(manager: QuarantineManager, tmp_path: Path) -> None:
    for name, data in [("vacio.bin", b""), ("grande.bin", bytes(range(256)) * 40)]:
        f = tmp_path / name
        f.write_bytes(data)
        entry = manager.quarantine_file(f, "Test")
        restored = manager.restore(entry.id)
        assert restored.read_bytes() == data


def test_quarantine_missing_file(manager: QuarantineManager, tmp_path: Path) -> None:
    with pytest.raises(QuarantineError) as info:
        manager.quarantine_file(tmp_path / "no-existe.exe", "Test")
    assert info.value.kind is AccessErrorKind.NOT_FOUND


def test_quarantine_directory_is_rejected(manager: QuarantineManager, tmp_path: Path) -> None:
    with pytest.raises(QuarantineError):
        manager.quarantine_file(tmp_path, "Test")


def test_quarantine_symlink_is_rejected(
    manager: QuarantineManager, victim: Path, tmp_path: Path
) -> None:
    link = tmp_path / "enlace.exe"
    try:
        link.symlink_to(victim)
    except OSError as exc:
        pytest.skip(f"No se pueden crear symlinks aquí: {exc}")
    with pytest.raises(QuarantineError, match="enlaces"):
        manager.quarantine_file(link, "Test")
    assert victim.exists()


@windows_only
def test_quarantine_read_only_file(manager: QuarantineManager, victim: Path) -> None:
    os.chmod(victim, stat.S_IREAD)  # atributo "solo lectura" de Windows
    manager.quarantine_file(victim, "Test")
    assert not victim.exists()


def test_locked_original_rolls_back_everything(
    manager: QuarantineManager,
    victim: Path,
    vault_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Si no se puede borrar el original (p. ej. está en ejecución), no se pierde nada."""

    def locked_remove(path: Any) -> None:
        if str(path).endswith("factura.pdf.exe"):
            raise PermissionError(errno.EACCES, "El archivo está en uso")
        os.unlink(path)

    monkeypatch.setattr(os, "remove", locked_remove)
    with pytest.raises(QuarantineError, match="en ejecución") as info:
        manager.quarantine_file(victim, "Test")
    assert info.value.kind is AccessErrorKind.PERMISSION_DENIED

    assert victim.read_bytes() == FAKE_MALWARE_BYTES  # original intacto
    assert vault_files(vault_dir) == []  # sin copia cifrada huérfana
    assert manager.list_entries() == []  # sin registro


def test_unreadable_original_leaves_no_trace(
    manager: QuarantineManager,
    victim: Path,
    vault_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_open = open

    def flaky_open(file: Any, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        if str(file).endswith("factura.pdf.exe"):
            raise PermissionError(errno.EACCES, "Acceso denegado")
        return real_open(file, mode, *args, **kwargs)

    monkeypatch.setattr(quarantine_module, "open", flaky_open, raising=False)
    with pytest.raises(QuarantineError) as info:
        manager.quarantine_file(victim, "Test")
    assert info.value.kind is AccessErrorKind.PERMISSION_DENIED
    assert victim.exists()
    assert vault_files(vault_dir) == []
    assert manager.list_entries() == []


@windows_only
def test_quarantine_long_path(manager: QuarantineManager, tmp_path: Path) -> None:
    deep = tmp_path
    while len(str(deep)) < 300:
        deep = deep / ("nivel_" + "z" * 30)
    os.makedirs(to_long_path(deep))
    target = deep / "malo.exe"
    with open(to_long_path(target), "wb") as fh:
        fh.write(FAKE_MALWARE_BYTES)

    entry = manager.quarantine_file(target, "Test")
    assert not os.path.exists(to_long_path(target))
    restored = manager.restore(entry.id)
    with open(to_long_path(restored), "rb") as fh:
        assert fh.read() == FAKE_MALWARE_BYTES


# ------------------------------------------------------------------ restaurar


def test_restore_to_original_location(
    manager: QuarantineManager, victim: Path, vault_dir: Path
) -> None:
    entry = manager.quarantine_file(victim, "Test")
    restored = manager.restore(entry.short_id)  # funciona con el prefijo
    assert restored == victim
    assert victim.read_bytes() == FAKE_MALWARE_BYTES
    assert victim.stat().st_mtime == 1_600_000_000  # fecha original recuperada
    assert manager.list_entries() == []
    assert vault_files(vault_dir) == []


def test_restore_recreates_missing_folder(manager: QuarantineManager, victim: Path) -> None:
    entry = manager.quarantine_file(victim, "Test")
    victim.parent.rmdir()
    assert manager.restore(entry.id).read_bytes() == FAKE_MALWARE_BYTES


def test_restore_conflict(manager: QuarantineManager, victim: Path) -> None:
    entry = manager.quarantine_file(victim, "Test")
    victim.write_bytes(b"un archivo nuevo con el mismo nombre")
    with pytest.raises(RestoreConflictError):
        manager.restore(entry.id)
    assert victim.read_bytes() == b"un archivo nuevo con el mismo nombre"  # no se tocó
    assert len(manager.list_entries()) == 1  # sigue en cuarentena


def test_restore_with_overwrite(manager: QuarantineManager, victim: Path) -> None:
    entry = manager.quarantine_file(victim, "Test")
    victim.write_bytes(b"otro")
    manager.restore(entry.id, overwrite=True)
    assert victim.read_bytes() == FAKE_MALWARE_BYTES


def test_restore_to_other_folder_and_file(
    manager: QuarantineManager, victim: Path, tmp_path: Path
) -> None:
    entry = manager.quarantine_file(victim, "Test")
    other = tmp_path / "otra"
    other.mkdir()
    restored = manager.restore(entry.id, destination=other)
    assert restored == other / "factura.pdf.exe"

    entry2 = manager.quarantine_file(restored, "Test")
    restored2 = manager.restore(entry2.id, destination=tmp_path / "nuevo" / "copia.bin")
    assert restored2.read_bytes() == FAKE_MALWARE_BYTES


# ------------------------------------------------------------------ integridad


def test_tampered_file_is_never_restored(
    manager: QuarantineManager, victim: Path, vault_dir: Path
) -> None:
    entry = manager.quarantine_file(victim, "Test")
    [vault] = vault_files(vault_dir)
    data = bytearray(vault.read_bytes())
    data[len(HEADER) + 12 + 3] ^= 0xFF  # cambiar un solo bit del contenido cifrado
    vault.write_bytes(bytes(data))

    with pytest.raises(QuarantineIntegrityError):
        manager.verify(entry.id)
    with pytest.raises(QuarantineIntegrityError):
        manager.restore(entry.id)
    assert not victim.exists()  # no se dejó un archivo a medias
    assert list(victim.parent.iterdir()) == []  # ni temporales
    assert len(manager.list_entries()) == 1  # el registro se conserva


def test_wrong_key_cannot_restore(
    conn: sqlite3.Connection, manager: QuarantineManager, victim: Path, vault_dir: Path
) -> None:
    entry = manager.quarantine_file(victim, "Test")
    intruder = QuarantineManager(conn, vault_dir, OTHER_KEY)
    with pytest.raises(QuarantineIntegrityError):
        intruder.restore(entry.id)
    assert not victim.exists()


@pytest.mark.parametrize("cut", [0, 4, len(HEADER) + 5, -1])
def test_truncated_or_invalid_file(
    manager: QuarantineManager, victim: Path, vault_dir: Path, cut: int
) -> None:
    entry = manager.quarantine_file(victim, "Test")
    [vault] = vault_files(vault_dir)
    vault.write_bytes(vault.read_bytes()[:cut])
    with pytest.raises(QuarantineIntegrityError):
        manager.verify(entry.id)


def test_missing_vault_file(manager: QuarantineManager, victim: Path, vault_dir: Path) -> None:
    entry = manager.quarantine_file(victim, "Test")
    for f in vault_files(vault_dir):
        f.unlink()
    with pytest.raises(QuarantineIntegrityError):
        manager.restore(entry.id)


def test_verify_ok(manager: QuarantineManager, victim: Path) -> None:
    entry = manager.quarantine_file(victim, "Test")
    assert manager.verify(entry.id) == entry


# ------------------------------------------------------------------ ids y borrado


def test_get_by_prefix_and_errors(manager: QuarantineManager, tmp_path: Path) -> None:
    entries = []
    for i in range(2):
        f = tmp_path / f"a{i}.exe"
        f.write_bytes(bytes([i]))
        entries.append(manager.quarantine_file(f, "Test"))

    assert manager.get(entries[0].id) == entries[0]
    assert manager.get(entries[1].id[:10].upper()) == entries[1]
    with pytest.raises(QuarantineNotFoundError):
        manager.get("ffff" if not entries[0].id.startswith("ffff") else "eeee")
    for bad in ["abc", "zzzz", "%%%%", "a" * 33, ""]:
        with pytest.raises(QuarantineNotFoundError):
            manager.get(bad)


def test_ambiguous_prefix(manager: QuarantineManager, conn: sqlite3.Connection) -> None:
    with conn:
        for suffix in ("1", "2"):
            conn.execute(
                "INSERT INTO quarantine (id, original_path, sha256, size, threat_name, verdict,"
                " quarantined_at) VALUES (?, 'x', ?, 0, 't', 'v', '2026-01-01T00:00:00+00:00')",
                ("abcd" + suffix * 28, "0" * 64),
            )
    with pytest.raises(AmbiguousIdError):
        manager.get("abcd")


def test_delete(manager: QuarantineManager, victim: Path, vault_dir: Path) -> None:
    entry = manager.quarantine_file(victim, "Test")
    deleted = manager.delete(entry.short_id)
    assert deleted == entry
    assert manager.list_entries() == []
    assert vault_files(vault_dir) == []
    assert not victim.exists()
    with pytest.raises(QuarantineNotFoundError):
        manager.delete(entry.id)


def test_delete_when_vault_file_already_gone(
    manager: QuarantineManager, victim: Path, vault_dir: Path
) -> None:
    entry = manager.quarantine_file(victim, "Test")
    for f in vault_files(vault_dir):
        f.unlink()
    manager.delete(entry.id)  # no falla: limpia el registro huérfano
    assert manager.list_entries() == []


def test_list_is_newest_first(manager: QuarantineManager, tmp_path: Path) -> None:
    ids = []
    for i in range(3):
        f = tmp_path / f"f{i}.exe"
        f.write_bytes(bytes([i]))
        ids.append(manager.quarantine_file(f, "Test").id)
    assert [e.id for e in manager.list_entries()] == list(reversed(ids))


def test_invalid_key_size(conn: sqlite3.Connection, vault_dir: Path) -> None:
    with pytest.raises(ValueError):
        QuarantineManager(conn, vault_dir, b"corta")


# ------------------------------------------------------------------ clave


def test_key_is_created_once_and_reused(tmp_path: Path) -> None:
    path = tmp_path / "data" / "q.key"
    key1 = load_or_create_key(path, use_dpapi=False)
    key2 = load_or_create_key(path, use_dpapi=False)
    assert key1 == key2
    assert len(key1) == KEY_SIZE


@windows_only
def test_key_is_protected_with_dpapi(tmp_path: Path) -> None:
    path = tmp_path / "q.key"
    key = load_or_create_key(path, use_dpapi=True)
    assert key not in path.read_bytes()  # la clave no está en claro en el disco
    assert load_or_create_key(path) == key


@pytest.mark.parametrize(
    "content",
    [b"basura", b"MKK1\x00corta", b"MKK1\x01" + b"no es dpapi" * 5],
)
def test_corrupt_key_file(tmp_path: Path, content: bytes) -> None:
    path = tmp_path / "q.key"
    path.write_bytes(content)
    with pytest.raises(QuarantineError):
        load_or_create_key(path)


def test_open_creates_key(conn: sqlite3.Connection, tmp_path: Path, victim: Path) -> None:
    key_path = tmp_path / "q.key"
    manager = QuarantineManager.open(conn, tmp_path / "vault", key_path)
    assert key_path.exists()
    entry = manager.quarantine_file(victim, "Test")
    # Otro gestor que abre la misma clave puede restaurar.
    again = QuarantineManager.open(conn, tmp_path / "vault", key_path)
    assert again.restore(entry.id).read_bytes() == FAKE_MALWARE_BYTES
