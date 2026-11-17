from __future__ import annotations

import errno
import sys
from pathlib import Path
from typing import Any

import pytest

from engine import hash_analyzer
from engine.hash_analyzer import (
    AccessErrorKind,
    FileAccessError,
    classify_os_error,
    from_long_path,
    read_file_sample,
    sha256_bytes,
    sha256_file,
    to_long_path,
)
from tests.conftest import EICAR_BYTES, EICAR_SHA256

EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
ABC_SHA256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

windows_only = pytest.mark.skipif(sys.platform != "win32", reason="solo Windows")


def test_sha256_bytes_known_vectors() -> None:
    assert sha256_bytes(b"") == EMPTY_SHA256
    assert sha256_bytes(b"abc") == ABC_SHA256


def test_eicar_hash_matches_official_value() -> None:
    assert len(EICAR_BYTES) == 68
    assert sha256_bytes(EICAR_BYTES) == EICAR_SHA256


def test_sha256_file_empty(tmp_path: Path) -> None:
    f = tmp_path / "vacio.bin"
    f.write_bytes(b"")
    assert sha256_file(f) == EMPTY_SHA256


@pytest.mark.parametrize("chunk_size", [1, 3, 7, 64, 1024 * 1024])
def test_sha256_file_independent_of_chunk_size(tmp_path: Path, chunk_size: int) -> None:
    data = bytes(range(256)) * 50  # 12 800 bytes, no múltiplo de la mayoría de bloques
    f = tmp_path / "datos.bin"
    f.write_bytes(data)
    assert sha256_file(f, chunk_size=chunk_size) == sha256_bytes(data)


def test_sha256_file_invalid_chunk_size(tmp_path: Path) -> None:
    f = tmp_path / "a.txt"
    f.write_bytes(b"abc")
    with pytest.raises(ValueError):
        sha256_file(f, chunk_size=0)


def test_sha256_file_not_found(tmp_path: Path) -> None:
    with pytest.raises(FileAccessError) as info:
        sha256_file(tmp_path / "no-existe.txt")
    assert info.value.kind is AccessErrorKind.NOT_FOUND


def test_sha256_file_on_directory(tmp_path: Path) -> None:
    with pytest.raises(FileAccessError) as info:
        sha256_file(tmp_path)
    assert info.value.kind is AccessErrorKind.NOT_A_FILE


def _patch_open_to_raise(monkeypatch: pytest.MonkeyPatch, exc: OSError) -> None:
    def fake_open(*_args: Any, **_kwargs: Any) -> Any:
        raise exc

    # La función ``open`` se busca primero en el módulo y luego en builtins.
    monkeypatch.setattr(hash_analyzer, "open", fake_open, raising=False)


def test_sha256_file_permission_denied(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    f = tmp_path / "secreto.txt"
    f.write_bytes(b"x")
    _patch_open_to_raise(monkeypatch, PermissionError(errno.EACCES, "Acceso denegado"))
    with pytest.raises(FileAccessError) as info:
        sha256_file(f)
    assert info.value.kind is AccessErrorKind.PERMISSION_DENIED
    assert "secreto.txt" in info.value.path


@windows_only
@pytest.mark.parametrize(
    ("winerror", "expected"),
    [
        (32, AccessErrorKind.LOCKED),
        (33, AccessErrorKind.LOCKED),
        (225, AccessErrorKind.BLOCKED_BY_ANTIVIRUS),
        (5, AccessErrorKind.PERMISSION_DENIED),
    ],
)
def test_classify_windows_errors(winerror: int, expected: AccessErrorKind) -> None:
    # En Windows, OSError(errno, msg, filename, winerror) rellena el atributo winerror.
    exc = OSError(0, "error simulado", None, winerror)
    assert classify_os_error(exc) is expected


def test_classify_generic_io_error() -> None:
    assert classify_os_error(OSError(errno.EIO, "I/O")) is AccessErrorKind.IO_ERROR


@windows_only
def test_long_path_prefix_roundtrip(tmp_path: Path) -> None:
    long = to_long_path(tmp_path / "a.txt")
    assert long.startswith("\\\\?\\")
    assert to_long_path(long) == long  # idempotente
    assert from_long_path(long) == str(tmp_path / "a.txt")


@windows_only
def test_unc_long_path_roundtrip() -> None:
    long = to_long_path("\\\\servidor\\recurso\\a.txt")
    assert long == "\\\\?\\UNC\\servidor\\recurso\\a.txt"
    assert from_long_path(long) == "\\\\servidor\\recurso\\a.txt"


@windows_only
def test_sha256_file_path_longer_than_260_chars(tmp_path: Path) -> None:
    deep = tmp_path
    while len(str(deep)) < 300:
        deep = deep / ("carpeta_larga_" + "x" * 20)
    import os

    os.makedirs(to_long_path(deep))
    target = deep / "archivo.txt"
    with open(to_long_path(target), "wb") as fh:
        fh.write(b"abc")
    assert len(str(target)) > 260
    assert sha256_file(target) == ABC_SHA256


# ------------------------------------------------------------------ read_file_sample


def _write(tmp_path: Path, data: bytes) -> Path:
    f = tmp_path / "muestra.bin"
    f.write_bytes(data)
    return f


def test_sample_keeps_full_content_under_limit(tmp_path: Path) -> None:
    data = bytes(range(256)) * 10  # 2560 bytes
    sample = read_file_sample(_write(tmp_path, data), chunk_size=100, keep_limit=4096, head_size=16)
    assert sample.sha256 == sha256_bytes(data)
    assert sample.size == len(data)
    assert sample.data == data
    assert sample.head == data[:16]


def test_sample_exact_limit_is_kept(tmp_path: Path) -> None:
    data = b"x" * 1000
    sample = read_file_sample(_write(tmp_path, data), chunk_size=64, keep_limit=1000)
    assert sample.data == data


def test_sample_drops_content_over_limit_but_keeps_head(tmp_path: Path) -> None:
    data = bytes(range(256)) * 10
    sample = read_file_sample(
        _write(tmp_path, data), chunk_size=100, keep_limit=1000, head_size=300
    )
    assert sample.data is None
    assert sample.head == data[:300]
    assert sample.sha256 == sha256_bytes(data)  # el hash es del archivo completo
    assert sample.size == len(data)


def test_sample_without_keep_limit(tmp_path: Path) -> None:
    data = b"abcdef" * 100
    sample = read_file_sample(_write(tmp_path, data), chunk_size=7, keep_limit=0, head_size=10)
    assert sample.data is None
    assert sample.head == data[:10]


def test_sample_head_larger_than_file(tmp_path: Path) -> None:
    sample = read_file_sample(_write(tmp_path, b"abc"), keep_limit=0, head_size=1024)
    assert sample.head == b"abc"


def test_sample_empty_file(tmp_path: Path) -> None:
    sample = read_file_sample(_write(tmp_path, b""), keep_limit=100)
    assert sample.data == b""
    assert sample.head == b""
    assert sample.sha256 == EMPTY_SHA256


@pytest.mark.parametrize(("keep", "head"), [(-1, 0), (0, -1)])
def test_sample_rejects_negative_limits(tmp_path: Path, keep: int, head: int) -> None:
    with pytest.raises(ValueError):
        read_file_sample(_write(tmp_path, b"a"), keep_limit=keep, head_size=head)
