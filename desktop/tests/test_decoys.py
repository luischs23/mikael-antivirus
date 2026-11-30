"""Fase 14: archivos señuelo anti-ransomware (siempre en carpetas temporales)."""

from __future__ import annotations

import io
import os
import stat
import zipfile
from pathlib import Path

import pytest

from protection.decoys import (
    DECOY_NAMES,
    DOCX_NAME,
    PDF_NAME,
    DecoyManager,
    DecoyStatus,
)


@pytest.fixture
def folders(tmp_path: Path) -> list[Path]:
    result = [tmp_path / "Documentos", tmp_path / "Escritorio"]
    for folder in result:
        folder.mkdir()
    return result


@pytest.fixture
def manager(tmp_path: Path, folders: list[Path]) -> DecoyManager:
    return DecoyManager(tmp_path / "data" / "decoys.json", [*folders, tmp_path / "NoExiste"])


def _hidden(path: Path) -> bool:
    return bool(os.stat(path).st_file_attributes & stat.FILE_ATTRIBUTE_HIDDEN)


def test_ensure_creates_hidden_valid_decoys(
    manager: DecoyManager, folders: list[Path], tmp_path: Path
) -> None:
    decoys = manager.ensure()
    assert len(decoys) == 4  # dos por carpeta existente; la que no existe se omite
    for folder in folders:
        for name in DECOY_NAMES:
            assert _hidden(folder / name)
    docx = (folders[0] / DOCX_NAME).read_bytes()
    with zipfile.ZipFile(io.BytesIO(docx)) as archive:  # un ZIP de verdad
        assert "word/document.xml" in archive.namelist()
    assert (folders[0] / PDF_NAME).read_bytes().startswith(b"%PDF")
    assert (tmp_path / "data" / "decoys.json").is_file()
    assert all(state.status is DecoyStatus.OK for state in manager.status())


def test_ensure_is_idempotent_and_repairs(manager: DecoyManager, folders: list[Path]) -> None:
    manager.ensure()
    path = folders[0] / DOCX_NAME
    before = path.stat().st_mtime_ns
    manager.ensure()
    assert path.stat().st_mtime_ns == before  # intacto: no se reescribe

    with path.open("r+b") as fh:  # sobrescribirlo en su sitio, como un ransomware
        fh.write(b"cifrado!")
    (folders[1] / PDF_NAME).unlink()  # y otro desapareció
    states = {s.decoy.path: s.status for s in manager.status()}
    assert states[path] is DecoyStatus.MODIFIED
    assert states[folders[1] / PDF_NAME] is DecoyStatus.MISSING
    manager.ensure()
    assert all(state.status is DecoyStatus.OK for state in manager.status())


def test_lookup_ignores_case(manager: DecoyManager, folders: list[Path]) -> None:
    manager.ensure()
    assert manager.lookup(str(folders[0] / DOCX_NAME).upper()) is not None
    assert manager.lookup(str(folders[0] / "informe.docx")) is None


def test_remove_only_touches_our_files(manager: DecoyManager, folders: list[Path]) -> None:
    manager.ensure()
    mine = folders[0] / "informe.docx"
    mine.write_bytes(b"documento del usuario")
    assert manager.remove() == 4
    assert mine.exists()
    assert not any((f / n).exists() for f in folders for n in DECOY_NAMES)
    assert manager.status() == []
    assert manager.remove() == 0


def test_remove_works_without_manifest(
    manager: DecoyManager, folders: list[Path], tmp_path: Path
) -> None:
    manager.ensure()
    (tmp_path / "data" / "decoys.json").unlink()  # p. ej. se borraron los datos
    assert manager.remove() == 4


def test_corrupt_manifest_is_ignored(
    manager: DecoyManager, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    manifest = tmp_path / "data" / "decoys.json"
    manifest.parent.mkdir()
    manifest.write_text("{no es json", encoding="utf-8")
    assert manager.load() == []
    assert "ilegible" in caplog.text
    assert len(manager.ensure()) == 4  # y se rehace


def test_decoys_of_folders_no_longer_watched_are_removed(
    folders: list[Path], tmp_path: Path
) -> None:
    manifest = tmp_path / "decoys.json"
    DecoyManager(manifest, folders).ensure()
    DecoyManager(manifest, folders[:1]).ensure()
    assert not (folders[1] / DOCX_NAME).exists()
    assert (folders[0] / DOCX_NAME).exists()
