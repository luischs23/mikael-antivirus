from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from engine.hash_analyzer import sha256_bytes
from main import EXIT_CLEAN, EXIT_THREATS, app
from tests.conftest import FAKE_MALWARE_BYTES, FIXTURES_DIR

runner = CliRunner()


@pytest.fixture
def db_args(tmp_path: Path) -> list[str]:
    return ["--db", str(tmp_path / "test.db")]


def _add_fake_signature(db_args: list[str]) -> None:
    result = runner.invoke(
        app, [*db_args, "signatures", "add", sha256_bytes(FAKE_MALWARE_BYTES), "Test.Fake"]
    )
    assert result.exit_code == 0, result.output


def test_signatures_count_includes_eicar(db_args: list[str]) -> None:
    result = runner.invoke(app, [*db_args, "signatures", "count"])
    assert result.exit_code == 0
    assert "Firmas en la base: 1" in result.output


def test_signatures_add_invalid_hash(db_args: list[str]) -> None:
    result = runner.invoke(app, [*db_args, "signatures", "add", "xyz", "Malo"])
    assert result.exit_code == 2


def test_signatures_import(db_args: list[str]) -> None:
    result = runner.invoke(
        app, [*db_args, "signatures", "import", str(FIXTURES_DIR / "signatures_sample.txt")]
    )
    assert result.exit_code == 0
    assert "Nuevas: 2" in result.output


def test_hash_command(tmp_path: Path, db_args: list[str]) -> None:
    f = tmp_path / "abc.txt"
    f.write_bytes(b"abc")
    result = runner.invoke(app, [*db_args, "hash", str(f)])
    assert result.exit_code == 0
    assert sha256_bytes(b"abc") in result.output


def test_scan_clean_folder_exit_0(tmp_path: Path, db_args: list[str]) -> None:
    folder = tmp_path / "limpio"
    folder.mkdir()
    (folder / "a.txt").write_text("hola", encoding="utf-8")
    result = runner.invoke(app, [*db_args, "scan", str(folder)])
    assert result.exit_code == EXIT_CLEAN, result.output
    assert "LIMPIO" in result.output


def test_scan_with_threat_exit_1(tmp_path: Path, db_args: list[str], fake_malware: Path) -> None:
    _add_fake_signature(db_args)
    result = runner.invoke(app, [*db_args, "scan", str(fake_malware.parent)])
    assert result.exit_code == EXIT_THREATS, result.output
    assert "AMENAZAS ENCONTRADAS" in result.output


def test_scan_json_output(tmp_path: Path, db_args: list[str], fake_malware: Path) -> None:
    _add_fake_signature(db_args)
    result = runner.invoke(app, [*db_args, "scan", "--json", str(fake_malware)])
    assert result.exit_code == EXIT_THREATS
    data = json.loads(result.output)
    assert data["files_scanned"] == 1
    assert data["threats"][0]["detections"][0]["name"] == "Test.Fake"


def test_scan_nonexistent_path_is_usage_error(tmp_path: Path, db_args: list[str]) -> None:
    result = runner.invoke(app, [*db_args, "scan", str(tmp_path / "no-existe")])
    assert result.exit_code == 2
