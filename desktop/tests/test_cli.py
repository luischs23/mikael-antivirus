from __future__ import annotations

import dataclasses
import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

import main
from config.settings import load_settings
from database.db import connect
from engine.detection import DetectionEngine
from engine.hash_analyzer import sha256_bytes
from engine.scan_targets import ScanTarget
from engine.signatures import SignatureStore
from main import EXIT_CLEAN, EXIT_THREATS, app
from tests.conftest import FAKE_MALWARE_BYTES, FIXTURES_DIR, RULES_DIR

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


def test_scan_exclude_option(tmp_path: Path, db_args: list[str], fake_malware: Path) -> None:
    _add_fake_signature(db_args)
    result = runner.invoke(
        app, [*db_args, "scan", "--json", "-x", "*.exe", str(fake_malware.parent)]
    )
    assert result.exit_code == EXIT_CLEAN, result.output
    data = json.loads(result.output)
    assert data["excluded_count"] == 1
    assert data["scan_type"] == "custom"


def test_scan_exclude_existing_folder(tmp_path: Path, db_args: list[str]) -> None:
    _add_fake_signature(db_args)
    (tmp_path / "ignorar").mkdir()
    (tmp_path / "ignorar" / "malo.exe").write_bytes(FAKE_MALWARE_BYTES)
    result = runner.invoke(app, [*db_args, "scan", "-x", str(tmp_path / "ignorar"), str(tmp_path)])
    assert result.exit_code == EXIT_CLEAN, result.output


def test_quick_scan_uses_quick_targets(
    tmp_path: Path, db_args: list[str], fake_malware: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _add_fake_signature(db_args)
    monkeypatch.setattr(main, "quick_scan_targets", lambda: [ScanTarget(str(fake_malware.parent))])
    result = runner.invoke(app, [*db_args, "quick-scan"])
    assert result.exit_code == EXIT_THREATS, result.output
    assert "Escaneo quick" in result.output


def test_full_scan_uses_drive_targets(
    tmp_path: Path, db_args: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = tmp_path / "disco"
    folder.mkdir()
    (folder / "a.txt").write_text("a", encoding="utf-8")
    received: list[bool] = []

    def fake_full(include_removable: bool) -> list[ScanTarget]:
        received.append(include_removable)
        return [ScanTarget(str(folder))]

    monkeypatch.setattr(main, "full_scan_targets", fake_full)
    result = runner.invoke(app, [*db_args, "full-scan", "--json"])
    assert result.exit_code == EXIT_CLEAN, result.output
    assert json.loads(result.output)["scan_type"] == "full"
    assert received == [False]


def test_quick_scan_without_targets_is_error(
    db_args: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(main, "quick_scan_targets", lambda: [])
    result = runner.invoke(app, [*db_args, "quick-scan"])
    assert result.exit_code == 2


# ------------------------------------------------------------------ Fase 3


def test_scan_reports_suspicious_file(tmp_path: Path, db_args: list[str]) -> None:
    folder = tmp_path / "descargas"
    folder.mkdir()
    (folder / "factura.pdf.exe").write_bytes(b"contenido inofensivo")
    result = runner.invoke(app, [*db_args, "scan", str(folder)])
    assert result.exit_code == EXIT_THREATS, result.output
    assert "SOSPECHOSO" in result.output


def test_scan_json_includes_verdict_and_engine(tmp_path: Path, db_args: list[str]) -> None:
    f = tmp_path / "foto.jpg.exe"
    f.write_bytes(b"x")
    result = runner.invoke(app, [*db_args, "scan", "--json", str(f)])
    data = json.loads(result.output)
    threat = data["threats"][0]
    assert threat["verdict"] == "suspicious"
    assert threat["detections"][0]["engine"] == "heuristic"
    assert threat["detections"][0]["name"] == "Heur.Name.DoubleExtension"


def test_rules_folder_is_never_scanned(db_args: list[str]) -> None:
    # Los .yar contienen las cadenas que buscan; sin la exclusión se detectarían.
    result = runner.invoke(app, [*db_args, "scan", "--json", str(RULES_DIR)])
    assert result.exit_code == EXIT_CLEAN, result.output
    data = json.loads(result.output)
    assert data["files_scanned"] == 0
    assert data["excluded_count"] == 1


def test_engines_can_be_disabled(tmp_path: Path, db_args: list[str]) -> None:
    config = tmp_path / "settings.toml"
    config.write_text("[yara]\nenabled = false\n[heuristics]\nenabled = false\n", encoding="utf-8")
    f = tmp_path / "factura.pdf.exe"
    f.write_bytes(b"x")
    result = runner.invoke(app, ["--config", str(config), *db_args, "scan", str(f)])
    assert result.exit_code == EXIT_CLEAN, result.output


def test_build_detection_engine_reports_broken_rules(tmp_path: Path) -> None:
    rules = tmp_path / "reglas"
    rules.mkdir()
    (rules / "rota.yar").write_text("rule {", encoding="utf-8")
    settings = dataclasses.replace(load_settings(), yara_rules_dir=rules)
    conn = connect(":memory:")
    try:
        engine = main.build_detection_engine(settings, SignatureStore(conn))
    finally:
        conn.close()
    assert isinstance(engine, DetectionEngine)


# ------------------------------------------------------------------ Fase 4: cuarentena


@pytest.fixture
def q_config(tmp_path: Path) -> list[str]:
    """Config aislada: base de datos, cuarentena y clave dentro de tmp_path."""
    config = tmp_path / "settings.toml"
    vault = (tmp_path / "vault").as_posix()
    key = (tmp_path / "q.key").as_posix()
    config.write_text(f'[quarantine]\ndir = "{vault}"\nkey_file = "{key}"\n', encoding="utf-8")
    return ["--config", str(config), "--db", str(tmp_path / "test.db")]


def test_scan_with_quarantine_isolates_malicious_only(tmp_path: Path, q_config: list[str]) -> None:
    folder = tmp_path / "descargas"
    folder.mkdir()
    malo = folder / "malo.bin"
    malo.write_bytes(FAKE_MALWARE_BYTES)
    sospechoso = folder / "cv.pdf.exe"  # heurística: SOSPECHOSO
    sospechoso.write_bytes(b"x")
    _add_fake_signature(q_config)

    result = runner.invoke(app, [*q_config, "scan", "--json", "--quarantine", str(folder)])
    assert result.exit_code == EXIT_THREATS, result.output
    data = json.loads(result.output)
    assert [q["path"] for q in data["quarantined"]] == [str(malo)]
    assert data["quarantine_errors"] == []
    assert not malo.exists()
    assert sospechoso.exists()  # los sospechosos no se aíslan solos


def test_scan_quarantine_text_output(tmp_path: Path, q_config: list[str]) -> None:
    f = tmp_path / "malo.bin"
    f.write_bytes(FAKE_MALWARE_BYTES)
    _add_fake_signature(q_config)
    result = runner.invoke(app, [*q_config, "scan", "-q", str(f)])
    assert result.exit_code == EXIT_THREATS, result.output
    assert "En cuarentena" in result.output
    assert not f.exists()


def test_quarantine_cli_full_cycle(tmp_path: Path, q_config: list[str]) -> None:
    f = tmp_path / "sospechoso.exe"
    f.write_bytes(b"contenido")

    added = runner.invoke(app, [*q_config, "quarantine", "add", str(f), "--name", "Test.Manual"])
    assert added.exit_code == 0, added.output
    assert not f.exists()

    listed = runner.invoke(app, [*q_config, "quarantine", "list", "--json"])
    [entry] = json.loads(listed.output)
    assert entry["threat_name"] == "Test.Manual"
    assert entry["verdict"] == "manual"
    short = entry["id"][:8]

    assert runner.invoke(app, [*q_config, "quarantine", "list"]).exit_code == 0
    verified = runner.invoke(app, [*q_config, "quarantine", "verify", short])
    assert verified.exit_code == 0, verified.output

    restored = runner.invoke(app, [*q_config, "quarantine", "restore", short])
    assert restored.exit_code == 0, restored.output
    assert f.read_bytes() == b"contenido"

    empty = runner.invoke(app, [*q_config, "quarantine", "list"])
    assert "vacía" in empty.output


def test_quarantine_cli_restore_conflict(tmp_path: Path, q_config: list[str]) -> None:
    f = tmp_path / "a.exe"
    f.write_bytes(b"1")
    runner.invoke(app, [*q_config, "quarantine", "add", str(f)])
    f.write_bytes(b"nuevo")
    [entry] = json.loads(runner.invoke(app, [*q_config, "quarantine", "list", "--json"]).output)

    conflict = runner.invoke(app, [*q_config, "quarantine", "restore", entry["id"]])
    assert conflict.exit_code == 2
    assert "--overwrite" in conflict.output

    other = runner.invoke(
        app, [*q_config, "quarantine", "restore", entry["id"], "--to", str(tmp_path / "b.exe")]
    )
    assert other.exit_code == 0, other.output
    assert (tmp_path / "b.exe").read_bytes() == b"1"


def test_quarantine_cli_delete_asks_confirmation(tmp_path: Path, q_config: list[str]) -> None:
    f = tmp_path / "a.exe"
    f.write_bytes(b"1")
    runner.invoke(app, [*q_config, "quarantine", "add", str(f)])
    [entry] = json.loads(runner.invoke(app, [*q_config, "quarantine", "list", "--json"]).output)

    declined = runner.invoke(app, [*q_config, "quarantine", "delete", entry["id"]], input="n\n")
    assert "Cancelado" in declined.output
    assert (
        len(json.loads(runner.invoke(app, [*q_config, "quarantine", "list", "--json"]).output)) == 1
    )

    deleted = runner.invoke(app, [*q_config, "quarantine", "delete", entry["id"], "--yes"])
    assert deleted.exit_code == 0, deleted.output
    assert json.loads(runner.invoke(app, [*q_config, "quarantine", "list", "--json"]).output) == []


def test_quarantine_cli_unknown_id(q_config: list[str]) -> None:
    for command in (["restore", "abcd1234"], ["delete", "abcd1234", "-y"], ["verify", "abcd"]):
        result = runner.invoke(app, [*q_config, "quarantine", *command])
        assert result.exit_code == 2, command


def test_quarantine_folder_is_never_scanned(tmp_path: Path, q_config: list[str]) -> None:
    f = tmp_path / "a.exe"
    f.write_bytes(b"1")
    runner.invoke(app, [*q_config, "quarantine", "add", str(f)])
    result = runner.invoke(app, [*q_config, "scan", "--json", str(tmp_path / "vault")])
    data = json.loads(result.output)
    assert data["files_scanned"] == 0
    assert data["excluded_count"] == 1
