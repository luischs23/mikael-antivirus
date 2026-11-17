"""Configuración (.env), telemetría y comandos de la CLI de la Fase 7."""

from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import pytest
from typer.testing import CliRunner

from config.env import load_env_file, parse_env_file
from config.settings import DEFAULT_FIRESTORE_URL, SettingsError, load_settings
from database.preferences import Preferences
from engine.hash_analyzer import sha256_bytes
from main import EXIT_ERROR, app
from tests.fake_firebase import PROJECT, FakeFirebase
from updater.telemetry import TelemetryReport, new_install_id, send_report

runner = CliRunner()
MALWARE = b"MIKAEL-MALWARE-DE-PAQUETE-CLI"


@pytest.fixture
def firebase() -> Iterator[FakeFirebase]:
    fake = FakeFirebase().start()
    yield fake
    fake.stop()


# ------------------------------------------------------------------ .env


def test_parse_env_file(tmp_path: Path) -> None:
    env = tmp_path / ".env"
    env.write_text(
        "# comentario\n\nA=1\nB = dos \nC=\"con comillas\"\nD='simples'\nSIN_IGUAL\n=sin_clave\n",
        encoding="utf-8",
    )
    assert parse_env_file(env) == {"A": "1", "B": "dos", "C": "con comillas", "D": "simples"}
    assert parse_env_file(tmp_path / "no-existe") == {}


def test_load_env_file_does_not_override(tmp_path: Path) -> None:
    env = tmp_path / ".env"
    env.write_text("X=archivo\nY=archivo\n", encoding="utf-8")
    target = {"X": "sistema"}
    load_env_file(env, target)
    assert target == {"X": "sistema", "Y": "archivo"}


def test_settings_read_firebase_from_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for var in ("FIREBASE_PROJECT_ID", "MIKAEL_FIRESTORE_URL", "UPDATE_CHECK_INTERVAL_HOURS"):
        monkeypatch.delenv(var, raising=False)
    env = tmp_path / ".env"
    env.write_text(
        "FIREBASE_PROJECT_ID=mi-proyecto\nUPDATE_CHECK_INTERVAL_HOURS=12\n", encoding="utf-8"
    )
    s = load_settings(env_path=env)
    assert s.firebase_project_id == "mi-proyecto"
    assert s.update_interval_hours == 12
    assert s.firestore_url == DEFAULT_FIRESTORE_URL
    assert s.signatures_doc == "signatures/latest"
    assert s.update_max_size == 50 * 1024 * 1024

    monkeypatch.setenv("FIREBASE_PROJECT_ID", "del-sistema")  # el sistema tiene prioridad
    assert load_settings(env_path=env).firebase_project_id == "del-sistema"

    monkeypatch.delenv("FIREBASE_PROJECT_ID")
    assert load_settings(env_path=None).firebase_project_id == ""


@pytest.mark.parametrize(
    "key",
    [
        "86HCkjsyystsSgaH/ETF5jUzVfThg44KkTANQEtSZGM",  # le falta el "=" final
        "no es base64 !!",
        "QUJD",  # base64 válido, pero no son 32 bytes
    ],
)
def test_invalid_public_key_is_rejected(tmp_path: Path, key: str) -> None:
    toml = tmp_path / "settings.toml"
    toml.write_text(f'[updates]\npublic_key = "{key}"\n', encoding="utf-8")
    with pytest.raises(SettingsError, match="public_key"):
        load_settings(toml, env_path=None)


def test_valid_public_key(tmp_path: Path) -> None:
    toml = tmp_path / "settings.toml"
    key = "86HCkjsyystsSgaH/ETF5jUzVfThg44KkTANQEtSZGM="
    toml.write_text(f'[updates]\npublic_key = "{key}"\n', encoding="utf-8")
    assert load_settings(toml, env_path=None).update_public_key == key


def test_invalid_update_interval(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("UPDATE_CHECK_INTERVAL_HOURS", "pronto")
    with pytest.raises(SettingsError):
        load_settings(env_path=None)
    monkeypatch.setenv("UPDATE_CHECK_INTERVAL_HOURS", "0")
    with pytest.raises(SettingsError):
        load_settings(env_path=None)


# ------------------------------------------------------------------ telemetría


def test_telemetry_is_opt_in() -> None:
    assert Preferences().telemetry_enabled is False


def test_send_report(firebase: FakeFirebase) -> None:
    report = TelemetryReport(
        install_id=new_install_id(),
        app_version="0.7.0",
        os="Windows 10",
        signatures_version=3,
        scans_7d=5,
        threats_7d=1,
    )
    assert send_report(report, PROJECT, firebase.firestore_url)
    [(path, body)] = firebase.posts
    assert path.endswith("/documents/telemetry")
    fields = body["fields"]
    assert set(fields) == {
        "install_id",
        "app_version",
        "os",
        "signatures_version",
        "scans_7d",
        "threats_7d",
        "sent_at",
    }  # exactamente los campos que permiten las reglas de Firestore
    assert fields["scans_7d"] == {"integerValue": "5"}
    stamp = fields["sent_at"]["timestampValue"]  # tipo timestamp, en UTC (sufijo Z)
    assert stamp.endswith("Z")
    sent = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    assert abs((datetime.now(UTC) - sent).total_seconds()) < 60
    assert len(fields["install_id"]["stringValue"]) == 32


def test_send_report_never_raises() -> None:
    report = TelemetryReport("a" * 32, "0.7.0", "Windows", 0, 0, 0)
    assert send_report(report, "") is False  # sin proyecto
    assert send_report(report, PROJECT, "http://127.0.0.1:9/v1", timeout=2) is False


# ------------------------------------------------------------------ CLI


def test_cli_keygen(tmp_path: Path) -> None:
    key = tmp_path / "claves" / "privada.pem"
    result = runner.invoke(app, ["signatures", "keygen", "--out", str(key)])
    assert result.exit_code == 0, result.output
    assert key.read_bytes().startswith(b"-----BEGIN PRIVATE KEY-----")
    again = runner.invoke(app, ["signatures", "keygen", "--out", str(key)])
    assert again.exit_code == EXIT_ERROR  # nunca sobrescribe una clave


def test_cli_build_package(tmp_path: Path) -> None:
    key = tmp_path / "k.pem"
    runner.invoke(app, ["signatures", "keygen", "--out", str(key)])
    hashes = tmp_path / "hashes.txt"
    hashes.write_text(
        f"# firmas\n{sha256_bytes(MALWARE)};Pkg.Cli\nlinea-invalida;X\n", encoding="utf-8"
    )
    rules = tmp_path / "reglas"
    rules.mkdir()
    (rules / "r.yar").write_text('rule R { strings: $a = "zz" condition: $a }', encoding="utf-8")
    out = tmp_path / "signatures-4.db"
    result = runner.invoke(
        app,
        [
            "--db",
            str(tmp_path / "db" / "m.db"),
            "signatures",
            "build-package",
            str(out),
            "--version",
            "4",
            "--from",
            str(hashes),
            "--rules",
            str(rules),
            "--sign-key",
            str(key),
        ],
    )
    assert result.exit_code == 0, result.output
    assert out.is_file()
    manifest = json.loads(result.output[result.output.index("{") :])
    assert manifest["version"] == 4
    assert manifest["signature_count"] == 1
    assert manifest["rule_count"] == 1
    assert manifest["signature"]


def _cli_env(monkeypatch: pytest.MonkeyPatch, firebase: FakeFirebase) -> None:
    monkeypatch.setenv("FIREBASE_PROJECT_ID", PROJECT)
    monkeypatch.setenv("MIKAEL_FIRESTORE_URL", firebase.firestore_url)


def test_cli_update_flow(
    tmp_path: Path, firebase: FakeFirebase, monkeypatch: pytest.MonkeyPatch
) -> None:
    _cli_env(monkeypatch, firebase)
    # Configuración propia sin clave pública: estos paquetes de prueba no van firmados
    # (la verificación de firmas se prueba en test_updater.py).
    config = tmp_path / "settings.toml"
    config.write_text('[updates]\npublic_key = ""\n', encoding="utf-8")
    db = ["--config", str(config), "--db", str(tmp_path / "data" / "m.db")]

    nothing = runner.invoke(app, [*db, "update", "--check"])
    assert nothing.exit_code == 0, nothing.output
    assert "No hay paquetes publicados" in nothing.output

    for version in (1, 2):
        out = tmp_path / f"signatures-{version}.db"
        build = runner.invoke(
            app, [*db, "signatures", "build-package", str(out), "--version", str(version)]
        )
        manifest = json.loads(build.output[build.output.index("{") :])
        url = firebase.add_file(out.name, out.read_bytes())
        firebase.publish(
            "signatures/latest",
            {
                "version": version,
                "url": url,
                "sha256": manifest["sha256"],
                "size": manifest["size"],
            },
        )
        check = runner.invoke(app, [*db, "update", "--check"])
        assert "Hay una actualización disponible" in check.output
        installed = runner.invoke(app, [*db, "update"])
        assert installed.exit_code == 0, installed.output
        assert f"Instalada la versión {version}" in installed.output

    up_to_date = runner.invoke(app, [*db, "update"])
    assert "ya están actualizadas" in up_to_date.output
    rollback = runner.invoke(app, [*db, "update", "--rollback"])
    assert "Restaurada la versión 1" in rollback.output


def test_cli_update_errors(
    tmp_path: Path, firebase: FakeFirebase, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = ["--db", str(tmp_path / "data" / "m.db")]
    monkeypatch.setenv("FIREBASE_PROJECT_ID", "")
    no_project = runner.invoke(app, [*db, "update"])
    assert no_project.exit_code == EXIT_ERROR
    assert "FIREBASE_PROJECT_ID" in no_project.output

    _cli_env(monkeypatch, firebase)
    firebase.document_status = 403
    denied = runner.invoke(app, [*db, "update"])
    assert denied.exit_code == EXIT_ERROR
    assert "reglas de seguridad" in denied.output

    no_previous = runner.invoke(app, [*db, "update", "--rollback"])
    assert no_previous.exit_code == EXIT_ERROR
