"""Pruebas de las fuentes externas de firmas (fase 11). Sin red: todo es local.

Los textos de YARA-Forge son SINTÉTICOS: imitan el formato real (cabecera por
repositorio con su licencia) con reglas inofensivas.
"""

from __future__ import annotations

import io
import json
import sqlite3
import zipfile
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

import main
from config.settings import DEFAULT_ALLOWED_LICENSES, SettingsError, load_settings
from core.factory import own_paths
from database.db import packages_dir
from engine.signatures import Signature
from engine.yara_engine import is_available
from updater.feeds import (
    MAX_DOWNLOAD,
    Attribution,
    FeedError,
    FeedResult,
    classify_license,
    count_rules,
    deduplicate,
    download,
    fetch_blocklistproject,
    fetch_malwarebazaar,
    fetch_yaraforge,
    parse_domain_list,
    parse_malwarebazaar_csv,
    parse_yaraforge,
    read_hash_list,
)

ALLOWED = DEFAULT_ALLOWED_LICENSES
SHA_A = "a" * 64
SHA_B = "b" * 64
SHA_C = "c" * 64
runner = CliRunner()


def _section(name: str, license_text: str, body: str) -> str:
    return (
        "/*\n * YARA Rule Set\n"
        f" * Repository Name: {name}\n"
        f" * Repository: https://example.org/{name}\n"
        " * Retrieval Date: 2026-11-01\n"
        " * LICENSE\n"
        f" * {license_text}\n"
        " */\n"
        f"{body}\n"
    )


def _rule(name: str, text: str = "mikael-prueba") -> str:
    return (
        f'rule {name} {{\n  meta:\n    description = "prueba"\n'
        f'  strings:\n    $a = "{text}"\n  condition:\n    $a\n}}\n'
    )


FORGE_TEXT = (
    'import "pe"\nimport "hash"\n\n'
    + _section("RepoMit", "MIT License Copyright (c) 2024", _rule("Mit_Rule"))
    + _section("RepoDrl", "Detection Rule License (DRL) 1.1", _rule("Drl_Rule", "otra-cadena"))
    + _section("RepoGpl", "GNU GENERAL PUBLIC LICENSE Version 3", _rule("Gpl_Rule"))
    + _section("RepoNone", "NO LICENSE SET", _rule("None_Rule"))
    + _section("RepoMixed", "MIT License ... parts under Apache License 2.0", _rule("Mixed_Rule"))
    + _section("RepoUnknown", "All rights reserved.", _rule("Unknown_Rule"))
)


def _invoke(tmp_path: Path, config: Path, *args: str) -> Any:
    base = ["--config", str(config), "--db", str(tmp_path / "m.db")]
    return runner.invoke(main.app, [*base, "signatures", "sync-feeds", *args])


# ============================================================================= licencias


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Permission ... MIT License ...", "MIT"),
        ("Apache License, Version 2.0", "Apache-2.0"),
        ("BSD 2-Clause License", "BSD-2-Clause"),
        ("BSD 3-Clause License", "BSD-3-Clause"),
        ("CC0 1.0 Universal", "CC0-1.0"),
        ("Detection Rule License (DRL) 1.1", "DRL-1.1"),
        ("GNU GENERAL PUBLIC LICENSE", "GPL"),
        ("GNU Lesser General Public License", "GPL"),
        ("Elastic License 2.0", "Elastic-2.0"),
        ("NO LICENSE SET", "none"),
        ("Todos los derechos reservados", "unknown"),
        ("", "unknown"),
        ("GNU GENERAL PUBLIC LICENSE ... includes code under the MIT License", "mixed"),
    ],
)
def test_classify_license(text: str, expected: str) -> None:
    assert classify_license(text) == expected


# ============================================================================= YARA-Forge


def test_parse_yaraforge_filters_by_license() -> None:
    result = parse_yaraforge(FORGE_TEXT, ALLOWED)
    assert {a.name for a in result.attributions} == {"RepoMit", "RepoDrl"}
    assert {a.license for a in result.attributions} == {"MIT", "DRL-1.1"}
    assert set(result.rules) == {"forge_repomit", "forge_repodrl"}
    reasons = dict(result.excluded)
    assert reasons["YARA-Forge: RepoGpl"] == "licencia no permitida (GPL)"
    assert reasons["YARA-Forge: RepoNone"] == "licencia no permitida (none)"
    assert reasons["YARA-Forge: RepoMixed"] == "licencia no permitida (mixed)"
    assert reasons["YARA-Forge: RepoUnknown"] == "licencia no permitida (unknown)"
    # Las reglas de una sección no se cuelan en otra.
    assert "Gpl_Rule" not in "".join(result.rules.values())
    assert "Drl_Rule" not in result.rules["forge_repomit"]


def test_parse_yaraforge_prepends_imports() -> None:
    source = parse_yaraforge(FORGE_TEXT, ALLOWED).rules["forge_repomit"]
    assert source.startswith('import "pe"\nimport "hash"')
    assert "rule Mit_Rule" in source


def test_parse_yaraforge_respects_custom_allowlist() -> None:
    result = parse_yaraforge(FORGE_TEXT, ["MIT"])
    assert [a.name for a in result.attributions] == ["RepoMit"]
    assert ("YARA-Forge: RepoDrl", "licencia no permitida (DRL-1.1)") in result.excluded


@pytest.mark.skipif(not is_available(), reason="yara-python no instalado")
def test_parse_yaraforge_drops_section_that_does_not_compile() -> None:
    broken = "rule Roto {\n  condition:\n    no_existe_esto\n}\n"
    text = _section("Buena", "MIT License", _rule("Ok_Rule")) + _section(
        "Rota", "MIT License", broken
    )
    result = parse_yaraforge(text, ALLOWED)
    assert list(result.rules) == ["forge_buena"]
    assert ("YARA-Forge: Rota", "sus reglas no compilan con esta versión de YARA") in (
        result.excluded
    )


def test_parse_yaraforge_without_sections() -> None:
    result = parse_yaraforge("rule suelta { condition: true }", ALLOWED)
    assert result.rules == {}
    assert result.attributions == []


def _forge_zip(path: Path, tier: str = "core", text: str = FORGE_TEXT) -> str:
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(f"packages/{tier}/yara-rules-{tier}.yar", text)
    return path.as_uri()


def test_fetch_yaraforge_from_local_zip(tmp_path: Path) -> None:
    url = _forge_zip(tmp_path / "core.zip")
    result = fetch_yaraforge("core", ALLOWED, url=url)
    assert set(result.rules) == {"forge_repomit", "forge_repodrl"}


def test_fetch_yaraforge_rejects_unknown_tier() -> None:
    with pytest.raises(FeedError, match="desconocido"):
        fetch_yaraforge("todo", ALLOWED)


def test_fetch_yaraforge_missing_member(tmp_path: Path) -> None:
    url = _forge_zip(tmp_path / "otro.zip", tier="extended")
    with pytest.raises(FeedError, match="formato esperado"):
        fetch_yaraforge("core", ALLOWED, url=url)


def test_fetch_yaraforge_bad_zip(tmp_path: Path) -> None:
    bad = tmp_path / "malo.zip"
    bad.write_bytes(b"esto no es un zip")
    with pytest.raises(FeedError, match="formato esperado"):
        fetch_yaraforge("core", ALLOWED, url=bad.as_uri())


# ============================================================================= descargas


class _FakeResponse(io.BytesIO):
    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def test_download_rejects_plain_http() -> None:
    with pytest.raises(FeedError, match="HTTPS"):
        download("http://example.org/x.zip")


def test_download_uses_opener_and_limits_size() -> None:
    calls: list[Any] = []

    def opener(request: Any, timeout: float) -> _FakeResponse:
        calls.append(request)
        return _FakeResponse(b"hola")

    assert download("https://example.org/a", opener) == b"hola"
    assert calls[0].get_header("User-agent") == "MikaelAntivirus-feeds"

    def huge(request: Any, timeout: float) -> _FakeResponse:
        return _FakeResponse(b"x" * (MAX_DOWNLOAD + 1))

    with pytest.raises(FeedError, match="tamaño máximo"):
        download("https://example.org/b", huge)


def test_download_network_error() -> None:
    def failing(request: Any, timeout: float) -> _FakeResponse:
        raise OSError("sin red")

    with pytest.raises(FeedError, match="No se pudo descargar"):
        download("https://example.org/c", failing)


# ============================================================================= MalwareBazaar

MB_CSV = (
    "################################################################\n"
    "# MalwareBazaar recent malware samples (CSV)                    #\n"
    "################################################################\n"
    '# "first_seen_utc","sha256_hash","md5_hash","sha1_hash","reporter",'
    '"file_name","file_type_guess","mime_type","signature","clamav"\n'
    f'"2026-11-01 10:00:00","{SHA_A}","x","y","r","a.exe","exe","app","AgentTesla","n/a"\n'
    f'"2026-11-01 10:01:00","{SHA_B}","x","y","r","b.exe","exe","app","n/a","n/a"\n'
    '"2026-11-01 10:02:00","no-es-un-hash","x","y","r","c.exe","exe","app","X","n/a"\n'
    "# Number of entries: 3\n"
)


def test_malwarebazaar_disabled_without_permission() -> None:
    def never(*_: object, **__: object) -> _FakeResponse:
        raise AssertionError("no debe descargar nada sin permiso")

    with pytest.raises(FeedError, match="consentimiento"):
        fetch_malwarebazaar("clave", permission_confirmed=False, opener=never)


def test_malwarebazaar_requires_key() -> None:
    with pytest.raises(FeedError, match="ABUSECH_AUTH_KEY"):
        fetch_malwarebazaar("", permission_confirmed=True)


def test_malwarebazaar_csv_by_column_name() -> None:
    signatures = parse_malwarebazaar_csv(MB_CSV)
    assert [(s.sha256, s.name) for s in signatures] == [
        (SHA_A, "MalwareBazaar.AgentTesla"),
        (SHA_B, "MalwareBazaar.Generic"),
    ]


def test_malwarebazaar_csv_without_header() -> None:
    with pytest.raises(FeedError, match="cabecera"):
        parse_malwarebazaar_csv(f"{SHA_A},x\n")


def test_malwarebazaar_with_permission_uses_opener() -> None:
    def opener(request: Any, timeout: float) -> _FakeResponse:
        assert "mb-api.abuse.ch" in request.full_url
        return _FakeResponse(MB_CSV.encode())

    result = fetch_malwarebazaar("clave", permission_confirmed=True, opener=opener)
    assert len(result.signatures) == 2
    assert result.attributions[0].name.startswith("MalwareBazaar")


# ============================================================================= listas y dedupe


def test_read_hash_list(tmp_path: Path) -> None:
    path = tmp_path / "propia.txt"
    path.write_text(
        f"# comentario\n{SHA_A};Familia.Uno\n\n{SHA_B}\nhash-roto;Mala\n", encoding="utf-8"
    )
    result = read_hash_list(path, "Mi lista")
    assert [(s.sha256, s.name) for s in result.signatures] == [
        (SHA_A, "Familia.Uno"),
        (SHA_B, "Lista.Propia"),
    ]
    assert len(result.excluded) == 1
    assert result.attributions == [Attribution(name="Mi lista", url="", license="propia")]


def test_deduplicate_keeps_first_and_limit() -> None:
    sigs = [
        Signature(sha256=SHA_A, name="Primera"),
        Signature(sha256=SHA_A, name="Repetida"),
        Signature(sha256=SHA_B, name="B"),
        Signature(sha256=SHA_C, name="C"),
    ]
    assert [s.name for s in deduplicate(sigs, 10)] == ["Primera", "B", "C"]
    assert [s.name for s in deduplicate(sigs, 2)] == ["Primera", "B"]


def test_feed_result_merge() -> None:
    a = FeedResult(rules={"x": "1"}, excluded=[("s", "m")])
    b = FeedResult(signatures=[Signature(sha256=SHA_A, name="A")], rules={"y": "2"})
    a.merge(b)
    assert set(a.rules) == {"x", "y"}
    assert len(a.signatures) == 1
    assert a.excluded == [("s", "m")]


# ============================================================================= integración


def test_own_paths_excludes_downloaded_packages() -> None:
    settings = load_settings(env_path=None)
    assert str(packages_dir(settings.db_path)) in own_paths(settings)


def _write_settings(tmp_path: Path, feeds: str) -> Path:
    # Las pruebas nunca descargan nada: la lista de dominios se activa solo si se pide.
    if "phishing_database_enabled" not in feeds:
        feeds = "phishing_database_enabled = false\n" + feeds
    path = tmp_path / "settings.toml"
    path.write_text(f"[feeds]\n{feeds}\n", encoding="utf-8")
    return path


def test_settings_feeds_defaults() -> None:
    settings = load_settings(env_path=None)
    assert settings.feeds_yaraforge_tier == "core"
    assert settings.feeds_allowed_licenses == ALLOWED
    assert settings.feeds_malwarebazaar_permission is False


def test_settings_feeds_validation(tmp_path: Path) -> None:
    with pytest.raises(SettingsError, match="max_signatures"):
        load_settings(_write_settings(tmp_path, "max_signatures = 0"), env_path=None)
    with pytest.raises(SettingsError, match=r"feeds\.hash_lists"):
        load_settings(_write_settings(tmp_path, "hash_lists = 'uno'"), env_path=None)
    empty = load_settings(_write_settings(tmp_path, "allowed_licenses = []"), env_path=None)
    assert empty.feeds_allowed_licenses == ALLOWED


def test_settings_reads_abusech_key_from_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("ABUSECH_AUTH_KEY", raising=False)
    env = tmp_path / ".env"
    env.write_text("ABUSECH_AUTH_KEY=  secreta  \n", encoding="utf-8")
    settings = load_settings(_write_settings(tmp_path, ""), env_path=env)
    assert settings.feeds_abusech_key == "secreta"


@pytest.fixture
def offline_forge(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Hace que la CLI lea YARA-Forge de un zip local en vez de internet."""
    url = _forge_zip(tmp_path / "core.zip")

    def local(tier: str, allowed: Any) -> FeedResult:
        return fetch_yaraforge(tier, allowed, url=url)

    monkeypatch.setattr(main, "fetch_yaraforge", local)


def _cli_settings(tmp_path: Path) -> Path:
    hashes = tmp_path / "hashes.txt"
    hashes.write_text(f"{SHA_A};Propia.A\n{SHA_A};Repetida\n{SHA_B};Propia.B\n", encoding="utf-8")
    return _write_settings(tmp_path, f"hash_lists = ['{hashes}']")


@pytest.mark.usefixtures("offline_forge")
def test_cli_sync_feeds_builds_package_with_attribution(tmp_path: Path) -> None:
    out = tmp_path / "signatures-7.db"
    result = _invoke(tmp_path, _cli_settings(tmp_path), str(out), "--version", "7")
    assert result.exit_code == 0, result.output
    assert "MalwareBazaar desactivado" in result.output
    assert "RepoGpl" in result.output  # se informa de lo excluido
    assert '"signature_count": 2' in result.output

    conn = sqlite3.connect(out)
    try:
        info = dict(conn.execute("SELECT key, value FROM package_info").fetchall())
        names = {r[0] for r in conn.execute("SELECT name FROM yara_rules").fetchall()}
    finally:
        conn.close()
    assert info["version"] == "7"
    sources = {s["name"]: s["license"] for s in json.loads(info["sources"])}
    assert sources == {"RepoMit": "MIT", "RepoDrl": "DRL-1.1", "hashes.txt": "propia"}
    assert names == {"forge_repomit", "forge_repodrl"}


@pytest.mark.usefixtures("offline_forge")
def test_cli_sync_feeds_dry_run_creates_nothing(tmp_path: Path) -> None:
    out = tmp_path / "signatures-1.db"
    result = _invoke(tmp_path, _cli_settings(tmp_path), str(out), "--dry-run")
    assert result.exit_code == 0, result.output
    assert "RepoMit" in result.output
    assert not out.exists()


def test_cli_sync_feeds_fails_when_no_source_has_data(tmp_path: Path) -> None:
    out = tmp_path / "vacio.db"
    result = _invoke(tmp_path, _write_settings(tmp_path, "yaraforge_enabled = false"), str(out))
    assert result.exit_code == main.EXIT_ERROR
    assert not out.exists()


def test_cli_sync_feeds_includes_domains(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    domains_file = tmp_path / "phishing-domains-ACTIVE.txt"
    domains_file.write_text("malo.test\nphish-login.example\nmalo.test\n", encoding="utf-8")

    def local(opener: Any = None) -> FeedResult:
        result = FeedResult(domains=parse_domain_list(domains_file.read_text(encoding="utf-8")))
        result.attributions.append(Attribution("Phishing.Database (dominios activos)", "", "MIT"))
        return result

    monkeypatch.setattr(main, "fetch_phishing_database", local)
    out = tmp_path / "dominios.db"
    config = _write_settings(
        tmp_path, "yaraforge_enabled = false\nphishing_database_enabled = true"
    )
    result = _invoke(tmp_path, config, str(out))
    assert result.exit_code == 0, result.output
    assert "2 dominios" in result.output  # sin duplicados
    assert "Dominios maliciosos: 2" in result.output
    assert "The Block List Project desactivado" in result.output
    with pytest.raises(FeedError, match="licencia"):
        fetch_blocklistproject(False)


def test_cli_sync_feeds_reports_missing_hash_list(tmp_path: Path) -> None:
    missing = tmp_path / "no-existe.txt"
    config = _write_settings(tmp_path, f"yaraforge_enabled = false\nhash_lists = ['{missing}']")
    result = _invoke(tmp_path, config, str(tmp_path / "x.db"), "--dry-run")
    assert result.exit_code == 0
    assert "no-existe.txt" in result.output


def test_count_rules_counts_individual_rules() -> None:
    sources = [_rule("Uno") + _rule("Dos"), "private rule Tres { condition: true }"]
    assert count_rules(sources) == 3
    assert count_rules([]) == 0
