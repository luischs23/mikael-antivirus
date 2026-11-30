"""Fase 15: protección web (reputación de dominios, origen de descargas y extensión).

El puente del navegador se prueba de verdad: se arranca como lo haría Chrome
(``native_host_main.py`` por la entrada/salida estándar) con una carpeta de datos
temporal, nunca la del usuario.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import sqlite3
import struct
import subprocess
import sys
import uuid
import winreg
from collections.abc import Iterator
from pathlib import Path

import pytest
from typer.testing import CliRunner

from database.db import connect, packages_dir
from engine.detection import DetectionEngine, Verdict
from engine.history import History, ThreatOrigin
from engine.mark_of_web import parse_zone_identifier, read_origin
from engine.signatures import SignatureStore
from engine.url_reputation import (
    UrlReputation,
    candidates,
    domain_hash,
    host_of,
    normalize_domain,
)
from main import EXIT_CLEAN, EXIT_THREATS, app
from protection import browser_hosts
from protection.native_host import (
    HOST_NAME,
    NativeMessagingError,
    WebHost,
    history_recorder,
    read_message,
    write_message,
)
from updater.feeds import parse_domain_list
from updater.package import PackageError, build_package, validate_package

DESKTOP = Path(__file__).resolve().parent.parent
runner = CliRunner()
BAD = ("phish-login.example", "malo.test", "203.0.113.9")


# ======================================================================= dominios


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("WWW.Ejemplo.COM.", "www.ejemplo.com"),
        ("bücher.example", "xn--bcher-kva.example"),  # dominio internacional → punycode
        ("203.0.113.9", "203.0.113.9"),
        ("[2001:db8::1]", "2001:db8::1"),
        ("localhost", None),  # sin punto: no es un dominio público
        ("con espacios.com", None),
        ("-malo-.com", None),
        ("a" * 64 + ".com", None),  # etiqueta de más de 63 caracteres
    ],
)
def test_normalize_domain(value: str, expected: str | None) -> None:
    assert normalize_domain(value) == expected


def test_host_of_and_candidates() -> None:
    assert host_of("https://User@Login.Malo.Test:8443/ruta?x=1") == "login.malo.test"
    assert host_of("malo.test/sin-esquema") == "malo.test"
    assert host_of("https://[::1") is None  # URL mal formada
    assert host_of("") is None
    assert candidates("a.b.malo.test") == ["a.b.malo.test", "b.malo.test", "malo.test"]
    assert candidates("203.0.113.9") == ["203.0.113.9"]
    assert -(2**63) <= domain_hash("malo.test") < 2**63  # cabe en un INTEGER de SQLite


def test_reputation_with_parents_and_allowlist() -> None:
    reputation = UrlReputation.from_domains(BAD, allow=["seguro.malo.test"])
    verdict = reputation.check("https://cuenta.phish-login.example/entrar")
    assert verdict.is_malicious and verdict.matched == "phish-login.example"
    assert reputation.check("http://203.0.113.9/x").matched == "203.0.113.9"
    assert not reputation.check("https://example.com").is_malicious
    assert not reputation.check("https://phish-login.example.org").is_malicious  # otro dominio
    allowed = reputation.check("https://www.seguro.malo.test/")
    assert allowed.allowed and not allowed.is_malicious  # la lista blanca gana
    assert reputation.check("no es una url").host is None


def test_domain_lists_are_parsed() -> None:
    text = (
        "# Title: lista de prueba\n! comentario\n\nmalo.test\n"
        "0.0.0.0 Phish-Login.Example # bloqueado\n127.0.0.1 localhost\nno valido\n"
    )
    assert parse_domain_list(text) == ["malo.test", "phish-login.example"]


# ======================================================================= paquete


@pytest.fixture
def package(tmp_path: Path) -> Path:
    path = tmp_path / "paquete.db"
    manifest = build_package(path, 3, [], domains=[*BAD, "no valido", "MALO.TEST"])
    assert manifest.domain_count == 3  # sin duplicados ni inválidos
    return path


def test_package_carries_domains(package: Path, tmp_path: Path) -> None:
    assert validate_package(package).domain_count == 3
    conn = sqlite3.connect(package)
    with pytest.raises(sqlite3.IntegrityError):  # SQLite solo admite enteros ahí
        conn.execute("INSERT INTO url_blocklist (hash) VALUES ('texto')")
    conn.close()
    old = tmp_path / "antiguo.db"  # paquete anterior a la Fase 15: sin tabla de dominios
    build_package(old, 1, [])
    conn = sqlite3.connect(old)
    conn.execute("DROP TABLE url_blocklist")
    conn.commit()
    conn.close()
    assert validate_package(old).domain_count == 0
    with pytest.raises(PackageError):
        validate_package(tmp_path / "no-existe.db")


def _install(package: Path, data_dir: Path) -> Path:
    """Deja el paquete activo, como lo haría el actualizador. Devuelve la base."""
    db_path = data_dir / "mikael.db"
    conn = connect(db_path)
    try:
        target = packages_dir(db_path) / "signatures-3.db"
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(package, target)
        conn.execute(
            "INSERT OR REPLACE INTO signature_package"
            " (id, version, file_name, sha256, installed_at)"
            " VALUES (1, 3, 'signatures-3.db', ?, '2026-11-30T12:00:00Z')",
            ("a" * 64,),
        )
        conn.commit()
    finally:
        conn.close()
    return db_path


def test_signature_store_lookup(package: Path, tmp_path: Path, db_conn: sqlite3.Connection) -> None:
    conn = connect(_install(package, tmp_path / "data"))
    try:
        store = SignatureStore(conn)
        assert store.count_domains() == 3
        assert store.has_domain_hash(domain_hash("malo.test"))
        assert not store.has_domain_hash(domain_hash("example.com"))
    finally:
        conn.close()
    assert not SignatureStore(db_conn).has_domain_hash(domain_hash("malo.test"))  # sin paquete


# ======================================================================= origen


def test_zone_identifier_parsing() -> None:
    origin = parse_zone_identifier(
        "[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://pagina.test/\r\n"
        "HostUrl=https://descargas.malo.test/factura.zip\r\n"
    )
    assert origin.zone == 3 and origin.from_internet
    assert origin.urls == ["https://descargas.malo.test/factura.zip", "https://pagina.test/"]
    blank = parse_zone_identifier("[ZoneTransfer]\nZoneId=x\nHostUrl=about:internet\n")
    assert blank.zone is None and blank.urls == []


def _downloaded(path: Path, url: str, content: bytes = b"documento inofensivo") -> Path:
    path.write_bytes(content)
    with open(str(path) + ":Zone.Identifier", "w", encoding="utf-8") as stream:
        stream.write(f"[ZoneTransfer]\nZoneId=3\nHostUrl={url}\n")
    return path


def test_read_origin_from_the_real_stream(tmp_path: Path) -> None:
    file = _downloaded(tmp_path / "factura.pdf", "https://descargas.malo.test/factura.pdf")
    origin = read_origin(file)
    assert origin is not None and origin.host_url == "https://descargas.malo.test/factura.pdf"
    plain = tmp_path / "local.txt"
    plain.write_text("sin marca", encoding="utf-8")
    assert read_origin(plain) is None


def test_engine_flags_downloads_from_malicious_sites(store: SignatureStore, tmp_path: Path) -> None:
    engine = DetectionEngine(store, urls=UrlReputation.from_domains(BAD))
    bad = _downloaded(tmp_path / "a.pdf", "https://descargas.malo.test/a.pdf")
    result = engine.analyze_file(bad)
    assert result.verdict is Verdict.SUSPICIOUS
    assert result.threat_names == ["Web.MaliciousSource"]
    assert "descargas.malo.test" in result.detections[0].details
    good = _downloaded(tmp_path / "b.pdf", "https://example.com/b.pdf")
    assert not engine.analyze_file(good).is_threat
    assert not DetectionEngine(store).analyze_file(bad).is_threat  # sin lista: no mira


# ======================================================================= puente


def test_native_messaging_framing() -> None:
    stream = io.BytesIO()
    write_message(stream, {"id": 1, "texto": "ñ"})
    stream.seek(0)
    assert read_message(stream) == {"id": 1, "texto": "ñ"}
    assert read_message(stream) is None  # el navegador cerró
    for raw, error in (
        (b"\x01\x00", "incompleta"),
        (struct.pack("<I", 2 * 1024 * 1024), "grande"),
        (struct.pack("<I", 5) + b"[1]", "incompleto"),
        (struct.pack("<I", 3) + b"[1]", "objeto"),
        (struct.pack("<I", 3) + b"{x}", "JSON"),
    ):
        with pytest.raises(NativeMessagingError, match=error):
            read_message(io.BytesIO(raw))


def test_web_host_answers(db_conn: sqlite3.Connection) -> None:
    host = WebHost(
        UrlReputation.from_domains(BAD, allow=["ok.malo.test"]),
        record=history_recorder(db_conn),
        version="9.9",
    )
    ping = host.handle({"id": 1, "type": "ping"})
    assert ping == {"id": 1, "ok": True, "version": "9.9", "enabled": True}
    check = host.handle({"id": 2, "type": "check", "url": "https://x.malo.test/"})
    assert check == {"id": 2, "verdict": "malicious", "domain": "malo.test", "host": "x.malo.test"}

    def verdict(url: str) -> object:
        return host.handle({"id": 3, "type": "check", "url": url}).get("verdict")

    assert verdict("https://ok.malo.test") == "allowed"
    assert verdict("https://a.test") == "clean"
    assert verdict("%%%") == "invalid"
    assert "error" in host.handle({"id": 6, "type": "check"})
    assert "error" in host.handle({"id": 7, "type": "check", "url": "x" * 9000})
    assert "error" in host.handle({"id": 8, "type": "raro", "url": "https://a.test"})
    assert "error" in host.handle({"id": 9, "type": "report", "url": "https://a", "action": "x"})
    report = {"type": "report", "url": "https://x.malo.test/", "domain": "malo.test"}
    assert host.handle({"id": 10, "action": "blocked", **report}) == {"id": 10, "ok": True}
    host.handle({"id": 11, "action": "proceeded", **report})
    threats = History(db_conn).list_threats()
    assert sorted(t.action for t in threats) == ["allowed_by_user", "blocked"]
    assert threats[0].source is ThreatOrigin.WEB
    assert threats[0].threat_names == ("Web.MaliciousSite",)
    disabled = WebHost(UrlReputation.from_domains(BAD), enabled=False)
    off = disabled.handle({"id": 1, "type": "check", "url": "https://malo.test"})
    assert off["verdict"] == "disabled"


def _frame(message: dict[str, object]) -> bytes:
    data = json.dumps(message).encode()
    return struct.pack("<I", len(data)) + data


def _unframe(raw: bytes) -> list[dict[str, object]]:
    replies = []
    while raw:
        (length,) = struct.unpack("<I", raw[:4])
        replies.append(json.loads(raw[4 : 4 + length]))
        raw = raw[4 + length :]
    return replies


def test_real_host_process(package: Path, tmp_path: Path) -> None:
    """El puente de verdad, arrancado como lo haría Chrome."""
    data_root = tmp_path / "raiz"
    db_path = _install(package, data_root / "data")
    messages = b"".join(
        _frame(m)
        for m in (
            {"id": 1, "type": "ping"},
            {"id": 2, "type": "check", "url": "https://login.phish-login.example/"},
            {"id": 3, "type": "check", "url": "https://example.com/"},
            {"id": 4, "type": "report", "url": "https://malo.test/", "action": "blocked"},
        )
    )
    env = {**os.environ, "MIKAEL_DATA_DIR": str(data_root)}
    result = subprocess.run(
        [sys.executable, str(DESKTOP / "native_host_main.py"), "chrome-extension://x/"],
        input=messages,
        capture_output=True,
        env=env,
        timeout=60,
        cwd=DESKTOP,
        check=False,
    )
    assert result.returncode == 0, result.stderr.decode(errors="replace")
    replies = _unframe(result.stdout)  # nada más que el protocolo en la salida
    assert [r["id"] for r in replies] == [1, 2, 3, 4]
    assert replies[0]["ok"] is True
    assert replies[1]["verdict"] == "malicious"
    assert replies[2]["verdict"] == "clean"
    conn = connect(db_path)
    try:
        assert History(conn).list_threats()[0].source is ThreatOrigin.WEB
    finally:
        conn.close()


# ======================================================================= registro


@pytest.fixture
def keys() -> Iterator[dict[str, str]]:
    root = rf"Software\MikaelAntivirusTests\{uuid.uuid4().hex}"
    test_keys = {"Chrome": rf"{root}\Chrome", "Edge": rf"{root}\Edge"}
    yield test_keys
    leftovers = [rf"{k}\{HOST_NAME}" for k in test_keys.values()]
    for key in (*leftovers, *test_keys.values(), root, r"Software\MikaelAntivirusTests"):
        with contextlib.suppress(OSError):
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, key)


def test_extension_id_matches_the_manifest() -> None:
    folder = DESKTOP / "browser" / "extension"
    manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["key"] == browser_hosts.EXTENSION_KEY
    assert browser_hosts.EXTENSION_ID == "pfhpdobkncekbehbiaefpfmalmaniigc"
    assert manifest["manifest_version"] == 3
    assert "nativeMessaging" in manifest["permissions"]
    for icon in manifest["icons"].values():
        assert (folder / icon).is_file()
    for page in ("background.js", "blocked.html", "blocked.js", "blocked.css"):
        assert (folder / page).is_file()
    assert browser_hosts.extension_dir() == folder


def test_register_bridge(keys: dict[str, str], tmp_path: Path) -> None:
    launcher = browser_hosts.launcher_path(tmp_path)
    assert launcher.suffix == ".bat"
    assert "native_host_main.py" in launcher.read_text(encoding="utf-8")
    assert not any(s.ok for s in browser_hosts.status(keys=keys))
    manifest = browser_hosts.install(tmp_path, launcher, keys=keys)
    data = json.loads(manifest.read_text(encoding="utf-8"))
    assert data["name"] == "com.mikael.antivirus"
    assert data["allowed_origins"] == ["chrome-extension://pfhpdobkncekbehbiaefpfmalmaniigc/"]
    assert data["path"] == str(launcher)
    assert all(s.ok for s in browser_hosts.status(keys=keys))
    assert browser_hosts.uninstall(keys=keys)
    assert not manifest.exists()
    assert not browser_hosts.uninstall(keys=keys)


# ======================================================================= CLI


@pytest.fixture
def cli_args(package: Path, tmp_path: Path) -> list[str]:
    return ["--db", str(_install(package, tmp_path / "data"))]


def test_cli_web_check_and_origin(cli_args: list[str], tmp_path: Path) -> None:
    result = runner.invoke(
        app, [*cli_args, "web", "check", "https://login.malo.test/", "example.com", "%%"]
    )
    assert result.exit_code == EXIT_THREATS, result.output
    assert "MALICIOSA" in result.output and "limpia" in result.output
    assert "inválida" in result.output
    clean = runner.invoke(app, [*cli_args, "web", "check", "example.com"])
    assert clean.exit_code == EXIT_CLEAN
    file = _downloaded(tmp_path / "x.zip", "https://malo.test/x.zip")
    origin = runner.invoke(app, [*cli_args, "web", "origin", str(file)], terminal_width=200)
    assert "MALICIOSO" in origin.output and "https://malo.test/x.zip" in origin.output


def test_cli_web_status(cli_args: list[str]) -> None:
    result = runner.invoke(app, [*cli_args, "web", "status"], terminal_width=200)
    assert result.exit_code == EXIT_CLEAN, result.output
    assert "Dominios maliciosos en el paquete de firmas: 3" in result.output
    assert browser_hosts.EXTENSION_ID in result.output
