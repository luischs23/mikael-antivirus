"""Fase 15: análisis de correo (.eml y buzones mbox de Thunderbird).

Los adjuntos "infectados" son el malware de mentira de las pruebas (FAKE_MALWARE_BYTES,
cuya firma está en la base de pruebas). EICAR solo se usa en memoria.
"""

from __future__ import annotations

import mailbox
from email.message import EmailMessage
from pathlib import Path

import pytest
from typer.testing import CliRunner

from engine.detection import DetectionEngine, Verdict
from engine.email_scan import (
    Link,
    LinkIssue,
    check_link,
    is_mbox,
    iter_mbox,
    parse_email,
    scan_email,
    thunderbird_mailboxes,
)
from engine.url_reputation import UrlReputation
from main import EXIT_ERROR, EXIT_THREATS, app
from tests.conftest import EICAR_BYTES, FAKE_MALWARE_BYTES, FAKE_MALWARE_NAME

runner = CliRunner()
BAD_DOMAINS = UrlReputation.from_domains(["phish-login.example"])


def make_email(
    *,
    html: str = "<p>Hola</p>",
    text: str = "Hola",
    attachments: tuple[tuple[str, bytes], ...] = (),
    subject: str = "Prueba",
) -> bytes:
    message = EmailMessage()
    message["From"] = "Banco <avisos@banco.example>"
    message["To"] = "usuario@example.com"
    message["Subject"] = subject
    message.set_content(text)
    message.add_alternative(html, subtype="html")
    for name, data in attachments:
        message.add_attachment(data, maintype="application", subtype="octet-stream", filename=name)
    return message.as_bytes()


PHISHING_HTML = (
    '<p>Verifique su cuenta en <a href="https://banco.phish-login.example/entrar">'
    "www.mibanco.com</a></p>"
)


# ======================================================================= lectura


def test_parse_email() -> None:
    raw = make_email(
        html=PHISHING_HTML + '<a href="mailto:x@y.z">escríbenos</a>',
        text="Más info: https://example.com/info.",
        attachments=(("factura.exe", FAKE_MALWARE_BYTES),),
        subject="Su cuenta será bloqueada",
    )
    parsed = parse_email(raw)
    assert parsed.subject == "Su cuenta será bloqueada"
    assert "avisos@banco.example" in parsed.sender
    assert [(a.name, a.data) for a in parsed.attachments] == [("factura.exe", FAKE_MALWARE_BYTES)]
    urls = [link.url for link in parsed.links]
    assert "https://example.com/info." in urls or "https://example.com/info" in urls
    assert Link("https://banco.phish-login.example/entrar", "www.mibanco.com") in parsed.links


def test_broken_email_does_not_crash() -> None:
    parsed = parse_email(b"esto no es un correo\x00\xff<a href='")
    assert parsed.attachments == () and parsed.links == ()


@pytest.mark.parametrize(
    ("url", "text", "issues"),
    [
        ("https://banco.phish-login.example/x", "", {LinkIssue.KNOWN_MALICIOUS}),
        ("https://login.raro.example/", "www.mibanco.com", {LinkIssue.DECEPTIVE}),
        ("https://www.mibanco.com/x", "mibanco.com", set()),  # mismo sitio
        ("https://mibanco.com/x", "Entrar en su cuenta", set()),  # el texto no es una dirección
        ("http://203.0.113.9/login", "", {LinkIssue.IP_ADDRESS}),
        ("https://xn--pple-43d.com/", "", {LinkIssue.PUNYCODE}),
        ("https://mibanco.com@raro.example/", "", {LinkIssue.CREDENTIALS}),
        ("mailto:alguien@example.com", "www.mibanco.com", set()),
        ("https://seguro.phish-login.example/", "", set()),  # en la lista blanca
    ],
)
def test_check_link(url: str, text: str, issues: set[LinkIssue]) -> None:
    reputation = UrlReputation.from_domains(
        ["phish-login.example"], allow=["seguro.phish-login.example"]
    )
    assert {f.issue for f in check_link(Link(url, text), reputation)} == issues


# ======================================================================= análisis


def test_scan_email_analyzes_attachments(
    engine: DetectionEngine, full_engine: DetectionEngine
) -> None:
    raw = make_email(attachments=(("factura.exe", FAKE_MALWARE_BYTES), ("nota.txt", b"hola")))
    report = scan_email(raw, engine.analyze_bytes, None, label="correo.eml")
    assert report.is_threat
    [(attachment, result)] = report.infected_attachments
    assert attachment.name == "factura.exe"
    assert result.threat_names == [FAKE_MALWARE_NAME]
    assert result.path == "correo.eml » factura.exe"
    eicar = full_engine.scan_email_bytes("x.eml", make_email(attachments=(("e.com", EICAR_BYTES),)))
    assert eicar.infected_attachments[0][1].verdict is Verdict.MALICIOUS


def test_eml_files_are_scanned_by_the_engine(
    engine: DetectionEngine, store: object, tmp_path: Path
) -> None:
    infected = tmp_path / "factura.eml"
    infected.write_bytes(make_email(attachments=(("factura.exe", FAKE_MALWARE_BYTES),)))
    phishing = tmp_path / "aviso.eml"
    phishing.write_bytes(make_email(html=PHISHING_HTML))
    email_engine = DetectionEngine(engine._signatures, scan_email=True, urls=BAD_DOMAINS)

    result = email_engine.analyze_file(infected)
    assert result.verdict is Verdict.MALICIOUS
    assert "Adjunto «factura.exe»" in result.detections[0].details

    result = email_engine.analyze_file(phishing)
    assert result.verdict is Verdict.SUSPICIOUS
    assert result.threat_names == ["Web.MaliciousLink"]

    deceptive = DetectionEngine(engine._signatures, scan_email=True)  # sin lista de dominios
    assert deceptive.analyze_file(phishing).threat_names == ["Phish.Link.Deceptive"]
    assert not engine.analyze_file(infected).is_threat  # sin análisis de correo: no se abre


def test_analyze_email_summary(engine: DetectionEngine) -> None:
    email_engine = DetectionEngine(engine._signatures, scan_email=True, urls=BAD_DOMAINS)
    report, result = email_engine.analyze_email("x", make_email(html=PHISHING_HTML))
    assert len(report.links) == 1
    assert result.verdict is Verdict.SUSPICIOUS
    assert "enlace a un dominio malicioso conocido (1)" in result.detections[0].details


# ======================================================================= buzones


def _mbox(path: Path, *messages: bytes) -> Path:
    box = mailbox.mbox(str(path))
    for message in messages:
        box.add(message)
    box.flush()
    box.close()
    return path


def test_mbox_and_thunderbird(tmp_path: Path) -> None:
    profile = tmp_path / "Thunderbird" / "Profiles" / "abcd.default" / "Mail" / "Local Folders"
    profile.mkdir(parents=True)
    inbox = _mbox(profile / "Inbox", make_email(subject="uno"), make_email(subject="dos"))
    (profile / "Inbox.msf").write_text("índice de Thunderbird", encoding="utf-8")
    (profile / "vacio").write_bytes(b"")
    assert is_mbox(inbox)
    assert not is_mbox(profile / "Inbox.msf") and not is_mbox(profile / "vacio")
    assert [n for n, _ in iter_mbox(inbox)] == [1, 2]
    assert parse_email(list(iter_mbox(inbox))[1][1]).subject == "dos"
    assert thunderbird_mailboxes(str(tmp_path)) == [inbox]
    assert thunderbird_mailboxes(str(tmp_path / "nada")) == []


@pytest.fixture
def cli_db(tmp_path: Path) -> list[str]:
    from database.db import connect
    from engine.hash_analyzer import sha256_bytes
    from engine.signatures import Signature, SignatureStore

    db = tmp_path / "data" / "m.db"
    conn = connect(db)
    SignatureStore(conn).add(Signature(sha256_bytes(FAKE_MALWARE_BYTES), FAKE_MALWARE_NAME))
    conn.close()
    return ["--db", str(db)]


def test_cli_email_scan(cli_db: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    folder = tmp_path / "correos"
    folder.mkdir()
    (folder / "factura.eml").write_bytes(
        make_email(attachments=(("factura.exe", FAKE_MALWARE_BYTES),), subject="Factura")
    )
    (folder / "limpio.eml").write_bytes(make_email())
    _mbox(folder / "Inbox", make_email(html=PHISHING_HTML, subject="Aviso"), make_email())
    result = runner.invoke(app, [*cli_db, "email", "scan", str(folder)], terminal_width=200)
    assert result.exit_code == EXIT_THREATS, result.output
    assert "4 correos analizados · 2 con amenazas" in result.output
    assert "factura.exe" in result.output and FAKE_MALWARE_NAME in result.output
    assert "el texto del enlace muestra un sitio y lleva a otro" in result.output

    empty = runner.invoke(app, [*cli_db, "email", "scan"])
    assert empty.exit_code == EXIT_ERROR

    profile = tmp_path / "appdata" / "Thunderbird" / "Profiles" / "p" / "ImapMail" / "imap"
    profile.mkdir(parents=True)
    _mbox(profile / "INBOX", make_email(attachments=(("x.exe", FAKE_MALWARE_BYTES),)))
    monkeypatch.setenv("APPDATA", str(tmp_path / "appdata"))
    result = runner.invoke(app, [*cli_db, "email", "scan", "--thunderbird"], terminal_width=200)
    assert result.exit_code == EXIT_THREATS, result.output
    assert "1 correos analizados · 1 con amenazas" in result.output
