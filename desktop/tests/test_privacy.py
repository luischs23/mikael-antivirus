"""Fase 20: cámara y micrófono, y documentos con datos sensibles."""

from __future__ import annotations

import json
import zipfile
from datetime import UTC, datetime
from pathlib import Path

import pytest
from typer.testing import CliRunner

from main import app
from privacy import devices, sensitive
from privacy.devices import AccessWatcher, AppAccess, filetime, read_access
from privacy.sensitive import Kind, extract_text, luhn_ok, scan, scan_text

runner = CliRunner()

# 2026-12-01 20:00 UTC en FILETIME (centésimas de microsegundo desde 1601).
_MOMENT = datetime(2026, 12, 1, 20, 0, tzinfo=UTC)
T0 = int((_MOMENT - datetime(1601, 1, 1, tzinfo=UTC)).total_seconds()) * 10_000_000
MIN = 60 * 10_000_000


# =============================================================================
# Cámara y micrófono
# =============================================================================


def test_filetime() -> None:
    assert filetime(T0) == _MOMENT
    assert filetime(133949930954151773) is not None  # un valor real del registro
    assert filetime(0) is None


def fake_registry(*entries: devices.RawEntry) -> devices.Reader:
    return lambda: list(entries)


def test_read_access_marks_in_use_and_names() -> None:
    reader = fake_registry(
        ("webcam", r"C:#Program Files#Zoom#Zoom.exe", T0, T0 + MIN, False),  # ya terminó
        ("microphone", r"C:#Users#ana#Downloads#espia.exe", T0 + 2 * MIN, 0, False),  # ahora
        ("webcam", "Microsoft.WindowsCamera_8wekyb3d8bbwe", T0, T0 + MIN, True),
        ("webcam", "Nunca.Usada_123", 0, 0, True),  # pidió permiso pero no la usó
    )
    accesses = read_access(reader)
    assert len(accesses) == 3
    first = accesses[0]  # lo que está en uso, primero
    assert first.in_use and first.name == "espia.exe" and first.device_label == "Micrófono"
    assert first.path == r"C:\Users\ana\Downloads\espia.exe"
    camera = next(a for a in accesses if a.packaged)
    assert camera.name == "Microsoft.WindowsCamera" and not camera.in_use and camera.exists


def test_suspicious_locations() -> None:
    env = {
        "USERPROFILE": r"C:\Users\ana",
        "TEMP": r"C:\Users\ana\AppData\Local\Temp",
        "APPDATA": r"C:\Users\ana\AppData\Roaming",
        "PUBLIC": r"C:\Users\Public",
    }

    def access(path: str) -> AppAccess:
        return AppAccess("webcam", path.replace("\\", "#"), False, None, None)

    assert access(r"C:\Users\ana\Downloads\x.exe").suspicious(env)
    assert access(r"C:\Users\ana\AppData\Local\Temp\a\b.exe").suspicious(env)
    assert access(r"C:\Users\ana\Desktop\camara.exe").suspicious(env)
    assert not access(r"C:\Users\ana\AppData\Roaming\Zoom\bin\Zoom.exe").suspicious(env)
    assert not access(r"C:\Program Files\Google\Chrome\chrome.exe").suspicious(env)
    assert not AppAccess("webcam", "App_1", True, None, None).suspicious(env)


def test_watcher_reports_each_new_use_once() -> None:
    watcher = AccessWatcher()
    old = ("webcam", r"C:#zoom.exe", T0, 0, False)  # ya estaba en uso al arrancar Mikael
    assert watcher.check(read_access(fake_registry(old))) == []  # punto de partida
    assert watcher.check(read_access(fake_registry(old))) == []
    new = ("microphone", r"C:#grabador.exe", T0 + MIN, 0, False)
    [alert] = watcher.check(read_access(fake_registry(old, new)))
    assert alert.name == "grabador.exe"
    assert watcher.check(read_access(fake_registry(old, new))) == []  # una sola vez
    again = ("microphone", r"C:#grabador.exe", T0 + 5 * MIN, 0, False)  # otra sesión
    assert len(watcher.check(read_access(fake_registry(old, again)))) == 1


def test_real_registry_does_not_crash() -> None:
    for access in read_access():
        assert access.device in devices.DEVICES


# =============================================================================
# Datos sensibles
# =============================================================================

TEXT = """Mi tarjeta 4111 1111 1111 1111 vence 12/28. Pedido 1234567812345678.
Cédula: 1.023.456.789 y C.C. 79876543. Teléfono 3001234567.
Cuenta de ahorros No. 456-123456-78
contraseña: Hola1234!   password=secreta
-----BEGIN OPENSSH PRIVATE KEY-----
Precio 4.111.111.111.111 pesos. Otra 5555-5555-5555-4444."""


def test_luhn() -> None:
    assert luhn_ok("4111111111111111") and luhn_ok("5555555555554444")
    assert not luhn_ok("1234567812345678")


def test_scan_text_finds_and_masks() -> None:
    found = scan_text(TEXT)
    assert found[Kind.CARD] == ["•••• 1111", "•••• 4444"]  # el pedido no pasa Luhn
    assert found[Kind.ID_NUMBER] == ["•••789", "•••543"]  # el teléfono no cuenta
    assert found[Kind.BANK_ACCOUNT] == ["•••• 5678"]
    assert found[Kind.PASSWORD] == ["contraseña: ••••", "password: ••••"]
    assert len(found[Kind.PRIVATE_KEY]) == 1
    everything = json.dumps({k.value: v for k, v in found.items()}, ensure_ascii=False)
    for secret in ("4111 1111", "1023456789", "79876543", "Hola1234", "secreta"):
        assert secret not in everything  # nunca se muestra el dato completo


def test_no_false_positives_on_ordinary_text() -> None:
    ordinary = (
        "Factura 2025-11-30 número 000123. Total: 1.250.000 pesos. Llame al 601 555 1234. "
        "Código postal 110111. ISBN 978-3-16-148410-0. La clave es estudiar todos los días."
    )
    assert scan_text(ordinary) == {}


def _office(path: Path, member: str, xml: str) -> Path:
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(member, xml)
    return path


def test_extract_text_from_office(tmp_path: Path) -> None:
    docx = _office(
        tmp_path / "datos.docx",
        "word/document.xml",
        "<w:p><w:t>Tarjeta:</w:t><w:t>4111111111111111</w:t></w:p>",
    )
    assert Kind.CARD in scan_text(extract_text(docx) or "")
    xlsx = _office(
        tmp_path / "claves.xlsx",
        "xl/sharedStrings.xml",
        "<sst><si><t>password: abcd1234</t></si></sst>",
    )
    assert Kind.PASSWORD in scan_text(extract_text(xlsx) or "")
    photo = tmp_path / "foto.jpg"
    photo.write_bytes(b"\xff\xd8")
    assert extract_text(photo) is None  # tipo que no se analiza
    broken = tmp_path / "roto.docx"
    broken.write_bytes(b"no es un zip")
    assert extract_text(broken) is None


def test_scan_folders(tmp_path: Path) -> None:
    (tmp_path / "notas.txt").write_text(TEXT, encoding="utf-8")
    (tmp_path / "limpio.txt").write_text("hola", encoding="utf-8")
    deps = tmp_path / "proyecto" / "node_modules"
    deps.mkdir(parents=True)
    (deps / "x.txt").write_text("4111 1111 1111 1111", encoding="utf-8")  # se ignora
    progress: list[int] = []
    findings = scan([tmp_path], progress=lambda n, p: progress.append(n))
    assert {f.path for f in findings} == {str(tmp_path / "notas.txt")}
    assert {f.kind for f in findings} == set(Kind)
    assert progress
    assert scan([tmp_path], should_stop=lambda: True) == []


def test_cli_privacy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "notas.txt").write_text("contraseña: Hola1234!", encoding="utf-8")
    db = ["--db", str(tmp_path / "test.db")]
    result = runner.invoke(app, [*db, "privacy", "scan", str(tmp_path), "--json"])
    assert result.exit_code == 1, result.output
    assert "Hola1234" not in result.output and "password" in result.output
    clean = tmp_path / "vacia"
    clean.mkdir()
    assert runner.invoke(app, [*db, "privacy", "scan", str(clean)]).exit_code == 0

    spy = ("webcam", r"C:#Users#ana#Downloads#espia.exe", T0, 0, False)
    monkeypatch.setattr(devices, "read_registry", lambda: [spy])
    monkeypatch.setenv("USERPROFILE", r"C:\Users\ana")
    result = runner.invoke(app, [*db, "privacy", "devices", "--json"])
    assert result.exit_code == 1  # hay uno sospechoso
    assert json.loads(result.output)[0]["in_use"] is True
    assert sensitive.default_folders({"USERPROFILE": r"C:\Users\ana"})[0].name == "Documents"
