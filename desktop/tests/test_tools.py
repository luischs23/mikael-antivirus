"""Fase 18: destructor de archivos, contraseñas filtradas y modo no molestar."""

from __future__ import annotations

import io
import os
import stat
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from main import app
from tools import pwned, shredder
from tools.quiet_mode import BUSY_STATES, NotificationState, QuietQueue, notification_state

runner = CliRunner()
SECRET = b"numero-de-tarjeta-4111111111111111;" * 2000  # ~70 KB


def no_defaults() -> shredder.Protected:
    return [], []


# =============================================================================
# Destructor
# =============================================================================


def test_overwrite_replaces_content_before_truncating(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    f = tmp_path / "secreto.txt"
    f.write_bytes(SECRET)
    written: list[int] = []
    seen: list[bytes] = []
    real_fsync = os.fsync

    def spy_fsync(fd: int) -> None:  # contenido del disco justo tras cada pasada
        real_fsync(fd)
        if f.stat().st_size:
            seen.append(f.read_bytes())

    monkeypatch.setattr(os, "fsync", spy_fsync)
    size = shredder.overwrite(f, passes=2, on_bytes=written.append)
    assert size == len(SECRET)
    assert sum(written) == 2 * len(SECRET)  # dos pasadas completas
    assert len(seen) == 2
    for content in seen:
        assert len(content) == len(SECRET)
        assert b"4111111111111111" not in content
    assert f.stat().st_size == 0  # al final queda vacío


def test_shred_file_leaves_nothing(tmp_path: Path) -> None:
    f = tmp_path / "secreto.txt"
    f.write_bytes(SECRET)
    progress: list[tuple[int, int]] = []
    result = shredder.shred(
        [f], protected=no_defaults(), progress=lambda d, t: progress.append((d, t))
    )
    assert result.ok and result.files == 1 and result.bytes == len(SECRET)
    assert list(tmp_path.iterdir()) == []  # ni el archivo ni su copia renombrada
    assert progress[-1] == (len(SECRET), len(SECRET))


def test_shred_read_only_file(tmp_path: Path) -> None:
    f = tmp_path / "solo-lectura.txt"
    f.write_bytes(b"abc")
    os.chmod(f, stat.S_IREAD)
    assert shredder.shred([f], protected=no_defaults()).ok
    assert not f.exists()


def test_shred_folder_recursively(tmp_path: Path) -> None:
    folder = tmp_path / "privado"
    (folder / "sub" / "subsub").mkdir(parents=True)
    (folder / "a.txt").write_bytes(b"a" * 10)
    (folder / "sub" / "b.txt").write_bytes(b"b" * 20)
    (folder / "sub" / "subsub" / "c.txt").write_bytes(b"")
    result = shredder.shred([folder], protected=no_defaults())
    assert result.ok
    assert (result.files, result.folders, result.bytes) == (3, 3, 30)
    assert list(tmp_path.iterdir()) == []


@pytest.mark.skipif(sys.platform != "win32", reason="uniones de Windows")
def test_shred_never_follows_junctions(tmp_path: Path) -> None:
    import _winapi

    outside = tmp_path / "fuera"
    outside.mkdir()
    (outside / "importante.txt").write_bytes(b"no tocar")
    folder = tmp_path / "privado"
    folder.mkdir()
    _winapi.CreateJunction(str(outside), str(folder / "enlace"))
    result = shredder.shred([folder], protected=no_defaults())
    assert result.ok
    assert not folder.exists()
    assert (outside / "importante.txt").read_bytes() == b"no tocar"


def test_shred_cancel(tmp_path: Path) -> None:
    f = tmp_path / "grande.bin"
    f.write_bytes(b"x" * (shredder.CHUNK_SIZE * 3))
    result = shredder.shred([f], protected=no_defaults(), should_stop=lambda: True)
    assert result.cancelled and not result.ok
    assert "canceló" in result.summary


def test_invalid_passes(tmp_path: Path) -> None:
    f = tmp_path / "a.txt"
    f.write_bytes(b"a")
    with pytest.raises(shredder.ShredError):
        shredder.shred([f], passes=0, protected=no_defaults())
    assert f.exists()


@pytest.mark.parametrize(
    ("relative", "expected"),
    [
        ("Windows/System32/drivers", "dentro de una carpeta protegida"),
        ("Windows", "dentro de una carpeta protegida"),
        ("Users/ana", "contiene una carpeta protegida"),  # dentro están los datos de Mikael
        ("Users", "contiene una carpeta protegida"),
        ("Users/ana/Desktop/..", "contiene una carpeta protegida"),
        ("Users/ana/Documents", "carpeta importante"),
        ("Users/ana/AppData/Mikael/db", "dentro de una carpeta protegida"),
        ("Users/ana/AppData", "contiene una carpeta protegida"),
    ],
)
def test_protected_paths(tmp_path: Path, relative: str, expected: str) -> None:
    users = tmp_path / "Users"
    protected = ([tmp_path / "Windows"], [users / "ana", users, users / "ana" / "Documents"])
    app_data = users / "ana" / "AppData" / "Mikael"
    reason = shredder.protected_reason(tmp_path / relative, [app_data], protected=protected)
    assert reason is not None and expected in reason


def test_user_folders_cannot_be_destroyed_whole(tmp_path: Path) -> None:
    protected: shredder.Protected = ([], [tmp_path / "Users" / "ana", tmp_path / "Users"])
    for target in ("Users/ana", "Users"):
        reason = shredder.protected_reason(tmp_path / target, protected=protected)
        assert reason is not None and "carpeta importante" in reason


def test_allowed_inside_user_folders(tmp_path: Path) -> None:
    protected = ([tmp_path / "Windows"], [tmp_path / "Users" / "ana"])
    target = tmp_path / "Users" / "ana" / "Documents" / "viejo.docx"
    assert shredder.protected_reason(target, protected=protected) is None


def test_drive_root_and_real_defaults_are_refused() -> None:
    assert shredder.protected_reason(Path("C:/")) == "es la raíz de una unidad"
    assert shredder.protected_reason(Path.home()) is not None
    windir = os.environ.get("SYSTEMROOT")
    if windir:
        assert shredder.protected_reason(Path(windir) / "notepad.exe") is not None


def test_protected_target_aborts_everything(tmp_path: Path) -> None:
    ok = tmp_path / "ok.txt"
    ok.write_bytes(b"ok")
    data = tmp_path / "datos-mikael"
    data.mkdir()
    with pytest.raises(shredder.ShredError, match="protegida"):
        shredder.shred([ok, data], extra_protected=[data], protected=no_defaults())
    assert ok.exists()  # no se tocó nada


def test_missing_target(tmp_path: Path) -> None:
    problems = shredder.check_targets([tmp_path / "no-existe"], protected=no_defaults())
    assert problems and "no existe" in problems[0]


# =============================================================================
# Contraseñas filtradas
# =============================================================================


class FakeResponse(io.BytesIO):
    def __enter__(self) -> FakeResponse:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def fake_api(body: str, requests: list[urllib.request.Request]) -> Any:
    def opener(request: urllib.request.Request, timeout: float = 0) -> FakeResponse:
        requests.append(request)
        return FakeResponse(body.encode("ascii"))

    return opener


def test_password_only_sends_five_characters() -> None:
    digest = pwned.sha1_hex("password")
    assert digest == "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8"
    body = f"0018A45C4D1DEF81644B54AB7F969B88D65:3\r\n{digest[5:]}:52373976\r\nFFFF:0"
    requests: list[urllib.request.Request] = []
    assert pwned.times_leaked("password", opener=fake_api(body, requests)) == 52373976
    [request] = requests
    assert request.full_url == pwned.API_URL + "5BAA6"
    assert digest[5:] not in request.full_url
    assert request.get_header("Add-padding") == "true"


def test_password_not_found_and_padding() -> None:
    digest = pwned.sha1_hex("una-muy-rara")
    body = f"{digest[5:]}:0\r\nABCDEF:12"  # las líneas de relleno traen 0
    assert pwned.times_leaked("una-muy-rara", opener=fake_api(body, [])) == 0
    assert "No aparece" in pwned.verdict(0)
    assert "52.373.976" in pwned.verdict(52373976)


def test_password_errors() -> None:
    with pytest.raises(pwned.PwnedError):
        pwned.times_leaked("")

    def offline(request: urllib.request.Request, timeout: float = 0) -> FakeResponse:
        raise urllib.error.URLError("sin red")

    with pytest.raises(pwned.PwnedError, match="No se pudo consultar"):
        pwned.times_leaked("x", opener=offline)


# =============================================================================
# Modo no molestar
# =============================================================================


def test_busy_states() -> None:
    assert NotificationState.D3D_FULL_SCREEN in BUSY_STATES
    assert NotificationState.PRESENTATION_MODE in BUSY_STATES
    assert NotificationState.ACCEPTS_NOTIFICATIONS not in BUSY_STATES


def test_notification_state_does_not_crash() -> None:
    state = notification_state()
    assert state is None or isinstance(state, NotificationState)


def test_quiet_queue_groups_messages() -> None:
    queue = QuietQueue()
    assert queue.release() is None
    queue.hold("Firmas actualizadas", "1.000 firmas nuevas")
    assert queue.release() == ("Firmas actualizadas", "1.000 firmas nuevas")
    for i in range(7):
        queue.hold(f"Aviso {i}", "detalle")
    queue.hold("Aviso 0", "detalle")  # repetido: no se duplica
    title, message = queue.release() or ("", "")
    assert title == "7 avisos mientras estabas ocupado"
    assert "• Aviso 0" in message and "y 2 más" in message
    assert queue.pending == []


# =============================================================================
# CLI
# =============================================================================


def test_cli_shred(tmp_path: Path) -> None:
    f = tmp_path / "secreto.txt"
    f.write_bytes(SECRET)
    db = ["--db", str(tmp_path / "datos" / "test.db")]
    result = runner.invoke(app, [*db, "tools", "shred", str(f), "--yes"])
    assert result.exit_code == 0, result.output
    assert "1 archivo(s) destruido(s)" in result.output
    assert not f.exists()


def test_cli_shred_asks_and_refuses_protected(tmp_path: Path) -> None:
    db_dir = tmp_path / "datos"
    db = ["--db", str(db_dir / "test.db")]
    f = tmp_path / "a.txt"
    f.write_bytes(b"a")
    result = runner.invoke(app, [*db, "tools", "shred", str(f)], input="n\n")
    assert result.exit_code == 1 and f.exists()  # respondió que no
    db_dir.mkdir()
    result = runner.invoke(app, [*db, "tools", "shred", str(db_dir), "--yes"])
    assert result.exit_code == 2
    assert db_dir.exists()


def test_cli_password(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    db = ["--db", str(tmp_path / "test.db")]
    monkeypatch.setattr(pwned, "times_leaked", lambda pw: 5 if pw == "123456" else 0)
    result = runner.invoke(app, [*db, "tools", "password"], input="123456\n")
    assert result.exit_code == 1
    assert "123456" not in result.output  # la contraseña nunca se muestra
    result = runner.invoke(app, [*db, "tools", "password", "--stdin"], input="otra\n")
    assert result.exit_code == 0
    assert "No aparece" in result.output
