"""Actualizaciones del programa: firma de la versión, descarga verificada y CLI."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterator
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from typer.testing import CliRunner

from main import app
from tests.fake_firebase import PROJECT, FakeFirebase
from updater.app_updater import (
    AppUpdater,
    installer_file_name,
    is_newer,
    parse_release,
    parse_version,
    release_message,
    sign_release,
    verify_release_signature,
)
from updater.package import generate_keypair, load_private_key, sign_digest
from updater.signature_updater import FirestoreReader, UpdateError, UpdateErrorKind

INSTALLER = b"MZ" + b"instalador de prueba " * 500

Keys = tuple[Ed25519PrivateKey, str, Path]


@pytest.fixture
def firebase() -> Iterator[FakeFirebase]:
    fake = FakeFirebase().start()
    yield fake
    fake.stop()


@pytest.fixture
def keys(tmp_path: Path) -> Keys:
    private_pem, public_b64 = generate_keypair()
    key_file = tmp_path / "clave.pem"
    key_file.write_bytes(private_pem)
    return load_private_key(key_file), public_b64, key_file


def publish_release(
    firebase: FakeFirebase,
    key: Ed25519PrivateKey | None,
    version: str = "2.0.0",
    data: bytes = INSTALLER,
    signed_version: str | None = None,
) -> None:
    sha = hashlib.sha256(data).hexdigest()
    fields: dict[str, object] = {
        "version": version,
        "url": firebase.add_file(installer_file_name(version), data),
        "sha256": sha,
        "size": len(data),
        "notes": "Mejoras",
    }
    if key is not None:
        fields["signature"] = sign_release(key, signed_version or version, sha, len(data))
    firebase.publish("releases/latest", fields)


def make_updater(
    firebase: FakeFirebase, tmp_path: Path, public_key: str, current: str = "1.0.0"
) -> AppUpdater:
    reader = FirestoreReader(PROJECT, firebase.firestore_url)
    return AppUpdater(reader, current, tmp_path / "updates", public_key, allow_insecure_local=True)


# ---------------------------------------------------------------- versiones y firma


def test_versions() -> None:
    assert parse_version(" 1.10.3 ") == (1, 10, 3)
    assert is_newer("1.10.0", "1.9.9")  # numérico, no alfabético
    assert not is_newer("1.0.0", "1.0.0")
    for bad in ("1.0", "v1.0.0", "1.0.0-beta", ""):
        with pytest.raises(ValueError):
            parse_version(bad)


def test_signature_covers_version_hash_and_size(keys: Keys) -> None:
    key, public, _ = keys
    sha = "a" * 64
    sig = sign_release(key, "2.0.0", sha, 100)
    assert verify_release_signature(public, "2.0.0", sha, 100, sig)
    assert not verify_release_signature(public, "9.9.9", sha, 100, sig)  # downgrade disfrazado
    assert not verify_release_signature(public, "2.0.0", "b" * 64, 100, sig)
    assert not verify_release_signature(public, "2.0.0", sha, 101, sig)
    assert not verify_release_signature(public, "2.0.0", sha, 100, "no-es-base64!")
    other_public = generate_keypair()[1]
    assert not verify_release_signature(other_public, "2.0.0", sha, 100, sig)


def test_package_signature_is_not_a_release_signature(keys: Keys) -> None:
    """Separación de dominios: la firma de un paquete de firmas no sirve para un .exe."""
    key, public, _ = keys
    sha = "c" * 64
    package_sig = sign_digest(key, sha)
    assert not verify_release_signature(public, "2.0.0", sha, 10, package_sig)
    assert release_message("2.0.0", sha, 10).startswith(b"mikael-release:v1\n")


def test_parse_release_rejects_bad_data() -> None:
    good = {"version": "2.0.0", "url": "https://x/y.exe", "sha256": "a" * 64, "size": 5}
    assert parse_release(good).version == "2.0.0"
    for change in (
        {"version": "2.0"},
        {"version": 2},
        {"sha256": "XYZ"},
        {"size": 0},
        {"size": True},
        {"size": 400 * 1024 * 1024},
        {"url": "http://ejemplo.com/a.exe"},
        {"url": None},
    ):
        with pytest.raises(UpdateError) as info:
            parse_release({**good, **change})
        assert info.value.kind is UpdateErrorKind.REMOTE_DATA


# ---------------------------------------------------------------- descarga


def test_check_and_download(firebase: FakeFirebase, tmp_path: Path, keys: Keys) -> None:
    key, public, _ = keys
    publish_release(firebase, key)
    updater = make_updater(firebase, tmp_path, public)
    status = updater.check()
    assert status.update_available
    assert status.remote is not None and status.remote.notes == "Mejoras"

    (tmp_path / "updates").mkdir()
    old = tmp_path / "updates" / "MikaelAntivirus-1.5.0.exe"
    old.write_bytes(b"viejo")
    seen: list[int] = []
    path = updater.download(status.remote, progress=lambda done, _total: seen.append(done))
    assert path.name == "MikaelAntivirus-2.0.0.exe"
    assert path.read_bytes() == INSTALLER
    assert seen[-1] == len(INSTALLER)
    assert not old.exists()  # se limpian los instaladores viejos
    assert sorted(p.name for p in path.parent.iterdir()) == [path.name]


def test_no_update_when_same_or_older(firebase: FakeFirebase, tmp_path: Path, keys: Keys) -> None:
    key, public, _ = keys
    publish_release(firebase, key, version="1.0.0")
    updater = make_updater(firebase, tmp_path, public)
    status = updater.check()
    assert not status.update_available
    assert status.remote is not None
    with pytest.raises(UpdateError, match="no es más nueva"):
        updater.download(status.remote)


def test_nothing_published(firebase: FakeFirebase, tmp_path: Path) -> None:
    status = make_updater(firebase, tmp_path, "x").check()
    assert status.remote is None and not status.update_available


@pytest.mark.parametrize(
    ("scenario", "kind"),
    [
        ("sin_firma", UpdateErrorKind.INTEGRITY),
        ("firma_de_otra_version", UpdateErrorKind.INTEGRITY),
        ("sin_clave_publica", UpdateErrorKind.CONFIG),
        ("archivo_cambiado", UpdateErrorKind.INTEGRITY),
    ],
)
def test_download_refuses_untrusted_installers(
    firebase: FakeFirebase, tmp_path: Path, keys: Keys, scenario: str, kind: UpdateErrorKind
) -> None:
    key, public, _ = keys
    if scenario == "sin_firma":
        publish_release(firebase, None)
    elif scenario == "firma_de_otra_version":
        publish_release(firebase, key, version="9.0.0", signed_version="2.0.0")
    else:
        publish_release(firebase, key)
    if scenario == "archivo_cambiado":
        firebase.files[installer_file_name("2.0.0")] = INSTALLER[:-1] + b"X"  # mismo tamaño
    updater = make_updater(firebase, tmp_path, "" if scenario == "sin_clave_publica" else public)
    status = updater.check()
    assert status.remote is not None
    with pytest.raises(UpdateError) as info:
        updater.download(status.remote)
    assert info.value.kind is kind
    updates = tmp_path / "updates"
    assert not updates.exists() or not any(updates.iterdir())  # no queda nada ejecutable


# ---------------------------------------------------------------- CLI


def test_cli_release_sign(tmp_path: Path, keys: Keys) -> None:
    _key, public, key_file = keys
    installer = tmp_path / "MikaelAntivirus-2.0.0.exe"
    installer.write_bytes(INSTALLER)
    result = CliRunner().invoke(
        app, ["release", "sign", str(installer), "--sign-key", str(key_file), "--version", "2.0.0"]
    )
    assert result.exit_code == 0, result.output
    manifest = json.loads(result.output[result.output.index("{") :])
    assert manifest["sha256"] == hashlib.sha256(INSTALLER).hexdigest()
    assert manifest["size"] == len(INSTALLER)
    assert verify_release_signature(
        public, "2.0.0", manifest["sha256"], manifest["size"], manifest["signature"]
    )


def test_cli_release_sign_rejects_bad_version_and_key(tmp_path: Path, keys: Keys) -> None:
    installer = tmp_path / "a.exe"
    installer.write_bytes(b"MZ")
    not_ed25519 = tmp_path / "otra.pem"
    not_ed25519.write_bytes(
        ec.generate_private_key(ec.SECP256R1()).private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    runner = CliRunner()
    result = runner.invoke(app, ["release", "sign", str(installer), "--sign-key", str(not_ed25519)])
    assert result.exit_code == 2 and "Ed25519" in result.output
    good_key = keys[2]
    result = runner.invoke(
        app, ["release", "sign", str(installer), "--sign-key", str(good_key), "--version", "1.0"]
    )
    assert result.exit_code == 2


def test_cli_self_update_check(
    firebase: FakeFirebase, tmp_path: Path, keys: Keys, monkeypatch: pytest.MonkeyPatch
) -> None:
    publish_release(firebase, keys[0], version="99.0.0")
    monkeypatch.setenv("FIREBASE_PROJECT_ID", PROJECT)
    monkeypatch.setenv("MIKAEL_FIRESTORE_URL", firebase.firestore_url)
    runner = CliRunner()
    db = ["--db", str(tmp_path / "m.db")]
    result = runner.invoke(app, [*db, "self-update"])
    assert result.exit_code == 0, result.output
    assert "99.0.0" in result.output and "versión nueva" in result.output
    # Desde el código fuente nunca se ejecuta un instalador.
    result = runner.invoke(app, [*db, "self-update", "--install"])
    assert result.exit_code == 2 and "código fuente" in result.output
