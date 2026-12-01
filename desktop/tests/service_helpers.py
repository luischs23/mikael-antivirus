"""Un servicio de protección de prueba: anfitrión + tubería propia, en una carpeta temporal.

Corre como el usuario de las pruebas (sin instalar nada ni pedir administrador) y vigila
las Descargas de un perfil de usuario "falso" dentro de ``tmp_path``.
"""

from __future__ import annotations

import dataclasses
import time
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import win32api
import win32security

from database.db import connect
from database.preferences import Preferences, PreferencesStore
from engine.hash_analyzer import sha256_bytes
from engine.signatures import Signature, SignatureStore
from service.host import ProtectionHost, machine_settings
from service.paths import PIPE_NAME, UserProfile
from service.pipe import ClientInfo, PipeServer
from tests.conftest import FAKE_MALWARE_BYTES, FAKE_MALWARE_NAME

USER = ClientInfo("S-1-5-21-1000-1000-1000-1001", admin=False)
ADMIN = ClientInfo("S-1-5-21-1000-1000-1000-500", admin=True)


def running_as_admin() -> bool:
    """¿Se ejecutan las pruebas elevadas (como en GitHub Actions)?"""
    token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32security.TOKEN_QUERY)
    try:
        return bool(win32security.GetTokenInformation(token, win32security.TokenElevation))
    finally:
        win32api.CloseHandle(token)


def unique_pipe_name() -> str:
    return PIPE_NAME.replace("MikaelAntivirus.Service", f"mikael-test-{uuid.uuid4().hex}")


@dataclass
class FakeService:
    host: ProtectionHost
    server: PipeServer
    pipe_name: str
    home: Path

    @property
    def downloads(self) -> Path:
        return self.home / "Downloads"


@contextmanager
def running_service(tmp_path: Path, *, system_mode: bool = False) -> Iterator[FakeService]:
    home = tmp_path / "Users" / "ana"
    (home / "Downloads").mkdir(parents=True)
    settings = dataclasses.replace(
        machine_settings(tmp_path / "ProgramData"),
        realtime_watch=(r"%USERPROFILE%\Downloads",),
        realtime_settle_seconds=0.2,
        realtime_scan_running_on_start=False,
        firebase_project_id="",
        update_public_key="",
    )
    conn = connect(settings.db_path)
    SignatureStore(conn).add(
        Signature(sha256=sha256_bytes(FAKE_MALWARE_BYTES), name=FAKE_MALWARE_NAME)
    )
    PreferencesStore(conn).save(Preferences(watch_processes=False, ransomware_protection=False))
    conn.close()
    host = ProtectionHost(
        settings,
        system_mode=system_mode,
        profiles=lambda: [UserProfile("S-1-5-21-1000-1000-1000-1001", home)],
        auto_updates=False,
    )
    pipe_name = unique_pipe_name()

    def as_standard_user(request: dict[str, Any], client: ClientInfo) -> dict[str, Any]:
        # En CI (GitHub Actions) las pruebas corren como administrador: se trata a quien
        # llama por la tubería como usuario normal para probar siempre lo mismo. Las
        # órdenes "de administrador" se prueban llamando a host.handle con ADMIN.
        return host.handle(request, dataclasses.replace(client, admin=False))

    server = PipeServer(as_standard_user, pipe_name=pipe_name)
    host.start()
    server.start()
    try:
        yield FakeService(host, server, pipe_name, home)
    finally:
        server.stop()
        host.stop()


def wait_for(condition: Callable[[], object], timeout: float = 15.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if condition():
            return
        time.sleep(0.1)
    raise AssertionError("No se cumplió la condición a tiempo")
