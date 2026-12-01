"""Fase 19: servicio de Windows, autoprotección y salvaguardas del modo SYSTEM."""

from __future__ import annotations

import _winapi
import json
import os
import sqlite3
import stat
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import psutil
import pytest
import win32api
import win32con
import win32security
from typer.testing import CliRunner

from core.elevation import read_report, write_report
from database.preferences import Preferences
from engine.detection import Detection, DetectionEngine, DetectionResult, Verdict
from engine.quarantine import QuarantineEntry, QuarantineError, QuarantineManager
from engine.system_safety import (
    PathRedirectedError,
    delete_verified,
    guarded,
    is_system_process,
    is_under,
    real_path_matches,
)
from main import app
from protection.decoys import DECOY_NAMES, DecoyManager
from protection.handler import (
    ResponsePolicy,
    ThreatAction,
    ThreatEvent,
    ThreatHandler,
    ThreatSource,
)
from service import pipe, protocol, selfprotect, winservice
from service.client import ServiceClient
from service.paths import UserProfile, expand_for_profiles, profile_of, user_profiles
from service.pipe import PipeServer, current_sid
from service.protocol import ServiceError
from tests.conftest import FAKE_MALWARE_BYTES, FAKE_MALWARE_NAME, TEST_QUARANTINE_KEY
from tests.service_helpers import (
    ADMIN,
    USER,
    running_as_admin,
    running_service,
    unique_pipe_name,
    wait_for,
)

runner = CliRunner()


def junction(target: Path, link: Path) -> None:
    _winapi.CreateJunction(str(target), str(link))


# =============================================================================
# Rutas de cada usuario
# =============================================================================


def test_user_profiles_only_people(tmp_path: Path) -> None:
    ana = tmp_path / "ana"
    ana.mkdir()
    rows = [
        ("S-1-5-18", str(tmp_path)),  # SYSTEM
        ("S-1-5-21-1-2-3-1001", str(ana)),
        ("S-1-5-21-1-2-3-1002", str(tmp_path / "borrado")),  # ya no existe
        ("S-1-5-21-1-2-3-1003.bak", str(ana)),
    ]
    assert user_profiles(lambda: rows) == [UserProfile("S-1-5-21-1-2-3-1001", ana)]


def test_expand_for_profiles(tmp_path: Path) -> None:
    ana = UserProfile("S-1-5-21-1", tmp_path / "ana")
    luis = UserProfile("S-1-5-21-2", tmp_path / "luis")
    env = {
        "ProgramData": r"C:\ProgramData",
        "USERPROFILE": r"C:\Windows\system32\config\systemprofile",
    }
    templates = [r"%USERPROFILE%\Downloads", r"%TEMP%", r"%ProgramData%\Startup"]
    paths = expand_for_profiles(templates, [ana, luis], env)
    assert str(tmp_path / "ana" / "Downloads") in paths
    assert str(tmp_path / "luis" / "AppData" / "Local" / "Temp") in paths
    assert paths.count(r"C:\ProgramData\Startup") == 1
    assert not any("systemprofile" in p for p in paths)  # nunca el perfil de SYSTEM
    assert profile_of(str(tmp_path / "luis" / "x.exe"), [ana, luis]) == luis
    assert profile_of(r"C:\otra\x.exe", [ana, luis]) is None


# =============================================================================
# Protocolo
# =============================================================================


def test_frame_roundtrip_and_limits() -> None:
    data = protocol.encode({"cmd": "status", "texto": "ñandú"})
    size = protocol.body_size(data[:4], protocol.MAX_REQUEST)
    assert protocol.decode(data[4 : 4 + size]) == {"cmd": "status", "texto": "ñandú"}
    with pytest.raises(ServiceError):
        protocol.body_size(protocol.HEADER.pack(protocol.MAX_REQUEST + 1), protocol.MAX_REQUEST)
    for bad in (b"\xff", b"[1, 2]", b"no es json"):
        with pytest.raises(ServiceError):
            protocol.decode(bad)


def test_event_and_entry_roundtrip() -> None:
    result = DetectionResult(
        "C:/x.exe", "ab" * 32, Verdict.MALICIOUS, (Detection("sig", "Test", Verdict.MALICIOUS),)
    )
    event = ThreatEvent(
        source=ThreatSource.FILE,
        path="C:/x.exe",
        result=result,
        actions=(ThreatAction.QUARANTINED,),
        timestamp=datetime(2026, 12, 1, 20, 0, tzinfo=UTC),
        pid=12,
        quarantine_id="q1",
    )
    assert protocol.event_from_dict(json.loads(json.dumps(protocol.event_to_dict(event)))) == event
    entry = QuarantineEntry("id", "C:/x", "ab", 3, "T", "malicious", "", None, event.timestamp)
    assert protocol.entry_from_dict(protocol.entry_to_dict(entry)) == entry
    with pytest.raises(ServiceError):
        protocol.event_from_dict({"source": "nada"})


def test_weakening_rules() -> None:
    base = Preferences()
    same = protocol.apply_protection_config(base, protocol.protection_config(base))
    assert protocol.weakens(base, same) == []
    stronger = protocol.apply_protection_config(base, {"heuristics_threshold": 40})
    assert protocol.weakens(base, stronger) == []
    weaker = protocol.apply_protection_config(
        base, {"realtime_enabled": False, "heuristics_threshold": 90, "extra_exclusions": ["C:/x"]}
    )
    assert set(protocol.weakens(base, weaker)) == {
        "realtime_enabled",
        "heuristics_threshold",
        "extra_exclusions",
    }
    fewer = protocol.apply_protection_config(weaker, {"extra_exclusions": []})
    assert protocol.weakens(weaker, fewer) == []  # quitar exclusiones refuerza
    with pytest.raises(ServiceError):
        protocol.apply_protection_config(base, {"realtime_enabled": "no"})
    with pytest.raises(ServiceError):
        protocol.apply_protection_config(base, {"heuristics_threshold": 0})


# =============================================================================
# Salvaguardas del modo SYSTEM
# =============================================================================


def test_delete_verified_blocks_junction_trick(tmp_path: Path) -> None:
    victim = tmp_path / "System32"
    victim.mkdir()
    (victim / "importante.dll").write_bytes(b"del sistema")
    downloads = tmp_path / "Descargas"
    junction(victim, downloads)  # el "virus" cambió su carpeta por un enlace
    with pytest.raises(PathRedirectedError):
        delete_verified(downloads / "importante.dll")
    assert (victim / "importante.dll").read_bytes() == b"del sistema"
    assert real_path_matches(victim) and not real_path_matches(downloads)


def test_delete_verified_normal_and_read_only(tmp_path: Path) -> None:
    f = tmp_path / "malo.exe"
    f.write_bytes(b"x")
    os.chmod(f, stat.S_IREAD)
    delete_verified(f)
    assert not f.exists()
    target = tmp_path / "destino"
    target.mkdir()
    (target / "a.txt").write_bytes(b"a")
    junction(target, tmp_path / "enlace")
    delete_verified(tmp_path / "enlace")  # se borra el enlace, nunca su destino
    assert (target / "a.txt").exists() and not os.path.lexists(tmp_path / "enlace")


def test_system_processes_are_never_touched() -> None:
    assert is_system_process(4) and is_system_process(os.getpid())
    called: list[int] = []

    def kill(pid: int) -> bool:
        called.append(pid)
        return True

    safe_kill = guarded(kill, "terminar")
    assert safe_kill(4) is False and called == []
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(20)"])
    try:
        assert not is_system_process(child.pid)  # proceso de usuario: sí se puede
        assert safe_kill(child.pid) is True and called == [child.pid]
    finally:
        child.kill()
    assert is_under(r"C:\Windows\System32\x.dll", [r"C:\Windows"])
    assert not is_under(r"C:\WindowsApps\x.dll", [r"C:\Windows"])


def test_protected_roots_are_only_reported(
    rt_engine: DetectionEngine, rt_quarantine: QuarantineManager, tmp_path: Path
) -> None:
    system = tmp_path / "Windows"
    system.mkdir()
    exe = system / "falso-positivo.exe"
    exe.write_bytes(FAKE_MALWARE_BYTES)
    handler = ThreatHandler(
        rt_engine, rt_quarantine, ResponsePolicy(protected_roots=(str(system),))
    )
    event = handler.handle_file(str(exe))
    assert event is not None and event.actions == (ThreatAction.REPORTED,)
    assert event.error and "sistema" in event.error
    killed: list[int] = []

    def terminate(pid: int) -> bool:
        killed.append(pid)
        return True

    event = handler.handle_process(99, exe.name, str(exe), terminate)
    assert event is not None and killed == []  # ni se termina
    assert exe.exists() and rt_quarantine.list_entries() == []


def test_quarantine_verified_delete_refuses_redirect(
    shared_conn: sqlite3.Connection, tmp_path: Path
) -> None:
    manager = QuarantineManager(
        shared_conn, tmp_path / "vault", TEST_QUARANTINE_KEY, verified_delete=True
    )
    victim = tmp_path / "victima"
    victim.mkdir()
    (victim / "x.exe").write_bytes(FAKE_MALWARE_BYTES)
    junction(victim, tmp_path / "enlace")
    with pytest.raises(QuarantineError):
        manager.quarantine_file(tmp_path / "enlace" / "x.exe", FAKE_MALWARE_NAME)
    assert (victim / "x.exe").exists() and manager.list_entries() == []
    normal = tmp_path / "normal.exe"
    normal.write_bytes(FAKE_MALWARE_BYTES)
    manager.quarantine_file(normal, FAKE_MALWARE_NAME)
    assert not normal.exists() and len(manager.list_entries()) == 1


def test_strict_decoys_skip_linked_folders(tmp_path: Path) -> None:
    real = tmp_path / "Documentos"
    real.mkdir()
    elsewhere = tmp_path / "otro"
    elsewhere.mkdir()
    junction(elsewhere, tmp_path / "Enlace")
    manager = DecoyManager(tmp_path / "decoys.json", [real, tmp_path / "Enlace"], strict=True)
    created = manager.ensure()
    assert {d.path.parent for d in created} == {real}
    assert list(elsewhere.iterdir()) == []  # nada escrito a través del enlace
    assert manager.remove() == len(DECOY_NAMES)
    assert not any((real / n).exists() for n in DECOY_NAMES)


# =============================================================================
# Tubería
# =============================================================================


def test_pipe_identifies_client_and_rejects_impostors() -> None:
    name = unique_pipe_name()
    seen: list[pipe.ClientInfo] = []

    def handler(request: dict[str, Any], client: pipe.ClientInfo) -> dict[str, Any]:
        seen.append(client)
        return protocol.ok(echo=request)

    server = PipeServer(handler, pipe_name=name)
    server.start()
    try:
        answer = pipe.call({"cmd": "hola", "x": "ñ"}, pipe_name=name)
        assert answer["echo"] == {"cmd": "hola", "x": "ñ"}
        assert seen[0].sid == current_sid() and seen[0].pid == os.getpid()
        with pytest.raises(ServiceError) as wrong:
            pipe.call({"cmd": "x"}, pipe_name=name, verify_server=lambda pid: False)
        assert wrong.value.code == protocol.UNAVAILABLE and len(seen) == 1  # no se envió
        with pytest.raises(ServiceError):  # otro programa no puede "ocupar" la tubería
            PipeServer(handler, pipe_name=name).start()
    finally:
        server.stop()
    with pytest.raises(ServiceError) as gone:
        pipe.call({"cmd": "x"}, pipe_name=name, timeout=1)
    assert gone.value.code == protocol.UNAVAILABLE


def test_pipe_errors_are_reported() -> None:
    name = unique_pipe_name()

    def handler(request: dict[str, Any], client: pipe.ClientInfo) -> dict[str, Any]:
        if request.get("cmd") == "boom":
            raise RuntimeError("fallo")
        raise ServiceError("no permitido", protocol.NEEDS_ADMIN)

    server = PipeServer(handler, pipe_name=name)
    server.start()
    try:
        with pytest.raises(ServiceError) as admin:
            pipe.call({"cmd": "pause"}, pipe_name=name)
        assert admin.value.needs_admin
        with pytest.raises(ServiceError, match="Error interno"):
            pipe.call({"cmd": "boom"}, pipe_name=name)
    finally:
        server.stop()


# =============================================================================
# El servicio (anfitrión) de punta a punta
# =============================================================================


def test_service_detects_quarantines_and_reports(tmp_path: Path) -> None:
    with running_service(tmp_path, system_mode=True) as svc:
        client = ServiceClient(svc.pipe_name, verify=None)
        status = client.status()
        assert status["protecting"] and status["files"]
        assert [Path(p).name for p in status["watched"]] == ["Downloads"]
        (svc.downloads / "malo.exe").write_bytes(FAKE_MALWARE_BYTES)
        events: list[ThreatEvent] = []
        boot, last = "", 0

        def got_event() -> bool:
            nonlocal boot, last
            boot, last, new = client.events(last, boot)
            events.extend(new)
            return bool(events)

        wait_for(got_event)
        assert events[0].actions == (ThreatAction.QUARANTINED,)
        assert not (svc.downloads / "malo.exe").exists()
        assert client.events(last, boot)[2] == []  # no se repiten
        assert len(client.events(0, "otro-arranque")[2]) == 1  # tras reiniciar, todos
        [entry] = client.quarantine_list()
        assert entry.threat_name == FAKE_MALWARE_NAME
        assert client.quarantine_verify(entry.id).id == entry.id
        with pytest.raises(ServiceError) as restore:
            client.quarantine_restore(entry.id)
        assert restore.value.needs_admin
        client.quarantine_delete(entry.id)
        assert client.quarantine_list() == []


def test_service_authorization(tmp_path: Path) -> None:
    with running_service(tmp_path) as svc:
        host = svc.host
        for request in (
            {"cmd": "pause"},
            {"cmd": "set_config", "config": {"realtime_enabled": False}},
            {"cmd": "set_config", "config": {"extra_exclusions": [r"C:\malo"]}},
            {"cmd": "quarantine", "action": "restore", "id": "x"},
            {"cmd": "resolve", "incident_id": "x", "terminate": False},
        ):
            with pytest.raises(ServiceError) as denied:
                host.handle(request, USER)
            assert denied.value.needs_admin, request
        assert host.is_protecting  # nada cambió
        # Reforzar: cualquiera.
        done = host.handle({"cmd": "set_config", "config": {"watch_processes": True}}, USER)
        assert done["changed"] and host.preferences.watch_processes
        # Un administrador sí puede pausar; reanudar, cualquiera.
        assert host.handle({"cmd": "pause"}, ADMIN)["ok"] and not host.is_protecting
        assert host.handle({"cmd": "status"}, USER)["paused"]
        assert host.handle({"cmd": "resume"}, USER)["protecting"]
        assert host.handle({"cmd": "nada"}, USER)["code"] == "bad_request"
        with pytest.raises(ServiceError, match="anti-ransomware"):
            host.handle({"cmd": "resolve", "incident_id": "x"}, USER)


# =============================================================================
# Autoprotección
# =============================================================================


@pytest.mark.skipif(
    running_as_admin(),
    reason="como administrador, el privilegio de depuración se salta los permisos (límite "
    "documentado en service/selfprotect.py)",
)
def test_hardened_process_cannot_be_terminated() -> None:
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    reset: Any = win32security.SetSecurityInfo
    try:
        handle = win32api.OpenProcess(win32con.WRITE_DAC, False, child.pid)
        assert selfprotect.harden_process(handle)
        win32api.CloseHandle(handle)
        with pytest.raises(psutil.AccessDenied):
            psutil.Process(child.pid).kill()
        assert psutil.Process(child.pid).name()  # su nombre sí se puede consultar
        # Limpieza: como dueños (aquí, el usuario de la prueba) devolvemos los permisos.
        # Como servicio, el dueño es SYSTEM y un usuario normal no podría hacerlo.
        handle = win32api.OpenProcess(win32con.WRITE_DAC, False, child.pid)
        reset(
            handle, win32security.SE_KERNEL_OBJECT, win32security.DACL_SECURITY_INFORMATION,
            None, None, None, None,
        )  # fmt: skip
        win32api.CloseHandle(handle)
    finally:
        child.kill()


def test_service_permissions() -> None:
    assert not selfprotect.users_can_stop(selfprotect.SERVICE_SDDL)
    assert selfprotect.users_can_stop("D:(A;;CCLCSWRPWPLORC;;;AU)")
    assert selfprotect.users_can_stop("D:(A;;CCDCLC;;;IU)")  # cambiar su configuración
    assert not selfprotect.users_can_stop("D:(A;;CCLCSWRPWPDTLOCRRC;;;BA)")


def test_install_refuses_user_writable_location(tmp_path: Path) -> None:
    exe = tmp_path / "mikael-service.exe"
    exe.write_bytes(b"MZ")
    with pytest.raises(winservice.ServiceControlError, match="Archivos de programa"):
        winservice.install(exe)
    assert winservice.protected_location(
        Path(r"C:\Program Files\Mikael Antivirus\mikael-service.exe"),
        {"ProgramFiles": r"C:\Program Files"},
    )
    assert not winservice.verify_server(os.getpid())  # no somos el servicio instalado


# =============================================================================
# CLI y elevación
# =============================================================================


def test_cli_service_commands(tmp_path: Path) -> None:
    with running_service(tmp_path) as svc:
        pipe_args = ["--pipe", svc.pipe_name]
        result = runner.invoke(app, ["service", "status", *pipe_args])
        assert result.exit_code == 0, result.output
        assert "activa" in result.output
        report = tmp_path / "report.json"
        result = runner.invoke(app, ["service", "pause", *pipe_args, "--report", str(report)])
        assert result.exit_code == 2  # sin administrador
        assert read_report(report, result.exit_code).ok is False
        config = tmp_path / "config.json"
        config.write_text(json.dumps({"watch_processes": True}), encoding="utf-8")
        result = runner.invoke(app, ["service", "config", "--set", str(config), *pipe_args])
        assert result.exit_code == 0, result.output
        result = runner.invoke(app, ["service", "quarantine", "list", *pipe_args])
        assert "vacía" in result.output


def test_elevation_report(tmp_path: Path) -> None:
    report = tmp_path / "r.json"
    write_report(report, True, "Protección en pausa.")
    assert read_report(report, 0).message == "Protección en pausa."
    assert read_report(tmp_path / "no-existe.json", 3).ok is False
    write_report(None, True, "nada")  # sin archivo: no hace nada
