"""Integración con el administrador de servicios de Windows (SCM).

* ``MikaelService``: lo que ejecuta Windows al arrancar el servicio (``mikael-service.exe``).
* ``run_protection``: el bucle del servicio; también lo usa ``mikael-cli service run``
  para probarlo en una consola sin instalar nada.
* ``install`` / ``uninstall`` / ``start`` / ``stop`` / ``query``: los usa el instalador
  (a través de la CLI, como administrador).
* ``verify_server``: lo usa la app para comprobar que quien responde en la tubería es el
  servicio de verdad.

Seguridad de la instalación: el ejecutable del servicio debe estar en una carpeta que
solo puedan modificar los administradores (Archivos de programa). Si estuviera en una
carpeta del usuario, cualquier programa podría cambiarlo y ejecutarse como SYSTEM.
"""

from __future__ import annotations

import contextlib
import logging
import os
import sys
import threading
import time
from collections.abc import Mapping
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

import psutil
import pywintypes
import servicemanager
import win32con
import win32service
import win32serviceutil
import winerror

from engine.system_safety import is_under, session_of
from service import selfprotect
from service.host import ProtectionHost, machine_settings
from service.paths import (
    PIPE_NAME,
    SERVICE_DESCRIPTION,
    SERVICE_DISPLAY_NAME,
    SERVICE_KEY,
    SERVICE_NAME,
    machine_data_dir,
)
from service.pipe import PipeServer

logger = logging.getLogger(__name__)

STATES = {
    win32service.SERVICE_STOPPED: "detenido",
    win32service.SERVICE_START_PENDING: "iniciándose",
    win32service.SERVICE_STOP_PENDING: "deteniéndose",
    win32service.SERVICE_RUNNING: "en marcha",
    win32service.SERVICE_CONTINUE_PENDING: "reanudándose",
    win32service.SERVICE_PAUSE_PENDING: "pausándose",
    win32service.SERVICE_PAUSED: "pausado",
}


class ServiceControlError(Exception):
    """No se pudo instalar, arrancar o parar el servicio."""


# ---------------------------------------------------------------- ejecución


def setup_logging(data_dir: Path) -> None:
    logs = data_dir / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    handler = RotatingFileHandler(
        logs / "service.log", maxBytes=2 * 1024 * 1024, backupCount=3, encoding="utf-8"
    )
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    root = logging.getLogger()
    root.addHandler(handler)
    root.setLevel(logging.INFO)


def run_protection(
    stop: threading.Event,
    *,
    data_dir: Path | None = None,
    pipe_name: str = PIPE_NAME,
    system_mode: bool = True,
) -> None:
    """Arranca la protección y la tubería y espera a ``stop``."""
    root = data_dir or machine_data_dir()
    report: dict[str, bool] = {}
    if system_mode:
        report["process"] = selfprotect.harden_process()
        report["data"] = selfprotect.secure_data_dir(root)
    host = ProtectionHost(machine_settings(root), system_mode=system_mode)
    host.self_protection = report
    server = PipeServer(host.handle, pipe_name=pipe_name)
    host.start()
    try:
        server.start()
    except Exception:
        host.stop()
        raise
    logger.info("Servicio de protección listo (autoprotección: %s)", report)
    try:
        stop.wait()
    finally:
        server.stop()
        host.stop()
        logger.info("Servicio de protección detenido")


class MikaelService(win32serviceutil.ServiceFramework):
    _svc_name_ = SERVICE_NAME
    _svc_display_name_ = SERVICE_DISPLAY_NAME
    _svc_description_ = SERVICE_DESCRIPTION

    def __init__(self, args: Any) -> None:
        super().__init__(args)
        self._stop = threading.Event()

    def SvcStop(self) -> None:
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        self._stop.set()

    def SvcShutdown(self) -> None:
        self.SvcStop()

    def SvcDoRun(self) -> None:
        setup_logging(machine_data_dir())
        servicemanager.LogInfoMsg(f"{SERVICE_DISPLAY_NAME}: iniciando")
        self.ReportServiceStatus(win32service.SERVICE_RUNNING)
        try:
            run_protection(self._stop)
        except Exception as exc:
            logger.exception("El servicio se detuvo por un error")
            servicemanager.LogErrorMsg(f"{SERVICE_DISPLAY_NAME}: {exc}")
            # Salir con error hace que Windows aplique la recuperación (reiniciarlo).
            os._exit(1)


def service_main() -> None:
    """Punto de entrada de ``mikael-service.exe``."""
    if len(sys.argv) == 1:
        servicemanager.Initialize()
        servicemanager.PrepareToHostSingle(MikaelService)
        servicemanager.StartServiceCtrlDispatcher()  # type: ignore[no-untyped-call]
    else:
        win32serviceutil.HandleCommandLine(MikaelService)


# ---------------------------------------------------------------- consultas


def installed_exe() -> Path | None:
    """Ejecutable registrado del servicio (lo puede leer cualquier usuario)."""
    if sys.platform != "win32":
        return None
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, SERVICE_KEY) as key:
            raw, _ = winreg.QueryValueEx(key, "ImagePath")
    except OSError:
        return None
    text = os.path.expandvars(str(raw)).strip()
    if text.startswith('"'):
        text = text[1 : text.find('"', 1)]
    return Path(text) if text else None


def is_installed() -> bool:
    return installed_exe() is not None


def verify_server(pid: int) -> bool:
    """¿Es ``pid`` el servicio de verdad? Sesión de servicios (0) y el ejecutable
    instalado (en Archivos de programa: solo un administrador puede cambiarlo)."""
    expected = installed_exe()
    if expected is None or session_of(pid) != 0:
        return False
    try:
        exe = psutil.Process(pid).exe()
    except (psutil.Error, OSError):
        return False
    return os.path.normcase(os.path.abspath(exe)) == os.path.normcase(str(expected))


def protected_location(exe: Path, env: Mapping[str, str] | None = None) -> bool:
    environ = os.environ if env is None else env
    roots = [environ.get(n, "") for n in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432")]
    return is_under(str(exe), [r for r in roots if r])


# ---------------------------------------------------------------- control


def _scm(access: int = win32service.SC_MANAGER_CONNECT) -> Any:
    try:
        return win32service.OpenSCManager(None, None, access)
    except pywintypes.error as exc:
        raise ServiceControlError(
            f"No se pudo abrir el administrador de servicios: {exc.strerror}"
        ) from exc


def _open(access: int) -> Any:
    scm = _scm()
    try:
        return win32service.OpenService(scm, SERVICE_NAME, access)
    except pywintypes.error as exc:
        if exc.winerror == winerror.ERROR_SERVICE_DOES_NOT_EXIST:
            raise ServiceControlError("El servicio no está instalado.") from exc
        raise ServiceControlError(f"No se pudo abrir el servicio: {exc.strerror}") from exc
    finally:
        win32service.CloseServiceHandle(scm)


def install(exe: Path) -> None:
    """Instala (o actualiza) el servicio y aplica la autoprotección. Requiere administrador."""
    if not exe.is_file():
        raise ServiceControlError(f"No existe {exe}")
    if not protected_location(exe):
        raise ServiceControlError(
            f"{exe} no está en Archivos de programa: un servicio de SYSTEM nunca debe "
            "ejecutar un programa que un usuario normal pueda modificar."
        )
    scm = _scm(win32service.SC_MANAGER_ALL_ACCESS)
    command = f'"{exe}"'
    try:
        try:
            service = win32service.CreateService(
                scm, SERVICE_NAME, SERVICE_DISPLAY_NAME, win32service.SERVICE_ALL_ACCESS,
                win32service.SERVICE_WIN32_OWN_PROCESS, win32service.SERVICE_AUTO_START,
                win32service.SERVICE_ERROR_NORMAL, command, None, False, None, None, None,
            )  # fmt: skip
        except pywintypes.error as exc:
            if exc.winerror != winerror.ERROR_SERVICE_EXISTS:
                raise ServiceControlError(
                    f"No se pudo instalar el servicio: {exc.strerror}"
                ) from exc
            service = win32service.OpenService(scm, SERVICE_NAME, win32service.SERVICE_ALL_ACCESS)
            win32service.ChangeServiceConfig(
                service, win32service.SERVICE_NO_CHANGE, win32service.SERVICE_AUTO_START,
                win32service.SERVICE_NO_CHANGE, command, None, False, None, None, None,
                SERVICE_DISPLAY_NAME,
            )  # fmt: skip
        try:
            win32service.ChangeServiceConfig2(
                service, win32service.SERVICE_CONFIG_DESCRIPTION, SERVICE_DESCRIPTION
            )
            selfprotect.harden_service(service)
        finally:
            win32service.CloseServiceHandle(service)
    finally:
        win32service.CloseServiceHandle(scm)
    selfprotect.secure_data_dir(machine_data_dir())


def uninstall() -> None:
    with contextlib.suppress(ServiceControlError):
        stop()
    service = _open(win32con.DELETE)
    try:
        win32service.DeleteService(service)
    except pywintypes.error as exc:
        raise ServiceControlError(f"No se pudo desinstalar: {exc.strerror}") from exc
    finally:
        win32service.CloseServiceHandle(service)


def query() -> str | None:
    """Estado del servicio en palabras (``None`` si no está instalado)."""
    try:
        service = _open(win32service.SERVICE_QUERY_STATUS)
    except ServiceControlError:
        return None
    try:
        state = win32service.QueryServiceStatus(service)[1]
    finally:
        win32service.CloseServiceHandle(service)
    return STATES.get(state, str(state))


def _wait_for(service: Any, state: int, timeout: float) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if win32service.QueryServiceStatus(service)[1] == state:
            return
        time.sleep(0.25)
    raise ServiceControlError(f"El servicio no llegó a «{STATES.get(state, state)}» a tiempo")


def start(timeout: float = 30.0) -> None:
    """Arranca el servicio (los usuarios normales también pueden: no debilita nada)."""
    service = _open(win32service.SERVICE_START | win32service.SERVICE_QUERY_STATUS)
    try:
        try:
            win32service.StartService(service, None)
        except pywintypes.error as exc:
            if exc.winerror != winerror.ERROR_SERVICE_ALREADY_RUNNING:
                raise ServiceControlError(f"No se pudo arrancar: {exc.strerror}") from exc
        _wait_for(service, win32service.SERVICE_RUNNING, timeout)
    finally:
        win32service.CloseServiceHandle(service)


def stop(timeout: float = 30.0) -> None:
    """Detiene el servicio (solo un administrador tiene permiso)."""
    service = _open(win32service.SERVICE_STOP | win32service.SERVICE_QUERY_STATUS)
    try:
        try:
            win32service.ControlService(service, win32service.SERVICE_CONTROL_STOP)
        except pywintypes.error as exc:
            if exc.winerror != winerror.ERROR_SERVICE_NOT_ACTIVE:
                raise ServiceControlError(f"No se pudo detener: {exc.strerror}") from exc
        _wait_for(service, win32service.SERVICE_STOPPED, timeout)
    finally:
        win32service.CloseServiceHandle(service)


def service_security() -> tuple[str, bool] | None:
    """``(SDDL, ¿los usuarios pueden pararlo?)`` o ``None`` si no se pudo leer."""
    try:
        service = _open(win32con.READ_CONTROL)
    except ServiceControlError:
        return None
    try:
        sddl = selfprotect.service_sddl(service)
    except pywintypes.error:
        return None
    finally:
        win32service.CloseServiceHandle(service)
    return sddl, selfprotect.users_can_stop(sddl)
