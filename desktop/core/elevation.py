"""Ejecutar la CLI con permisos de administrador (pasando por la pantalla de UAC).

Las órdenes que debilitan la protección exigen un administrador "elevado" (ver
``service.protocol``). La app no se ejecuta elevada, así que cuando el servicio
responde ``needs_admin`` lanza ``mikael-cli`` con el verbo ``runas``: Windows muestra
la pantalla de UAC y, si la persona acepta, la CLI repite la orden ya elevada.

La CLI escribe el resultado en un archivo JSON (``--report``) para que la app pueda
mostrar el mensaje exacto.
"""

from __future__ import annotations

import contextlib
import json
import os
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from config.settings import DESKTOP_DIR, is_frozen

ERROR_CANCELLED = 1223  # la persona pulsó "No" en la pantalla de UAC
DEFAULT_TIMEOUT_MS = 5 * 60 * 1000


class ElevationError(Exception):
    def __init__(self, message: str, cancelled: bool = False) -> None:
        super().__init__(message)
        self.cancelled = cancelled


@dataclass(frozen=True, slots=True)
class ElevatedResult:
    ok: bool
    message: str
    exit_code: int


def cli_command() -> list[str]:
    """Cómo invocar la CLI: el .exe instalado o ``python main.py`` en desarrollo."""
    if is_frozen():
        return [str(Path(sys.executable).parent / "mikael-cli.exe")]
    python = Path(sys.executable)
    console = python.with_name("python.exe")  # pythonw.exe no tiene consola
    return [str(console if console.exists() else python), str(DESKTOP_DIR / "main.py")]


def run_elevated_cli(args: list[str], timeout_ms: int = DEFAULT_TIMEOUT_MS) -> ElevatedResult:
    """Ejecuta ``mikael-cli <args> --report <archivo>`` como administrador y espera.

    Raises:
        ElevationError: si la persona cancela la UAC o Windows no puede lanzarlo.
    """
    if sys.platform != "win32":
        raise ElevationError("Solo disponible en Windows")
    import pywintypes
    import win32event
    import win32process
    from win32com.shell import shell, shellcon

    command = cli_command()
    descriptor, name = tempfile.mkstemp(prefix="mikael-", suffix=".json")
    os.close(descriptor)
    report = Path(name)
    params = subprocess.list2cmdline([*command[1:], *args, "--report", str(report)])
    try:
        try:
            info = shell.ShellExecuteEx(
                fMask=shellcon.SEE_MASK_NOCLOSEPROCESS | shellcon.SEE_MASK_NO_CONSOLE,
                lpVerb="runas",
                lpFile=command[0],
                lpParameters=params,
                nShow=0,  # SW_HIDE
            )
        except pywintypes.error as exc:
            if exc.winerror == ERROR_CANCELLED:
                raise ElevationError(
                    "Cancelado: no se dieron permisos de administrador.", cancelled=True
                ) from exc
            raise ElevationError(
                f"No se pudieron pedir permisos de administrador: {exc.strerror}"
            ) from exc
        process = info["hProcess"]
        try:
            if win32event.WaitForSingleObject(process, timeout_ms) != win32event.WAIT_OBJECT_0:
                raise ElevationError("La orden de administrador tardó demasiado.")
            code = int(win32process.GetExitCodeProcess(process))
        finally:
            process.Close()
        return read_report(report, code)
    finally:
        report.unlink(missing_ok=True)


def read_report(report: Path, code: int) -> ElevatedResult:
    try:
        data = json.loads(report.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = {}
    if not isinstance(data, dict):
        data = {}
    ok = bool(data.get("ok", code == 0))
    message = str(data.get("message") or ("Hecho." if ok else f"Falló (código {code})."))
    return ElevatedResult(ok, message, code)


def write_report(path: Path | None, ok: bool, message: str) -> None:
    """Lo usa la CLI elevada para devolver el resultado a la app."""
    if path is None:
        return
    with contextlib.suppress(OSError):
        path.write_text(json.dumps({"ok": ok, "message": message}, ensure_ascii=False), "utf-8")
