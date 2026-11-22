"""Iniciar Mikael Antivirus con Windows.

Se usa la clave ``HKEY_CURRENT_USER\\...\\CurrentVersion\\Run`` del usuario actual: es el
mecanismo estándar de Windows para abrir programas al iniciar sesión y no requiere
permisos de administrador. La app arranca con ``--minimized`` (directa a la bandeja).

Solo tiene sentido con la app INSTALADA (un .exe). En desarrollo el ejecutable es
``python.exe``, así que la opción se muestra desactivada.

El instalador (Inno Setup) crea y borra esta misma entrada; desde Configuración el
usuario puede activarla o quitarla cuando quiera.
"""

from __future__ import annotations

import sys
from pathlib import Path

from config.settings import is_frozen

RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
VALUE_NAME = "MikaelAntivirus"


class AutostartError(Exception):
    """No se pudo leer o cambiar el registro."""


def is_supported() -> bool:
    return sys.platform == "win32" and is_frozen()


def command_for(exe: Path) -> str:
    """Comando que se registra: ruta entre comillas (puede tener espacios) + bandeja."""
    return f'"{exe}" --minimized'


if sys.platform == "win32":
    import winreg

    def is_enabled(key_path: str = RUN_KEY, value_name: str = VALUE_NAME) -> bool:
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path) as key:
                winreg.QueryValueEx(key, value_name)
        except FileNotFoundError:
            return False
        except OSError as exc:
            raise AutostartError(f"No se pudo leer el registro: {exc}") from exc
        return True

    def enable(exe: Path, key_path: str = RUN_KEY, value_name: str = VALUE_NAME) -> None:
        try:
            with winreg.CreateKeyEx(
                winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_SET_VALUE
            ) as key:
                winreg.SetValueEx(key, value_name, 0, winreg.REG_SZ, command_for(exe))
        except OSError as exc:
            raise AutostartError(f"No se pudo escribir en el registro: {exc}") from exc

    def disable(key_path: str = RUN_KEY, value_name: str = VALUE_NAME) -> None:
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_SET_VALUE) as key:
                winreg.DeleteValue(key, value_name)
        except FileNotFoundError:
            return  # ya estaba desactivado
        except OSError as exc:
            raise AutostartError(f"No se pudo escribir en el registro: {exc}") from exc

    def registered_command(key_path: str = RUN_KEY, value_name: str = VALUE_NAME) -> str | None:
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path) as key:
                value, _type = winreg.QueryValueEx(key, value_name)
        except FileNotFoundError:
            return None
        return str(value)

else:  # pragma: no cover - el antivirus es solo para Windows

    def is_enabled(key_path: str = RUN_KEY, value_name: str = VALUE_NAME) -> bool:
        return False

    def enable(exe: Path, key_path: str = RUN_KEY, value_name: str = VALUE_NAME) -> None:
        raise AutostartError("Solo disponible en Windows")

    def disable(key_path: str = RUN_KEY, value_name: str = VALUE_NAME) -> None:
        return None

    def registered_command(key_path: str = RUN_KEY, value_name: str = VALUE_NAME) -> str | None:
        return None


def current_executable() -> Path:
    """El .exe de la app instalada (``MikaelAntivirus.exe``)."""
    return Path(sys.executable).resolve()
