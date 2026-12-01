"""Rutas del servicio: sus datos (``ProgramData``) y las carpetas de cada usuario.

El servicio corre como SYSTEM, así que ``%USERPROFILE%`` sería el perfil de SYSTEM
(``C:\\Windows\\system32\\config\\systemprofile``). Para vigilar las Descargas, el
Escritorio… de las personas que usan el equipo, se leen sus perfiles del registro
(``ProfileList``) y cada plantilla de ``settings.toml`` se expande para cada uno.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path

from config.settings import APP_DATA_FOLDER
from protection.realtime import expand_watch_paths

SERVICE_NAME = "MikaelAntivirus"
SERVICE_DISPLAY_NAME = "Mikael Antivirus - Protección"
SERVICE_DESCRIPTION = (
    "Protección en tiempo real de Mikael Antivirus: vigila archivos, procesos y ransomware "
    "aunque la ventana esté cerrada."
)
SERVICE_EXE = "mikael-service.exe"
PIPE_NAME = r"\\.\pipe\MikaelAntivirus.Service"
SYSTEM_SID = "S-1-5-18"
PROFILE_LIST_KEY = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"
SERVICE_KEY = "SYSTEM\\CurrentControlSet\\Services\\" + SERVICE_NAME


_PIPE_PREFIX = "\\\\.\\pipe\\"


def normalize_pipe_name(name: str) -> str:
    """Acepta el nombre corto (``mi-prueba``) o el completo (``\\\\.\\pipe\\mi-prueba``)."""
    text = name.strip()
    if text.lower().startswith(_PIPE_PREFIX):
        return text
    return _PIPE_PREFIX + text.lstrip("\\/").removeprefix(".\\pipe\\").removeprefix("pipe\\")


@dataclass(frozen=True, slots=True)
class UserProfile:
    sid: str
    path: Path


ProfileReader = Callable[[], list[tuple[str, str]]]


def machine_data_dir(env: Mapping[str, str] | None = None) -> Path:
    """``%ProgramData%\\MikaelAntivirus``: datos del servicio (base, cuarentena, firmas)."""
    environ = os.environ if env is None else env
    root = environ.get("ProgramData") or r"C:\ProgramData"
    return Path(root) / APP_DATA_FOLDER


def read_profile_list() -> list[tuple[str, str]]:
    """``[(SID, carpeta del perfil)]`` tal como están en el registro."""
    if sys.platform != "win32":
        return []
    import winreg

    result: list[tuple[str, str]] = []
    try:
        root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, PROFILE_LIST_KEY)
    except OSError:
        return result
    with root:
        index = 0
        while True:
            try:
                sid = winreg.EnumKey(root, index)
            except OSError:
                break
            index += 1
            try:
                with winreg.OpenKey(root, sid) as key:
                    raw, _ = winreg.QueryValueEx(key, "ProfileImagePath")
            except OSError:
                continue
            result.append((sid, os.path.expandvars(str(raw))))
    return result


def user_profiles(reader: ProfileReader = read_profile_list) -> list[UserProfile]:
    """Perfiles de personas (cuentas locales o de Microsoft: SID ``S-1-5-21-…``) que
    existen en el disco. Quedan fuera SYSTEM, los servicios y los perfiles borrados."""
    profiles: list[UserProfile] = []
    for sid, folder in reader():
        if not sid.startswith(("S-1-5-21-", "S-1-12-1-")):  # S-1-12-1: cuentas de Entra ID
            continue
        if sid.endswith(".bak"):  # perfil dañado que Windows dejó de lado
            continue
        path = Path(folder)
        if path.is_dir():
            profiles.append(UserProfile(sid, path))
    return profiles


def profile_env(profile: UserProfile, base: Mapping[str, str] | None = None) -> dict[str, str]:
    """Variables de entorno "como si" fuera ese usuario (las de su perfil)."""
    env = dict(os.environ if base is None else base)
    home = str(profile.path)
    local = os.path.join(home, "AppData", "Local")
    env.update(
        {
            "USERPROFILE": home,
            "APPDATA": os.path.join(home, "AppData", "Roaming"),
            "LOCALAPPDATA": local,
            "TEMP": os.path.join(local, "Temp"),
            "TMP": os.path.join(local, "Temp"),
            "OneDrive": os.path.join(home, "OneDrive"),
        }
    )
    return env


_USER_VARS = ("%userprofile%", "%appdata%", "%localappdata%", "%temp%", "%tmp%", "%onedrive%")


def _is_per_user(template: str) -> bool:
    lowered = template.lower()
    return any(var in lowered for var in _USER_VARS)


def expand_for_profiles(
    templates: Iterable[str],
    profiles: Iterable[UserProfile],
    base: Mapping[str, str] | None = None,
) -> list[str]:
    """Expande cada plantilla para cada perfil. Las de todo el equipo (como
    ``%ProgramData%``) se expanden una sola vez."""
    templates = list(templates)
    per_user = [t for t in templates if _is_per_user(t)]
    machine = [t for t in templates if not _is_per_user(t)]
    found: dict[str, str] = {}
    for path in expand_watch_paths(machine, os.environ if base is None else base):
        found.setdefault(os.path.normcase(path), path)
    for profile in profiles:
        for path in expand_watch_paths(per_user, profile_env(profile, base)):
            found.setdefault(os.path.normcase(path), path)
    return list(found.values())


def profile_of(path: str, profiles: Iterable[UserProfile]) -> UserProfile | None:
    """Perfil al que pertenece una ruta (para saber de quién es un archivo)."""
    target = os.path.normcase(os.path.abspath(path))
    for profile in profiles:
        base = os.path.normcase(str(profile.path)).rstrip("\\/")
        if target == base or target.startswith(base + os.sep):
            return profile
    return None
