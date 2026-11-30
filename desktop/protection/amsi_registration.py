"""Instalar, desinstalar y consultar el proveedor AMSI en Windows.

Registrar un proveedor AMSI exige permisos de **administrador**: Windows solo lo busca
en HKLM (configuración del equipo), nunca en la del usuario. Pasos de ``install``:

1. Copiar ``MikaelAmsi.dll`` (64 y 32 bits) a ``%ProgramFiles%\\Mikael Antivirus\\AMSI``.
   La app se instala POR USUARIO, en una carpeta que cualquier programa del usuario
   puede modificar. Si la DLL se cargara desde ahí, un malware sin privilegios podría
   cambiarla y ejecutarse dentro de un PowerShell de administrador. Archivos de
   programa solo la pueden modificar los administradores.
2. Registrar el objeto COM (``HKLM\\SOFTWARE\\Classes\\CLSID\\{...}``) y el proveedor
   (``HKLM\\SOFTWARE\\Microsoft\\AMSI\\Providers\\{...}``) en la vista de 64 bits y en la
   de 32 bits (Windows las separa: los programas de 32 bits leen la suya).

Si una DLL está en uso (cargada en un PowerShell abierto) no se puede borrar ni
sobrescribir, pero sí renombrar: se renombra y se programa su borrado al reiniciar.
"""

from __future__ import annotations

import contextlib
import ctypes
import hashlib
import logging
import os
import shutil
import uuid
import winreg
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path

from config.settings import DESKTOP_DIR

logger = logging.getLogger(__name__)

# El mismo valor que CLSID_MikaelAmsiProvider en native/amsi/src/guids.h. NUNCA cambia.
AMSI_CLSID = "{5D3A9C47-8E21-4F6B-9B0D-2C7E41A86F13}"
PROVIDER_NAME = "Mikael Antivirus"
DLL_NAME = "MikaelAmsi.dll"
ARCHITECTURES = ("x64", "x86")
FEATURE_BITS_KEY = r"SOFTWARE\Microsoft\AMSI"
SIGNATURE_CHECK_ENABLED = 0x2  # FeatureBits: Windows exige DLLs firmadas (Authenticode)
_MOVEFILE_DELAY_UNTIL_REBOOT = 0x4


class AmsiRegistrationError(Exception):
    """No se pudo instalar o desinstalar el proveedor."""


@dataclass(frozen=True, slots=True)
class RegistryView:
    """Dónde se registra el proveedor de una arquitectura.

    En el equipo real: ``HKLM\\SOFTWARE`` con la vista de 64 o de 32 bits. Las pruebas
    usan una rama temporal de HKCU (no necesitan ser administrador).
    """

    arch: str
    hive: int
    root: str
    access: int

    @property
    def clsid_key(self) -> str:
        return rf"{self.root}\Classes\CLSID\{AMSI_CLSID}"

    @property
    def server_key(self) -> str:
        return rf"{self.clsid_key}\InprocServer32"

    @property
    def provider_key(self) -> str:
        return rf"{self.root}\Microsoft\AMSI\Providers\{AMSI_CLSID}"


SYSTEM_VIEWS = (
    RegistryView("x64", winreg.HKEY_LOCAL_MACHINE, "SOFTWARE", winreg.KEY_WOW64_64KEY),
    RegistryView("x86", winreg.HKEY_LOCAL_MACHINE, "SOFTWARE", winreg.KEY_WOW64_32KEY),
)


@dataclass(frozen=True, slots=True)
class ProviderStatus:
    arch: str
    registered: bool  # existe la clave en AMSI\Providers
    dll_path: Path | None  # la que figura en InprocServer32
    dll_exists: bool

    @property
    def ok(self) -> bool:
        return self.registered and self.dll_exists


# ---------------------------------------------------------------- rutas


def bundled_dll(arch: str, base: Path = DESKTOP_DIR) -> Path | None:
    """DLL que trae la app: en la versión instalada (``amsi/<arch>``) o recién compilada
    en desarrollo (``native/amsi/out/<arch>``)."""
    for candidate in (
        base / "amsi" / arch / DLL_NAME,
        base / "native" / "amsi" / "out" / arch / DLL_NAME,
    ):
        if candidate.is_file():
            return candidate
    return None


def install_dir(env: Mapping[str, str] | None = None) -> Path:
    """``C:\\Program Files\\Mikael Antivirus\\AMSI`` (siempre la de 64 bits)."""
    environ = os.environ if env is None else env
    program_files = (
        environ.get("ProgramW6432") or environ.get("ProgramFiles") or r"C:\Program Files"
    )
    return Path(program_files) / "Mikael Antivirus" / "AMSI"


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


# ---------------------------------------------------------------- registro


def _read_default(view: RegistryView, key: str) -> str | None:
    try:
        with winreg.OpenKey(view.hive, key, 0, winreg.KEY_READ | view.access) as handle:
            value, _type = winreg.QueryValueEx(handle, "")
            return str(value)
    except FileNotFoundError:
        return None


def provider_status(view: RegistryView) -> ProviderStatus:
    registered = _read_default(view, view.provider_key) is not None
    server = _read_default(view, view.server_key)
    dll_path = Path(server) if server else None
    return ProviderStatus(
        arch=view.arch,
        registered=registered,
        dll_path=dll_path,
        dll_exists=bool(dll_path and dll_path.is_file()),
    )


def _set_values(view: RegistryView, key: str, values: Mapping[str, str]) -> None:
    with winreg.CreateKeyEx(view.hive, key, 0, winreg.KEY_WRITE | view.access) as handle:
        for name, value in values.items():
            winreg.SetValueEx(handle, name, 0, winreg.REG_SZ, value)


def register(view: RegistryView, dll_path: Path) -> None:
    try:
        _set_values(view, view.clsid_key, {"": PROVIDER_NAME})
        # "Both": la DLL admite llamadas desde cualquier hilo (lo exige AMSI).
        _set_values(view, view.server_key, {"": str(dll_path), "ThreadingModel": "Both"})
        _set_values(view, view.provider_key, {"": PROVIDER_NAME})
    except PermissionError as exc:
        raise AmsiRegistrationError(
            "Windows no dejó escribir en el registro: ejecuta como administrador."
        ) from exc
    except OSError as exc:
        raise AmsiRegistrationError(
            f"No se pudo registrar el proveedor ({view.arch}): {exc}"
        ) from exc


def unregister(view: RegistryView) -> bool:
    """Borra las claves del proveedor. Devuelve ``True`` si había algo que borrar."""
    removed = False
    for key in (view.provider_key, view.server_key, view.clsid_key):  # de hija a madre
        try:
            winreg.DeleteKeyEx(view.hive, key, view.access, 0)
            removed = True
        except FileNotFoundError:
            continue
        except PermissionError as exc:
            raise AmsiRegistrationError(
                "Windows no dejó borrar las claves del registro: ejecuta como administrador."
            ) from exc
    return removed


def signature_check_enabled(
    hive: int = winreg.HKEY_LOCAL_MACHINE, key: str = FEATURE_BITS_KEY
) -> bool:
    """``True`` si Windows exige proveedores firmados (``FeatureBits = 0x2``).

    Por defecto no lo exige. Nuestra DLL no está firmada: si esto está activado,
    Windows no la cargará.
    """
    try:
        with winreg.OpenKey(hive, key, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as handle:
            value, _type = winreg.QueryValueEx(handle, "FeatureBits")
    except OSError:
        return False
    return isinstance(value, int) and bool(value & SIGNATURE_CHECK_ENABLED)


# ---------------------------------------------------------------- archivos


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _delete_on_reboot(path: Path) -> bool:
    try:
        ok = ctypes.windll.kernel32.MoveFileExW(str(path), None, _MOVEFILE_DELAY_UNTIL_REBOOT)
    except (AttributeError, OSError):
        return False
    return bool(ok)


def _retire(path: Path) -> str | None:
    """Borra ``path``; si está en uso, lo renombra y programa el borrado al reiniciar.
    Devuelve un aviso para el usuario, o ``None`` si se borró al momento."""
    try:
        path.unlink()
        return None
    except FileNotFoundError:
        return None
    except PermissionError:
        old = path.with_name(f"{path.stem}.{uuid.uuid4().hex[:8]}.old")
        os.replace(path, old)  # un archivo cargado no se borra, pero sí se renombra
        if _delete_on_reboot(old):
            return f"{path.name} está en uso; se eliminará al reiniciar Windows."
        return f"{path.name} está en uso; quedó como {old.name} (bórralo tras reiniciar)."


def _clean_leftovers(folder: Path) -> None:
    for leftover in folder.glob("*.old"):
        # Si sigue en uso, ya está programado para borrarse al reiniciar.
        with contextlib.suppress(OSError):
            leftover.unlink()


def install_file(source: Path, target: Path) -> str | None:
    """Copia ``source`` a ``target`` aunque la versión anterior esté en uso."""
    target.parent.mkdir(parents=True, exist_ok=True)
    _clean_leftovers(target.parent)
    temporary = target.with_name(target.name + ".new")
    shutil.copyfile(source, temporary)
    notice: str | None = None
    try:
        os.replace(temporary, target)
    except PermissionError:
        notice = _retire(target)
        os.replace(temporary, target)
    if _sha256(source) != _sha256(target):
        raise AmsiRegistrationError(f"La copia de {target} no coincide con el original")
    return notice


# ---------------------------------------------------------------- instalar


@dataclass(frozen=True, slots=True)
class InstallReport:
    installed: tuple[tuple[str, Path], ...]  # (arquitectura, ruta de la DLL)
    missing: tuple[str, ...]  # arquitecturas sin DLL disponible
    notices: tuple[str, ...]


def _require_admin(admin_check: Callable[[], bool]) -> None:
    if not admin_check():
        raise AmsiRegistrationError(
            "Hace falta ser administrador: abre la terminal con 'Ejecutar como administrador'."
        )


def install(
    *,
    views: Iterable[RegistryView] = SYSTEM_VIEWS,
    target_dir: Path | None = None,
    source_for: Callable[[str], Path | None] = bundled_dll,
    admin_check: Callable[[], bool] = is_admin,
) -> InstallReport:
    """Copia las DLL a una carpeta protegida y las registra.

    Raises:
        AmsiRegistrationError: sin permisos, sin ninguna DLL o si algo falla.
    """
    _require_admin(admin_check)
    folder = target_dir or install_dir()
    installed: list[tuple[str, Path]] = []
    missing: list[str] = []
    notices: list[str] = []
    for view in views:
        source = source_for(view.arch)
        if source is None:
            missing.append(view.arch)
            continue
        target = folder / view.arch / DLL_NAME
        try:
            notice = install_file(source, target)
        except OSError as exc:
            raise AmsiRegistrationError(f"No se pudo copiar la DLL a {target}: {exc}") from exc
        if notice:
            notices.append(notice)
        register(view, target)
        installed.append((view.arch, target))
        logger.info("Proveedor AMSI (%s) registrado: %s", view.arch, target)
    if not installed:
        raise AmsiRegistrationError(
            "No se encontró MikaelAmsi.dll. En desarrollo, compílala con native\\amsi\\build.ps1."
        )
    return InstallReport(tuple(installed), tuple(missing), tuple(notices))


def uninstall(
    *,
    views: Iterable[RegistryView] = SYSTEM_VIEWS,
    target_dir: Path | None = None,
    admin_check: Callable[[], bool] = is_admin,
) -> tuple[bool, tuple[str, ...]]:
    """Quita el registro y las DLL. Devuelve (había algo instalado, avisos)."""
    _require_admin(admin_check)
    views = tuple(views)
    folder = target_dir or install_dir()
    found = False
    notices: list[str] = []
    for view in views:
        status = provider_status(view)
        found = unregister(view) or found
        candidates = {folder / view.arch / DLL_NAME}
        if status.dll_path is not None and status.dll_path.parent.parent == folder:
            candidates.add(status.dll_path)  # solo dentro de NUESTRA carpeta
        for dll in candidates:
            if not dll.exists():
                continue
            found = True
            try:
                notice = _retire(dll)
            except OSError as exc:
                raise AmsiRegistrationError(f"No se pudo borrar {dll}: {exc}") from exc
            if notice:
                notices.append(notice)
    for sub in [*(folder / v.arch for v in views), folder, folder.parent]:
        with contextlib.suppress(OSError):
            sub.rmdir()  # solo si quedó vacía
    return found, tuple(notices)
