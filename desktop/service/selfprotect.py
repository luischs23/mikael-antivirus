"""Autoprotección del servicio (en modo usuario, sin controlador del núcleo).

Qué se consigue:

* **El servicio no se puede detener sin ser administrador.** Su lista de permisos
  permite a los usuarios consultarlo y arrancarlo, pero no pararlo, pausarlo ni
  cambiar su configuración.
* **Se reinicia solo si se cae:** acciones de recuperación (5 s, 10 s, 30 s).
* **El proceso no se puede terminar ni manipular** desde programas normales: su lista
  de permisos solo deja a los demás consultar su nombre y esperar a que termine.
* **Sus datos** (``ProgramData\\MikaelAntivirus``: base de datos, cuarentena, clave) solo
  los pueden tocar SYSTEM y los administradores.

Límite honesto: un programa que ya es administrador puede saltarse todo esto (por
ejemplo con el privilegio de depuración). Impedirlo de verdad exige un controlador del
núcleo firmado por Microsoft y el modo "proceso protegido" (ELAM/PPL), fuera del alcance
de este proyecto.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import pywintypes
import win32api
import win32security
import win32service

logger = logging.getLogger(__name__)

# Los tipos de pywin32 no admiten None en propietario/grupo/SACL, aunque la API sí.
_set_security: Any = win32security.SetSecurityInfo

# Proceso: SYSTEM todo; administradores consultar (nombre) + leer permisos + esperar;
# usuarios consultar + esperar. (0x1000 = PROCESS_QUERY_LIMITED_INFORMATION,
# 0x100000 = SYNCHRONIZE, 0x20000 = READ_CONTROL.)
PROCESS_SDDL = "D:P(A;;0x1FFFFF;;;SY)(A;;0x121000;;;BA)(A;;0x101000;;;AU)"
# Servicio: SYSTEM y administradores como siempre; usuarios consultar, arrancar e
# interrogar (pero NO parar: falta WP; ni pausar: DT; ni cambiar config: DC).
SERVICE_SDDL = (
    "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)"
    "(A;;CCLCSWRPLORC;;;IU)(A;;CCLCSWRPLORC;;;SU)(A;;CCLCSWRPLORC;;;AU)"
)
# Datos: solo SYSTEM y administradores (heredable a lo que haya dentro).
DATA_SDDL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
RESTART_DELAYS_MS = (5_000, 10_000, 30_000)
RESET_FAILURES_AFTER = 24 * 3600
_USER_TRUSTEES = ("AU", "IU", "BU", "WD", "SU")


def _descriptor(sddl: str) -> Any:
    return win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
        sddl, win32security.SDDL_REVISION_1
    )


def harden_process(handle: Any = None) -> bool:
    """Aplica la lista de permisos protegida al proceso (por defecto, el actual)."""
    target = handle if handle is not None else win32api.GetCurrentProcess()
    try:
        _set_security(
            target,
            win32security.SE_KERNEL_OBJECT,
            win32security.DACL_SECURITY_INFORMATION
            | win32security.PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            _descriptor(PROCESS_SDDL).GetSecurityDescriptorDacl(),
            None,
        )
    except pywintypes.error as exc:
        logger.error("No se pudo proteger el proceso: %s", exc.strerror)
        return False
    return True


def secure_data_dir(path: Path) -> bool:
    """Solo SYSTEM y administradores pueden leer o cambiar los datos del servicio."""
    path.mkdir(parents=True, exist_ok=True)
    try:
        win32security.SetNamedSecurityInfo(
            str(path),
            win32security.SE_FILE_OBJECT,
            win32security.DACL_SECURITY_INFORMATION
            | win32security.PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            _descriptor(DATA_SDDL).GetSecurityDescriptorDacl(),
            None,
        )
    except pywintypes.error as exc:
        logger.error("No se pudieron proteger los datos en %s: %s", path, exc.strerror)
        return False
    return True


def harden_service(service: Any) -> None:
    """Permisos y recuperación del servicio (``service``: handle de ``OpenService``)."""
    win32service.SetServiceObjectSecurity(
        service, win32security.DACL_SECURITY_INFORMATION, _descriptor(SERVICE_SDDL)
    )
    win32service.ChangeServiceConfig2(
        service,
        win32service.SERVICE_CONFIG_FAILURE_ACTIONS,
        {
            "ResetPeriod": RESET_FAILURES_AFTER,
            "RebootMsg": None,
            "Command": None,
            "Actions": [(win32service.SC_ACTION_RESTART, delay) for delay in RESTART_DELAYS_MS],
        },
    )
    # Reiniciar también si se para con un código de error (no solo si "se cuelga").
    win32service.ChangeServiceConfig2(
        service, win32service.SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, True
    )


def users_can_stop(sddl: str) -> bool:
    """¿Da esta lista de permisos de servicio el derecho de PARAR a usuarios normales?"""
    for ace in sddl.split("(")[1:]:
        fields = ace.rstrip(")").split(";")
        if len(fields) >= 6 and fields[0] == "A" and fields[5] in _USER_TRUSTEES:
            rights = fields[2]
            if "WP" in rights or "DT" in rights or "DC" in rights:
                return True
    return False


def service_sddl(service: Any) -> str:
    descriptor = win32service.QueryServiceObjectSecurity(
        service, win32security.DACL_SECURITY_INFORMATION
    )
    return str(
        win32security.ConvertSecurityDescriptorToStringSecurityDescriptor(
            descriptor, win32security.SDDL_REVISION_1, win32security.DACL_SECURITY_INFORMATION
        )
    )
