"""Servicios de ESTE equipo que esperan conexiones desde la red (puertos abiertos).

Solo se mira el propio PC (``psutil.net_connections``): qué programa escucha en qué
puerto. Un puerto abierto solo a ``127.0.0.1`` es interno y no importa; uno abierto a
toda la red (``0.0.0.0`` o la IP del equipo) lo puede alcanzar cualquiera conectado al
mismo Wi-Fi. Algunos servicios son objetivo habitual de ataques (Escritorio remoto,
VNC, Telnet, bases de datos…).
"""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any

import psutil

from network.models import Finding, Severity

ConnectionLister = Callable[[], Iterable[Any]]
ProcessNamer = Callable[[int | None], str]


@dataclass(frozen=True, slots=True)
class RiskyService:
    name: str
    why: str
    severity: Severity
    advice: str


_DB_WHY = "es una base de datos accesible desde la red"
_DB_ADVICE = (
    "Si es un programa de desarrollo, configúralo para escuchar solo en 127.0.0.1. "
    "Si no sabes qué es, desinstálalo."
)
RISKY_PORTS: dict[int, RiskyService] = {
    23: RiskyService(
        "Telnet",
        "envía todo, incluidas las contraseñas, sin cifrar",
        Severity.DANGER,
        "Desactívalo: Telnet ya no es seguro. Usa SSH si necesitas acceso remoto.",
    ),
    21: RiskyService(
        "FTP",
        "envía archivos y contraseñas sin cifrar",
        Severity.WARNING,
        "Si no lo usas, ciérralo. Si lo necesitas, usa SFTP o FTPS.",
    ),
    3389: RiskyService(
        "Escritorio remoto (RDP)",
        "es el blanco favorito de los ataques que prueban contraseñas",
        Severity.WARNING,
        "Si no lo usas: Configuración > Sistema > Escritorio remoto > Desactivado.",
    ),
    5900: RiskyService(
        "VNC (control remoto)",
        "permite controlar el equipo y muchas instalaciones usan contraseñas débiles",
        Severity.WARNING,
        "Si no lo usas, desinstala el servidor VNC. Si lo usas, pon una contraseña fuerte.",
    ),
    5985: RiskyService(
        "Administración remota de Windows (WinRM)",
        "permite ejecutar órdenes en el equipo a distancia",
        Severity.WARNING,
        "Si no administras este equipo a distancia, desactívalo (Disable-PSRemoting).",
    ),
    3306: RiskyService("MySQL", _DB_WHY, Severity.WARNING, _DB_ADVICE),
    5432: RiskyService("PostgreSQL", _DB_WHY, Severity.WARNING, _DB_ADVICE),
    1433: RiskyService("SQL Server", _DB_WHY, Severity.WARNING, _DB_ADVICE),
    27017: RiskyService("MongoDB", _DB_WHY, Severity.WARNING, _DB_ADVICE),
    6379: RiskyService("Redis", _DB_WHY, Severity.WARNING, _DB_ADVICE),
    445: RiskyService(
        "Carpetas compartidas (SMB)",
        "es normal en Windows, pero en una red pública no debería estar accesible",
        Severity.INFO,
        "En redes públicas (café, aeropuerto) marca la red como «Pública» en Windows: el "
        "firewall bloquea este puerto.",
    ),
}
RISKY_PORTS[5901] = RISKY_PORTS[5902] = RISKY_PORTS[5900]
RISKY_PORTS[5986] = RISKY_PORTS[5985]


@dataclass(frozen=True, slots=True)
class ListeningPort:
    port: int
    address: str
    pid: int | None
    process: str

    @property
    def exposed(self) -> bool:
        """``True`` si se puede alcanzar desde otros equipos (no solo desde este)."""
        try:
            return not ipaddress.ip_address(self.address.split("%")[0]).is_loopback
        except ValueError:
            return True


def process_name(pid: int | None) -> str:
    if not pid:
        return "Sistema"
    try:
        return str(psutil.Process(pid).name())
    except (psutil.Error, OSError):
        return f"PID {pid}"


def tcp_connections() -> Iterable[Any]:
    try:
        return psutil.net_connections(kind="tcp")
    except (psutil.Error, OSError):
        return []


def listening_ports(
    connections: ConnectionLister = tcp_connections, namer: ProcessNamer = process_name
) -> list[ListeningPort]:
    ports: dict[tuple[int, str], ListeningPort] = {}
    for c in connections():
        if c.status != psutil.CONN_LISTEN or not c.laddr:
            continue
        if c.family not in (socket.AF_INET, socket.AF_INET6):
            continue
        key = (c.laddr.port, c.laddr.ip)
        if key not in ports:
            ports[key] = ListeningPort(c.laddr.port, c.laddr.ip, c.pid, namer(c.pid))
    return sorted(ports.values(), key=lambda p: (p.port, p.address))


def assess_ports(ports: list[ListeningPort]) -> list[Finding]:
    exposed = [p for p in ports if p.exposed]
    findings: list[Finding] = []
    seen: set[str] = set()
    for p in exposed:
        service = RISKY_PORTS.get(p.port)
        if service is None or service.name in seen:
            continue
        seen.add(service.name)
        findings.append(
            Finding(
                "ports",
                service.severity,
                f"{service.name} está abierto a la red (puerto {p.port})",
                f"Programa: {p.process}. Es un riesgo porque {service.why}.",
                service.advice,
            )
        )
    if not any(f.severity >= Severity.WARNING for f in findings):
        findings.insert(
            0,
            Finding(
                "ports",
                Severity.OK,
                "Ningún servicio peligroso abierto a la red",
                f"Hay {len({p.port for p in exposed})} puerto(s) accesible(s) desde la red, "
                "todos habituales.",
            ),
        )
    return findings
