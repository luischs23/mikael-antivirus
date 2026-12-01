"""Inspector de red: junta las cinco revisiones en un informe.

Cada pieza se puede sustituir (comandos, registro, conexiones, router…) para probarla sin
depender de la red real del equipo. Ninguna revisión falla el análisis entero: si una no
se puede hacer, se informa y se sigue con las demás.
"""

from __future__ import annotations

import ipaddress
import socket
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime

import psutil

from network.config import InterfaceConfig, RegistryReader, read_interfaces, read_registry
from network.devices import (
    Device,
    DeviceStore,
    assess_devices,
    read_arp,
    real_devices,
    resolve_hostnames,
)
from network.dns import assess_dns
from network.models import CommandError, CommandRunner, Finding, Severity, run_command
from network.ports import (
    ConnectionLister,
    ListeningPort,
    ProcessNamer,
    assess_ports,
    listening_ports,
    process_name,
    tcp_connections,
)
from network.upnp import Discoverer, Opener, UpnpStatus, assess_upnp, check_upnp, discover
from network.wifi import WifiStatus, assess_wifi, read_wifi

NetmaskLookup = Callable[[str], str | None]
HostnameResolver = Callable[[list[str]], dict[str, str]]


@dataclass(frozen=True, slots=True)
class NetworkReport:
    interface: InterfaceConfig | None
    wifi: WifiStatus
    devices: tuple[Device, ...]
    first_time: bool
    ports: tuple[ListeningPort, ...]
    upnp: UpnpStatus | None
    findings: tuple[Finding, ...]
    network_id: str = ""
    scanned_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    @property
    def worst(self) -> Severity:
        return max((f.severity for f in self.findings), default=Severity.OK)

    @property
    def problems(self) -> list[Finding]:
        return [f for f in self.findings if f.severity >= Severity.WARNING]

    @property
    def new_devices(self) -> list[Device]:
        return [d for d in self.devices if d.is_new]

    @property
    def summary(self) -> str:
        problems = self.problems
        if not problems:
            return "Tu red está bien: no encontré problemas."
        if self.worst is Severity.DANGER:
            return f"Encontré {len(problems)} problema(s), alguno grave: revísalos."
        return f"Encontré {len(problems)} cosa(s) que conviene revisar."


@dataclass(frozen=True, slots=True)
class DeviceCheck:
    """Resultado de la vigilancia periódica de dispositivos."""

    devices: tuple[Device, ...]
    first_time: bool
    network_id: str

    @property
    def new_devices(self) -> list[Device]:
        return [d for d in self.devices if d.is_new]


def netmask_of(ip: str) -> str | None:
    for addrs in psutil.net_if_addrs().values():
        for a in addrs:
            if a.family == socket.AF_INET and a.address == ip:
                return str(a.netmask) if a.netmask else None
    return None


class NetworkInspector:
    def __init__(
        self,
        conn: sqlite3.Connection,
        *,
        runner: CommandRunner = run_command,
        registry: RegistryReader = read_registry,
        local_addresses: set[str] | None = None,
        netmask: NetmaskLookup = netmask_of,
        connections: ConnectionLister = tcp_connections,
        namer: ProcessNamer = process_name,
        resolver: HostnameResolver = resolve_hostnames,
        discoverer: Discoverer = discover,
        opener: Opener | None = None,
        check_router_upnp: bool = True,
    ) -> None:
        self._store = DeviceStore(conn)
        self._runner = runner
        self._registry = registry
        self._local = local_addresses
        self._netmask = netmask
        self._connections = connections
        self._namer = namer
        self._resolver = resolver
        self._discoverer = discoverer
        self._opener = opener
        self._check_upnp = check_router_upnp

    @property
    def store(self) -> DeviceStore:
        return self._store

    def scan(self) -> NetworkReport:
        findings: list[Finding] = []

        try:
            wifi = read_wifi(self._runner)
        except CommandError as exc:
            wifi = WifiStatus((), problem=str(exc))
        findings += assess_wifi(wifi)

        interfaces = read_interfaces(self._registry, self._local)
        iface = interfaces[0] if interfaces else None
        findings += assess_dns(iface)

        devices: list[Device] = []
        first_time = False
        network_id = ""
        gateway = ipv4_gateway(iface)
        if iface is not None and gateway:
            devices, first_time, network_id = self._devices(iface, gateway)
            findings += assess_devices(devices, first_time)

        ports = listening_ports(self._connections, self._namer)
        findings += assess_ports(ports)

        upnp: UpnpStatus | None = None
        if self._check_upnp and gateway:
            upnp = check_upnp(gateway, self._discoverer, self._opener)
            findings += assess_upnp(upnp, iface.addresses if iface else ())

        findings.sort(key=lambda f: -f.severity)
        return NetworkReport(
            interface=iface,
            wifi=wifi,
            devices=tuple(devices),
            first_time=first_time,
            ports=tuple(ports),
            upnp=upnp,
            findings=tuple(findings),
            network_id=network_id,
        )

    def _devices(
        self, iface: InterfaceConfig, gateway: str, light: bool = False
    ) -> tuple[list[Device], bool, str]:
        """``light``: vigilancia periódica, solo se pregunta el nombre de los equipos
        NUEVOS (un router que no responde al DNS inverso haría esperar segundos cada vez).
        En el análisis completo se reintentan también los que aún no tienen nombre."""
        own = iface.addresses[0]
        mask = self._netmask(own) or "255.255.255.0"
        try:
            network = ipaddress.IPv4Network(f"{own}/{mask}", strict=False)
        except ValueError:
            network = ipaddress.IPv4Network(f"{own}/24", strict=False)
        try:
            tables = read_arp(self._runner)
        except CommandError:
            tables = {}
        entries = real_devices(tables.get(own, []), network)
        gateway_mac = next((e.mac for e in entries if e.ip == gateway), "")
        network_id = gateway_mac or f"router-{gateway}"
        known = self._store.hostnames(network_id)
        ask = [e.ip for e in entries if e.mac not in known or (not light and not known[e.mac])]
        hostnames = self._resolver(ask) if ask else {}
        devices, first_time = self._store.record(network_id, entries, hostnames, gateway)
        return devices, first_time, network_id

    def check_devices(self) -> DeviceCheck:
        """Revisión LIGERA para la vigilancia periódica: solo la tabla ARP (milisegundos).

        Cada dispositivo nuevo se avisa una sola vez: queda guardado al detectarlo.
        """
        interfaces = read_interfaces(self._registry, self._local)
        iface = interfaces[0] if interfaces else None
        gateway = ipv4_gateway(iface)
        if iface is None or not gateway:
            return DeviceCheck((), first_time=False, network_id="")
        devices, first_time, network_id = self._devices(iface, gateway, light=True)
        return DeviceCheck(tuple(devices), first_time, network_id)


def ipv4_gateway(iface: InterfaceConfig | None) -> str:
    if iface is None:
        return ""
    for gateway in iface.gateways:
        if ipaddress.ip_address(gateway).version == 4:
            return gateway
    return ""
