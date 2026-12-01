"""Configuración IP de las tarjetas de red: dirección, puerta de enlace (router) y DNS.

Se lee del registro (``HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\
Interfaces``), que no depende del idioma de Windows y no necesita administrador:

* ``DhcpIPAddress`` / ``IPAddress``: dirección del equipo.
* ``DhcpDefaultGateway`` / ``DefaultGateway``: el router.
* ``DhcpNameServer``: DNS que entregó el router (separados por espacios).
* ``NameServer``: DNS puestos A MANO (o por un programa), separados por comas. Si
  existen, Windows usa estos y no los del router.
"""

from __future__ import annotations

import contextlib
import ipaddress
import socket
import sys
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any

import psutil

_INTERFACES_KEY = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces"
_VALUES = (
    "DhcpIPAddress",
    "IPAddress",
    "DhcpDefaultGateway",
    "DefaultGateway",
    "DhcpNameServer",
    "NameServer",
)

# Lee las claves de cada interfaz: {guid: {valor: dato}}. Sustituible en las pruebas.
RegistryReader = Callable[[], dict[str, dict[str, Any]]]


@dataclass(frozen=True, slots=True)
class InterfaceConfig:
    guid: str
    addresses: tuple[str, ...]
    gateways: tuple[str, ...]
    dhcp_dns: tuple[str, ...]
    static_dns: tuple[str, ...]

    @property
    def dns_servers(self) -> tuple[str, ...]:
        """Los que Windows usa de verdad: los manuales tienen prioridad."""
        return self.static_dns or self.dhcp_dns


def read_registry() -> dict[str, dict[str, Any]]:
    if sys.platform != "win32":
        return {}
    import winreg

    result: dict[str, dict[str, Any]] = {}
    try:
        root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _INTERFACES_KEY)
    except OSError:
        return result
    with root:
        index = 0
        while True:
            try:
                guid = winreg.EnumKey(root, index)
            except OSError:
                break
            index += 1
            values: dict[str, Any] = {}
            try:
                with winreg.OpenKey(root, guid) as key:
                    for name in _VALUES:
                        with contextlib.suppress(OSError):
                            values[name] = winreg.QueryValueEx(key, name)[0]
            except OSError:
                continue
            result[guid] = values
    return result


def split_addresses(value: Any) -> tuple[str, ...]:
    """REG_MULTI_SZ (lista) o REG_SZ separado por espacios o comas -> IP válidas."""
    items: Iterable[str]
    if isinstance(value, (list, tuple)):
        items = [str(v) for v in value]
    elif isinstance(value, str):
        items = value.replace(",", " ").split()
    else:
        return ()
    valid: list[str] = []
    for item in items:
        try:
            address = ipaddress.ip_address(item.strip())
        except ValueError:
            continue
        if not address.is_unspecified and str(address) not in valid:
            valid.append(str(address))
    return tuple(valid)


def local_ipv4_addresses() -> set[str]:
    return {
        a.address
        for addrs in psutil.net_if_addrs().values()
        for a in addrs
        if a.family == socket.AF_INET
    }


def read_interfaces(
    reader: RegistryReader = read_registry, local_addresses: set[str] | None = None
) -> list[InterfaceConfig]:
    """Tarjetas de red ACTIVAS con puerta de enlace (las que salen a internet).

    Activa = su dirección aparece entre las del equipo ahora mismo (el registro guarda
    también tarjetas desconectadas). Sin dirección autoconfigurada (169.254.x.x).
    """
    current = local_ipv4_addresses() if local_addresses is None else local_addresses
    interfaces: list[InterfaceConfig] = []
    for guid, values in reader().items():
        candidates = split_addresses(values.get("DhcpIPAddress")) + split_addresses(
            values.get("IPAddress")
        )
        addresses = tuple(
            a
            for a in dict.fromkeys(candidates)
            if a in current and not ipaddress.ip_address(a).is_link_local
        )
        gateways = split_addresses(values.get("DhcpDefaultGateway")) + split_addresses(
            values.get("DefaultGateway")
        )
        if not addresses or not gateways:
            continue
        interfaces.append(
            InterfaceConfig(
                guid=guid,
                addresses=addresses,
                gateways=tuple(dict.fromkeys(gateways)),
                dhcp_dns=split_addresses(values.get("DhcpNameServer")),
                static_dns=split_addresses(values.get("NameServer")),
            )
        )
    return interfaces
