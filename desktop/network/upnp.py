"""UPnP: ¿qué puertos del router están abiertos hacia internet?

UPnP permite que cualquier programa de la red le pida al router "abre el puerto X hacia
mí", sin contraseña. Lo usan consolas, videollamadas o programas P2P, pero también el
malware (para que lo controlen desde fuera). Aquí se consulta AL PROPIO ROUTER, con el
protocolo estándar, qué puertos tiene abiertos y para qué equipo:

1. Búsqueda SSDP (multidifusión en la red local): "¿hay una puerta de enlace UPnP?".
2. Se descarga la descripción del router (XML) y se localiza su servicio WAN.
3. Se pide la lista con ``GetGenericPortMappingEntry`` (índice 0, 1, 2… hasta el final).

Solo se habla con la puerta de enlace (el router): cualquier respuesta que apunte a otro
equipo se ignora. No se modifica nada: es solo lectura.
"""

from __future__ import annotations

import ipaddress
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, BinaryIO

from network.models import Finding, Severity

SSDP_ADDRESS = ("239.255.255.250", 1900)
SEARCH_TARGET = "urn:schemas-upnp-org:device:InternetGatewayDevice:1"
MAX_XML_BYTES = 256 * 1024
MAX_MAPPINGS = 128
_WAN_SERVICES = ("WANIPConnection", "WANPPPConnection")

Opener = Callable[..., BinaryIO]
Discoverer = Callable[[float], list[str]]  # devuelve URLs "LOCATION"


@dataclass(frozen=True, slots=True)
class PortMapping:
    external_port: int
    protocol: str
    internal_client: str
    internal_port: int
    description: str
    enabled: bool = True


@dataclass(frozen=True, slots=True)
class UpnpStatus:
    found: bool
    router: str = ""
    mappings: tuple[PortMapping, ...] = ()
    problem: str = ""


# =============================================================================
# 1. Descubrimiento (SSDP)
# =============================================================================


def parse_ssdp_response(data: bytes) -> str | None:
    """Respuesta HTTP sobre UDP -> valor de la cabecera LOCATION."""
    for line in data.decode("utf-8", "replace").splitlines():
        name, sep, value = line.partition(":")
        if sep and name.strip().lower() == "location":
            return value.strip()
    return None


def discover(timeout: float = 2.0) -> list[str]:
    message = (
        "M-SEARCH * HTTP/1.1\r\n"
        f"HOST: {SSDP_ADDRESS[0]}:{SSDP_ADDRESS[1]}\r\n"
        'MAN: "ssdp:discover"\r\n'
        "MX: 2\r\n"
        f"ST: {SEARCH_TARGET}\r\n\r\n"
    ).encode()
    locations: list[str] = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP) as sock:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        sock.settimeout(0.5)
        try:
            sock.sendto(message, SSDP_ADDRESS)
        except OSError:
            return locations
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                data, _sender = sock.recvfrom(4096)
            except TimeoutError:
                continue
            except OSError:
                break
            location = parse_ssdp_response(data)
            if location and location not in locations:
                locations.append(location)
    return locations


# =============================================================================
# 2. Descripción del router
# =============================================================================


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _find_text(element: ET.Element, name: str) -> str:
    for child in element.iter():
        if _local(child.tag) == name and child.text:
            return child.text.strip()
    return ""


def parse_description(xml_text: bytes, location: str) -> tuple[str, list[tuple[str, str]]]:
    """XML de descripción -> ``(nombre del router, [(tipo de servicio WAN, URL de control)])``."""
    root = ET.fromstring(xml_text)
    base = _find_text(root, "URLBase") or location
    name = _find_text(root, "friendlyName")
    services: list[tuple[str, str]] = []
    for element in root.iter():
        if _local(element.tag) != "service":
            continue
        service_type = _find_text(element, "serviceType")
        control = _find_text(element, "controlURL")
        if control and any(s in service_type for s in _WAN_SERVICES):
            services.append((service_type, urllib.parse.urljoin(base, control)))
    return name, services


# =============================================================================
# 3. Lista de puertos abiertos
# =============================================================================


def _soap_body(service_type: str, index: int) -> bytes:
    return (
        '<?xml version="1.0"?>'
        '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
        's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>'
        f'<u:GetGenericPortMappingEntry xmlns:u="{service_type}">'
        f"<NewPortMappingIndex>{index}</NewPortMappingIndex>"
        "</u:GetGenericPortMappingEntry></s:Body></s:Envelope>"
    ).encode()


def parse_mapping(xml_text: bytes) -> PortMapping | None:
    root = ET.fromstring(xml_text)
    external = _find_text(root, "NewExternalPort")
    if not external:
        return None
    try:
        return PortMapping(
            external_port=int(external),
            protocol=_find_text(root, "NewProtocol").upper(),
            internal_client=_find_text(root, "NewInternalClient"),
            internal_port=int(_find_text(root, "NewInternalPort") or 0),
            description=_find_text(root, "NewPortMappingDescription"),
            enabled=_find_text(root, "NewEnabled") not in ("0", "false"),
        )
    except ValueError:
        return None


def _read_limited(response: Any) -> bytes:
    data = response.read(MAX_XML_BYTES + 1)
    if len(data) > MAX_XML_BYTES:
        raise ValueError("respuesta demasiado grande")
    return bytes(data)


def list_mappings(
    control_url: str, service_type: str, opener: Opener, timeout: float = 3.0
) -> list[PortMapping]:
    mappings: list[PortMapping] = []
    for index in range(MAX_MAPPINGS):
        request = urllib.request.Request(
            control_url,
            data=_soap_body(service_type, index),
            method="POST",
            headers={
                "Content-Type": 'text/xml; charset="utf-8"',
                "SOAPAction": f'"{service_type}#GetGenericPortMappingEntry"',
            },
        )
        try:
            with opener(request, timeout=timeout) as response:
                mapping = parse_mapping(_read_limited(response))
        except urllib.error.HTTPError:
            break  # índice fuera de rango (error 713): se acabó la lista
        if mapping is None:
            break
        mappings.append(mapping)
    return mappings


# =============================================================================
# Todo junto
# =============================================================================


def _is_gateway_url(url: str, gateway_ip: str) -> bool:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "http" or not parsed.hostname:
        return False
    try:
        host = ipaddress.ip_address(parsed.hostname)
    except ValueError:
        return False
    return str(host) == gateway_ip


def check_upnp(
    gateway_ip: str,
    discoverer: Discoverer = discover,
    opener: Opener | None = None,
    timeout: float = 2.0,
) -> UpnpStatus:
    open_url: Opener = opener or urllib.request.urlopen
    try:
        locations = [u for u in discoverer(timeout) if _is_gateway_url(u, gateway_ip)]
    except OSError as exc:
        return UpnpStatus(False, problem=f"No se pudo buscar el router: {exc}")
    if not locations:
        return UpnpStatus(False)
    location = locations[0]
    try:
        with open_url(location, timeout=timeout) as response:
            name, services = parse_description(_read_limited(response), location)
        services = [(t, u) for t, u in services if _is_gateway_url(u, gateway_ip)]
        mappings: list[PortMapping] = []
        for service_type, control_url in services:
            mappings += list_mappings(control_url, service_type, open_url, timeout)
    except (OSError, ValueError, ET.ParseError) as exc:
        return UpnpStatus(True, problem=f"El router respondió, pero no se pudo leer: {exc}")
    return UpnpStatus(True, router=name, mappings=tuple(mappings))


def assess_upnp(status: UpnpStatus | None, own_ips: tuple[str, ...] = ()) -> list[Finding]:
    if status is None:
        return []
    if not status.found:
        return [
            Finding(
                "upnp",
                Severity.OK,
                "UPnP desactivado en el router",
                status.problem or "Ningún programa puede abrir puertos del router por su cuenta.",
            )
        ]
    router = f" ({status.router})" if status.router else ""
    active = [m for m in status.mappings if m.enabled]
    if not active:
        return [
            Finding(
                "upnp",
                Severity.INFO,
                f"UPnP está activado en el router{router}, sin puertos abiertos",
                status.problem
                or "Cualquier programa de la red podría abrir puertos sin preguntar.",
                "Si no juegas en línea ni usas programas que lo necesiten, puedes desactivar "
                "UPnP en la configuración del router.",
            )
        ]
    lines = []
    for m in active[:8]:
        whose = " (este equipo)" if m.internal_client in own_ips else ""
        what = f" — {m.description}" if m.description else ""
        lines.append(
            f"{m.external_port}/{m.protocol} → {m.internal_client}:{m.internal_port}{whose}{what}"
        )
    return [
        Finding(
            "upnp",
            Severity.WARNING,
            f"El router tiene {len(active)} puerto(s) abierto(s) hacia internet por UPnP",
            "Abiertos: " + "; ".join(lines) + ".",
            "Si no reconoces el programa o el equipo, desactiva UPnP en el router y analiza "
            "ese equipo con un antivirus.",
        )
    ]
