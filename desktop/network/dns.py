"""¿Alguien cambió tus servidores DNS?

El DNS traduce nombres (``mibanco.com``) a direcciones. Un malware clásico (DNSChanger)
pone a mano un DNS del atacante: así puede mandarte a una copia falsa de tu banco aunque
escribas bien la dirección. Aquí se clasifica cada servidor DNS en uso:

* Conocido (Google, Cloudflare, Quad9…): bien.
* Del router o de la red local: normal.
* Local (127.x): un programa del propio equipo filtra el DNS (Cloudflare WARP, una VPN,
  un bloqueador de anuncios…). Se informa: si no instalaste nada así, hay que revisarlo.
* Público desconocido entregado por el router: normalmente el de tu proveedor de internet.
* Público desconocido puesto A MANO: es justo lo que hace DNSChanger -> revisar.
"""

from __future__ import annotations

import ipaddress

from network.config import InterfaceConfig
from network.models import Finding, Severity

KNOWN_RESOLVERS: dict[str, str] = {
    **dict.fromkeys(
        ["8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844"], "Google"
    ),
    **dict.fromkeys(
        [
            "1.1.1.1",
            "1.0.0.1",
            "1.1.1.2",
            "1.0.0.2",
            "1.1.1.3",
            "1.0.0.3",
            "2606:4700:4700::1111",
            "2606:4700:4700::1001",
        ],
        "Cloudflare",
    ),
    **dict.fromkeys(
        ["9.9.9.9", "149.112.112.112", "9.9.9.11", "149.112.112.11", "2620:fe::fe", "2620:fe::9"],
        "Quad9",
    ),
    **dict.fromkeys(
        ["208.67.222.222", "208.67.220.220", "208.67.222.123", "208.67.220.123"], "OpenDNS"
    ),
    **dict.fromkeys(["94.140.14.14", "94.140.15.15", "94.140.14.15", "94.140.15.16"], "AdGuard"),
    **dict.fromkeys(["185.228.168.9", "185.228.169.9", "185.228.168.168"], "CleanBrowsing"),
    **dict.fromkeys(["76.76.2.0", "76.76.10.0"], "Control D"),
}


def classify(server: str) -> str:
    """``"known"``, ``"local"`` (127.x), ``"private"`` (red local) o ``"public"``."""
    if server in KNOWN_RESOLVERS:
        return "known"
    address = ipaddress.ip_address(server)
    if address.is_loopback:
        return "local"
    if address.is_private or address.is_link_local:
        return "private"
    return "public"


def assess_dns(iface: InterfaceConfig | None) -> list[Finding]:
    if iface is None:
        return [Finding("dns", Severity.INFO, "No hay una conexión de red activa que revisar")]
    servers = iface.dns_servers
    if not servers:
        return [Finding("dns", Severity.INFO, "No se encontraron servidores DNS configurados")]

    manual = bool(iface.static_dns)
    kinds = {s: classify(s) for s in servers}
    listed = ", ".join(f"{s} ({KNOWN_RESOLVERS[s]})" if kinds[s] == "known" else s for s in servers)
    unknown_public = [s for s in servers if kinds[s] == "public"]

    if manual and unknown_public:
        return [
            Finding(
                "dns",
                Severity.WARNING,
                "Los DNS se cambiaron a mano a un servidor desconocido",
                f"Servidores en uso: {listed}. Un malware puede hacer esto para llevarte a "
                "páginas falsas aunque escribas bien la dirección.",
                "Si no los pusiste tú: en Configuración de Windows > Red > tu conexión > "
                "Asignación de servidor DNS, elige «Automático (DHCP)». Después haz un "
                "análisis completo con Mikael.",
            )
        ]
    if any(kind == "local" for kind in kinds.values()):
        return [
            Finding(
                "dns",
                Severity.INFO,
                "Los DNS pasan por un programa de este equipo",
                f"Servidores en uso: {listed}. Suele ser una VPN o un filtro (por ejemplo "
                "Cloudflare WARP o un bloqueador de anuncios).",
                "Si no instalaste nada así, revisa los programas instalados.",
            )
        ]
    if unknown_public:
        return [
            Finding(
                "dns",
                Severity.INFO,
                "Usas los DNS de tu proveedor de internet",
                f"Servidores en uso: {listed}. Los entrega el router automáticamente.",
                "Es normal. Si quieres más privacidad o filtrar sitios peligrosos, puedes "
                "usar un DNS como Cloudflare (1.1.1.2) o Quad9 (9.9.9.9).",
            )
        ]
    origin = "elegidos a mano" if manual else "del router"
    return [
        Finding(
            "dns",
            Severity.OK,
            "Los servidores DNS son de confianza",
            f"Servidores en uso ({origin}): {listed}.",
        )
    ]
