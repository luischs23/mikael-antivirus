"""Seguridad de la red Wi-Fi a la que está conectado el equipo.

Lee ``netsh wlan show interfaces`` (no necesita permisos de administrador). La salida
depende del idioma de Windows, así que se reconocen las etiquetas en español y en inglés
por su comienzo, sin acentos.
"""

from __future__ import annotations

from dataclasses import dataclass

from network.models import CommandRunner, Finding, Severity, normalize_label, run_command


@dataclass(frozen=True, slots=True)
class WifiConnection:
    name: str
    connected: bool
    ssid: str = ""
    authentication: str = ""
    cipher: str = ""


@dataclass(frozen=True, slots=True)
class WifiStatus:
    connections: tuple[WifiConnection, ...]
    problem: str = ""  # por qué no se pudo leer (sin Wi-Fi, sin permiso de ubicación…)

    @property
    def active(self) -> WifiConnection | None:
        return next((c for c in self.connections if c.connected), None)


def _field(label: str) -> str | None:
    """Etiqueta de netsh -> nombre de campo (o ``None`` si no interesa)."""
    key = normalize_label(label)
    if key in ("nombre", "name"):
        return "name"
    if key in ("estado", "state"):
        return "state"
    if key == "ssid":
        return "ssid"
    if key.startswith(("autentic", "authentication")):
        return "authentication"
    if key.startswith(("cifrado", "cipher")):
        return "cipher"
    return None


def parse_netsh_interfaces(text: str) -> WifiStatus:
    lowered = normalize_label(text)
    blocks: list[dict[str, str]] = []
    current: dict[str, str] = {}
    for raw in text.splitlines():
        label, sep, value = raw.partition(":")
        if not sep:
            continue
        field = _field(label)
        if field is None:
            continue
        if field == "name" and current:
            blocks.append(current)
            current = {}
        current.setdefault(field, value.strip())
    if current:
        blocks.append(current)

    connections = tuple(
        WifiConnection(
            name=b["name"],
            connected=normalize_label(b.get("state", "")).startswith(("conectado", "connected")),
            ssid=b.get("ssid", ""),
            authentication=b.get("authentication", ""),
            cipher=b.get("cipher", ""),
        )
        for b in blocks
        if "name" in b
    )
    problem = ""
    if not connections:
        if "ubicacion" in lowered or "location" in lowered:
            problem = (
                "Windows pide permiso de ubicación para leer el Wi-Fi "
                "(Configuración > Privacidad > Ubicación)."
            )
        else:
            problem = "Este equipo no tiene Wi-Fi o está desactivado."
    elif any(c.connected and not c.authentication for c in connections):
        problem = (
            "Windows no mostró el tipo de seguridad de la red (puede necesitar permiso de "
            "ubicación: Configuración > Privacidad > Ubicación)."
        )
    return WifiStatus(connections, problem)


def read_wifi(runner: CommandRunner = run_command) -> WifiStatus:
    return parse_netsh_interfaces(runner(["netsh", "wlan", "show", "interfaces"]))


def assess_wifi(status: WifiStatus) -> list[Finding]:
    conn = status.active
    if conn is None:
        detail = status.problem or "No estás conectado a ninguna red Wi-Fi."
        return [Finding("wifi", Severity.INFO, "Sin conexión Wi-Fi que revisar", detail)]
    if not conn.authentication:
        return [
            Finding("wifi", Severity.INFO, "No se pudo leer la seguridad del Wi-Fi", status.problem)
        ]

    auth = normalize_label(conn.authentication)
    cipher = normalize_label(conn.cipher)
    network = f"«{conn.ssid}»" if conn.ssid else "Tu red Wi-Fi"
    kind = f"{conn.authentication} / {conn.cipher}".strip(" /")

    if "wep" in cipher or "wep" in auth:
        return [
            Finding(
                "wifi",
                Severity.DANGER,
                f"{network} usa WEP, un cifrado roto",
                f"Seguridad: {kind}. WEP se descifra en pocos minutos con programas gratuitos.",
                "Entra en la configuración del router y cambia la seguridad a WPA2 o WPA3.",
            )
        ]
    if auth.startswith(("abierta", "open")) or cipher in ("ninguno", "none"):
        return [
            Finding(
                "wifi",
                Severity.DANGER,
                f"{network} es una red abierta, sin contraseña",
                "Cualquiera cerca puede conectarse y, en algunos casos, ver lo que envías "
                "sin cifrar.",
                "Si es tu red, ponle contraseña (WPA2 o WPA3). Si es pública (café, "
                "aeropuerto), evita entrar a tu banco o usa una VPN.",
            )
        ]
    if "tkip" in cipher or (auth.startswith("wpa") and not auth.startswith(("wpa2", "wpa3"))):
        return [
            Finding(
                "wifi",
                Severity.WARNING,
                f"{network} usa un cifrado antiguo",
                f"Seguridad: {kind}. WPA (o TKIP) tiene debilidades conocidas.",
                "En el router, elige WPA2-AES (también llamado CCMP) o WPA3.",
            )
        ]
    if auth.startswith(("wpa2", "wpa3")):
        modern = auth.startswith("wpa3")
        return [
            Finding(
                "wifi",
                Severity.OK,
                f"{network} está bien protegida",
                f"Seguridad: {kind}." + (" WPA3 es lo más seguro hoy." if modern else ""),
            )
        ]
    return [Finding("wifi", Severity.INFO, f"Seguridad del Wi-Fi: {kind}")]
