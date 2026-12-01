"""Dispositivos de la red: cuáles conoce ya tu equipo y cuáles son nuevos.

Es PASIVO: se lee la tabla ARP de Windows (``arp -a``), donde el sistema apunta los
equipos de la red con los que ya ha hablado (el router, la impresora, un móvil que
compartió algo…). No se envía nada a ningún dispositivo. Por eso puede faltar alguno
que esté conectado pero callado; a cambio, nunca se "ataca" a nadie.

Cada red se identifica por la MAC de su router. La primera vez que se analiza una red
se guardan sus dispositivos como punto de partida; a partir de ahí, cualquier MAC que
no estuviera se marca como NUEVA.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import sqlite3
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor, wait
from dataclasses import dataclass
from datetime import UTC, datetime

from network.models import CommandRunner, Finding, Severity, run_command

_HEADER_RE = re.compile(r"^\S[^:]*:\s*(\d{1,3}(?:\.\d{1,3}){3})\s+---")
_ENTRY_RE = re.compile(
    r"^\s+(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})\b"
)


@dataclass(frozen=True, slots=True)
class ArpEntry:
    ip: str
    mac: str  # "aa:bb:cc:dd:ee:ff"


@dataclass(frozen=True, slots=True)
class Device:
    mac: str
    ip: str
    hostname: str = ""
    name: str = ""  # el que le puso el usuario
    first_seen: str = ""
    last_seen: str = ""
    is_new: bool = False
    is_gateway: bool = False

    @property
    def randomized_mac(self) -> bool:
        """MAC "privada" (los móviles la cambian por red para no ser rastreados)."""
        return is_randomized_mac(self.mac)

    @property
    def label(self) -> str:
        if self.name:
            return self.name
        if self.is_gateway:
            return "Router"
        return self.hostname or "Dispositivo sin nombre"


def normalize_mac(mac: str) -> str:
    return mac.strip().lower().replace("-", ":")


def is_randomized_mac(mac: str) -> bool:
    """Bit "administrada localmente": segundo dígito 2, 6, a o e."""
    return len(mac) >= 2 and mac[1].lower() in "26ae"


def parse_arp(text: str) -> dict[str, list[ArpEntry]]:
    """Salida de ``arp -a`` (cualquier idioma) -> {IP de la tarjeta: entradas}."""
    tables: dict[str, list[ArpEntry]] = {}
    current: list[ArpEntry] | None = None
    for line in text.splitlines():
        header = _HEADER_RE.match(line)
        if header:
            current = tables.setdefault(header.group(1), [])
            continue
        entry = _ENTRY_RE.match(line)
        if entry and current is not None:
            current.append(ArpEntry(entry.group(1), normalize_mac(entry.group(2))))
    return tables


def read_arp(runner: CommandRunner = run_command) -> dict[str, list[ArpEntry]]:
    return parse_arp(runner(["arp", "-a"]))


def real_devices(entries: Iterable[ArpEntry], network: ipaddress.IPv4Network) -> list[ArpEntry]:
    """Quita lo que no es un equipo: difusión (broadcast), multidifusión y otras redes."""
    devices: dict[str, ArpEntry] = {}
    for e in entries:
        address = ipaddress.ip_address(e.ip)
        if address not in network:
            continue
        if address in (network.broadcast_address, network.network_address):
            continue
        if address.is_multicast or e.mac in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
            continue
        if e.mac.startswith(("01:00:5e", "33:33")):
            continue
        devices.setdefault(e.mac, e)
    return list(devices.values())


def resolve_hostnames(ips: list[str], timeout: float = 3.0) -> dict[str, str]:
    """Nombre de cada equipo según el router (DNS inverso). Lo que no responda a tiempo
    se queda sin nombre: no se espera más de ``timeout`` segundos en total."""

    def lookup(ip: str) -> str:
        try:
            return socket.gethostbyaddr(ip)[0]
        except OSError:
            return ""

    if not ips:
        return {}
    pool = ThreadPoolExecutor(max_workers=min(16, len(ips)))
    futures = {pool.submit(lookup, ip): ip for ip in ips}
    done, _ = wait(futures, timeout=timeout)
    pool.shutdown(wait=False, cancel_futures=True)
    return {futures[f]: f.result() for f in done if f.result()}


# =============================================================================
# Dispositivos conocidos (SQLite)
# =============================================================================


class DeviceStore:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def is_known_network(self, network: str) -> bool:
        row = self._conn.execute(
            "SELECT 1 FROM network_devices WHERE network = ? LIMIT 1", (network,)
        ).fetchone()
        return row is not None

    def record(
        self,
        network: str,
        entries: Iterable[ArpEntry],
        hostnames: dict[str, str],
        gateway_ip: str,
        now: datetime | None = None,
    ) -> tuple[list[Device], bool]:
        """Guarda lo visto ahora. Devuelve ``(dispositivos, es_la_primera_vez)``.

        La primera vez que se ve una red nada se marca como nuevo (es el punto de partida).
        """
        stamp = (now or datetime.now(UTC)).isoformat()
        first_time = not self.is_known_network(network)
        devices: list[Device] = []
        with self._conn:
            for e in entries:
                row = self._conn.execute(
                    "SELECT hostname, name, first_seen FROM network_devices "
                    "WHERE network = ? AND mac = ?",
                    (network, e.mac),
                ).fetchone()
                hostname = hostnames.get(e.ip) or (str(row[0]) if row else "")
                if row is None:
                    self._conn.execute(
                        "INSERT INTO network_devices "
                        "(network, mac, ip, hostname, name, first_seen, last_seen) "
                        "VALUES (?, ?, ?, ?, '', ?, ?)",
                        (network, e.mac, e.ip, hostname, stamp, stamp),
                    )
                    name, first_seen = "", stamp
                else:
                    self._conn.execute(
                        "UPDATE network_devices SET ip = ?, hostname = ?, last_seen = ? "
                        "WHERE network = ? AND mac = ?",
                        (e.ip, hostname, stamp, network, e.mac),
                    )
                    name, first_seen = str(row[1]), str(row[2])
                devices.append(
                    Device(
                        mac=e.mac,
                        ip=e.ip,
                        hostname=hostname,
                        name=name,
                        first_seen=first_seen,
                        last_seen=stamp,
                        is_new=row is None and not first_time,
                        is_gateway=e.ip == gateway_ip,
                    )
                )
        devices.sort(key=lambda d: (not d.is_gateway, not d.is_new, ipaddress.ip_address(d.ip)))
        return devices, first_time

    def hostnames(self, network: str) -> dict[str, str]:
        """{MAC: nombre de equipo} de los ya guardados ("" si no se supo su nombre)."""
        rows = self._conn.execute(
            "SELECT mac, hostname FROM network_devices WHERE network = ?", (network,)
        ).fetchall()
        return {str(r[0]): str(r[1]) for r in rows}

    def all_devices(self, network: str | None = None) -> list[Device]:
        query = "SELECT mac, ip, hostname, name, first_seen, last_seen FROM network_devices"
        params: tuple[str, ...] = ()
        if network is not None:
            query += " WHERE network = ?"
            params = (network,)
        rows = self._conn.execute(query + " ORDER BY last_seen DESC", params).fetchall()
        return [
            Device(
                mac=str(r[0]),
                ip=str(r[1]),
                hostname=str(r[2]),
                name=str(r[3]),
                first_seen=str(r[4]),
                last_seen=str(r[5]),
            )
            for r in rows
        ]

    def rename(self, mac: str, name: str, network: str | None = None) -> int:
        """Pone nombre a un dispositivo (en todas las redes, si no se indica una)."""
        query = "UPDATE network_devices SET name = ? WHERE mac = ?"
        params: tuple[str, ...] = (name.strip()[:60], normalize_mac(mac))
        if network is not None:
            query += " AND network = ?"
            params += (network,)
        with self._conn:
            return self._conn.execute(query, params).rowcount

    def forget(self, network: str) -> int:
        with self._conn:
            return self._conn.execute(
                "DELETE FROM network_devices WHERE network = ?", (network,)
            ).rowcount


def assess_devices(devices: list[Device], first_time: bool) -> list[Finding]:
    if not devices:
        return [
            Finding(
                "devices",
                Severity.INFO,
                "Tu equipo aún no ha visto otros dispositivos en esta red",
                "Solo aparecen los equipos con los que tu PC ya se comunicó.",
            )
        ]
    if first_time:
        return [
            Finding(
                "devices",
                Severity.INFO,
                f"Primer análisis de esta red: {len(devices)} dispositivo(s) guardado(s)",
                "A partir de ahora te avisaré si aparece alguno nuevo.",
                "Revisa la lista y ponle nombre a los que reconozcas.",
            )
        ]
    new = [d for d in devices if d.is_new]
    if new:
        listed = ", ".join(f"{d.label} ({d.ip})" for d in new[:5])
        return [
            Finding(
                "devices",
                Severity.WARNING,
                f"{len(new)} dispositivo(s) nuevo(s) en tu red",
                f"Nuevos: {listed}.",
                "Si no reconoces alguno, cambia la contraseña del Wi-Fi en el router. Un "
                "móvil con «dirección privada» puede aparecer como nuevo al reconectarse.",
            )
        ]
    return [
        Finding(
            "devices",
            Severity.OK,
            f"{len(devices)} dispositivo(s) conocido(s), ninguno nuevo",
        )
    ]
