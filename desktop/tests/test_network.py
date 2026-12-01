"""Inspector de red: analizadores, clasificación, dispositivos, puertos, UPnP y CLI.

Todo con datos simulados: las pruebas no dependen de la red real del equipo.
"""

from __future__ import annotations

import ipaddress
import json
import socket
import threading
from collections.abc import Iterator, Sequence
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import psutil
import pytest
from typer.testing import CliRunner

import main
from database.db import connect
from main import app
from network.config import InterfaceConfig, read_interfaces
from network.devices import ArpEntry, DeviceStore, is_randomized_mac, parse_arp, real_devices
from network.dns import assess_dns, classify
from network.inspector import NetworkInspector
from network.models import Severity, normalize_label
from network.ports import ListeningPort, assess_ports, listening_ports
from network.upnp import UpnpStatus, assess_upnp, check_upnp, parse_mapping, parse_ssdp_response
from network.wifi import assess_wifi, parse_netsh_interfaces

# --------------------------------------------------------------------------- salidas reales

NETSH_ES = """
Hay 1 interfaz en el sistema:

    Nombre                 : Wi-Fi
    Descripción            : Intel(R) Dual Band Wireless-AC 3165
    Estado                 : conectado
    SSID                   : MiCasa
    BSSID                  : aa:bb:cc:dd:ee:ff
    Autenticación          : {auth}
    Cifrado                : {cipher}
    Señal                  : 99%

    Estado de la red hospedada: No disponible
"""

NETSH_EN = """
There is 1 interface on the system:

    Name                   : Wi-Fi
    State                  : connected
    SSID                   : Home
    Authentication         : WPA3-Personal
    Cipher                 : GCMP
"""

ARP_ES = """
Interfaz: 192.168.1.4 --- 0x10
  Dirección de Internet          Dirección física      Tipo
  192.168.1.254         a4-43-8c-fc-a1-d6     dinámico
  192.168.1.20          3a-11-22-33-44-55     dinámico
  192.168.1.255         ff-ff-ff-ff-ff-ff     estático
  224.0.0.22            01-00-5e-00-00-16     estático
  255.255.255.255       ff-ff-ff-ff-ff-ff     estático

Interfaz: 172.16.0.2 --- 0x29
  Dirección de Internet          Dirección física      Tipo
  172.16.0.9            00-11-22-33-44-55     dinámico
"""


def netsh(auth: str, cipher: str) -> str:
    return NETSH_ES.format(auth=auth, cipher=cipher)


# --------------------------------------------------------------------------- Wi-Fi


def test_normalize_label_ignores_accents_and_case() -> None:
    assert normalize_label("  Autenticación ") == "autenticacion"
    assert normalize_label("Autenticaci�n").startswith("autentic")  # mal decodificada


def test_parse_netsh_spanish_and_english() -> None:
    status = parse_netsh_interfaces(netsh("WPA2-Personal", "CCMP"))
    es = status.active
    assert es is not None and es.ssid == "MiCasa" and es.cipher == "CCMP"
    # "Estado de la red hospedada" no se confunde con el estado de la conexión.
    assert len(status.connections) == 1 and status.connections[0].connected
    en = parse_netsh_interfaces(NETSH_EN).active
    assert en is not None and en.authentication == "WPA3-Personal"


@pytest.mark.parametrize(
    ("auth", "cipher", "severity"),
    [
        ("WPA2-Personal", "CCMP", Severity.OK),
        ("WPA3-Personal", "GCMP", Severity.OK),
        ("WPA-Personal", "TKIP", Severity.WARNING),
        ("WPA2-Personal", "TKIP", Severity.WARNING),
        ("Abierta", "WEP", Severity.DANGER),
        ("Abierta", "Ninguno", Severity.DANGER),
        ("Open", "None", Severity.DANGER),
    ],
)
def test_assess_wifi(auth: str, cipher: str, severity: Severity) -> None:
    [finding] = assess_wifi(parse_netsh_interfaces(netsh(auth, cipher)))
    assert finding.severity is severity
    assert "MiCasa" in finding.title


def test_wifi_without_permission_or_adapter() -> None:
    location = parse_netsh_interfaces(
        "Network shell commands need location permission to access WLAN information."
    )
    assert "ubicación" in location.problem
    [finding] = assess_wifi(location)
    assert finding.severity is Severity.INFO
    none = parse_netsh_interfaces("No hay ninguna interfaz inalámbrica en el sistema.")
    assert "no tiene Wi-Fi" in none.problem


# --------------------------------------------------------------------------- configuración y DNS

REGISTRY: dict[str, dict[str, Any]] = {
    "{wifi}": {
        "DhcpIPAddress": "192.168.1.4",
        "IPAddress": [],
        "DhcpDefaultGateway": ["192.168.1.254"],
        "DhcpNameServer": "190.248.0.8 190.240.112.150",
        "NameServer": "",
    },
    "{desconectada}": {"DhcpIPAddress": "10.0.0.5", "DhcpDefaultGateway": ["10.0.0.1"]},
    "{sin-gateway}": {"NameServer": "127.0.2.2,127.0.2.3"},
}


def test_read_interfaces_only_active_with_gateway() -> None:
    [found] = read_interfaces(lambda: REGISTRY, local_addresses={"192.168.1.4", "127.0.0.1"})
    assert found.addresses == ("192.168.1.4",)
    assert found.gateways == ("192.168.1.254",)
    assert found.dns_servers == ("190.248.0.8", "190.240.112.150")


def iface(static: Sequence[str] = (), dhcp: Sequence[str] = ()) -> InterfaceConfig:
    return InterfaceConfig("{x}", ("192.168.1.4",), ("192.168.1.254",), tuple(dhcp), tuple(static))


def test_classify_dns() -> None:
    assert classify("1.1.1.1") == "known"
    assert classify("127.0.2.2") == "local"
    assert classify("192.168.1.254") == "private"
    assert classify("190.248.0.8") == "public"


@pytest.mark.parametrize(
    ("config", "severity", "words"),
    [
        (iface(static=["185.1.2.3"]), Severity.WARNING, "a mano"),  # como DNSChanger
        (iface(static=["127.0.2.2"], dhcp=["190.248.0.8"]), Severity.INFO, "programa"),
        (iface(dhcp=["190.248.0.8"]), Severity.INFO, "proveedor"),
        (iface(dhcp=["192.168.1.254"]), Severity.OK, "confianza"),
        (iface(static=["1.1.1.1", "9.9.9.9"]), Severity.OK, "confianza"),
    ],
)
def test_assess_dns(config: InterfaceConfig, severity: Severity, words: str) -> None:
    [finding] = assess_dns(config)
    assert finding.severity is severity
    assert words in finding.title


# --------------------------------------------------------------------------- dispositivos

NETWORK = ipaddress.IPv4Network("192.168.1.0/24")


def test_parse_arp_and_filter() -> None:
    tables = parse_arp(ARP_ES)
    assert set(tables) == {"192.168.1.4", "172.16.0.2"}
    devices = real_devices(tables["192.168.1.4"], NETWORK)
    assert [d.ip for d in devices] == ["192.168.1.254", "192.168.1.20"]
    assert devices[0].mac == "a4:43:8c:fc:a1:d6"
    assert is_randomized_mac("3a:11:22:33:44:55")
    assert not is_randomized_mac("a4:43:8c:fc:a1:d6")


def test_device_store_first_time_then_new(tmp_path: Path) -> None:
    conn = connect(tmp_path / "m.db")
    store = DeviceStore(conn)
    router = ArpEntry("192.168.1.254", "a4:43:8c:fc:a1:d6")
    phone = ArpEntry("192.168.1.20", "3a:11:22:33:44:55")
    t0 = datetime(2026, 12, 1, tzinfo=UTC)

    devices, first = store.record("red", [router], {}, "192.168.1.254", t0)
    assert first and not devices[0].is_new and devices[0].label == "Router"

    devices, first = store.record(
        "red", [router, phone], {"192.168.1.20": "movil"}, "192.168.1.254"
    )
    assert not first
    assert [d.hostname for d in devices if d.is_new] == ["movil"]
    assert devices[0].is_gateway  # el router primero

    assert store.rename("3A-11-22-33-44-55", "  Móvil de Ana ") == 1
    devices, _ = store.record("red", [router, phone], {}, "192.168.1.254")
    assert not any(d.is_new for d in devices)
    assert {d.label for d in devices} == {"Router", "Móvil de Ana"}
    assert devices[0].first_seen == t0.isoformat()  # se conserva la primera vez
    assert len(store.all_devices("red")) == 2
    conn.close()


# --------------------------------------------------------------------------- puertos


def listen(port: int, ip: str = "0.0.0.0", status: str = psutil.CONN_LISTEN) -> Any:
    return SimpleNamespace(
        status=status,
        laddr=SimpleNamespace(ip=ip, port=port),
        family=socket.AF_INET,
        pid=1234,
    )


def test_listening_ports_and_risks() -> None:
    connections = [
        listen(3389),
        listen(3389, "::"),  # el mismo servicio en IPv6
        listen(6379, "127.0.0.1"),  # solo local: no importa
        listen(445),
        listen(80, status=psutil.CONN_ESTABLISHED),
    ]
    ports = listening_ports(lambda: connections, lambda _pid: "svc.exe")
    assert [(p.port, p.address) for p in ports] == [
        (445, "0.0.0.0"),
        (3389, "0.0.0.0"),
        (3389, "::"),
        (6379, "127.0.0.1"),
    ]
    titles = [f.title for f in assess_ports(ports)]
    assert sum("Escritorio remoto" in t for t in titles) == 1  # sin duplicar IPv4/IPv6
    assert not any("Redis" in t for t in titles)  # solo escucha en 127.0.0.1


def test_no_risky_ports_is_ok() -> None:
    findings = assess_ports([ListeningPort(135, "0.0.0.0", 4, "svchost.exe")])
    assert findings[0].severity is Severity.OK


# --------------------------------------------------------------------------- UPnP (router falso)

DESCRIPTION = b"""<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <device>
    <friendlyName>Router de prueba</friendlyName>
    <deviceList><device><deviceList><device>
      <serviceList><service>
        <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
        <controlURL>/ctl/IPConn</controlURL>
      </service></serviceList>
    </device></deviceList></device></deviceList>
  </device>
</root>"""


def mapping_xml(port: int, client: str, description: str) -> bytes:
    return (
        '<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">'
        "<s:Body><u:GetGenericPortMappingEntryResponse "
        'xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1">'
        f"<NewRemoteHost></NewRemoteHost><NewExternalPort>{port}</NewExternalPort>"
        f"<NewProtocol>TCP</NewProtocol><NewInternalPort>{port}</NewInternalPort>"
        f"<NewInternalClient>{client}</NewInternalClient><NewEnabled>1</NewEnabled>"
        f"<NewPortMappingDescription>{description}</NewPortMappingDescription>"
        "</u:GetGenericPortMappingEntryResponse></s:Body></s:Envelope>"
    ).encode()


class FakeRouter:
    def __init__(self, mappings: list[bytes]) -> None:
        self.mappings = mappings
        router = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args: Any) -> None:
                pass

            def _send(self, status: int, body: bytes) -> None:
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                self._send(200, DESCRIPTION)

            def do_POST(self) -> None:
                body = self.rfile.read(int(self.headers["Content-Length"])).decode()
                index = int(body.split("<NewPortMappingIndex>")[1].split("<")[0])
                if index < len(router.mappings):
                    self._send(200, router.mappings[index])
                else:
                    self._send(500, b"<error>713</error>")

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    @property
    def location(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}/desc.xml"

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def router() -> Iterator[FakeRouter]:
    fake = FakeRouter(
        [mapping_xml(51413, "192.168.1.4", "qBittorrent"), mapping_xml(8080, "192.168.1.30", "")]
    )
    yield fake
    fake.stop()


def test_parse_ssdp_and_mapping() -> None:
    response = b"HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.254:1900/igd.xml\r\nST: x\r\n\r\n"
    assert parse_ssdp_response(response) == "http://192.168.1.254:1900/igd.xml"
    mapping = parse_mapping(mapping_xml(22, "192.168.1.9", "ssh"))
    assert mapping is not None and mapping.external_port == 22 and mapping.description == "ssh"


def test_check_upnp_lists_open_ports(router: FakeRouter) -> None:
    status = check_upnp("127.0.0.1", discoverer=lambda _t: [router.location])
    assert status.found and status.router == "Router de prueba"
    assert [m.external_port for m in status.mappings] == [51413, 8080]
    [finding] = assess_upnp(status, own_ips=("192.168.1.4",))
    assert finding.severity is Severity.WARNING
    assert "qBittorrent" in finding.detail and "(este equipo)" in finding.detail


def test_upnp_only_talks_to_the_router(router: FakeRouter) -> None:
    """Una respuesta SSDP que apunte a otro equipo no se consulta (solo el router)."""
    status = check_upnp("192.168.1.254", discoverer=lambda _t: [router.location])
    assert not status.found
    assert assess_upnp(status)[0].severity is Severity.OK
    assert assess_upnp(UpnpStatus(True))[0].severity is Severity.INFO


# --------------------------------------------------------------------------- todo junto y CLI


def fake_runner(args: Sequence[str]) -> str:
    if args[0] == "netsh":
        return netsh("Abierta", "Ninguno")
    if args[0] == "arp":
        return ARP_ES
    raise AssertionError(args)


def make_inspector(conn: Any, **_kwargs: Any) -> NetworkInspector:
    return NetworkInspector(
        conn,
        runner=fake_runner,
        registry=lambda: REGISTRY,
        local_addresses={"192.168.1.4"},
        netmask=lambda _ip: "255.255.255.0",
        connections=lambda: [listen(3389)],
        namer=lambda _pid: "svchost.exe",
        resolver=lambda ips: {},
        discoverer=lambda _t: [],
    )


def test_inspector_end_to_end(tmp_path: Path) -> None:
    conn = connect(tmp_path / "m.db")
    report = make_inspector(conn).scan()
    assert report.worst is Severity.DANGER  # Wi-Fi abierta
    assert report.findings[0].area == "wifi"  # lo más grave primero
    assert report.network_id == "a4:43:8c:fc:a1:d6"  # la red = MAC del router
    assert report.first_time and len(report.devices) == 2
    assert "grave" in report.summary
    assert {f.area for f in report.findings} == {"wifi", "dns", "devices", "ports", "upnp"}
    again = make_inspector(conn).scan()
    assert not again.first_time and not again.new_devices
    conn.close()


def test_cli_network_scan_json(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(main, "NetworkInspector", make_inspector)
    db = ["--db", str(tmp_path / "m.db")]
    runner = CliRunner()
    result = runner.invoke(app, [*db, "network", "scan", "--json"])
    assert result.exit_code == 1  # hay algo que revisar
    data = json.loads(result.output)
    assert data["worst"] == "Peligro"
    assert len(data["devices"]) == 2

    mac = data["devices"][1]["mac"]
    result = runner.invoke(app, [*db, "network", "rename", mac, "Impresora"])
    assert result.exit_code == 0, result.output
    assert "Impresora" in runner.invoke(app, [*db, "network", "devices"]).output
    result = runner.invoke(app, [*db, "network", "rename", "00:00:00:00:00:01", "x"])
    assert result.exit_code == 2


# --------------------------------------------------------------------------- vigilancia periódica


def test_check_devices_warns_once_per_new_device(tmp_path: Path) -> None:
    conn = connect(tmp_path / "m.db")
    arp = {"text": ARP_ES.replace("192.168.1.20 ", "#").replace("3a-11-22-33-44-55", "")}
    asked: list[list[str]] = []

    def resolver(ips: list[str]) -> dict[str, str]:
        asked.append(sorted(ips))
        return {ip: f"equipo-{ip.rsplit('.', 1)[1]}" for ip in ips}

    inspector = NetworkInspector(
        conn,
        runner=lambda args: arp["text"],
        registry=lambda: REGISTRY,
        local_addresses={"192.168.1.4"},
        netmask=lambda _ip: "255.255.255.0",
        resolver=resolver,
    )
    first = inspector.check_devices()  # solo el router: punto de partida
    assert first.first_time and not first.new_devices
    assert first.network_id == "a4:43:8c:fc:a1:d6"

    arp["text"] = ARP_ES  # se conecta el móvil
    check = inspector.check_devices()
    assert [d.ip for d in check.new_devices] == ["192.168.1.20"]
    assert check.new_devices[0].hostname == "equipo-20"

    again = inspector.check_devices()
    assert not again.new_devices  # se avisa una sola vez
    # El nombre de cada equipo se pregunta una vez, no en cada revisión.
    assert asked == [["192.168.1.254"], ["192.168.1.20"]]  # la 3.ª vez no pregunta nada
    conn.close()


def test_check_devices_without_network(tmp_path: Path) -> None:
    conn = connect(tmp_path / "m.db")
    check = NetworkInspector(conn, registry=dict, local_addresses=set()).check_devices()
    assert check.devices == () and check.network_id == ""
    conn.close()
