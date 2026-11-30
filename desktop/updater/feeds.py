"""Fuentes externas de firmas (las usa el ADMINISTRADOR para crear paquetes).

Regla de oro: solo se descargan HASHES y REGLAS (texto). Nunca muestras de malware.

Cada fuente declara su licencia. Nada entra en un paquete si su licencia no está en
la lista permitida (``[feeds] allowed_licenses`` en settings.toml), y el paquete guarda
la atribución de cada fuente.

Fuentes:

* **YARA-Forge** (https://github.com/YARAHQ/yara-forge): paquetes semanales de reglas
  YARA de muchos autores. Cada sección del archivo indica su repositorio y su LICENCIA;
  se filtra sección por sección. Las reglas no indican gravedad, así que entran como
  SOSPECHOSAS (nunca aíslan solas).
* **MalwareBazaar** (abuse.ch): hashes de malware reciente. Sus condiciones solo permiten
  uso sin ánimo de lucro y prohíben obras derivadas sin consentimiento expreso, así que
  está DESACTIVADO hasta que se confirme un permiso por escrito.
* **Listas propias**: archivos ``sha256;nombre`` de los que tengas derechos.

Dominios maliciosos (Fase 15, protección web y de correo):

* **Phishing.Database** (https://github.com/Phishing-Database/Phishing.Database):
  dominios de phishing activos, licencia MIT. Activada por defecto.
* **The Block List Project** (https://github.com/blocklistproject/Lists): su repositorio
  dice "Unlicense", pero sus listas combinan ~14 listas de otros autores (alguna GPL) y la
  cabecera de los archivos dice "MIT": la licencia real NO está verificada. Desactivada
  hasta confirmarla.
* **URLhaus** (abuse.ch) NO se usa: sus condiciones prohíben obras derivadas sin permiso.
"""

from __future__ import annotations

import csv
import io
import logging
import re
import urllib.error
import urllib.request
import zipfile
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO

from engine.signatures import InvalidSignatureError, Signature
from engine.url_reputation import normalize_domain
from engine.yara_engine import YaraEngine, is_available

logger = logging.getLogger(__name__)

YARAFORGE_URL = (
    "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-{tier}.zip"
)
MALWAREBAZAAR_URL = "https://mb-api.abuse.ch/v2/files/exports/{key}/recent.csv"
PHISHING_DATABASE_URL = (
    "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/"
    "phishing-domains-ACTIVE.txt"
)
BLOCKLISTPROJECT_URL = "https://blocklistproject.github.io/Lists/alt-version/{name}-nl.txt"
BLOCKLISTPROJECT_LISTS = ("phishing", "malware", "scam", "ransomware")
MAX_DOWNLOAD = 64 * 1024 * 1024  # ningún archivo de una fuente debería superar esto
USER_AGENT = "MikaelAntivirus-feeds"

Opener = Callable[..., BinaryIO]


class FeedError(Exception):
    """Una fuente no se pudo usar (red, formato o permiso)."""


@dataclass(frozen=True, slots=True)
class Attribution:
    name: str
    url: str
    license: str


@dataclass(slots=True)
class FeedResult:
    signatures: list[Signature] = field(default_factory=list)
    rules: dict[str, str] = field(default_factory=dict)
    attributions: list[Attribution] = field(default_factory=list)
    excluded: list[tuple[str, str]] = field(default_factory=list)  # (fuente, motivo)
    domains: list[str] = field(default_factory=list)  # dominios maliciosos (normalizados)

    def merge(self, other: FeedResult) -> None:
        self.signatures += other.signatures
        self.domains += other.domains
        self.rules.update(other.rules)
        self.attributions += other.attributions
        self.excluded += other.excluded


# =============================================================================
# Licencias
# =============================================================================

# (identificador, patrón que lo reconoce en el texto de la licencia)
_LICENSE_PATTERNS: tuple[tuple[str, str], ...] = (
    ("DRL-1.1", r"Detection Rule License \(DRL\) 1\.1"),
    ("MIT", r"\bMIT License\b"),
    ("Apache-2.0", r"\bApache License\b"),
    ("BSD-2-Clause", r"\bBSD 2-Clause\b"),
    ("BSD-3-Clause", r"\bBSD 3-Clause\b"),
    ("CC0-1.0", r"\bCC0\b|Creative Commons Zero"),
    ("GPL", r"GNU (AFFERO |LESSER )?GENERAL PUBLIC LICENSE"),
    ("Elastic-2.0", r"Elastic License"),
    ("none", r"NO LICENSE SET"),
)


def classify_license(text: str) -> str:
    """Identifica la licencia por su texto.

    * ``unknown``: no se reconoce ninguna.
    * ``mixed``: el texto menciona VARIAS licencias (p. ej. un proyecto GPL que cita
      componentes MIT). Ante la duda, no se puede asumir la más permisiva: se excluye.
    """
    found = {lid for lid, pattern in _LICENSE_PATTERNS if re.search(pattern, text, re.IGNORECASE)}
    if not found:
        return "unknown"
    if len(found) > 1:
        return "mixed"
    return found.pop()


# =============================================================================
# Descargas
# =============================================================================


def download(url: str, opener: Opener | None = None, timeout: float = 60.0) -> bytes:
    """Descarga con límite de tamaño. Solo HTTPS (o archivos locales en pruebas)."""
    if not url.startswith(("https://", "file:")):
        raise FeedError(f"Solo se admiten descargas HTTPS: {url}")
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with (opener or urllib.request.urlopen)(request, timeout=timeout) as response:
            data = response.read(MAX_DOWNLOAD + 1)
    except urllib.error.HTTPError as exc:
        raise FeedError(f"La fuente respondió HTTP {exc.code}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise FeedError(f"No se pudo descargar: {exc}") from exc
    if len(data) > MAX_DOWNLOAD:
        raise FeedError("La descarga supera el tamaño máximo permitido")
    return data


# =============================================================================
# YARA-Forge
# =============================================================================

_RULE_RE = re.compile(r"^\s*(?:(?:private|global)\s+)*rule\s+\w+", re.M)


def count_rules(sources: Iterable[str]) -> int:
    """Número de reglas individuales (cada grupo/namespace contiene muchas)."""
    return sum(len(_RULE_RE.findall(source)) for source in sources)


_SECTION_RE = re.compile(r"/\*\s*\n\s*\*\s*YARA Rule Set\s*\n(?P<header>.*?)\*/", re.S)
_IMPORT_RE = re.compile(r'^import\s+"[a-z0-9_]+"\s*$', re.M)


def _header_field(header: str, name: str) -> str:
    match = re.search(rf"^\s*\*\s*{name}:\s*(.+?)\s*$", header, re.M)
    return match.group(1) if match else ""


def parse_yaraforge(
    yar_text: str, allowed_licenses: Iterable[str], source_label: str = "YARA-Forge"
) -> FeedResult:
    """Separa el paquete por repositorio y conserva solo las secciones permitidas.

    Cada sección conservada se compila por separado: si una no compila con esta
    versión de YARA, se descarta sola sin afectar a las demás.
    """
    allowed = set(allowed_licenses)
    imports = "\n".join(_IMPORT_RE.findall(yar_text))
    sections = list(_SECTION_RE.finditer(yar_text))
    result = FeedResult()
    for index, match in enumerate(sections):
        header = match.group("header")
        name = _header_field(header, "Repository Name") or f"seccion-{index}"
        url = _header_field(header, "Repository")
        license_block = header.split("LICENSE", 1)[1] if "LICENSE" in header else ""
        license_id = classify_license(license_block)
        end = sections[index + 1].start() if index + 1 < len(sections) else len(yar_text)
        body = yar_text[match.end() : end].strip()
        label = f"{source_label}: {name}"
        if license_id not in allowed:
            result.excluded.append((label, f"licencia no permitida ({license_id})"))
            continue
        if not body:
            continue
        namespace = "forge_" + re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")
        source = f"{imports}\n\n{body}\n"
        if is_available():
            engine = YaraEngine.from_sources({namespace: source})
            if engine.report.failed:
                result.excluded.append((label, "sus reglas no compilan con esta versión de YARA"))
                continue
        result.rules[namespace] = source
        result.attributions.append(Attribution(name=name, url=url, license=license_id))
    return result


def fetch_yaraforge(
    tier: str,
    allowed_licenses: Iterable[str],
    opener: Opener | None = None,
    url: str | None = None,
) -> FeedResult:
    if tier not in {"core", "extended", "full"}:
        raise FeedError(f"Paquete de YARA-Forge desconocido: {tier}")
    data = download(url or YARAFORGE_URL.format(tier=tier), opener)
    member = f"packages/{tier}/yara-rules-{tier}.yar"
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            info = archive.getinfo(member)  # nombre exacto: sin rutas inesperadas
            if info.file_size > MAX_DOWNLOAD:
                raise FeedError("El archivo de reglas descomprimido es demasiado grande")
            text = archive.read(member).decode("utf-8", errors="replace")
    except (zipfile.BadZipFile, KeyError) as exc:
        raise FeedError(f"El paquete de YARA-Forge no tiene el formato esperado: {exc}") from exc
    return parse_yaraforge(text, allowed_licenses)


# =============================================================================
# MalwareBazaar (desactivado sin permiso)
# =============================================================================


def parse_malwarebazaar_csv(text: str) -> list[Signature]:
    """Lee el CSV de exportación. La cabecera viene comentada con '#': se localiza por
    los nombres de columna, no por su posición."""
    header: list[str] | None = None
    rows: list[str] = []
    for line in text.splitlines():
        stripped = line.lstrip("# ").strip()
        if line.startswith("#"):
            if header is None and "sha256" in stripped:
                header = next(csv.reader([stripped]))
            continue
        if line.strip():
            rows.append(line)
    if header is None:
        raise FeedError("El CSV de MalwareBazaar no tiene la cabecera esperada")
    columns = [c.strip().lower() for c in header]
    try:
        sha_col = next(i for i, c in enumerate(columns) if "sha256" in c)
    except StopIteration as exc:
        raise FeedError("El CSV de MalwareBazaar no tiene columna sha256") from exc
    sig_col = next((i for i, c in enumerate(columns) if c == "signature"), None)

    signatures: list[Signature] = []
    for row in csv.reader(rows, skipinitialspace=True):
        if len(row) <= sha_col:
            continue
        family = row[sig_col].strip() if sig_col is not None and len(row) > sig_col else ""
        if family.lower() in {"", "n/a", "null"}:
            family = "Generic"
        try:
            signatures.append(Signature(sha256=row[sha_col], name=f"MalwareBazaar.{family}"))
        except InvalidSignatureError:
            continue
    return signatures


def fetch_malwarebazaar(
    auth_key: str, permission_confirmed: bool, opener: Opener | None = None
) -> FeedResult:
    if not permission_confirmed:
        raise FeedError(
            "MalwareBazaar está desactivado: sus condiciones exigen consentimiento para obras "
            "derivadas. Pide permiso a abuse.ch/Spamhaus y después activa "
            "malwarebazaar_permission_confirmed en settings.toml."
        )
    if not auth_key:
        raise FeedError("Falta ABUSECH_AUTH_KEY en desktop/.env (es gratuita en auth.abuse.ch)")
    data = download(MALWAREBAZAAR_URL.format(key=auth_key), opener)
    result = FeedResult(signatures=parse_malwarebazaar_csv(data.decode("utf-8", "replace")))
    result.attributions.append(
        Attribution(
            name="MalwareBazaar (abuse.ch)", url="https://bazaar.abuse.ch/", license="permiso"
        )
    )
    return result


# =============================================================================
# Dominios maliciosos
# =============================================================================


def parse_domain_list(text: str) -> list[str]:
    """Una lista de dominios: uno por línea, o en formato hosts (``0.0.0.0 dominio``).
    Comentarios con ``#`` o ``!``. Se normalizan y se descartan los inválidos."""
    domains: list[str] = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("!"):
            continue
        parts = line.split()
        name = parts[1] if len(parts) > 1 and parts[0] in ("0.0.0.0", "127.0.0.1") else parts[0]
        domain = normalize_domain(name)
        if domain and domain not in ("localhost", "localhost.localdomain"):
            domains.append(domain)
    return domains


def fetch_phishing_database(opener: Opener | None = None) -> FeedResult:
    data = download(PHISHING_DATABASE_URL, opener)
    result = FeedResult(domains=parse_domain_list(data.decode("utf-8", "replace")))
    result.attributions.append(
        Attribution(
            name="Phishing.Database (dominios activos)",
            url="https://github.com/Phishing-Database/Phishing.Database",
            license="MIT",
        )
    )
    return result


def fetch_blocklistproject(permission_confirmed: bool, opener: Opener | None = None) -> FeedResult:
    if not permission_confirmed:
        raise FeedError(
            "The Block List Project está desactivado: combina listas de terceros con licencias "
            "distintas y su licencia real no está verificada. Si la confirmas, activa "
            "blocklistproject_confirmed en settings.toml."
        )
    result = FeedResult()
    for name in BLOCKLISTPROJECT_LISTS:
        data = download(BLOCKLISTPROJECT_URL.format(name=name), opener)
        result.domains += parse_domain_list(data.decode("utf-8", "replace"))
    result.attributions.append(
        Attribution(
            name="The Block List Project",
            url="https://github.com/blocklistproject/Lists",
            license="Unlicense (confirmada por el administrador)",
        )
    )
    return result


def deduplicate_domains(domains: Iterable[str], limit: int) -> list[str]:
    return list(dict.fromkeys(domains))[:limit]


# =============================================================================
# Listas propias
# =============================================================================


def read_hash_list(path: Path, source_name: str | None = None) -> FeedResult:
    """Archivo ``sha256;nombre`` (una por línea, '#' = comentario)."""
    result = FeedResult()
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        sha, _, name = line.partition(";")
        try:
            result.signatures.append(Signature(sha256=sha, name=name.strip() or "Lista.Propia"))
        except InvalidSignatureError:
            result.excluded.append((path.name, f"línea inválida: {line[:40]}"))
    result.attributions.append(Attribution(name=source_name or path.name, url="", license="propia"))
    return result


def deduplicate(signatures: Iterable[Signature], limit: int) -> list[Signature]:
    """Quita hashes repetidos (gana el primero) y respeta el máximo del paquete."""
    seen: dict[str, Signature] = {}
    for signature in signatures:
        seen.setdefault(signature.sha256, signature)
        if len(seen) >= limit:
            break
    return list(seen.values())
