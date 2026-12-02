"""CLI de Mikael Antivirus.

Uso (desde la carpeta desktop/):
    python main.py quick-scan                 # carpetas críticas
    python main.py full-scan                  # todas las unidades fijas
    python main.py scan RUTA [RUTA ...]       # personalizado
    python main.py hash ARCHIVO
    python main.py signatures count | add | import
    python main.py gui                        # interfaz gráfica
    python main.py update [--check|--rollback]  # firmas desde Firebase
    python main.py amsi status | install | uninstall | test   # protección de scripts
    python main.py ransomware status | create-decoys | remove-decoys | resume | kill
    python main.py web check URL | origin ARCHIVO | install-host | status
    python main.py email scan CORREO.eml|BUZÓN|CARPETA [--thunderbird]

Códigos de salida de los escaneos: 0 = limpio, 1 = amenazas, 2 = error de uso,
130 = cancelado con Ctrl+C.
"""

from __future__ import annotations

import dataclasses
import json
import logging
import sqlite3
import sys
import threading
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any

import typer
from rich.console import Console
from rich.markup import escape
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TaskProgressColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.table import Table

from config.settings import DESKTOP_DIR, Settings, SettingsError, load_settings
from core import factory
from core.elevation import write_report
from database.db import DatabaseError, connect
from engine.detection import DetectionEngine, Verdict
from engine.email_scan import ISSUE_LABELS, is_mbox, iter_mbox, thunderbird_mailboxes
from engine.hash_analyzer import FileAccessError, sha256_file
from engine.history import History, ThreatOrigin
from engine.mark_of_web import read_origin
from engine.quarantine import (
    QuarantineEntry,
    QuarantineError,
    QuarantineManager,
    RestoreConflictError,
)
from engine.scan_targets import (
    ScanTarget,
    ScanType,
    custom_scan_targets,
    full_scan_targets,
    quick_scan_targets,
)
from engine.scanner import Scanner, ScanPhase, ScanProgress, ScanReport
from engine.signatures import InvalidSignatureError, Signature, SignatureStore
from network.devices import DeviceStore
from network.inspector import NetworkInspector
from network.models import SEVERITY_LABELS, Severity
from privacy import devices as privacy_devices
from privacy import sensitive
from protection import amsi_registration, browser_hosts
from protection.amsi_protocol import AmsiAction, AmsiRequest, ProtocolError
from protection.amsi_server import AmsiServerError
from protection.amsi_server import query as amsi_query
from protection.decoys import DecoyError, DecoyStatus
from protection.handler import (
    ThreatAction,
    ThreatEvent,
    ThreatHandler,
    ThreatSource,
)
from protection.process_io import executable
from protection.process_monitor import terminate_process
from protection.ransomware import THREAT_NAME as RANSOMWARE_THREAT
from protection.ransomware import can_quarantine, resume_process
from protection.realtime import RealtimeProtection, process_name
from service import winservice
from service.client import ServiceClient
from service.paths import PIPE_NAME, SERVICE_EXE, normalize_pipe_name
from service.protocol import ServiceError
from tools import pwned, shredder
from tools.quiet_mode import BUSY_STATES, STATE_LABELS, notification_state
from updater.app_updater import (
    MAX_INSTALLER_BYTES,
    is_installed_build,
    launch_installer,
    parse_version,
    sign_release,
)
from updater.feeds import (
    FeedError,
    FeedResult,
    count_rules,
    deduplicate,
    deduplicate_domains,
    fetch_blocklistproject,
    fetch_malwarebazaar,
    fetch_phishing_database,
    fetch_yaraforge,
    read_hash_list,
)
from updater.package import (
    PackageError,
    PackageManifest,
    build_package,
    generate_keypair,
    load_private_key,
    sha256_of_file,
)
from updater.signature_updater import UpdateError
from version import __version__

if TYPE_CHECKING:
    from engine.ml.model import MlModel

EXIT_CLEAN = 0
EXIT_THREATS = 1
EXIT_ERROR = 2
EXIT_CANCELLED = 130

PROGRESS_INTERVAL = 0.1  # segundos entre refrescos de la barra

_VERDICT_LABELS = {
    Verdict.MALICIOUS: "MALICIOSO",
    Verdict.SUSPICIOUS: "SOSPECHOSO",
    Verdict.CLEAN: "limpio",
}

app = typer.Typer(
    help="Mikael Antivirus - motor de detección (línea de comandos).",
    no_args_is_help=True,
    add_completion=False,
)
signatures_app = typer.Typer(help="Gestionar la base de firmas SHA-256.", no_args_is_help=True)
app.add_typer(signatures_app, name="signatures")
quarantine_app = typer.Typer(help="Gestionar la cuarentena.", no_args_is_help=True)
app.add_typer(quarantine_app, name="quarantine")
ml_app = typer.Typer(
    help="Aprendizaje automático: entrenar el modelo con EMBER2024 y probarlo.",
    no_args_is_help=True,
)
app.add_typer(ml_app, name="ml")
amsi_app = typer.Typer(
    help="Protección de scripts (AMSI): PowerShell, macros de Office, VBScript/JScript.",
    no_args_is_help=True,
)
app.add_typer(amsi_app, name="amsi")
ransomware_app = typer.Typer(
    help="Anti-ransomware: señuelos y procesos detenidos por comportamiento.",
    no_args_is_help=True,
)
app.add_typer(ransomware_app, name="ransomware")
web_app = typer.Typer(
    help="Protección web: extensión del navegador y dominios maliciosos.", no_args_is_help=True
)
app.add_typer(web_app, name="web")
email_app = typer.Typer(help="Analizar correos (.eml) y buzones de Thunderbird.")
app.add_typer(email_app, name="email")
network_app = typer.Typer(
    help="Inspector de red defensivo: Wi-Fi, DNS, dispositivos, puertos y UPnP.",
    no_args_is_help=True,
)
app.add_typer(network_app, name="network")
tools_app = typer.Typer(
    help="Herramientas: destructor de archivos, contraseñas filtradas y modo no molestar.",
    no_args_is_help=True,
)
app.add_typer(tools_app, name="tools")
service_app = typer.Typer(
    help="Servicio de Windows: la protección en tiempo real como SYSTEM.", no_args_is_help=True
)
app.add_typer(service_app, name="service")
privacy_app = typer.Typer(
    help="Privacidad: quién usa la cámara y el micrófono, y documentos con datos sensibles.",
    no_args_is_help=True,
)
app.add_typer(privacy_app, name="privacy")
service_quarantine_app = typer.Typer(help="Cuarentena del servicio.", no_args_is_help=True)
service_app.add_typer(service_quarantine_app, name="quarantine")
release_app = typer.Typer(
    help="Publicar versiones del programa (para el administrador).", no_args_is_help=True
)
app.add_typer(release_app, name="release")

MlModelOption = Annotated[
    Path | None,
    typer.Option(
        "--ml-model",
        exists=True,
        dir_okay=False,
        help="Modelo de aprendizaje automático (.mlm) a incluir en el paquete.",
    ),
]

console = Console()
err_console = Console(stderr=True)


@dataclass(slots=True)
class AppContext:
    settings: Settings

    def open_db(
        self, *, check_same_thread: bool = True, attach_package: bool = True
    ) -> sqlite3.Connection:
        try:
            return connect(
                self.settings.db_path,
                check_same_thread=check_same_thread,
                attach_package=attach_package,
            )
        except DatabaseError as exc:
            err_console.print(f"[red]Error:[/red] {exc}")
            raise typer.Exit(EXIT_ERROR) from exc


def _ctx(ctx: typer.Context) -> AppContext:
    obj = ctx.obj
    assert isinstance(obj, AppContext)
    return obj


@app.callback()
def main(
    ctx: typer.Context,
    config: Annotated[
        Path | None, typer.Option("--config", help="Ruta a un settings.toml alternativo.")
    ] = None,
    db: Annotated[Path | None, typer.Option("--db", help="Ruta a la base de datos SQLite.")] = None,
    verbose: Annotated[bool, typer.Option("--verbose", "-v", help="Logs detallados.")] = False,
) -> None:
    try:
        settings = load_settings(config)
    except SettingsError as exc:
        err_console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(EXIT_ERROR) from exc
    if db is not None:
        settings = dataclasses.replace(settings, db_path=db)
    logging.basicConfig(
        level=logging.DEBUG if verbose else settings.log_level,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    ctx.obj = AppContext(settings=settings)


# --------------------------------------------------------------------------- escaneo


def build_detection_engine(settings: Settings, signatures: SignatureStore) -> DetectionEngine:
    """Crea el motor (ver core.factory) mostrando los avisos en la consola."""
    engine, warnings = factory.build_detection_engine(settings, signatures)
    for warning in warnings:
        err_console.print(f"[yellow]Aviso:[/yellow] {warning}")
    return engine


JsonOpt = Annotated[bool, typer.Option("--json", help="Salida en JSON (útil para scripts).")]
IssuesOpt = Annotated[
    bool, typer.Option("--show-issues", help="Listar archivos omitidos o con error.")
]
ExcludeOpt = Annotated[
    list[str] | None,
    typer.Option(
        "--exclude",
        "-x",
        help="Ruta o patrón a excluir (repetible): -x '*.iso' -x C:\\Juegos",
    ),
]
QuarantineOpt = Annotated[
    bool,
    typer.Option("--quarantine", "-q", help="Aislar automáticamente las amenazas MALICIOSAS."),
]
NoEstimateOpt = Annotated[
    bool,
    typer.Option("--no-estimate", help="No contar archivos antes (empieza antes, sin %)."),
]


def _report_to_dict(report: ScanReport) -> dict[str, Any]:
    return {
        "scan_type": report.scan_type.value,
        "targets": report.targets,
        "started_at": report.started_at.isoformat(),
        "finished_at": report.finished_at.isoformat() if report.finished_at else None,
        "duration_seconds": round(report.duration_seconds, 3),
        "files_total": report.files_total,
        "files_scanned": report.files_scanned,
        "bytes_processed": report.bytes_processed,
        "excluded_count": report.excluded_count,
        "cancelled": report.cancelled,
        "threats": [
            {
                "path": t.path,
                "sha256": t.sha256,
                "verdict": t.verdict.value,
                "detections": [
                    {"engine": d.engine, "name": d.threat_name, "details": d.details}
                    for d in t.detections
                ],
            }
            for t in report.threats
        ],
        "issues": [
            {"path": i.path, "kind": i.kind.value, "message": i.message} for i in report.issues
        ],
    }


def _format_bytes(size: int) -> str:
    value = float(size)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024:
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} TB"


def _print_report(report: ScanReport, show_issues: bool) -> None:
    if report.threats:
        table = Table(title="Amenazas detectadas", title_style="bold red", show_lines=True)
        table.add_column("Archivo", overflow="fold")
        table.add_column("Veredicto")
        table.add_column("Detección", overflow="fold")
        table.add_column("Motivo", overflow="fold", style="dim")
        for t in report.threats:
            color = "red" if t.verdict is Verdict.MALICIOUS else "yellow"
            table.add_row(
                t.path,
                f"[{color}]{_VERDICT_LABELS[t.verdict]}[/{color}]",
                "\n".join(f"{d.threat_name} [dim]({d.engine})[/dim]" for d in t.detections),
                "\n".join(d.details for d in t.detections),
            )
        console.print(table)

    if show_issues and report.issues:
        table = Table(title="Archivos omitidos o con error")
        table.add_column("Archivo", overflow="fold")
        table.add_column("Motivo")
        table.add_column("Detalle", style="dim")
        for i in report.issues:
            table.add_row(i.path, i.kind.value, i.message)
        console.print(table)

    status = "[bold red]AMENAZAS ENCONTRADAS[/]" if report.threats else "[bold green]LIMPIO[/]"
    if report.cancelled:
        status += " [yellow](cancelado)[/]"
    console.print(
        f"\n{status}  archivos analizados: {report.files_scanned} "
        f"({_format_bytes(report.bytes_processed)})  amenazas: {len(report.threats)}  "
        f"errores: {len(report.errors)}  omitidos: {len(report.skipped)}  "
        f"excluidos: {report.excluded_count}  tiempo: {report.duration_seconds:.2f}s"
    )
    if report.issues and not show_issues:
        console.print("[dim]Usa --show-issues para ver los archivos omitidos o con error.[/dim]")


def _run_in_thread(
    scanner: Scanner,
    targets: list[ScanTarget],
    scan_type: ScanType,
    on_progress: Any,
) -> ScanReport:
    """Ejecuta el escaneo en un hilo; Ctrl+C pide cancelación y espera el informe parcial."""
    cancel = threading.Event()
    result: list[ScanReport] = []
    errors: list[BaseException] = []

    def worker() -> None:
        try:
            result.append(scanner.scan(targets, on_progress, cancel, scan_type))
        except BaseException as exc:  # se re-lanza en el hilo principal
            errors.append(exc)

    thread = threading.Thread(target=worker, name="scan-worker", daemon=True)
    thread.start()
    try:
        while thread.is_alive():
            thread.join(timeout=0.2)
    except KeyboardInterrupt:
        console.print("\n[yellow]Cancelando... (esperando a que termine el archivo actual)[/]")
        cancel.set()
        thread.join()
    if errors:
        raise errors[0]
    return result[0]


@dataclass(frozen=True, slots=True)
class ScanCliOptions:
    """Opciones comunes de los tres comandos de escaneo."""

    json_output: bool = False
    show_issues: bool = False
    exclude: tuple[str, ...] = ()
    no_estimate: bool = False
    quarantine: bool = False


def _open_quarantine(settings: Settings, conn: sqlite3.Connection) -> QuarantineManager:
    try:
        return QuarantineManager.open(
            conn, settings.quarantine_dir, settings.quarantine_key_file, settings.chunk_size
        )
    except QuarantineError as exc:
        err_console.print(f"[red]Error de cuarentena:[/red] {exc}")
        raise typer.Exit(EXIT_ERROR) from exc


def _quarantine_threats(
    manager: QuarantineManager, report: ScanReport
) -> tuple[list[QuarantineEntry], list[tuple[str, str]]]:
    """Aísla las amenazas MALICIOSAS. Las sospechosas se dejan para revisión manual."""
    done: list[QuarantineEntry] = []
    failed: list[tuple[str, str]] = []
    for threat in report.threats:
        if threat.verdict is not Verdict.MALICIOUS:
            continue
        try:
            done.append(manager.quarantine_result(threat))
        except QuarantineError as exc:
            failed.append((threat.path, str(exc)))
    return done, failed


def _print_quarantine_outcome(
    done: list[QuarantineEntry], failed: list[tuple[str, str]], suspicious_left: int
) -> None:
    for entry in done:
        console.print(
            f"[green]✔ En cuarentena[/green] [bold]{entry.short_id}[/bold]  {entry.original_path}"
        )
    for path, error in failed:
        console.print(f"[red]✘ No se pudo aislar[/red] {path}: {error}")
    if suspicious_left:
        console.print(
            f"[yellow]{suspicious_left} archivo(s) sospechoso(s) no se aislaron "
            "automáticamente.[/yellow] Revísalos y usa: python main.py quarantine add RUTA"
        )


def _record_history(
    conn: sqlite3.Connection, report: ScanReport, quarantined: list[QuarantineEntry]
) -> int:
    """Guarda el escaneo en el historial (lo verá la GUI)."""
    actions = {e.original_path: "quarantined" for e in quarantined}
    return History(conn).record_scan(report, actions)


def _run_scan(
    ctx: typer.Context,
    targets: list[ScanTarget],
    scan_type: ScanType,
    opts: ScanCliOptions,
) -> None:
    app_ctx = _ctx(ctx)
    settings = app_ctx.settings
    if not targets:
        err_console.print("[yellow]No hay carpetas que escanear en este equipo.[/yellow]")
        raise typer.Exit(EXIT_ERROR)

    extra_paths, extra_patterns = factory.split_exclusions(opts.exclude)
    exclusions = factory.build_exclusions(settings, extra_paths, extra_patterns)
    show_progress = not opts.json_output
    options = factory.build_scan_options(
        settings,
        scan_type,
        exclusions,
        estimate_total=not opts.no_estimate and show_progress,
        progress_interval=PROGRESS_INTERVAL,
    )

    # La conexión se crea aquí pero la usa el hilo del escaneo. Es seguro porque
    # mientras dura el escaneo solo ese hilo la usa.
    conn = app_ctx.open_db(check_same_thread=False)
    try:
        manager = _open_quarantine(settings, conn) if opts.quarantine else None
        engine = build_detection_engine(settings, SignatureStore(conn))
        scanner = Scanner(engine, options)

        if not show_progress:
            report = scanner.scan(targets, scan_type=scan_type)
            data = _report_to_dict(report)
            done, failed = _quarantine_threats(manager, report) if manager is not None else ([], [])
            data["history_id"] = _record_history(conn, report, done)
            if manager is not None:
                data["quarantined"] = [
                    {"id": e.id, "path": e.original_path, "threat": e.threat_name} for e in done
                ]
                data["quarantine_errors"] = [{"path": p, "error": e} for p, e in failed]
            console.print_json(json.dumps(data, ensure_ascii=False))
        else:
            console.print(f"[bold]Escaneo {scan_type.value}[/bold] ({len(targets)} ubicaciones):")
            for t in targets:
                depth = "" if t.max_depth is None else f" [dim](profundidad {t.max_depth})[/dim]"
                console.print(f"  • {t.path}{depth}")

            with Progress(
                SpinnerColumn(),
                TextColumn("{task.description}"),
                BarColumn(),
                TaskProgressColumn(),
                TimeElapsedColumn(),
                TextColumn("[dim]{task.fields[path]}"),
                console=console,
                transient=True,
            ) as progress:
                task = progress.add_task("Preparando", total=None, path="")

                def on_progress(p: ScanProgress) -> None:
                    path = p.current_path[-50:]
                    if p.phase is ScanPhase.COUNTING:
                        progress.update(
                            task, description=f"Contando archivos: {p.files_total}", path=path
                        )
                        return
                    total = f"/{p.files_total}" if p.files_total is not None else ""
                    percent = p.percent
                    progress.update(
                        task,
                        description=f"Escaneando {p.files_done}{total} · amenazas: "
                        f"{p.threats_found}",
                        total=100 if percent is not None else None,
                        completed=percent or 0,
                        path=path,
                    )

                report = _run_in_thread(scanner, targets, scan_type, on_progress)
            _print_report(report, opts.show_issues)
            done, failed = [], []
            if manager is not None and report.threats:
                done, failed = _quarantine_threats(manager, report)
                suspicious = sum(1 for t in report.threats if t.verdict is Verdict.SUSPICIOUS)
                _print_quarantine_outcome(done, failed, suspicious)
            _record_history(conn, report, done)
    finally:
        conn.close()

    if report.cancelled:
        raise typer.Exit(EXIT_CANCELLED)
    raise typer.Exit(EXIT_THREATS if report.threats else EXIT_CLEAN)


@app.command()
def scan(
    ctx: typer.Context,
    paths: Annotated[
        list[Path], typer.Argument(exists=True, help="Archivos o carpetas a escanear.")
    ],
    json_output: JsonOpt = False,
    show_issues: IssuesOpt = False,
    exclude: ExcludeOpt = None,
    no_estimate: NoEstimateOpt = False,
    quarantine: QuarantineOpt = False,
) -> None:
    """Escaneo personalizado de uno o varios archivos o carpetas."""
    opts = ScanCliOptions(json_output, show_issues, tuple(exclude or ()), no_estimate, quarantine)
    _run_scan(ctx, custom_scan_targets(paths), ScanType.CUSTOM, opts)


@app.command("quick-scan")
def quick_scan(
    ctx: typer.Context,
    json_output: JsonOpt = False,
    show_issues: IssuesOpt = False,
    exclude: ExcludeOpt = None,
    no_estimate: NoEstimateOpt = False,
    quarantine: QuarantineOpt = False,
) -> None:
    """Escaneo rápido: descargas, escritorio, temporales, AppData e inicio."""
    opts = ScanCliOptions(json_output, show_issues, tuple(exclude or ()), no_estimate, quarantine)
    _run_scan(ctx, quick_scan_targets(), ScanType.QUICK, opts)


@app.command("full-scan")
def full_scan(
    ctx: typer.Context,
    json_output: JsonOpt = False,
    show_issues: IssuesOpt = False,
    exclude: ExcludeOpt = None,
    no_estimate: NoEstimateOpt = False,
    quarantine: QuarantineOpt = False,
) -> None:
    """Escaneo completo de todas las unidades fijas (puede tardar mucho)."""
    opts = ScanCliOptions(json_output, show_issues, tuple(exclude or ()), no_estimate, quarantine)
    _run_scan(ctx, full_scan_targets(_ctx(ctx).settings.include_removable), ScanType.FULL, opts)


# --------------------------------------------------------------------------- cuarentena


def _quarantine_cmd_manager(ctx: typer.Context) -> tuple[QuarantineManager, sqlite3.Connection]:
    app_ctx = _ctx(ctx)
    conn = app_ctx.open_db()
    try:
        return _open_quarantine(app_ctx.settings, conn), conn
    except typer.Exit:
        conn.close()
        raise


def _fail(exc: QuarantineError) -> typer.Exit:
    err_console.print(f"[red]Error:[/red] {exc}")
    return typer.Exit(EXIT_ERROR)


IdArg = Annotated[str, typer.Argument(help="Id o prefijo del id (mínimo 4 caracteres).")]


@quarantine_app.command("list")
def quarantine_list(
    ctx: typer.Context,
    json_output: JsonOpt = False,
) -> None:
    """Lista los archivos en cuarentena."""
    manager, conn = _quarantine_cmd_manager(ctx)
    try:
        entries = manager.list_entries()
    finally:
        conn.close()
    if json_output:
        console.print_json(
            json.dumps(
                [
                    {
                        "id": e.id,
                        "original_path": e.original_path,
                        "threat_name": e.threat_name,
                        "verdict": e.verdict,
                        "sha256": e.sha256,
                        "size": e.size,
                        "quarantined_at": e.quarantined_at.isoformat(),
                    }
                    for e in entries
                ],
                ensure_ascii=False,
            )
        )
        return
    if not entries:
        console.print("La cuarentena está vacía.")
        return
    table = Table(title=f"Cuarentena ({len(entries)})")
    table.add_column("Id", style="bold")
    table.add_column("Fecha")
    table.add_column("Amenaza", style="red")
    table.add_column("Tamaño", justify="right")
    table.add_column("Ruta original", overflow="fold")
    for e in entries:
        local = e.quarantined_at.astimezone().strftime("%Y-%m-%d %H:%M")
        table.add_row(e.short_id, local, e.threat_name, _format_bytes(e.size), e.original_path)
    console.print(table)


@quarantine_app.command("add")
def quarantine_add(
    ctx: typer.Context,
    file: Annotated[Path, typer.Argument(exists=True, dir_okay=False, help="Archivo a aislar.")],
    name: Annotated[
        str, typer.Option("--name", "-n", help="Nombre de la amenaza.")
    ] = "Manual.UserQuarantine",
) -> None:
    """Pone un archivo en cuarentena manualmente (p. ej. uno marcado como sospechoso)."""
    manager, conn = _quarantine_cmd_manager(ctx)
    try:
        entry = manager.quarantine_file(file, threat_name=name, verdict="manual")
    except QuarantineError as exc:
        raise _fail(exc) from exc
    finally:
        conn.close()
    console.print(f"[green]✔ En cuarentena[/green] [bold]{entry.short_id}[/bold]  {file}")


@quarantine_app.command("restore")
def quarantine_restore(
    ctx: typer.Context,
    entry_id: IdArg,
    to: Annotated[
        Path | None, typer.Option("--to", help="Restaurar en otra ruta o carpeta.")
    ] = None,
    overwrite: Annotated[
        bool, typer.Option("--overwrite", help="Reemplazar si el destino ya existe.")
    ] = False,
) -> None:
    """Restaura un archivo a su ubicación original (o a --to).

    Ojo: si sigue siendo detectado, el próximo escaneo lo volverá a marcar.
    """
    manager, conn = _quarantine_cmd_manager(ctx)
    try:
        path = manager.restore(entry_id, destination=to, overwrite=overwrite)
    except RestoreConflictError as exc:
        err_console.print(f"[red]Error:[/red] {exc}. Usa --overwrite o --to OTRA_RUTA.")
        raise typer.Exit(EXIT_ERROR) from exc
    except QuarantineError as exc:
        raise _fail(exc) from exc
    finally:
        conn.close()
    console.print(f"[green]✔ Restaurado[/green] {path}")


@quarantine_app.command("delete")
def quarantine_delete(
    ctx: typer.Context,
    entry_id: IdArg,
    yes: Annotated[bool, typer.Option("--yes", "-y", help="No pedir confirmación.")] = False,
) -> None:
    """Elimina DEFINITIVAMENTE un archivo de la cuarentena."""
    manager, conn = _quarantine_cmd_manager(ctx)
    try:
        entry = manager.get(entry_id)
        if not yes and not typer.confirm(
            f"¿Eliminar definitivamente {entry.original_path} ({entry.threat_name})?"
        ):
            console.print("Cancelado.")
            return
        manager.delete(entry.id)
    except QuarantineError as exc:
        raise _fail(exc) from exc
    finally:
        conn.close()
    console.print(f"[green]✔ Eliminado[/green] {entry.short_id}")


@quarantine_app.command("verify")
def quarantine_verify(ctx: typer.Context, entry_id: IdArg) -> None:
    """Comprueba que un archivo en cuarentena está íntegro y se puede restaurar."""
    manager, conn = _quarantine_cmd_manager(ctx)
    try:
        entry = manager.verify(entry_id)
    except QuarantineError as exc:
        raise _fail(exc) from exc
    finally:
        conn.close()
    console.print(f"[green]✔ Íntegro[/green] {entry.short_id}  SHA-256 {entry.sha256}")


# --------------------------------------------------------------------------- tiempo real

_ACTION_LABELS = {
    ThreatAction.REPORTED: "notificado",
    ThreatAction.QUARANTINED: "[green]aislado en cuarentena[/green]",
    ThreatAction.PROCESS_TERMINATED: "[green]proceso terminado[/green]",
    ThreatAction.BLOCKED: "[green]ejecución bloqueada[/green]",
    ThreatAction.PROCESS_SUSPENDED: "[yellow]proceso congelado[/yellow]",
    ThreatAction.PROCESS_RESUMED: "proceso reanudado",
    ThreatAction.FAILED: "[red]acción fallida[/red]",
}


def _print_event(event: ThreatEvent) -> None:
    color = "red" if event.verdict is Verdict.MALICIOUS else "yellow"
    when = event.timestamp.astimezone().strftime("%H:%M:%S")
    if event.source is ThreatSource.FILE:
        origin = "Archivo"
    elif event.source is ThreatSource.AMSI:
        origin = f"Script en {event.process_name or 'un programa'}"
    elif event.source is ThreatSource.RANSOMWARE:
        origin = f"Ransomware: {event.process_name or 'proceso desconocido'}"
    else:
        origin = f"Proceso {event.process_name}"
    if event.pid is not None:
        origin += f" (PID {event.pid})"
    actions = ", ".join(_ACTION_LABELS[a] for a in event.actions)
    # escape(): una ruta como "[python.exe] script en memoria" no debe leerse como formato.
    names = ", ".join(event.result.threat_names)
    console.print(
        f"[dim]{when}[/dim] [{color}]{_VERDICT_LABELS[event.verdict]}[/{color}] "
        f"{escape(origin)}: [bold]{escape(event.path)}[/bold]\n"
        f"         {escape(names)} → {actions}"
    )
    if event.quarantine_id:
        console.print(f"         Id de cuarentena: [bold]{event.quarantine_id[:8]}[/bold]")
    if event.error:
        console.print(f"         [red]{event.error}[/red]")
    if ThreatAction.PROCESS_SUSPENDED in event.actions and event.pid is not None:
        detail = event.result.detections[0].details if event.result.detections else ""
        console.print(f"         {escape(detail)}")
        console.print(
            "         [bold]El proceso está congelado.[/bold] Si no lo reconoces: "
            f"[bold]python main.py ransomware kill {event.pid}[/bold]\n"
            "         Si es un programa tuyo (copia de seguridad, compresor...): "
            f"[bold]python main.py ransomware resume {event.pid}[/bold]"
        )


@app.command()
def realtime(
    ctx: typer.Context,
    no_files: Annotated[bool, typer.Option("--no-files", help="No vigilar carpetas.")] = False,
    no_processes: Annotated[
        bool, typer.Option("--no-processes", help="No vigilar procesos.")
    ] = False,
    no_scripts: Annotated[
        bool, typer.Option("--no-scripts", help="No analizar scripts (AMSI).")
    ] = False,
    no_ransomware: Annotated[
        bool, typer.Option("--no-ransomware", help="Sin protección anti-ransomware.")
    ] = False,
    report_only: Annotated[
        bool,
        typer.Option(
            "--report-only", help="Solo avisar: no aislar, ni terminar procesos, ni bloquear."
        ),
    ] = False,
    duration: Annotated[
        float | None, typer.Option("--duration", hidden=True, help="Segundos (pruebas).")
    ] = None,
) -> None:
    """Protección en tiempo real: vigila carpetas, procesos y scripts hasta pulsar Ctrl+C."""
    app_ctx = _ctx(ctx)
    settings = app_ctx.settings
    watch_processes = settings.realtime_watch_processes and not no_processes
    watch_scripts = settings.amsi_enabled and not no_scripts
    watch_ransomware = settings.ransomware_enabled and not no_ransomware
    if no_files and not watch_processes and not watch_scripts and not watch_ransomware:
        err_console.print("[red]Error:[/red] no hay nada que vigilar.")
        raise typer.Exit(EXIT_ERROR)

    config = factory.build_realtime_config(
        settings,
        watch_files=not no_files,
        watch_processes=not no_processes,
        watch_scripts=not no_scripts,
        watch_ransomware=not no_ransomware,
    )
    policy = factory.build_response_policy(settings, report_only)

    # Una sola conexión compartida por los hilos de los monitores; el ThreatHandler
    # la protege con un candado para que nunca se use desde dos hilos a la vez.
    conn = app_ctx.open_db(check_same_thread=False)
    events: list[ThreatEvent] = []
    try:
        manager = _open_quarantine(settings, conn) if policy.quarantine_malicious else None
        engine = build_detection_engine(settings, SignatureStore(conn))

        history_conn = app_ctx.open_db(check_same_thread=False)
        history_lock = threading.Lock()

        def on_event(event: ThreatEvent) -> None:
            events.append(event)
            _print_event(event)
            # Los dos monitores pueden avisar a la vez desde hilos distintos.
            with history_lock:
                History(history_conn).record_threat(
                    event.result,
                    event.origin,
                    action=",".join(a.value for a in event.actions),
                    detected_at=event.timestamp,
                )

        handler = ThreatHandler(engine, manager, policy, on_event)
        protection = RealtimeProtection(handler, config)
        protection.start()
        try:
            console.print("[bold green]● Protección en tiempo real activada[/bold green]")
            if protection.file_monitor is not None:
                console.print(f"  Carpetas vigiladas ({len(protection.file_monitor.watched)}):")
                for path in protection.file_monitor.watched:
                    console.print(f"    • {path}")
            state = "sí" if watch_processes else "no"
            console.print(
                f"  Procesos: {state}   Respuesta: "
                + ("solo avisar" if report_only else "aislar lo malicioso")
            )
            _print_scripts_state(protection, watch_scripts)
            guard = protection.ransomware
            if guard is not None:
                decoys = "con señuelos" if config.ransomware_decoys else "sin señuelos"
                console.print(f"  Anti-ransomware: sí ({len(guard.watched)} carpetas, {decoys})")
            else:
                console.print("  Anti-ransomware: no")
            console.print("[dim]Pulsa Ctrl+C para detener.[/dim]")
            stop = threading.Event()
            if duration is not None:
                stop.wait(duration)
            else:
                while not stop.wait(0.5):
                    pass
        except KeyboardInterrupt:
            pass
        finally:
            protection.stop()
            history_conn.close()
    finally:
        conn.close()

    console.print(
        f"\n[bold]Protección detenida.[/bold] Archivos analizados: {handler.files_scanned}  "
        f"(caché: {handler.cache_hits})  amenazas: {len(events)}"
    )
    if watch_scripts:
        console.print(f"  Scripts analizados (AMSI): {handler.scripts_scanned}")


def _print_scripts_state(protection: RealtimeProtection, requested: bool) -> None:
    if not requested:
        console.print("  Scripts (AMSI): no")
        return
    if not protection.scripts_protected:
        console.print(f"  Scripts (AMSI): [yellow]no disponible[/yellow] ({protection.amsi_error})")
        return
    registered = any(
        amsi_registration.provider_status(view).ok for view in amsi_registration.SYSTEM_VIEWS
    )
    if registered:
        console.print("  Scripts (AMSI): sí")
    else:
        console.print(
            "  Scripts (AMSI): [yellow]escuchando, pero el proveedor no está registrado en "
            "Windows[/yellow] (ejecuta 'amsi install' como administrador)"
        )


# --------------------------------------------------------------------------- AMSI

# El archivo de prueba EICAR, partido en dos para que este .py no sea detectado.
_EICAR_PART_1 = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
_EICAR_PART_2 = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

_ARCH_LABELS = {"x64": "64 bits", "x86": "32 bits"}


def _amsi_error(exc: Exception) -> typer.Exit:
    err_console.print(f"[red]Error:[/red] {exc}")
    return typer.Exit(EXIT_ERROR)


@amsi_app.command("status")
def amsi_status() -> None:
    """Muestra si el proveedor está registrado en Windows y si la app está escuchando."""
    table = Table(title="Proveedor AMSI de Mikael")
    table.add_column("Arquitectura")
    table.add_column("Registrado")
    table.add_column("DLL")
    for view in amsi_registration.SYSTEM_VIEWS:
        status = amsi_registration.provider_status(view)
        if status.ok:
            state = "[green]sí[/green]"
        elif status.registered:
            state = "[red]sí, pero falta la DLL[/red]"
        else:
            state = "[yellow]no[/yellow]"
        table.add_row(_ARCH_LABELS[view.arch], state, str(status.dll_path or "-"))
    console.print(table)
    if amsi_registration.signature_check_enabled():
        console.print(
            "[yellow]Windows exige proveedores AMSI firmados (FeatureBits = 0x2) y esta DLL "
            "no lo está: Windows no la cargará.[/yellow]"
        )
    try:
        amsi_query(AmsiRequest(b"", app_name="mikael-cli (estado)"), timeout=2.0)
    except (AmsiServerError, ProtocolError) as exc:
        console.print(f"[yellow]○[/yellow] {exc}")
    else:
        console.print("[green]●[/green] La app está escuchando: los scripts se analizan.")


@amsi_app.command("install")
def amsi_install() -> None:
    """Registra el proveedor en Windows (hay que ejecutarlo como administrador)."""
    try:
        report = amsi_registration.install()
    except amsi_registration.AmsiRegistrationError as exc:
        raise _amsi_error(exc) from exc
    for arch, path in report.installed:
        console.print(f"[green]✔[/green] {_ARCH_LABELS[arch]}: {path}")
    for arch in report.missing:
        console.print(
            f"[yellow]![/yellow] {_ARCH_LABELS[arch]}: no se encontró la DLL; los programas de "
            f"{_ARCH_LABELS[arch]} no se analizarán."
        )
    for notice in report.notices:
        console.print(f"[yellow]{notice}[/yellow]")
    console.print(
        "Listo. Los programas que se abran a partir de ahora (PowerShell, Word...) consultarán "
        "a Mikael antes de ejecutar scripts. Los que ya estaban abiertos, al reiniciarlos."
    )
    if amsi_registration.signature_check_enabled():
        console.print(
            "[yellow]Atención: este equipo exige proveedores AMSI firmados (FeatureBits = 0x2); "
            "la DLL no se cargará hasta que se firme.[/yellow]"
        )


@amsi_app.command("uninstall")
def amsi_uninstall() -> None:
    """Quita el proveedor de Windows (hay que ejecutarlo como administrador)."""
    try:
        found, notices = amsi_registration.uninstall()
    except amsi_registration.AmsiRegistrationError as exc:
        raise _amsi_error(exc) from exc
    for notice in notices:
        console.print(f"[yellow]{notice}[/yellow]")
    console.print("Proveedor AMSI eliminado." if found else "El proveedor no estaba instalado.")


@amsi_app.command("test")
def amsi_test(
    text: Annotated[
        str | None,
        typer.Option("--text", help="Texto a enviar en lugar del archivo de prueba EICAR."),
    ] = None,
) -> None:
    """Envía EICAR (o un texto) a la protección de scripts, como lo haría PowerShell.

    Prueba la app (no la DLL): la detección queda en el historial como cualquier otra.
    """
    content = text if text is not None else _EICAR_PART_1 + _EICAR_PART_2
    request = AmsiRequest(
        content=content.encode("utf-16-le"),  # PowerShell envía UTF-16
        app_name="mikael-cli (prueba AMSI)",
    )
    try:
        action = amsi_query(request)
    except (AmsiServerError, ProtocolError) as exc:
        raise _amsi_error(exc) from exc
    if action is AmsiAction.BLOCK:
        console.print("[red]BLOQUEADO[/red]: la protección de scripts funciona.")
        raise typer.Exit(EXIT_THREATS)
    if action is AmsiAction.REPORTED:
        console.print("[yellow]SOSPECHOSO[/yellow]: se permitiría, pero quedó registrado.")
        raise typer.Exit(EXIT_THREATS)
    console.print("[green]Permitido[/green]: no se encontraron amenazas.")


# --------------------------------------------------------------------------- ransomware

_DECOY_LABELS = {
    DecoyStatus.OK: "[green]intacto[/green]",
    DecoyStatus.MISSING: "[yellow]falta[/yellow]",
    DecoyStatus.MODIFIED: "[red]modificado[/red]",
}


@ransomware_app.command("status")
def ransomware_status(ctx: typer.Context) -> None:
    """Muestra la configuración y el estado de los señuelos."""
    settings = _ctx(ctx).settings
    state = "activado" if settings.ransomware_enabled else "desactivado"
    console.print(f"Anti-ransomware: [bold]{state}[/bold] (umbral {settings.ransomware_threshold})")
    manager = factory.build_decoy_manager(settings)
    for folder in manager.folders:
        console.print(f"  • {folder}" + ("" if folder.is_dir() else " [dim](no existe)[/dim]"))
    states = manager.status()
    if not states:
        console.print(
            "Sin señuelos (se crean al activar la protección en tiempo real, o con "
            "'ransomware create-decoys')."
        )
        return
    table = Table(title="Señuelos")
    table.add_column("Archivo")
    table.add_column("Estado")
    for item in states:
        table.add_row(escape(str(item.decoy.path)), _DECOY_LABELS[item.status])
    console.print(table)


@ransomware_app.command("create-decoys")
def ransomware_create_decoys(ctx: typer.Context) -> None:
    """Crea (o repara) los archivos señuelo ocultos."""
    try:
        decoys = factory.build_decoy_manager(_ctx(ctx).settings).ensure()
    except DecoyError as exc:
        err_console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(EXIT_ERROR) from exc
    console.print(f"[green]✔[/green] {len(decoys)} señuelos listos.")


@ransomware_app.command("remove-decoys")
def ransomware_remove_decoys(ctx: typer.Context) -> None:
    """Borra los archivos señuelo (lo usa también el desinstalador)."""
    try:
        removed = factory.build_decoy_manager(_ctx(ctx).settings).remove()
    except DecoyError as exc:
        err_console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(EXIT_ERROR) from exc
    console.print(f"Señuelos eliminados: {removed}")


@ransomware_app.command("resume")
def ransomware_resume(pid: Annotated[int, typer.Argument(help="PID del proceso.")]) -> None:
    """Reanuda un proceso congelado (si es un programa tuyo de confianza)."""
    name = process_name(pid) or f"PID {pid}"
    if not resume_process(pid):
        err_console.print(f"[red]Error:[/red] no se pudo reanudar {name}.")
        raise typer.Exit(EXIT_ERROR)
    console.print(f"[green]✔[/green] {name} reanudado.")


@ransomware_app.command("kill")
def ransomware_kill(
    ctx: typer.Context, pid: Annotated[int, typer.Argument(help="PID del proceso.")]
) -> None:
    """Termina un proceso congelado y aísla su ejecutable en cuarentena."""
    settings = _ctx(ctx).settings
    name = process_name(pid) or f"PID {pid}"
    exe = executable(pid)
    if not terminate_process(pid):
        err_console.print(f"[red]Error:[/red] no se pudo terminar {name}.")
        raise typer.Exit(EXIT_ERROR)
    console.print(f"[green]✔[/green] {name} terminado.")
    if not can_quarantine(exe):
        console.print(
            "Su ejecutable no se aisló: es un programa de Windows o un intérprete "
            "(el culpable es el script que ejecutaba)."
        )
        return
    assert exe is not None
    conn = _ctx(ctx).open_db()
    try:
        manager = _open_quarantine(settings, conn)
        entry = manager.quarantine_file(exe, RANSOMWARE_THREAT, details="Terminado desde la CLI")
    except QuarantineError as exc:
        raise _fail(exc) from exc
    finally:
        conn.close()
    console.print(f"[green]✔[/green] {escape(exe)} aislado en cuarentena ({entry.short_id}).")


# --------------------------------------------------------------------------- interfaz


@app.command()
def gui(
    ctx: typer.Context,
    minimized: Annotated[
        bool, typer.Option("--minimized", help="Arrancar oculto en la bandeja del sistema.")
    ] = False,
) -> None:
    """Abre la interfaz gráfica."""
    # Import diferido: los comandos de consola no necesitan cargar Qt (~200 MB).
    from gui.app import run

    argv = ["mikael-antivirus", "--minimized"] if minimized else ["mikael-antivirus"]
    raise typer.Exit(run(_ctx(ctx).settings, argv))


# --------------------------------------------------------------------------- actualizaciones


@app.command()
def update(
    ctx: typer.Context,
    check: Annotated[
        bool, typer.Option("--check", help="Solo comprobar si hay una versión nueva.")
    ] = False,
    force: Annotated[
        bool, typer.Option("--force", help="Reinstalar aunque ya esté actualizada.")
    ] = False,
    rollback: Annotated[
        bool, typer.Option("--rollback", help="Volver a la versión anterior de las firmas.")
    ] = False,
) -> None:
    """Actualiza las firmas desde Firebase (verifica SHA-256 y firma antes de instalar)."""
    settings = _ctx(ctx).settings
    conn = _ctx(ctx).open_db()
    try:
        updater = factory.build_signature_updater(settings, conn)
        if rollback:
            result = updater.rollback()
            console.print(f"[green]✔[/green] {result.message}")
            return
        if check:
            status = updater.check()
            current = status.current_version if status.current_version is not None else "ninguna"
            console.print(f"Versión instalada: [bold]{current}[/bold]")
            if status.remote is None:
                console.print("No hay paquetes publicados en Firebase.")
            else:
                console.print(f"Versión publicada: [bold]{status.remote.version}[/bold]")
                if status.update_available:
                    console.print("[yellow]Hay una actualización disponible.[/yellow]")
                else:
                    console.print("[green]Las firmas están al día.[/green]")
            return
        console.print("Buscando actualizaciones de firmas…")
        result = updater.update(force=force)
        color = "green" if result.installed else "dim"
        console.print(f"[{color}]{result.message}[/{color}]")
    except UpdateError as exc:
        err_console.print(f"[red]Error ({exc.kind.value}):[/red] {exc}")
        raise typer.Exit(EXIT_ERROR) from exc
    finally:
        conn.close()


@app.command("self-update")
def self_update(
    ctx: typer.Context,
    install: Annotated[
        bool,
        typer.Option("--install", help="Descargar, verificar y ejecutar el instalador nuevo."),
    ] = False,
) -> None:
    """Busca una versión nueva del PROGRAMA (las firmas se actualizan con 'update')."""
    settings = _ctx(ctx).settings
    try:
        updater = factory.build_app_updater(settings, __version__)
        status = updater.check()
        console.print(f"Versión instalada: [bold]{__version__}[/bold]")
        if status.remote is None:
            console.print("No hay versiones publicadas.")
            return
        console.print(f"Versión publicada: [bold]{status.remote.version}[/bold]")
        if not status.update_available:
            console.print("[green]El programa está al día.[/green]")
            return
        console.print("[yellow]Hay una versión nueva del programa.[/yellow]")
        if not install:
            console.print("Instálala con: mikael-cli self-update --install")
            return
        if not is_installed_build():
            err_console.print(
                "[red]Error:[/red] esta copia se ejecuta desde el código fuente; "
                "solo la app instalada se actualiza a sí misma."
            )
            raise typer.Exit(EXIT_ERROR)
        installer = updater.download(status.remote)
        console.print(f"[green]✔ Instalador verificado:[/green] {installer}")
        launch_installer(installer)
        console.print("Instalando… La app se cerrará y volverá a abrirse sola.")
    except UpdateError as exc:
        err_console.print(f"[red]Error ({exc.kind.value}):[/red] {exc}")
        raise typer.Exit(EXIT_ERROR) from exc


# --------------------------------------------------------------------------- red

_SEVERITY_STYLES = {
    Severity.OK: "green",
    Severity.INFO: "cyan",
    Severity.WARNING: "yellow",
    Severity.DANGER: "bold red",
}


@network_app.command("scan")
def network_scan(
    ctx: typer.Context,
    as_json: Annotated[bool, typer.Option("--json", help="Salida en JSON.")] = False,
    no_upnp: Annotated[
        bool, typer.Option("--no-upnp", help="No consultar al router por UPnP.")
    ] = False,
) -> None:
    """Revisa tu red sin atacar a nadie. Código de salida 1 si hay algo que revisar."""
    conn = _ctx(ctx).open_db(attach_package=False)
    try:
        report = NetworkInspector(conn, check_router_upnp=not no_upnp).scan()
    finally:
        conn.close()
    if as_json:
        data = {
            "summary": report.summary,
            "worst": SEVERITY_LABELS[report.worst],
            "findings": [
                {
                    "area": f.area,
                    "severity": SEVERITY_LABELS[f.severity],
                    "title": f.title,
                    "detail": f.detail,
                    "advice": f.advice,
                }
                for f in report.findings
            ],
            "devices": [
                {"name": d.label, "ip": d.ip, "mac": d.mac, "new": d.is_new} for d in report.devices
            ],
        }
        console.print_json(json.dumps(data, ensure_ascii=False))
    else:
        console.print(f"[bold]{escape(report.summary)}[/bold]\n")
        for f in report.findings:
            style = _SEVERITY_STYLES[f.severity]
            console.print(f"[{style}][{SEVERITY_LABELS[f.severity]}][/{style}] {escape(f.title)}")
            if f.detail:
                console.print(f"    {escape(f.detail)}")
            if f.advice and f.severity >= Severity.INFO:
                console.print(f"    [dim]Qué hacer: {escape(f.advice)}[/dim]")
        if report.devices:
            table = Table(title="Dispositivos en esta red")
            for column in ("Nombre", "Estado", "IP", "MAC"):
                table.add_column(column)
            for d in report.devices:
                state = "NUEVO" if d.is_new else ("Router" if d.is_gateway else "conocido")
                table.add_row(escape(d.label), state, d.ip, d.mac)
            console.print(table)
    if report.worst >= Severity.WARNING:
        raise typer.Exit(EXIT_THREATS)


@network_app.command("devices")
def network_devices(ctx: typer.Context) -> None:
    """Lista los dispositivos guardados de todas las redes analizadas."""
    conn = _ctx(ctx).open_db(attach_package=False)
    try:
        devices = DeviceStore(conn).all_devices()
    finally:
        conn.close()
    if not devices:
        console.print("Aún no hay dispositivos guardados: ejecuta 'network scan'.")
        return
    table = Table()
    for column in ("Nombre", "IP", "MAC", "Primera vez", "Última vez"):
        table.add_column(column)
    for d in devices:
        table.add_row(escape(d.label), d.ip, d.mac, d.first_seen[:16], d.last_seen[:16])
    console.print(table)


@network_app.command("rename")
def network_rename(
    ctx: typer.Context,
    mac: Annotated[str, typer.Argument(help="MAC del dispositivo (aa:bb:cc:dd:ee:ff).")],
    name: Annotated[str, typer.Argument(help="Nombre que quieres ver (p. ej. 'Móvil de Ana').")],
) -> None:
    """Pone nombre a un dispositivo para reconocerlo en los análisis."""
    conn = _ctx(ctx).open_db(attach_package=False)
    try:
        changed = DeviceStore(conn).rename(mac, name)
    finally:
        conn.close()
    if not changed:
        err_console.print(f"[red]Error:[/red] no hay ningún dispositivo guardado con MAC {mac}.")
        raise typer.Exit(EXIT_ERROR)
    console.print(f"[green]✔[/green] Nombre guardado: {escape(name.strip())}")


# --------------------------------------------------------------------------- herramientas


@tools_app.command("shred")
def tools_shred(
    ctx: typer.Context,
    paths: Annotated[list[Path], typer.Argument(help="Archivos o carpetas a destruir.")],
    passes: Annotated[
        int,
        typer.Option(
            "--passes", min=1, max=shredder.MAX_PASSES, help="Pasadas de datos aleatorios."
        ),
    ] = 1,
    yes: Annotated[bool, typer.Option("--yes", "-y", help="No pedir confirmación.")] = False,
) -> None:
    """Borra archivos sin posibilidad de recuperarlos (los sobrescribe antes).

    En discos SSD no se puede garantizar al 100 %: el disco guarda copias internas.
    """
    protected = factory.app_protected_paths(_ctx(ctx).settings)
    problems = shredder.check_targets(paths, protected)
    if problems:
        for problem in problems:
            err_console.print(f"[red]No se puede destruir:[/red] {escape(problem)}")
        raise typer.Exit(EXIT_ERROR)
    if not yes:
        for p in paths:
            console.print(f"  • {escape(str(p))}")
        typer.confirm(
            "Se destruirá para siempre (con todo su contenido si es una carpeta). ¿Continuar?",
            abort=True,
        )
    try:
        result = shredder.shred(paths, passes=passes, extra_protected=protected)
    except shredder.ShredError as exc:
        err_console.print(f"[red]Error:[/red] {escape(str(exc))}")
        raise typer.Exit(EXIT_ERROR) from exc
    for path, why in result.failed:
        err_console.print(f"[yellow]No se pudo:[/yellow] {escape(path)} ({escape(why)})")
    console.print(("[green]✔[/green] " if result.ok else "") + escape(result.summary))
    if not result.ok:
        raise typer.Exit(EXIT_THREATS)


@tools_app.command("password")
def tools_password(
    from_stdin: Annotated[
        bool, typer.Option("--stdin", help="Leer la contraseña de la entrada estándar.")
    ] = False,
) -> None:
    """¿Aparece tu contraseña en filtraciones? (solo se envían 5 caracteres de su huella).

    Código de salida 1 si está filtrada.
    """
    if from_stdin:
        password = sys.stdin.readline().rstrip("\r\n")
    else:
        password = typer.prompt("Contraseña", hide_input=True)
    try:
        count = pwned.times_leaked(password)
    except pwned.PwnedError as exc:
        err_console.print(f"[red]Error:[/red] {escape(str(exc))}")
        raise typer.Exit(EXIT_ERROR) from exc
    style = "red" if count else "green"
    console.print(f"[{style}]{escape(pwned.verdict(count))}[/{style}]")
    if count:
        raise typer.Exit(EXIT_THREATS)


@tools_app.command("quiet")
def tools_quiet() -> None:
    """Muestra si Windows considera que estás ocupado (juego o pantalla completa)."""
    state = notification_state()
    if state is None:
        console.print("No se pudo saber el estado (solo funciona en Windows).")
        return
    busy = state in BUSY_STATES
    console.print(
        f"Estado: {STATE_LABELS[state]}. "
        + ("Los avisos leves se guardarán para después." if busy else "Los avisos se muestran.")
    )


# --------------------------------------------------------------------------- privacidad


@privacy_app.command("devices")
def privacy_devices_command(
    as_json: Annotated[bool, typer.Option("--json", help="Salida en JSON.")] = False,
) -> None:
    """Programas que usan o usaron la cámara y el micrófono (código 1 si alguno es sospechoso)."""
    accesses = privacy_devices.read_access()
    suspicious = [a for a in accesses if a.suspicious()]
    if as_json:
        data = [
            {
                "device": a.device,
                "name": a.name,
                "path": a.path,
                "in_use": a.in_use,
                "last_start": a.last_start.isoformat() if a.last_start else None,
                "suspicious": a.suspicious(),
            }
            for a in accesses
        ]
        console.print_json(json.dumps(data, ensure_ascii=False))
    elif not accesses:
        console.print("Ningún programa ha usado la cámara ni el micrófono.")
    else:
        table = Table()
        for column in ("Dispositivo", "Programa", "Estado", "Último uso", "Ubicación"):
            table.add_column(column)
        for a in accesses:
            state = "[red]EN USO[/red]" if a.in_use else ("ya no existe" if not a.exists else "")
            name = escape(a.name) + (" [yellow]⚠ sospechoso[/yellow]" if a.suspicious() else "")
            when = a.last_start.astimezone().strftime("%d/%m/%Y %H:%M") if a.last_start else "—"
            table.add_row(a.device_label, name, state, when, escape(a.path or "App de la Tienda"))
        console.print(table)
    if suspicious:
        raise typer.Exit(EXIT_THREATS)


@privacy_app.command("scan")
def privacy_scan(
    paths: Annotated[
        list[Path] | None,
        typer.Argument(
            help="Carpetas o archivos (por defecto: Documentos, Escritorio, Descargas)."
        ),
    ] = None,
    as_json: Annotated[bool, typer.Option("--json", help="Salida en JSON.")] = False,
) -> None:
    """Busca documentos con datos sensibles (los muestra ocultos). Código 1 si encuentra."""
    targets = [p for p in (paths or sensitive.default_folders()) if p.exists()]
    with console.status("Buscando datos sensibles…"):
        findings = sensitive.scan(targets)
    if as_json:
        data = [
            {"path": f.path, "kind": f.kind.value, "count": f.count, "sample": f.sample}
            for f in findings
        ]
        console.print_json(json.dumps(data, ensure_ascii=False))
    elif not findings:
        console.print("[green]✔[/green] No se encontraron datos sensibles.")
    else:
        table = Table()
        for column in ("Dato", "Archivo", "Cuántos", "Ejemplo (oculto)"):
            table.add_column(column)
        for f in findings:
            table.add_row(f.label, escape(f.path), str(f.count), escape(f.sample))
        console.print(table)
        console.print(
            "Bórralos si ya no los necesitas ('tools shred') o guárdalos en un lugar cifrado."
        )
    if findings:
        raise typer.Exit(EXIT_THREATS)


# --------------------------------------------------------------------------- servicio

ReportOpt = Annotated[
    Path | None,
    typer.Option("--report", hidden=True, help="Archivo JSON con el resultado (para la app)."),
]
PipeOpt = Annotated[
    str | None,
    typer.Option("--pipe", hidden=True, help="Otra tubería (para probar 'service run')."),
]


def _service_client(pipe_name: str | None) -> ServiceClient:
    if pipe_name:  # servicio de prueba en una consola: no hay ejecutable instalado que verificar
        return ServiceClient(normalize_pipe_name(pipe_name), verify=None)
    return ServiceClient()


def _service_do(report: Path | None, action: Callable[[], str]) -> None:
    """Ejecuta una orden del servicio, la muestra y la deja en ``--report``."""
    try:
        message = action()
    except (ServiceError, winservice.ServiceControlError) as exc:
        write_report(report, False, str(exc))
        err_console.print(f"[red]Error:[/red] {escape(str(exc))}")
        if isinstance(exc, ServiceError) and exc.needs_admin:
            err_console.print("Ábrelo como administrador (clic derecho > Ejecutar como admin).")
        raise typer.Exit(EXIT_ERROR) from exc
    write_report(report, True, message)
    console.print(f"[green]✔[/green] {escape(message)}")


@service_app.command("install")
def service_install(
    exe: Annotated[
        Path | None, typer.Option("--exe", help="mikael-service.exe (por defecto, junto a la CLI).")
    ] = None,
    no_start: Annotated[bool, typer.Option("--no-start", help="No arrancarlo.")] = False,
) -> None:
    """Instala el servicio con su autoprotección (como administrador; lo hace el instalador)."""
    target = exe or Path(sys.executable).parent / SERVICE_EXE

    def run() -> str:
        winservice.install(target.resolve())
        if not no_start:
            winservice.start()
        return f"Servicio instalado ({target})" + ("." if no_start else " y en marcha.")

    _service_do(None, run)


@service_app.command("uninstall")
def service_uninstall() -> None:
    """Detiene y quita el servicio (como administrador; lo hace el desinstalador)."""

    def run() -> str:
        winservice.uninstall()
        return "Servicio desinstalado."

    _service_do(None, run)


@service_app.command("start")
def service_start() -> None:
    """Arranca el servicio (cualquier usuario puede)."""

    def run() -> str:
        winservice.start()
        return "Servicio en marcha."

    _service_do(None, run)


@service_app.command("stop")
def service_stop() -> None:
    """Detiene el servicio (solo un administrador). Se volverá a iniciar con Windows."""

    def run() -> str:
        winservice.stop()
        return "Servicio detenido."

    _service_do(None, run)


@service_app.command("status")
def service_status(
    pipe_name: PipeOpt = None,
    as_json: Annotated[bool, typer.Option("--json", help="Salida en JSON.")] = False,
) -> None:
    """Estado del servicio y de su autoprotección. Código 1 si no está protegiendo."""
    state = winservice.query()
    security = winservice.service_security() if state is not None else None
    try:
        status: dict[str, Any] = _service_client(pipe_name).status()
    except ServiceError as exc:
        status = {"error": str(exc)}
    if as_json:
        data = {"service": state, "users_can_stop": security[1] if security else None, **status}
        data.pop("ok", None)
        console.print_json(json.dumps(data, ensure_ascii=False))
    else:
        console.print(f"Servicio de Windows: {state or 'no instalado'}")
        if security is not None:
            safe = "[red]NO[/red]" if security[1] else "[green]sí[/green]"
            console.print(f"Solo un administrador puede detenerlo: {safe}")
        if "error" in status:
            console.print(f"[yellow]{escape(str(status['error']))}[/yellow]")
        else:
            active = "[green]activa[/green]" if status.get("protecting") else "[red]PAUSADA[/red]"
            console.print(f"Protección: {active}   Firmas: {status.get('signatures')}")
            console.print(f"Carpetas vigiladas: {len(status.get('watched') or [])}")
            for name, on in (status.get("self_protection") or {}).items():
                console.print(f"Autoprotección ({name}): {'sí' if on else '[red]no[/red]'}")
            if status.get("last_error"):
                console.print(f"[red]{escape(str(status['last_error']))}[/red]")
    if not status.get("protecting"):
        raise typer.Exit(EXIT_THREATS)


@service_app.command("run")
def service_run(
    data_dir: Annotated[
        Path | None,
        typer.Option("--data-dir", help="Datos del servicio (por defecto data/service)."),
    ] = None,
    pipe_name: Annotated[str, typer.Option("--pipe", help="Nombre de la tubería.")] = PIPE_NAME,
    system_mode: Annotated[
        bool,
        typer.Option(
            "--system-mode/--user-mode",
            help="Salvaguardas y autoprotección de SYSTEM (solo como servicio de verdad).",
        ),
    ] = False,
) -> None:
    """Ejecuta el servicio en esta consola, sin instalarlo (para probar). Ctrl+C para salir."""
    root = data_dir or DESKTOP_DIR / "data" / "service"
    pipe_name = normalize_pipe_name(pipe_name)
    stop = threading.Event()
    console.print(f"Servicio de prueba en {escape(pipe_name)} (datos: {escape(str(root))})")
    console.print("Ctrl+C para detenerlo.")
    worker = threading.Thread(
        target=winservice.run_protection,
        args=(stop,),
        kwargs={"data_dir": root, "pipe_name": pipe_name, "system_mode": system_mode},
        daemon=True,
    )
    worker.start()
    try:
        while worker.is_alive():
            worker.join(0.5)
    except KeyboardInterrupt:
        stop.set()
        worker.join(30)


@service_app.command("pause")
def service_pause(report: ReportOpt = None, pipe_name: PipeOpt = None) -> None:
    """Pausa la protección en tiempo real (requiere administrador)."""

    def run() -> str:
        _service_client(pipe_name).pause()
        return "Protección en pausa. Reactívala con 'service resume'."

    _service_do(report, run)


@service_app.command("resume")
def service_resume(report: ReportOpt = None, pipe_name: PipeOpt = None) -> None:
    """Reanuda la protección en tiempo real."""

    def run() -> str:
        result = _service_client(pipe_name).resume()
        if result.get("error"):
            raise ServiceError(str(result["error"]))
        return "Protección activa."

    _service_do(report, run)


@service_app.command("config")
def service_config(
    set_file: Annotated[
        Path | None,
        typer.Option("--set", exists=True, dir_okay=False, help="JSON con los cambios."),
    ] = None,
    report: ReportOpt = None,
    pipe_name: PipeOpt = None,
) -> None:
    """Muestra o cambia la configuración de la protección (reducirla pide administrador)."""
    client = _service_client(pipe_name)
    if set_file is None:
        try:
            config = client.get_config()
        except ServiceError as exc:
            err_console.print(f"[red]Error:[/red] {escape(str(exc))}")
            raise typer.Exit(EXIT_ERROR) from exc
        console.print_json(json.dumps(config, ensure_ascii=False))
        return
    source = set_file

    def run() -> str:
        try:
            data = json.loads(source.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ServiceError(f"No se pudo leer {source}: {exc}") from exc
        if not isinstance(data, dict):
            raise ServiceError("El archivo debe contener un objeto JSON")
        return "Configuración guardada." if client.set_config(data) else "Sin cambios."

    _service_do(report, run)


@service_app.command("resolve")
def service_resolve(
    incident: Annotated[str, typer.Argument(help="Incidente de ransomware.")],
    resume: Annotated[
        bool, typer.Option("--resume", help="Reanudar en vez de terminar (administrador).")
    ] = False,
    report: ReportOpt = None,
    pipe_name: PipeOpt = None,
) -> None:
    """Decide sobre un proceso congelado por el anti-ransomware del servicio."""
    _service_do(report, lambda: _service_client(pipe_name).resolve(incident, terminate=not resume))


@service_quarantine_app.command("list")
def service_quarantine_list(pipe_name: PipeOpt = None) -> None:
    """Archivos aislados por el servicio."""
    try:
        entries = _service_client(pipe_name).quarantine_list()
    except ServiceError as exc:
        err_console.print(f"[red]Error:[/red] {escape(str(exc))}")
        raise typer.Exit(EXIT_ERROR) from exc
    if not entries:
        console.print("La cuarentena del servicio está vacía.")
        return
    table = Table()
    for column in ("Id", "Amenaza", "Ruta original", "Fecha"):
        table.add_column(column)
    for e in entries:
        table.add_row(
            e.id, escape(e.threat_name), escape(e.original_path), str(e.quarantined_at)[:16]
        )
    console.print(table)


@service_quarantine_app.command("restore")
def service_quarantine_restore(
    entry_id: Annotated[str, typer.Argument(help="Id de la entrada.")],
    to: Annotated[str | None, typer.Option("--to", help="Restaurar en otra carpeta.")] = None,
    report: ReportOpt = None,
    pipe_name: PipeOpt = None,
) -> None:
    """Restaura un archivo de la cuarentena del servicio (requiere administrador)."""
    _service_do(
        report,
        lambda: "Restaurado en " + _service_client(pipe_name).quarantine_restore(entry_id, to),
    )


@service_quarantine_app.command("delete")
def service_quarantine_delete(
    entry_id: Annotated[str, typer.Argument(help="Id de la entrada.")],
    report: ReportOpt = None,
    pipe_name: PipeOpt = None,
) -> None:
    """Borra para siempre un archivo de la cuarentena del servicio."""

    def run() -> str:
        entry = _service_client(pipe_name).quarantine_delete(entry_id)
        return f"Eliminado: {entry.original_path}"

    _service_do(report, run)


@service_app.command("update")
def service_update(pipe_name: PipeOpt = None) -> None:
    """Pide al servicio que busque firmas nuevas ahora."""

    def run() -> str:
        _service_client(pipe_name).update()
        return "El servicio está buscando firmas nuevas."

    _service_do(None, run)


@release_app.command("sign")
def release_sign(
    installer: Annotated[
        Path, typer.Argument(exists=True, dir_okay=False, help="Instalador .exe a publicar.")
    ],
    sign_key: Annotated[
        Path, typer.Option("--sign-key", exists=True, dir_okay=False, help="Clave privada Ed25519.")
    ],
    version: Annotated[
        str, typer.Option("--version", help="Versión del instalador (por defecto, version.py).")
    ] = __version__,
) -> None:
    """Firma un instalador para publicarlo desde /admin → Versiones (lo usa el administrador).

    Firma el instalador DEFINITIVO: si después se firma con Authenticode (SignPath),
    su SHA-256 cambia y hay que volver a ejecutar este comando con el archivo firmado.
    """
    try:
        parse_version(version)
        key = load_private_key(sign_key)
    except (ValueError, PackageError) as exc:
        err_console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(EXIT_ERROR) from exc
    sha256 = sha256_of_file(installer)
    size = installer.stat().st_size
    if size > MAX_INSTALLER_BYTES:
        err_console.print("[red]Error:[/red] el instalador supera los 300 MB.")
        raise typer.Exit(EXIT_ERROR)
    signature = sign_release(key, version, sha256, size)
    console.print(f"[green]✔ Versión {version} firmada:[/green] {installer.name}")
    console.print("Pega este JSON en /admin → Versiones junto con el mismo archivo:")
    console.print_json(
        json.dumps({"version": version, "sha256": sha256, "size": size, "signature": signature})
    )


@signatures_app.command("keygen")
def signatures_keygen(
    out: Annotated[
        Path, typer.Option("--out", help="Archivo donde guardar la clave PRIVADA (.pem).")
    ] = Path("update_signing_private.pem"),
) -> None:
    """Genera el par de claves Ed25519 para firmar los paquetes de firmas.

    La clave PRIVADA firma los paquetes: guárdala fuera del repositorio y nunca la
    subas a la nube. La clave PÚBLICA va en config/settings.toml ([updates] public_key).
    """
    if out.exists():
        err_console.print(f"[red]Error:[/red] {out} ya existe; no se sobrescribe una clave.")
        raise typer.Exit(EXIT_ERROR)
    private_pem, public_b64 = generate_keypair()
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(private_pem)
    console.print(f"[green]✔ Clave privada guardada en[/green] {out}")
    console.print("[yellow]Guárdala en un lugar seguro, FUERA del repositorio.[/yellow]")
    console.print("\nClave pública (cópiala en settings.toml → [updates] public_key):")
    console.print(public_b64, soft_wrap=True)


@signatures_app.command("build-package")
def signatures_build_package(
    ctx: typer.Context,
    output: Annotated[Path, typer.Argument(help="Archivo .db a crear.")],
    version: Annotated[int, typer.Option("--version", min=1, help="Número de versión.")],
    from_files: Annotated[
        list[Path] | None,
        typer.Option("--from", exists=True, dir_okay=False, help="Archivo 'sha256;nombre'."),
    ] = None,
    rules: Annotated[
        Path | None,
        typer.Option("--rules", exists=True, file_okay=False, help="Carpeta con reglas .yar."),
    ] = None,
    include_local: Annotated[
        bool, typer.Option("--include-local", help="Incluir las firmas de la base local.")
    ] = False,
    sign_key: Annotated[
        Path | None,
        typer.Option("--sign-key", exists=True, dir_okay=False, help="Clave privada Ed25519."),
    ] = None,
    ml_model: MlModelOption = None,
) -> None:
    """Crea un paquete de firmas para publicarlo en Firebase (lo usa el administrador)."""
    signatures: list[Signature] = []
    for file in from_files or []:
        for line_no, raw in enumerate(file.read_text(encoding="utf-8").splitlines(), start=1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            sha, _, name = line.partition(";")
            try:
                signatures.append(Signature(sha256=sha, name=name or "Desconocida"))
            except InvalidSignatureError as exc:
                err_console.print(f"[yellow]{file}:{line_no} ignorada:[/yellow] {exc}")
    if include_local:
        conn = _ctx(ctx).open_db(attach_package=False)
        try:
            rows = conn.execute(
                "SELECT sha256, name FROM signatures WHERE source != 'builtin'"
            ).fetchall()
        finally:
            conn.close()
        signatures += [Signature(sha256=r[0], name=r[1]) for r in rows]

    rule_sources = {}
    if rules is not None:
        for path in sorted(rules.glob("*.yar")) + sorted(rules.glob("*.yara")):
            rule_sources[path.stem] = path.read_text(encoding="utf-8")

    try:
        key = load_private_key(sign_key) if sign_key else None
        manifest = build_package(
            output, version, signatures, rule_sources, key, ml_model=_read_ml_model(ml_model)
        )
    except PackageError as exc:
        err_console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(EXIT_ERROR) from exc

    _print_manifest(output, manifest)


def _read_ml_model(path: Path | None) -> bytes | None:
    if path is None:
        return None
    try:
        return path.read_bytes()
    except OSError as exc:
        raise PackageError(f"No se pudo leer el modelo {path}: {exc}") from exc


def _print_manifest(output: Path, manifest: PackageManifest) -> None:
    console.print(f"[green]✔ Paquete creado:[/green] {output}")
    console.print(
        f"  {manifest.signature_count} firmas · {manifest.rule_count} archivos de reglas · "
        f"{_format_bytes(manifest.size)}"
    )
    if manifest.ml_model_id:
        console.print(f"  Modelo de aprendizaje automático: {manifest.ml_model_id}")
    if manifest.domain_count:
        console.print(f"  Dominios maliciosos: {manifest.domain_count}")
    if manifest.signature is None:
        console.print("[yellow]  Sin firma digital (usa --sign-key para firmarlo).[/yellow]")
    console.print(
        "\nPublícalo desde /admin → Firmas, o en Firestore (documento signatures/latest) "
        "con la URL de descarga del archivo en Storage (carpeta signatures/):"
    )
    console.print_json(
        json.dumps(
            {
                "version": manifest.version,
                "url": f"https://…/signatures%2F{output.name}?alt=media",
                "sha256": manifest.sha256,
                "size": manifest.size,
                "signature": manifest.signature,
                "signature_count": manifest.signature_count,
                "rule_count": manifest.rule_count,
            }
        )
    )


@signatures_app.command("sync-feeds")
def signatures_sync_feeds(
    ctx: typer.Context,
    output: Annotated[Path, typer.Argument(help="Archivo .db a crear.")],
    version: Annotated[int, typer.Option("--version", min=1, help="Número de versión.")] = 1,
    sign_key: Annotated[
        Path | None,
        typer.Option("--sign-key", exists=True, dir_okay=False, help="Clave privada Ed25519."),
    ] = None,
    dry_run: Annotated[
        bool, typer.Option("--dry-run", help="Solo mostrar qué entraría, sin crear el paquete.")
    ] = False,
    ml_model: MlModelOption = None,
) -> None:
    """Crea un paquete con las fuentes externas permitidas por licencia ([feeds])."""
    settings = _ctx(ctx).settings
    result = FeedResult()
    problems: list[tuple[str, str]] = []

    if settings.feeds_yaraforge_enabled:
        console.print(f"Descargando YARA-Forge ({settings.feeds_yaraforge_tier})…")
        try:
            result.merge(
                fetch_yaraforge(settings.feeds_yaraforge_tier, settings.feeds_allowed_licenses)
            )
        except FeedError as exc:
            problems.append(("YARA-Forge", str(exc)))
    if settings.feeds_malwarebazaar_permission:
        console.print("Descargando hashes de MalwareBazaar…")
        try:
            result.merge(fetch_malwarebazaar(settings.feeds_abusech_key, True))
        except FeedError as exc:
            problems.append(("MalwareBazaar", str(exc)))
    else:
        console.print("[dim]MalwareBazaar desactivado (falta confirmar el permiso).[/dim]")
    for entry in settings.feeds_hash_lists:
        path = Path(entry) if Path(entry).is_absolute() else DESKTOP_DIR / entry
        try:
            result.merge(read_hash_list(path))
        except (OSError, UnicodeDecodeError) as exc:
            problems.append((entry, str(exc)))
    if settings.feeds_phishing_database:
        console.print("Descargando dominios de Phishing.Database…")
        try:
            result.merge(fetch_phishing_database())
        except FeedError as exc:
            problems.append(("Phishing.Database", str(exc)))
    if settings.feeds_blocklistproject_confirmed:
        console.print("Descargando The Block List Project…")
        try:
            result.merge(fetch_blocklistproject(True))
        except FeedError as exc:
            problems.append(("The Block List Project", str(exc)))
    else:
        console.print("[dim]The Block List Project desactivado (licencia sin verificar).[/dim]")

    signatures = deduplicate(result.signatures, settings.feeds_max_signatures)
    domains = deduplicate_domains(result.domains, settings.feeds_max_domains)
    table = Table(title="Fuentes incluidas")
    table.add_column("Fuente")
    table.add_column("Licencia")
    for attribution in result.attributions:
        table.add_row(attribution.name, attribution.license)
    console.print(table)
    console.print(
        f"{len(signatures)} firmas · {count_rules(result.rules.values())} reglas YARA "
        f"(en {len(result.rules)} grupos) · {len(domains)} dominios · "
        f"{len(result.excluded)} exclusiones"
    )
    for source, reason in result.excluded:
        console.print(f"  [dim]excluida[/dim] {source}: {reason}")
    for source, reason in problems:
        err_console.print(f"[yellow]Aviso ({source}):[/yellow] {reason}")
    if dry_run:
        return
    if not signatures and not result.rules and not domains:
        err_console.print("[red]Error:[/red] ninguna fuente aportó datos; no se crea el paquete.")
        raise typer.Exit(EXIT_ERROR)

    sources = json.dumps([dataclasses.asdict(a) for a in result.attributions], ensure_ascii=False)
    try:
        key = load_private_key(sign_key) if sign_key else None
        manifest = build_package(
            output,
            version,
            signatures,
            result.rules,
            key,
            extra_info={"sources": sources},
            ml_model=_read_ml_model(ml_model),
            domains=domains,
        )
    except PackageError as exc:
        err_console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(EXIT_ERROR) from exc
    _print_manifest(output, manifest)


# --------------------------------------------------------------------------- web


def _url_reputation(app_ctx: AppContext) -> tuple[sqlite3.Connection, Any]:
    conn = app_ctx.open_db()
    return conn, factory.build_url_reputation(app_ctx.settings, SignatureStore(conn))


@web_app.command("check")
def web_check(
    ctx: typer.Context, urls: Annotated[list[str], typer.Argument(help="URLs o dominios.")]
) -> None:
    """Comprueba si unas URLs están en la lista de dominios maliciosos."""
    conn, reputation = _url_reputation(_ctx(ctx))
    try:
        if SignatureStore(conn).count_domains() == 0:
            console.print(
                "[yellow]El paquete de firmas instalado no trae lista de dominios.[/yellow]"
            )
        malicious = 0
        for url in urls:
            verdict = reputation.check(url)
            if verdict.host is None:
                console.print(f"[dim]inválida[/dim]  {escape(url)}")
            elif verdict.allowed:
                console.print(f"[green]permitida[/green] {escape(url)} (lista blanca)")
            elif verdict.matched:
                malicious += 1
                console.print(
                    f"[red]MALICIOSA[/red] {escape(url)} (dominio en la lista: {verdict.matched})"
                )
            else:
                console.print(f"[green]limpia[/green]    {escape(url)}")
    finally:
        conn.close()
    if malicious:
        raise typer.Exit(EXIT_THREATS)


@web_app.command("origin")
def web_origin(
    ctx: typer.Context,
    files: Annotated[list[Path], typer.Argument(exists=True, dir_okay=False, help="Archivos.")],
) -> None:
    """Muestra de dónde se descargó un archivo (Mark of the Web) y si ese sitio es malicioso."""
    conn, reputation = _url_reputation(_ctx(ctx))
    try:
        for path in files:
            origin = read_origin(path)
            if origin is None or not origin.urls:
                console.print(f"{escape(str(path))}: [dim]sin marca de origen[/dim]")
                continue
            console.print(f"[bold]{escape(str(path))}[/bold] (zona {origin.zone})")
            for url in origin.urls:
                verdict = reputation.check(url)
                state = "[red]MALICIOSO[/red]" if verdict.matched else "[green]limpio[/green]"
                console.print(f"  {state} {escape(url)}")
    finally:
        conn.close()


@web_app.command("install-host")
def web_install_host(ctx: typer.Context) -> None:
    """Registra el puente de Mikael en Chrome y Edge (no requiere administrador)."""
    data_dir = _ctx(ctx).settings.db_path.parent
    try:
        launcher = browser_hosts.launcher_path(data_dir)
        manifest = browser_hosts.install(data_dir, launcher)
    except (browser_hosts.BrowserHostError, OSError) as exc:
        err_console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(EXIT_ERROR) from exc
    console.print(f"[green]✔[/green] Puente registrado en Chrome y Edge ({escape(str(manifest))}).")
    console.print(
        "\nAhora carga la extensión (solo una vez):\n"
        "  1. Abre chrome://extensions (o edge://extensions) y activa el [bold]modo "
        "desarrollador[/bold].\n"
        "  2. Pulsa [bold]Cargar descomprimida[/bold] y elige la carpeta:\n"
        f"     {escape(str(browser_hosts.extension_dir()))}\n"
        f"  3. Comprueba que su identificador es {browser_hosts.EXTENSION_ID}."
    )


@web_app.command("uninstall-host")
def web_uninstall_host() -> None:
    """Quita el puente de Chrome y Edge."""
    try:
        found = browser_hosts.uninstall()
    except browser_hosts.BrowserHostError as exc:
        err_console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(EXIT_ERROR) from exc
    console.print("Puente eliminado." if found else "El puente no estaba instalado.")


@web_app.command("status")
def web_status(ctx: typer.Context) -> None:
    """Estado de la protección web: puente, extensión y lista de dominios."""
    settings = _ctx(ctx).settings
    console.print(
        "Protección web: " + ("[green]activada[/green]" if settings.web_enabled else "desactivada")
    )
    table = Table(title="Puente del navegador")
    table.add_column("Navegador")
    table.add_column("Estado")
    for item in browser_hosts.status():
        state = (
            "[green]registrado[/green]"
            if item.ok
            else ("[red]roto[/red]" if item.manifest else "[yellow]no registrado[/yellow]")
        )
        table.add_row(item.browser, state)
    console.print(table)
    console.print(f"Extensión: {escape(str(browser_hosts.extension_dir()))}")
    console.print(f"Identificador esperado: {browser_hosts.EXTENSION_ID}")
    conn = _ctx(ctx).open_db()
    try:
        count = SignatureStore(conn).count_domains()
    finally:
        conn.close()
    console.print(f"Dominios maliciosos en el paquete de firmas: {count}")


# --------------------------------------------------------------------------- correo


def _email_sources(paths: list[Path], thunderbird: bool) -> list[Path]:
    sources: list[Path] = []
    for path in paths:
        if path.is_dir():
            sources += sorted(p for p in path.rglob("*") if p.suffix.lower() == ".eml")
            sources += sorted(p for p in path.rglob("*") if is_mbox(p))
        else:
            sources.append(path)
    if thunderbird:
        sources += thunderbird_mailboxes()
    return list(dict.fromkeys(sources))


def _messages(path: Path) -> list[tuple[str, bytes]]:
    if path.suffix.lower() == ".eml":
        return [(str(path), path.read_bytes())]
    return [(f"{path} #{number}", data) for number, data in iter_mbox(path)]


@email_app.command("scan")
def email_scan_command(
    ctx: typer.Context,
    paths: Annotated[
        list[Path] | None,
        typer.Argument(exists=True, help="Correos .eml, buzones mbox o carpetas."),
    ] = None,
    thunderbird: Annotated[
        bool, typer.Option("--thunderbird", help="Añadir los buzones de Thunderbird.")
    ] = False,
) -> None:
    """Analiza correos: adjuntos (motor completo) y enlaces (phishing)."""
    app_ctx = _ctx(ctx)
    sources = _email_sources(paths or [], thunderbird)
    if not sources:
        err_console.print("[red]Error:[/red] no hay correos que analizar (¿falta la ruta?).")
        raise typer.Exit(EXIT_ERROR)
    conn = app_ctx.open_db()
    messages = threats = 0
    try:
        engine = build_detection_engine(app_ctx.settings, SignatureStore(conn))
        history = History(conn)
        for source in sources:
            try:
                items = _messages(source)
            except OSError as exc:
                err_console.print(f"[yellow]No se pudo leer {escape(str(source))}:[/yellow] {exc}")
                continue
            for label, data in items:
                messages += 1
                report, result = engine.analyze_email(label, data)
                if not result.is_threat:
                    continue
                threats += 1
                history.record_threat(result, ThreatOrigin.SCAN)
                color = "red" if result.verdict is Verdict.MALICIOUS else "yellow"
                console.print(
                    f"[{color}]{_VERDICT_LABELS[result.verdict]}[/{color}] {escape(label)}\n"
                    f"   Asunto: {escape(report.email.subject or '(sin asunto)')} · "
                    f"De: {escape(report.email.sender or '?')}"
                )
                for attachment, found in report.infected_attachments:
                    console.print(
                        f"   Adjunto [bold]{escape(attachment.name)}[/bold]: "
                        f"{escape(', '.join(found.threat_names))}"
                    )
                for finding in report.links:
                    console.print(
                        f"   Enlace: {ISSUE_LABELS[finding.issue]} — {escape(finding.detail)}"
                    )
    finally:
        conn.close()
    console.print(f"\n{messages} correos analizados · {threats} con amenazas")
    if threats:
        raise typer.Exit(EXIT_THREATS)


# --------------------------------------------------------------------------- ml

DataDirOption = Annotated[
    Path | None,
    typer.Option(
        "--dir", file_okay=False, help="Carpeta de EMBER2024 (por defecto data/ember2024)."
    ),
]
FileTypesOption = Annotated[
    str, typer.Option("--types", help="Tipos de EMBER2024 separados por comas.")
]


def _ember_dir(ctx: typer.Context, data_dir: Path | None) -> Path:
    return data_dir or _ctx(ctx).settings.db_path.parent / "ember2024"


def _file_types(value: str) -> tuple[str, ...]:
    types = tuple(t.strip() for t in value.split(",") if t.strip())
    allowed = {"Win32", "Win64", "Dot_Net"}
    if not types or not set(types) <= allowed:
        err_console.print(f"[red]Error:[/red] --types admite: {', '.join(sorted(allowed))}")
        raise typer.Exit(EXIT_ERROR)
    return types


@ml_app.command("download")
def ml_download(
    ctx: typer.Context, data_dir: DataDirOption = None, types: FileTypesOption = "Win32,Win64"
) -> None:
    """Descarga las características de EMBER2024 (unos 7,6 GB; nunca archivos de malware)."""
    from training.ember import TrainingError, download_dataset

    folder = _ember_dir(ctx, data_dir)
    try:
        paths = download_dataset(folder, _file_types(types), progress=console.print)
    except TrainingError as exc:
        err_console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(EXIT_ERROR) from exc
    total = sum(p.stat().st_size for p in paths)
    console.print(f"[green]✔ Descargado en {folder}[/green] ({_format_bytes(total)})")


@ml_app.command("prepare")
def ml_prepare(
    ctx: typer.Context,
    data_dir: DataDirOption = None,
    types: FileTypesOption = "Win32,Win64",
    workers: Annotated[
        int | None, typer.Option("--workers", min=1, help="Procesos en paralelo.")
    ] = None,
    limit: Annotated[
        int | None, typer.Option("--limit", min=1, help="Solo las N primeras líneas (pruebas).")
    ] = None,
) -> None:
    """Convierte los datos de EMBER2024 en vectores de 2568 números (sin descomprimir)."""
    from training.ember import TrainingError, vectorize_dataset

    folder = _ember_dir(ctx, data_dir)
    try:
        report = vectorize_dataset(
            folder, _file_types(types), workers=workers, progress=console.print, limit=limit
        )
    except TrainingError as exc:
        err_console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(EXIT_ERROR) from exc
    rows = ", ".join(f"{k}: {v:,}" for k, v in report.rows.items())
    console.print(f"[green]✔ Vectores listos[/green] ({rows}; descartados: {report.skipped:,})")


@ml_app.command("train")
def ml_train(
    ctx: typer.Context,
    data_dir: DataDirOption = None,
    output: Annotated[
        Path | None, typer.Option("--output", help="Modelo a crear (por defecto data/ml/).")
    ] = None,
    target_fpr: Annotated[
        float,
        typer.Option("--target-fpr", help="Falsos positivos tolerados (0.001 = 1 de cada 1000)."),
    ] = 0.001,
    rounds: Annotated[int, typer.Option("--rounds", min=1, help="Máximo de árboles.")] = 800,
    leaves: Annotated[int, typer.Option("--leaves", min=2, help="Hojas por árbol.")] = 128,
) -> None:
    """Entrena el modelo, elige el umbral y muestra cómo de bien funciona."""
    from training.ember import TrainingError, save_model, train_model

    folder = _ember_dir(ctx, data_dir)
    target = output or _ctx(ctx).settings.db_path.parent / "ml" / "modelo.mlm"
    try:
        result = train_model(
            folder,
            target_fpr=target_fpr,
            rounds=rounds,
            params={"num_leaves": leaves},
            progress=console.print,
        )
        report = save_model(result, target)
    except TrainingError as exc:
        err_console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(EXIT_ERROR) from exc
    _print_ml_metrics(result.report)
    console.print(
        f"\n[green]✔ Modelo guardado:[/green] {target} ({_format_bytes(target.stat().st_size)})"
    )
    console.print(f"  Informe: {report}")
    console.print(
        "Pruébalo con 'ml score' o en settings.toml ([ml] model_file) y publícalo con "
        "'signatures build-package ... --ml-model' o 'sync-feeds ... --ml-model'."
    )


def _print_ml_metrics(meta: dict[str, Any]) -> None:
    validation = meta.get("validation") or {}
    table = Table(title=f"Modelo {meta.get('model_id', '?')}")
    table.add_column("Medida")
    table.add_column("Valor", justify="right")
    table.add_row("Entrenado con", f"{meta.get('train_rows', 0):,} archivos")
    if validation:
        table.add_row(
            "Validación (los más recientes)",
            f"{validation['malware']:,} malware · {validation['benign']:,} limpios",
        )
        table.add_row("AUC (1 = perfecto)", f"{validation['auc']:.4f}")
        table.add_row("Umbral", f"{validation['threshold']:.1%}")
        table.add_row("Malware detectado", f"{validation['detection_rate']:.1%}")
        table.add_row("Falsos positivos", f"{validation['false_positive_rate']:.2%}")
    challenge = meta.get("challenge_detection")
    if challenge is not None:
        table.add_row("Malware evasivo detectado (challenge)", f"{challenge:.1%}")
    console.print(table)


def _load_cli_model(ctx: typer.Context, model_path: Path | None) -> MlModel:
    from engine.ml.model import MlModel, MlModelError

    try:
        if model_path is not None:
            return MlModel.from_bytes(model_path.read_bytes())
        conn = _ctx(ctx).open_db()
        try:
            blob = SignatureStore(conn).package_ml_model()
        finally:
            conn.close()
        if blob is None:
            err_console.print(
                "[yellow]El paquete de firmas instalado no trae modelo.[/yellow] Usa --model."
            )
            raise typer.Exit(EXIT_ERROR)
        return MlModel.from_bytes(blob)
    except (OSError, MlModelError) as exc:
        err_console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(EXIT_ERROR) from exc


ModelPathOption = Annotated[
    Path | None,
    typer.Option(
        "--model", exists=True, dir_okay=False, help="Modelo .mlm (por defecto, el del paquete)."
    ),
]


@ml_app.command("info")
def ml_info(ctx: typer.Context, model: ModelPathOption = None) -> None:
    """Muestra la procedencia y las métricas de un modelo."""
    loaded = _load_cli_model(ctx, model)
    _print_ml_metrics(loaded.metadata)
    console.print(
        f"{len(loaded.trees)} árboles · características {loaded.feature_version} · "
        f"entrenado {loaded.metadata.get('trained_at', '?')}"
    )


@ml_app.command("score")
def ml_score(
    ctx: typer.Context,
    files: Annotated[list[Path], typer.Argument(exists=True, dir_okay=False)],
    model: ModelPathOption = None,
) -> None:
    """Probabilidad de malware que da el modelo a cada archivo (solo ejecutables PE)."""
    from engine.ml.model import MlDetector

    detector = MlDetector(_load_cli_model(ctx, model), max_size=_ctx(ctx).settings.ml_max_file_size)
    table = Table()
    table.add_column("Archivo")
    table.add_column("Probabilidad", justify="right")
    table.add_column("Resultado")
    for file in files:
        try:
            data = file.read_bytes()
        except OSError as exc:
            table.add_row(str(file), "—", f"[red]no se pudo leer ({exc.strerror})[/red]")
            continue
        score = detector.score(data)
        if score is None:
            table.add_row(str(file), "—", "[dim]no es un ejecutable PE analizable[/dim]")
        else:
            verdict = (
                "[yellow]SOSPECHOSO[/yellow]" if score.is_malicious else "[green]limpio[/green]"
            )
            table.add_row(str(file), f"{score.probability:.1%}", verdict)
    console.print(table)


# --------------------------------------------------------------------------- hash


@app.command("hash")
def hash_command(
    ctx: typer.Context,
    file: Annotated[Path, typer.Argument(exists=True, dir_okay=False, help="Archivo.")],
) -> None:
    """Muestra el SHA-256 de un archivo (útil para crear firmas)."""
    try:
        digest = sha256_file(file, _ctx(ctx).settings.chunk_size)
    except FileAccessError as exc:
        err_console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(EXIT_ERROR) from exc
    console.print(f"{digest}  {file}")


# --------------------------------------------------------------------------- firmas


@signatures_app.command("count")
def signatures_count(ctx: typer.Context) -> None:
    """Cuántas firmas hay en la base local."""
    conn = _ctx(ctx).open_db()
    try:
        console.print(f"Firmas en la base: {SignatureStore(conn).count()}")
    finally:
        conn.close()


@signatures_app.command("add")
def signatures_add(
    ctx: typer.Context,
    sha256: Annotated[str, typer.Argument(help="Hash SHA-256 (64 caracteres hex).")],
    name: Annotated[str, typer.Argument(help="Nombre de la amenaza.")],
) -> None:
    """Agrega una firma manualmente."""
    try:
        signature = Signature(sha256=sha256, name=name)
    except InvalidSignatureError as exc:
        err_console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(EXIT_ERROR) from exc
    conn = _ctx(ctx).open_db()
    try:
        added = SignatureStore(conn).add(signature)
    finally:
        conn.close()
    console.print("Firma agregada." if added else "La firma ya existía.")


@signatures_app.command("import")
def signatures_import(
    ctx: typer.Context,
    file: Annotated[
        Path, typer.Argument(exists=True, dir_okay=False, help="Archivo 'sha256;nombre'.")
    ],
) -> None:
    """Importa firmas desde un archivo de texto (una 'sha256;nombre' por línea)."""
    conn = _ctx(ctx).open_db()
    try:
        result = SignatureStore(conn).import_file(file)
    except (OSError, UnicodeDecodeError) as exc:
        err_console.print(f"[red]Error al leer {file}:[/red] {exc}")
        raise typer.Exit(EXIT_ERROR) from exc
    finally:
        conn.close()
    console.print(
        f"Nuevas: {result.added}  duplicadas: {result.duplicates}  "
        f"inválidas: {len(result.invalid_lines)}"
    )
    if result.invalid_lines:
        console.print(f"[yellow]Líneas inválidas:[/yellow] {result.invalid_lines}")


def _tolerant_output() -> None:
    """Si la salida va a un archivo o a una tubería, Windows usa la página de códigos del
    sistema (cp1252), que no tiene símbolos como "●" o "✔": en lugar de fallar, se
    escribe un sustituto."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(errors="replace")


if __name__ == "__main__":
    _tolerant_output()
    app()
