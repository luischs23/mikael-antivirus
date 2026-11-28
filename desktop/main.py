"""CLI de Mikael Antivirus.

Uso (desde la carpeta desktop/):
    python main.py quick-scan                 # carpetas críticas
    python main.py full-scan                  # todas las unidades fijas
    python main.py scan RUTA [RUTA ...]       # personalizado
    python main.py hash ARCHIVO
    python main.py signatures count | add | import
    python main.py gui                        # interfaz gráfica
    python main.py update [--check|--rollback]  # firmas desde Firebase

Códigos de salida de los escaneos: 0 = limpio, 1 = amenazas, 2 = error de uso,
130 = cancelado con Ctrl+C.
"""

from __future__ import annotations

import dataclasses
import json
import logging
import sqlite3
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console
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
from database.db import DatabaseError, connect
from engine.detection import DetectionEngine, Verdict
from engine.hash_analyzer import FileAccessError, sha256_file
from engine.history import History, ThreatOrigin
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
from protection.handler import (
    ThreatAction,
    ThreatEvent,
    ThreatHandler,
    ThreatSource,
)
from protection.realtime import RealtimeProtection
from updater.feeds import (
    FeedError,
    FeedResult,
    count_rules,
    deduplicate,
    fetch_malwarebazaar,
    fetch_yaraforge,
    read_hash_list,
)
from updater.package import (
    PackageError,
    PackageManifest,
    build_package,
    generate_keypair,
    load_private_key,
)
from updater.signature_updater import UpdateError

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
    ThreatAction.FAILED: "[red]acción fallida[/red]",
}


_ORIGIN = {
    ThreatSource.FILE: ThreatOrigin.REALTIME_FILE,
    ThreatSource.PROCESS: ThreatOrigin.REALTIME_PROCESS,
}


def _print_event(event: ThreatEvent) -> None:
    color = "red" if event.verdict is Verdict.MALICIOUS else "yellow"
    when = event.timestamp.astimezone().strftime("%H:%M:%S")
    origin = "Archivo" if event.source is ThreatSource.FILE else f"Proceso {event.process_name}"
    if event.pid is not None:
        origin += f" (PID {event.pid})"
    actions = ", ".join(_ACTION_LABELS[a] for a in event.actions)
    console.print(
        f"[dim]{when}[/dim] [{color}]{_VERDICT_LABELS[event.verdict]}[/{color}] "
        f"{origin}: [bold]{event.path}[/bold]\n"
        f"         {', '.join(event.result.threat_names)} → {actions}"
    )
    if event.quarantine_id:
        console.print(f"         Id de cuarentena: [bold]{event.quarantine_id[:8]}[/bold]")
    if event.error:
        console.print(f"         [red]{event.error}[/red]")


@app.command()
def realtime(
    ctx: typer.Context,
    no_files: Annotated[bool, typer.Option("--no-files", help="No vigilar carpetas.")] = False,
    no_processes: Annotated[
        bool, typer.Option("--no-processes", help="No vigilar procesos.")
    ] = False,
    report_only: Annotated[
        bool,
        typer.Option("--report-only", help="Solo avisar: no aislar ni terminar procesos."),
    ] = False,
    duration: Annotated[
        float | None, typer.Option("--duration", hidden=True, help="Segundos (pruebas).")
    ] = None,
) -> None:
    """Protección en tiempo real: vigila carpetas y procesos hasta pulsar Ctrl+C."""
    app_ctx = _ctx(ctx)
    settings = app_ctx.settings
    watch_processes = settings.realtime_watch_processes and not no_processes
    if no_files and not watch_processes:
        err_console.print("[red]Error:[/red] no hay nada que vigilar.")
        raise typer.Exit(EXIT_ERROR)

    config = factory.build_realtime_config(
        settings, watch_files=not no_files, watch_processes=not no_processes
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
                    _ORIGIN[event.source],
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
        manifest = build_package(output, version, signatures, rule_sources, key)
    except PackageError as exc:
        err_console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(EXIT_ERROR) from exc

    _print_manifest(output, manifest)


def _print_manifest(output: Path, manifest: PackageManifest) -> None:
    console.print(f"[green]✔ Paquete creado:[/green] {output}")
    console.print(
        f"  {manifest.signature_count} firmas · {manifest.rule_count} archivos de reglas · "
        f"{_format_bytes(manifest.size)}"
    )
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

    signatures = deduplicate(result.signatures, settings.feeds_max_signatures)
    table = Table(title="Fuentes incluidas")
    table.add_column("Fuente")
    table.add_column("Licencia")
    for attribution in result.attributions:
        table.add_row(attribution.name, attribution.license)
    console.print(table)
    console.print(
        f"{len(signatures)} firmas · {count_rules(result.rules.values())} reglas YARA "
        f"(en {len(result.rules)} grupos) · {len(result.excluded)} exclusiones"
    )
    for source, reason in result.excluded:
        console.print(f"  [dim]excluida[/dim] {source}: {reason}")
    for source, reason in problems:
        err_console.print(f"[yellow]Aviso ({source}):[/yellow] {reason}")
    if dry_run:
        return
    if not signatures and not result.rules:
        err_console.print("[red]Error:[/red] ninguna fuente aportó datos; no se crea el paquete.")
        raise typer.Exit(EXIT_ERROR)

    sources = json.dumps([dataclasses.asdict(a) for a in result.attributions], ensure_ascii=False)
    try:
        key = load_private_key(sign_key) if sign_key else None
        manifest = build_package(
            output, version, signatures, result.rules, key, extra_info={"sources": sources}
        )
    except PackageError as exc:
        err_console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(EXIT_ERROR) from exc
    _print_manifest(output, manifest)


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


if __name__ == "__main__":
    app()
