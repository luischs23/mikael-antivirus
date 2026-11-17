"""CLI de Mikael Antivirus.

Uso (desde la carpeta desktop/):
    python main.py quick-scan                 # carpetas críticas
    python main.py full-scan                  # todas las unidades fijas
    python main.py scan RUTA [RUTA ...]       # personalizado
    python main.py hash ARCHIVO
    python main.py signatures count | add | import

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

from config.settings import Settings, SettingsError, load_settings
from database.db import DatabaseError, connect
from engine.detection import DetectionEngine, Verdict
from engine.exclusions import ExclusionRules
from engine.hash_analyzer import FileAccessError, sha256_file
from engine.heuristics import HeuristicEngine
from engine.scan_targets import (
    ScanTarget,
    ScanType,
    custom_scan_targets,
    full_scan_targets,
    quick_scan_targets,
)
from engine.scanner import Scanner, ScanOptions, ScanPhase, ScanProgress, ScanReport
from engine.signatures import InvalidSignatureError, Signature, SignatureStore
from engine.yara_engine import YaraEngine, YaraUnavailableError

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

console = Console()
err_console = Console(stderr=True)


@dataclass(slots=True)
class AppContext:
    settings: Settings

    def open_db(self, *, check_same_thread: bool = True) -> sqlite3.Connection:
        try:
            return connect(self.settings.db_path, check_same_thread=check_same_thread)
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
    """Crea el motor con los módulos activados en la configuración."""
    yara_engine: YaraEngine | None = None
    if settings.yara_enabled:
        try:
            yara_engine = YaraEngine.from_directory(
                settings.yara_rules_dir, timeout=settings.yara_timeout
            )
        except YaraUnavailableError as exc:
            err_console.print(f"[yellow]YARA desactivado:[/yellow] {exc}")
        else:
            for name, error in yara_engine.report.failed.items():
                err_console.print(f"[yellow]Regla YARA '{name}' ignorada:[/yellow] {error}")
    heuristics = (
        HeuristicEngine(threshold=settings.heuristics_threshold)
        if settings.heuristics_enabled
        else None
    )
    return DetectionEngine(
        signatures,
        yara=yara_engine,
        heuristics=heuristics,
        chunk_size=settings.chunk_size,
        content_limit=settings.content_limit,
    )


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
NoEstimateOpt = Annotated[
    bool,
    typer.Option("--no-estimate", help="No contar archivos antes (empieza antes, sin %)."),
]


def _split_excludes(values: list[str]) -> tuple[list[str], list[str]]:
    """Separa ``--exclude`` en rutas existentes y patrones."""
    paths: list[str] = []
    patterns: list[str] = []
    for value in values:
        has_wildcard = any(ch in value for ch in "*?[")
        (patterns if has_wildcard or not Path(value).exists() else paths).append(value)
    return paths, patterns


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


def _run_scan(
    ctx: typer.Context,
    targets: list[ScanTarget],
    scan_type: ScanType,
    json_output: bool,
    show_issues: bool,
    exclude: list[str] | None,
    no_estimate: bool,
) -> None:
    app_ctx = _ctx(ctx)
    settings = app_ctx.settings
    if not targets:
        err_console.print("[yellow]No hay carpetas que escanear en este equipo.[/yellow]")
        raise typer.Exit(EXIT_ERROR)

    extra_paths, extra_patterns = _split_excludes(exclude or [])
    exclusions = ExclusionRules.build(
        # Las reglas YARA contienen los textos que buscan: se excluyen para que el
        # antivirus no se detecte a sí mismo.
        paths=[*settings.exclude_paths, *extra_paths, str(settings.yara_rules_dir)],
        patterns=[*settings.exclude_patterns, *extra_patterns],
    )
    show_progress = not json_output
    options = ScanOptions(
        max_file_size=(
            settings.quick_max_file_size if scan_type is ScanType.QUICK else settings.max_file_size
        ),
        follow_symlinks=settings.follow_symlinks,
        exclusions=exclusions,
        estimate_total=settings.estimate_total and not no_estimate and show_progress,
        progress_interval=PROGRESS_INTERVAL,
    )

    # La conexión se crea aquí pero la usa el hilo del escaneo. Es seguro porque
    # mientras dura el escaneo solo ese hilo la usa.
    conn = app_ctx.open_db(check_same_thread=False)
    try:
        engine = build_detection_engine(settings, SignatureStore(conn))
        scanner = Scanner(engine, options)

        if not show_progress:
            report = scanner.scan(targets, scan_type=scan_type)
            console.print_json(json.dumps(_report_to_dict(report), ensure_ascii=False))
        else:
            console.print(
                f"[bold]Escaneo {scan_type.value}[/bold] de {len(targets)} ubicación(es):"
            )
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
            _print_report(report, show_issues)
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
) -> None:
    """Escaneo personalizado de uno o varios archivos o carpetas."""
    _run_scan(
        ctx,
        custom_scan_targets(paths),
        ScanType.CUSTOM,
        json_output,
        show_issues,
        exclude,
        no_estimate,
    )


@app.command("quick-scan")
def quick_scan(
    ctx: typer.Context,
    json_output: JsonOpt = False,
    show_issues: IssuesOpt = False,
    exclude: ExcludeOpt = None,
    no_estimate: NoEstimateOpt = False,
) -> None:
    """Escaneo rápido: descargas, escritorio, temporales, AppData e inicio."""
    _run_scan(
        ctx, quick_scan_targets(), ScanType.QUICK, json_output, show_issues, exclude, no_estimate
    )


@app.command("full-scan")
def full_scan(
    ctx: typer.Context,
    json_output: JsonOpt = False,
    show_issues: IssuesOpt = False,
    exclude: ExcludeOpt = None,
    no_estimate: NoEstimateOpt = False,
) -> None:
    """Escaneo completo de todas las unidades fijas (puede tardar mucho)."""
    targets = full_scan_targets(_ctx(ctx).settings.include_removable)
    _run_scan(ctx, targets, ScanType.FULL, json_output, show_issues, exclude, no_estimate)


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
