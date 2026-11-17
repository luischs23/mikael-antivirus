"""CLI de Mikael Antivirus.

Uso (desde la carpeta desktop/):
    python main.py scan RUTA [RUTA ...]
    python main.py hash ARCHIVO
    python main.py signatures count | add | import

Códigos de salida de ``scan``: 0 = limpio, 1 = amenazas encontradas, 2 = error de uso.
"""

from __future__ import annotations

import json
import logging
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console
from rich.table import Table

from config.settings import Settings, SettingsError, load_settings
from database.db import DatabaseError, connect
from engine.detection import DetectionEngine
from engine.hash_analyzer import FileAccessError, sha256_file
from engine.scanner import Scanner, ScanOptions, ScanProgress, ScanReport
from engine.signatures import InvalidSignatureError, Signature, SignatureStore

EXIT_CLEAN = 0
EXIT_THREATS = 1
EXIT_ERROR = 2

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

    def open_db(self) -> sqlite3.Connection:
        try:
            return connect(self.settings.db_path)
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
        settings = Settings(
            db_path=db,
            chunk_size=settings.chunk_size,
            max_file_size=settings.max_file_size,
            follow_symlinks=settings.follow_symlinks,
            log_level=settings.log_level,
        )
    logging.basicConfig(
        level=logging.DEBUG if verbose else settings.log_level,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    ctx.obj = AppContext(settings=settings)


# --------------------------------------------------------------------------- scan


def _report_to_dict(report: ScanReport) -> dict[str, Any]:
    return {
        "targets": report.targets,
        "started_at": report.started_at.isoformat(),
        "finished_at": report.finished_at.isoformat() if report.finished_at else None,
        "duration_seconds": round(report.duration_seconds, 3),
        "files_scanned": report.files_scanned,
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


def _print_report(report: ScanReport, show_issues: bool) -> None:
    if report.threats:
        table = Table(title="Amenazas detectadas", title_style="bold red")
        table.add_column("Archivo", overflow="fold")
        table.add_column("Amenaza", style="red")
        table.add_column("SHA-256", overflow="fold", style="dim")
        for t in report.threats:
            table.add_row(t.path, ", ".join(t.threat_names), t.sha256)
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
        f"\n{status}  archivos analizados: {report.files_scanned}  "
        f"amenazas: {len(report.threats)}  errores: {len(report.errors)}  "
        f"omitidos: {len(report.skipped)}  tiempo: {report.duration_seconds:.2f}s"
    )
    if report.issues and not show_issues:
        console.print("[dim]Usa --show-issues para ver los archivos omitidos o con error.[/dim]")


@app.command()
def scan(
    ctx: typer.Context,
    paths: Annotated[
        list[Path], typer.Argument(exists=True, help="Archivos o carpetas a escanear.")
    ],
    json_output: Annotated[
        bool, typer.Option("--json", help="Salida en JSON (útil para scripts).")
    ] = False,
    show_issues: Annotated[
        bool, typer.Option("--show-issues", help="Listar archivos omitidos o con error.")
    ] = False,
) -> None:
    """Escanea uno o varios archivos o carpetas."""
    app_ctx = _ctx(ctx)
    settings = app_ctx.settings
    conn = app_ctx.open_db()
    try:
        engine = DetectionEngine(SignatureStore(conn), chunk_size=settings.chunk_size)
        scanner = Scanner(
            engine,
            ScanOptions(
                max_file_size=settings.max_file_size,
                follow_symlinks=settings.follow_symlinks,
            ),
        )

        if json_output:
            report = scanner.scan(paths)
            console.print_json(json.dumps(_report_to_dict(report), ensure_ascii=False))
        else:
            with console.status("Escaneando...") as status:

                def on_progress(p: ScanProgress) -> None:
                    status.update(
                        f"Escaneando... {p.files_scanned} archivos, "
                        f"{p.threats_found} amenazas  [dim]{p.current_path[-70:]}[/dim]"
                    )

                report = scanner.scan(paths, on_progress=on_progress)
            _print_report(report, show_issues)
    finally:
        conn.close()

    raise typer.Exit(EXIT_THREATS if report.threats else EXIT_CLEAN)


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
