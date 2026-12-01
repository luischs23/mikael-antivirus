"""Destructor de archivos: borrado seguro sobrescribiendo el contenido.

Al borrar un archivo "normal", Windows solo marca su espacio como libre: el contenido
sigue en el disco hasta que otro archivo lo pisa, y un programa de recuperación puede
devolverlo. Aquí, antes de borrar:

1. se sobrescribe todo el contenido con datos aleatorios (una o varias pasadas),
2. se vacía el archivo y se le cambia el nombre por uno aleatorio (para que el nombre
   original tampoco quede en la tabla de archivos del disco),
3. y por último se borra.

Límites (hay que decírselos al usuario):

* En discos **SSD** el propio disco reparte las escrituras por zonas distintas
  (*wear leveling*), así que una copia antigua puede sobrevivir en celdas internas.
  Para un SSD lo más fiable es tenerlo cifrado con BitLocker desde el principio.
* Las copias que haya en otros sitios (nube, copias de seguridad, la Papelera,
  instantáneas de Windows) no se tocan.

Seguridad: nunca se siguen enlaces simbólicos ni uniones (*junctions*): se borra el
enlace, no lo que hay al otro lado. Y se niegan las carpetas del sistema, la raíz de una
unidad, las carpetas principales del usuario y la propia carpeta de datos de Mikael.
"""

from __future__ import annotations

import contextlib
import os
import secrets
import stat
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path

CHUNK_SIZE = 1024 * 1024
MAX_PASSES = 7

Progress = Callable[[int, int], None]  # (bytes hechos, bytes totales)
StopCheck = Callable[[], bool]
Protected = tuple[list[Path], list[Path]]


class ShredError(Exception):
    """El destino no se puede destruir (protegido, inexistente…)."""


class _Cancelled(Exception):
    pass


@dataclass(slots=True)
class ShredPlan:
    files: list[Path] = field(default_factory=list)
    folders: list[Path] = field(default_factory=list)  # de dentro hacia fuera
    links: list[Path] = field(default_factory=list)  # se borra el enlace, no su destino
    total_bytes: int = 0


@dataclass(slots=True)
class ShredResult:
    files: int = 0
    folders: int = 0
    bytes: int = 0
    failed: list[tuple[str, str]] = field(default_factory=list)  # (ruta, motivo)
    cancelled: bool = False

    @property
    def ok(self) -> bool:
        return not self.failed and not self.cancelled

    @property
    def summary(self) -> str:
        text = f"{self.files} archivo(s) destruido(s)"
        if self.folders:
            text += f" y {self.folders} carpeta(s) eliminada(s)"
        if self.cancelled:
            text += ". Se canceló antes de terminar"
        if self.failed:
            text += f". {len(self.failed)} elemento(s) no se pudieron destruir"
        return text + "."


# =============================================================================
# Rutas protegidas
# =============================================================================


def _env_dirs(*names: str) -> list[Path]:
    return [Path(v) for v in (os.environ.get(n) for n in names) if v]


def default_protected() -> Protected:
    """``(árboles, carpetas)``.

    * **árboles**: no se toca nada de dentro (Windows, Archivos de programa…).
    * **carpetas**: no se pueden destruir enteras (ni algo que las contenga), pero sí
      lo que tengan dentro: la carpeta del usuario, ``C:\\Users``, Documentos…
    """
    trees = _env_dirs("SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432")
    trees += _env_dirs("ProgramData")
    home = Path.home()
    folders = [home, home.parent]
    folders += [home / name for name in ("Desktop", "Documents", "Downloads", "Pictures")]
    folders += _env_dirs("APPDATA", "LOCALAPPDATA", "OneDrive")
    return trees, folders


def _normalized(path: Path) -> Path:
    # Sin resolve() (seguiría enlaces): ruta absoluta y sin distinguir mayúsculas, como
    # hace Windows.
    return Path(os.path.normcase(os.path.abspath(path)))


def protected_reason(
    path: Path, extra_trees: Iterable[Path] = (), *, protected: Protected | None = None
) -> str | None:
    """Motivo por el que NO se debe destruir ``path`` (``None`` si se puede)."""
    target = _normalized(path)
    if target.parent == target:
        return "es la raíz de una unidad"
    trees, folders = protected if protected is not None else default_protected()
    for tree in (_normalized(t) for t in [*trees, *extra_trees]):
        if target == tree or tree in target.parents:
            return f"está dentro de una carpeta protegida ({tree})"
        if target in tree.parents:
            return f"contiene una carpeta protegida ({tree})"
    for folder in (_normalized(f) for f in folders):
        if target == folder or target in folder.parents:
            return f"es una carpeta importante del sistema o del usuario ({folder})"
    return None


def check_targets(
    paths: Iterable[Path], extra_trees: Iterable[Path] = (), *, protected: Protected | None = None
) -> list[str]:
    """Lista de problemas (vacía si todo se puede destruir)."""
    extra = list(extra_trees)
    problems: list[str] = []
    for p in paths:
        if not os.path.lexists(p):
            problems.append(f"{p}: no existe")
            continue
        reason = protected_reason(p, extra, protected=protected)
        if reason:
            problems.append(f"{p}: {reason}")
    return problems


# =============================================================================
# Plan
# =============================================================================


def _is_link(path: Path) -> bool:
    return path.is_symlink() or path.is_junction()


def plan(paths: Iterable[Path]) -> ShredPlan:
    """Recorre lo elegido (sin seguir enlaces) y suma el tamaño total."""
    result = ShredPlan()
    for p in paths:
        _add(Path(p), result)
    return result


def _add(path: Path, result: ShredPlan) -> None:
    if _is_link(path):
        result.links.append(path)
    elif path.is_dir():
        try:
            children = sorted(path.iterdir())
        except OSError:
            children = []
        for child in children:
            _add(child, result)
        result.folders.append(path)
    elif path.exists():
        result.files.append(path)
        with contextlib.suppress(OSError):
            result.total_bytes += path.stat().st_size


# =============================================================================
# Destrucción
# =============================================================================


def overwrite(
    path: Path,
    passes: int = 1,
    on_bytes: Callable[[int], None] | None = None,
    should_stop: StopCheck | None = None,
) -> int:
    """Sobrescribe el contenido con datos aleatorios y lo vacía. Devuelve el tamaño."""
    if not 1 <= passes <= MAX_PASSES:
        raise ShredError(f"El número de pasadas debe estar entre 1 y {MAX_PASSES}")
    size = path.lstat().st_size
    os.chmod(path, stat.S_IREAD | stat.S_IWRITE)  # quita "solo lectura"
    with open(path, "r+b", buffering=0) as f:
        for _ in range(passes):
            f.seek(0)
            remaining = size
            while remaining > 0:
                if should_stop is not None and should_stop():
                    raise _Cancelled
                n = min(CHUNK_SIZE, remaining)
                f.write(os.urandom(n))
                remaining -= n
                if on_bytes is not None:
                    on_bytes(n)
            os.fsync(f.fileno())  # que llegue al disco, no se quede en la caché
        f.seek(0)
        f.truncate(0)
        os.fsync(f.fileno())
    return size


def _random_name(path: Path) -> Path:
    for _ in range(10):
        candidate = path.with_name(secrets.token_hex(8))
        if not os.path.lexists(candidate):
            return candidate
    return path


def _rename_and_remove(path: Path, *, folder: bool) -> None:
    hidden = _random_name(path)
    if hidden != path:
        os.replace(path, hidden)
    if folder:
        os.rmdir(hidden)
    else:
        os.remove(hidden)


def _remove_link(path: Path) -> None:
    # Una unión o un enlace a carpeta se quitan con rmdir; el destino queda intacto.
    if path.is_junction() or (path.is_symlink() and path.is_dir()):
        os.rmdir(path)
    else:
        os.unlink(path)


def shred(
    paths: Iterable[Path],
    *,
    passes: int = 1,
    extra_protected: Iterable[Path] = (),
    protected: Protected | None = None,
    progress: Progress | None = None,
    should_stop: StopCheck | None = None,
) -> ShredResult:
    """Destruye archivos y carpetas.

    Lanza ``ShredError`` si algún destino está protegido o no existe; en ese caso no se
    toca NADA (se comprueba todo antes de empezar).
    """
    targets = [Path(p) for p in paths]
    if not targets:
        raise ShredError("No hay nada que destruir.")
    if not 1 <= passes <= MAX_PASSES:
        raise ShredError(f"El número de pasadas debe estar entre 1 y {MAX_PASSES}")
    problems = check_targets(targets, extra_protected, protected=protected)
    if problems:
        raise ShredError("No se puede destruir:\n" + "\n".join(problems))
    work = plan(targets)
    result = ShredResult()
    done = 0

    def advance(n: int) -> None:
        nonlocal done
        done += n
        if progress is not None:
            progress(done, work.total_bytes)

    try:
        for link in work.links:
            try:
                _remove_link(link)
                result.files += 1
            except OSError as exc:
                result.failed.append((str(link), exc.strerror or str(exc)))
        for file in work.files:
            try:
                result.bytes += overwrite(file, passes, advance, should_stop)
                _rename_and_remove(file, folder=False)
                result.files += 1
            except OSError as exc:
                result.failed.append((str(file), exc.strerror or str(exc)))
        for folder in work.folders:
            try:
                _rename_and_remove(folder, folder=True)
                result.folders += 1
            except OSError as exc:
                result.failed.append((str(folder), exc.strerror or str(exc)))
    except _Cancelled:
        result.cancelled = True
    return result
