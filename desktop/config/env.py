"""Lectura mínima de archivos ``.env`` (sin dependencias externas).

Formato admitido: una variable ``CLAVE=valor`` por línea; líneas vacías y las que
empiezan por ``#`` se ignoran; las comillas que rodean el valor se quitan.

Las variables que ya existen en el entorno del sistema tienen prioridad: así se
pueden sobrescribir sin editar el archivo (útil en pruebas o en un servidor).
"""

from __future__ import annotations

import os
from collections.abc import MutableMapping
from pathlib import Path


def parse_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return values
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if key:
            values[key] = value
    return values


def load_env_file(path: Path, environ: MutableMapping[str, str] | None = None) -> dict[str, str]:
    """Carga ``path`` en el entorno sin pisar variables ya definidas. Devuelve lo leído."""
    target = os.environ if environ is None else environ
    values = parse_env_file(path)
    for key, value in values.items():
        target.setdefault(key, value)
    return values
