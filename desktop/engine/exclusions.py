"""Reglas de exclusión: rutas y patrones que el escáner debe ignorar.

Dos tipos de regla:

* **Rutas** (``paths``): una carpeta o archivo concreto. Excluir una carpeta excluye
  todo su contenido, y el escáner ni siquiera entra en ella (ahorra mucho tiempo).
* **Patrones** (``patterns``): comodines estilo ``fnmatch``:
    - Sin separador de carpetas (``*.iso``, ``node_modules``) → se compara con el
      **nombre** del archivo o carpeta.
    - Con separador o unidad (``?:\\pagefile.sys``, ``*\\Steam\\*``) → se compara con
      la **ruta completa**.

En Windows la comparación ignora mayúsculas/minúsculas (como el propio sistema).
"""

from __future__ import annotations

import os
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from fnmatch import fnmatchcase

from engine.hash_analyzer import from_long_path


def _expand(value: str, env: Mapping[str, str] | None) -> str:
    """Expande ``%VAR%`` (Windows) y ``$VAR`` usando ``env`` o el entorno real."""
    if env is None:
        return os.path.expandvars(value)
    result = value
    for key, val in env.items():
        result = result.replace(f"%{key}%", val).replace(f"${key}", val)
    return result


def _normalize_path(path: str) -> str:
    """Ruta absoluta, sin prefijo largo ni separador final, en minúsculas en Windows."""
    normalized = os.path.normcase(os.path.abspath(from_long_path(path)))
    if len(normalized) > 3:  # conservar "c:\" tal cual
        normalized = normalized.rstrip("\\/")
    return normalized


def _has_separator(pattern: str) -> bool:
    return any(ch in pattern for ch in ("\\", "/", ":"))


@dataclass(frozen=True, slots=True)
class ExclusionRules:
    paths: tuple[str, ...] = ()
    name_patterns: tuple[str, ...] = ()
    path_patterns: tuple[str, ...] = ()

    @classmethod
    def build(
        cls,
        paths: Iterable[str] = (),
        patterns: Iterable[str] = (),
        env: Mapping[str, str] | None = None,
    ) -> ExclusionRules:
        norm_paths = tuple(
            dict.fromkeys(_normalize_path(_expand(p, env)) for p in paths if p.strip())
        )
        name_patterns: list[str] = []
        path_patterns: list[str] = []
        for raw in patterns:
            pattern = _expand(raw.strip(), env)
            if not pattern:
                continue
            if _has_separator(pattern):
                path_patterns.append(os.path.normcase(pattern))
            else:
                name_patterns.append(os.path.normcase(pattern))
        return cls(norm_paths, tuple(name_patterns), tuple(path_patterns))

    def merged_with(self, other: ExclusionRules) -> ExclusionRules:
        return ExclusionRules(
            paths=tuple(dict.fromkeys(self.paths + other.paths)),
            name_patterns=tuple(dict.fromkeys(self.name_patterns + other.name_patterns)),
            path_patterns=tuple(dict.fromkeys(self.path_patterns + other.path_patterns)),
        )

    @property
    def is_empty(self) -> bool:
        return not (self.paths or self.name_patterns or self.path_patterns)

    def is_excluded(self, path: str) -> bool:
        """``True`` si ``path`` (archivo o carpeta) está excluido."""
        if self.is_empty:
            return False
        normalized = _normalize_path(path)

        for excluded in self.paths:
            if normalized == excluded:
                return True
            prefix = excluded if excluded.endswith(("\\", "/")) else excluded + os.sep
            if normalized.startswith(prefix):
                return True

        if self.name_patterns:
            name = os.path.basename(normalized)
            if any(fnmatchcase(name, p) for p in self.name_patterns):
                return True

        return any(fnmatchcase(normalized, p) for p in self.path_patterns)
