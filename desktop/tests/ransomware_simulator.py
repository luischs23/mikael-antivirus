"""Simulador INERTE de ransomware, solo para las pruebas automáticas (Fase 14).

Qué hace, y nada más:

1. Crea SUS PROPIOS documentos de mentira (``documento_000.docx``...) en una carpeta que
   debe estar dentro de la carpeta temporal del sistema (si no, se niega a funcionar).
2. Uno a uno, los sobrescribe con bytes aleatorios y les añade ``.locked``.

No cifra nada (no hay clave ni algoritmo: son bytes aleatorios), no toca ningún archivo
que no haya creado él y no se propaga. Imita solo lo que el guardián puede ver: muchos
documentos cuyo contenido pasa a parecer aleatorio y que cambian de extensión.

Uso: python ransomware_simulator.py CARPETA [--files N] [--size BYTES] [--delay S]
"""

from __future__ import annotations

import argparse
import os
import sys
import tempfile
import time
from pathlib import Path


def _inside_temp(folder: Path) -> bool:
    temp = Path(tempfile.gettempdir()).resolve()
    return temp in folder.parents


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder")
    parser.add_argument("--files", type=int, default=40)
    parser.add_argument("--size", type=int, default=64 * 1024)
    parser.add_argument("--delay", type=float, default=0.15)
    parser.add_argument("--start-delay", type=float, default=1.5)
    parser.add_argument("--linger", type=float, default=60.0)
    args = parser.parse_args(argv)

    folder = Path(args.folder).resolve()
    if not _inside_temp(folder):
        print(f"Me niego: {folder} no está dentro de la carpeta temporal", file=sys.stderr)
        return 2
    folder.mkdir(parents=True, exist_ok=True)
    plain = b"PK\x03\x04" + b"texto de prueba inofensivo " * (args.size // 27)
    documents = [folder / f"documento_{i:03d}.docx" for i in range(args.files)]
    for path in documents:
        path.write_bytes(plain)
    print("ready", flush=True)
    time.sleep(args.start_delay)  # deja que el guardián tome su medida inicial

    for path in documents:
        path.write_bytes(os.urandom(args.size))
        path.rename(path.with_name(path.name + ".locked"))
        print("locked", path.name, flush=True)
        time.sleep(args.delay)
    print("done", flush=True)
    time.sleep(args.linger)  # sigue vivo para que la prueba pueda reanudarlo o terminarlo
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
