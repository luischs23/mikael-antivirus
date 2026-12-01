"""Archivos señuelo ("canarios") contra ransomware.

Mikael deja unos pocos archivos ocultos en las carpetas del usuario. Ningún programa
legítimo tiene motivos para modificarlos; el ransomware, que recorre las carpetas
cifrando todo lo que encuentra, sí. Si un señuelo cambia, es la señal más fiable.

Decisiones:

* **Nombres que se procesan primero y último.** Muchos ransomware recorren las carpetas
  en orden alfabético: ``!!!_...`` va antes que cualquier documento real y ``zzz_...``
  después. Así uno de los dos cae pronto.
* **Contenido válido** (un ZIP de verdad con extensión ``.docx`` y un PDF mínimo): el
  ransomware suele ignorar archivos que no parecen documentos.
* **Ocultos**, para no molestar al usuario. NO se marcan como "de sistema": algunos
  ransomware se saltan esos archivos.
* **Manifiesto** (``data/decoys.json``) con la ruta y el SHA-256 de cada señuelo: así se
  distingue "alguien lo cambió" de "Windows tocó sus atributos" (el indexador de búsqueda
  o OneDrive generan eventos de "modificado" sin cambiar el contenido).
* Solo se borran archivos con NUESTROS nombres: nunca un archivo del usuario.
"""

from __future__ import annotations

import contextlib
import ctypes
import hashlib
import io
import json
import logging
import os
import zipfile
from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from engine.system_safety import delete_verified, real_path_matches

logger = logging.getLogger(__name__)

DOCX_NAME = "!!!_mikael_senuelo.docx"
PDF_NAME = "zzz_mikael_senuelo.pdf"
DECOY_NAMES = (DOCX_NAME, PDF_NAME)
MANIFEST_VERSION = 1
_FILE_ATTRIBUTE_HIDDEN = 0x2
_FILE_ATTRIBUTE_NORMAL = 0x80


class DecoyError(Exception):
    """No se pudieron crear o quitar los señuelos."""


class DecoyStatus(StrEnum):
    OK = "ok"
    MISSING = "missing"
    MODIFIED = "modified"


@dataclass(frozen=True, slots=True)
class Decoy:
    path: Path
    sha256: str


@dataclass(frozen=True, slots=True)
class DecoyState:
    decoy: Decoy
    status: DecoyStatus


def _docx_bytes() -> bytes:
    """Un ZIP válido (el formato de .docx) con fecha fija: siempre los mismos bytes."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, text in (
            ("[Content_Types].xml", '<?xml version="1.0"?><Types/>'),
            (
                "word/document.xml",
                "<document>Archivo señuelo de Mikael Antivirus. "
                "No lo modifiques ni lo borres.</document>",
            ),
        ):
            info = zipfile.ZipInfo(name, date_time=(2024, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, text.encode("utf-8"))
    return buffer.getvalue()


def _pdf_bytes() -> bytes:
    return (
        b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n"
        b"2 0 obj<</Type/Pages/Kids[]/Count 0>>endobj\n"
        b"% Archivo senuelo de Mikael Antivirus. No lo modifiques ni lo borres.\n"
        b"trailer<</Root 1 0 R>>\n%%EOF\n"
    )


CONTENTS = {DOCX_NAME: _docx_bytes(), PDF_NAME: _pdf_bytes()}


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _set_attributes(path: Path, attributes: int) -> None:
    # Fuera de Windows no hay atributo "oculto": no pasa nada.
    with contextlib.suppress(AttributeError, OSError):
        ctypes.windll.kernel32.SetFileAttributesW(str(path), attributes)


class DecoyManager:
    """Crea, comprueba y quita los señuelos de ``folders``."""

    def __init__(
        self, manifest_path: Path, folders: Iterable[str | Path], *, strict: bool = False
    ) -> None:
        self._manifest = manifest_path
        self._folders = [Path(f) for f in dict.fromkeys(str(f) for f in folders)]
        self._by_path: dict[str, Decoy] = {}
        # Modo servicio (SYSTEM): nada de escribir ni borrar a través de enlaces o uniones
        # (ver engine/system_safety.py). Una carpeta que sea un enlace se queda sin señuelos.
        self._strict = strict

    @property
    def folders(self) -> list[Path]:
        return list(self._folders)

    # ---------------------------------------------------------------- manifiesto

    def load(self) -> list[Decoy]:
        """Lee el manifiesto. Si no existe o está dañado, no hay señuelos conocidos."""
        try:
            raw = json.loads(self._manifest.read_text(encoding="utf-8"))
            decoys = [Decoy(Path(d["path"]), str(d["sha256"])) for d in raw["decoys"]]
        except FileNotFoundError:
            decoys = []
        except (OSError, ValueError, KeyError, TypeError) as exc:
            logger.warning("Manifiesto de señuelos ilegible (%s); se ignora", exc)
            decoys = []
        self._remember(decoys)
        return decoys

    def _save(self, decoys: list[Decoy]) -> None:
        data = {
            "version": MANIFEST_VERSION,
            "decoys": [{"path": str(d.path), "sha256": d.sha256} for d in decoys],
        }
        self._manifest.parent.mkdir(parents=True, exist_ok=True)
        temporary = self._manifest.with_suffix(".tmp")
        temporary.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(temporary, self._manifest)
        self._remember(decoys)

    def _remember(self, decoys: list[Decoy]) -> None:
        self._by_path = {os.path.normcase(str(d.path)): d for d in decoys}

    # ---------------------------------------------------------------- consultas

    def lookup(self, path: str) -> Decoy | None:
        return self._by_path.get(os.path.normcase(path))

    @staticmethod
    def status_of(decoy: Decoy) -> DecoyStatus:
        try:
            data = decoy.path.read_bytes()
        except FileNotFoundError:
            return DecoyStatus.MISSING
        except OSError:
            return DecoyStatus.OK  # bloqueado un instante (antivirus, indexador): no es señal
        return DecoyStatus.OK if _sha256(data) == decoy.sha256 else DecoyStatus.MODIFIED

    def status(self) -> list[DecoyState]:
        return [DecoyState(d, self.status_of(d)) for d in self.load()]

    # ---------------------------------------------------------------- crear / quitar

    def ensure(self) -> list[Decoy]:
        """Crea los señuelos que falten (o repara los alterados) en las carpetas que
        existan. Los de carpetas que ya no se vigilan se quitan.

        Raises:
            DecoyError: si no se pudo guardar el manifiesto.
        """
        wanted: list[Decoy] = []
        for folder in self._folders:
            if not folder.is_dir():
                logger.info("Sin señuelos en %s (no existe)", folder)
                continue
            for name, content in CONTENTS.items():
                decoy = Decoy(folder / name, _sha256(content))
                try:
                    if self.status_of(decoy) is not DecoyStatus.OK:
                        self._write(decoy.path, content)
                except OSError as exc:
                    logger.warning("No se pudo crear el señuelo %s: %s", decoy.path, exc)
                    continue
                wanted.append(decoy)
        keep = {os.path.normcase(str(d.path)) for d in wanted}
        for old in self.load():
            if os.path.normcase(str(old.path)) not in keep:
                self._delete(old.path)
        try:
            self._save(wanted)
        except OSError as exc:
            raise DecoyError(f"No se pudo guardar el manifiesto de señuelos: {exc}") from exc
        return wanted

    def remove(self) -> int:
        """Borra todos los señuelos conocidos y el manifiesto. Devuelve cuántos borró."""
        removed = sum(self._delete(d.path) for d in self.load())
        for folder in self._folders:  # por si el manifiesto se perdió
            removed += sum(self._delete(folder / name) for name in DECOY_NAMES)
        try:
            self._manifest.unlink(missing_ok=True)
        except OSError as exc:
            raise DecoyError(f"No se pudo borrar el manifiesto de señuelos: {exc}") from exc
        self._by_path = {}
        return removed

    def _write(self, path: Path, content: bytes) -> None:
        if self._strict:
            self._write_strict(path, content)
            return
        if path.exists():
            # Windows no deja sobrescribir un archivo oculto sin quitarle antes el atributo.
            _set_attributes(path, _FILE_ATTRIBUTE_NORMAL)
        path.write_bytes(content)
        _set_attributes(path, _FILE_ATTRIBUTE_HIDDEN)

    @staticmethod
    def _write_strict(path: Path, content: bytes) -> None:
        if not real_path_matches(path.parent):
            raise OSError(f"{path.parent} es (o atraviesa) un enlace: sin señuelos")
        if os.path.lexists(path):
            delete_verified(path)
        with open(path, "xb") as file:  # "x": nunca se reescribe algo que apareció entre medias
            file.write(content)
        _set_attributes(path, _FILE_ATTRIBUTE_HIDDEN)

    def _delete(self, path: Path) -> bool:
        if path.name not in DECOY_NAMES or not os.path.lexists(path):
            return False  # nunca se borra algo que no sea un señuelo nuestro
        try:
            if self._strict:
                delete_verified(path)
                return True
            _set_attributes(path, _FILE_ATTRIBUTE_NORMAL)
            path.unlink()
        except OSError as exc:
            logger.warning("No se pudo borrar el señuelo %s: %s", path, exc)
            return False
        return True
