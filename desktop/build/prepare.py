"""Prepara los archivos que necesita el empaquetado (se ejecuta antes de PyInstaller).

Genera en build/generated/:

* ``mikael.ico``: el escudo de la app en varios tamaños (16 a 256 px).
* ``version_info.txt``: la información que Windows muestra en Propiedades → Detalles.
* ``.env``: configuración que viaja con la app. Se copian SOLO las claves permitidas
  de ``desktop/.env``: así nunca se cuela en el instalador algo que no debe.

Uso (desde desktop/):  python build/prepare.py
"""

from __future__ import annotations

import os
import struct
import sys
from pathlib import Path

DESKTOP = Path(__file__).resolve().parent.parent
GENERATED = DESKTOP / "build" / "generated"
sys.path.insert(0, str(DESKTOP))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from config.env import parse_env_file  # noqa: E402
from version import __version__  # noqa: E402

# Claves de desktop/.env que puede llevar la app instalada (ninguna es secreta).
ALLOWED_ENV_KEYS = (
    "FIREBASE_PROJECT_ID",
    "FIREBASE_STORAGE_BUCKET",
    "FIREBASE_SIGNATURES_DOC",
    "UPDATE_CHECK_INTERVAL_HOURS",
)
ICON_SIZES = (16, 24, 32, 48, 64, 128, 256)


def build_icon(target: Path) -> None:
    """Escribe un .ico con imágenes PNG dentro (formato admitido desde Windows Vista)."""
    from PySide6.QtCore import QBuffer, QByteArray, QIODevice
    from PySide6.QtGui import QGuiApplication

    from gui.icons import ShieldState, shield_pixmap

    _app = QGuiApplication.instance() or QGuiApplication([])
    images: list[bytes] = []
    for size in ICON_SIZES:
        data = QByteArray()
        buffer = QBuffer(data)
        buffer.open(QIODevice.OpenModeFlag.WriteOnly)
        shield_pixmap(ShieldState.OK, size).save(buffer, "PNG")
        images.append(bytes(data.data()))

    # Cabecera ICONDIR + una entrada ICONDIRENTRY por tamaño + los PNG.
    header = struct.pack("<HHH", 0, 1, len(images))
    offset = len(header) + 16 * len(images)
    entries = b""
    for size, png in zip(ICON_SIZES, images, strict=True):
        dim = 0 if size == 256 else size  # 0 significa 256 en el formato ICO
        entries += struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(png), offset)
        offset += len(png)
    target.write_bytes(header + entries + b"".join(images))


def build_version_info(target: Path) -> None:
    parts = [int(p) for p in __version__.split(".")] + [0]
    numbers = ", ".join(str(p) for p in parts[:4])
    fields = {
        "CompanyName": "Mikael Antivirus",
        "FileDescription": "Mikael Antivirus",
        "FileVersion": __version__,
        "InternalName": "MikaelAntivirus",
        "LegalCopyright": "Mikael Antivirus",
        "OriginalFilename": "MikaelAntivirus.exe",
        "ProductName": "Mikael Antivirus",
        "ProductVersion": __version__,
    }
    strings = ",\n".join(f"          StringStruct('{k}', '{v}')" for k, v in fields.items())
    target.write_text(
        f"""VSVersionInfo(
  ffi=FixedFileInfo(filevers=({numbers}), prodvers=({numbers}), mask=0x3f, flags=0x0,
                    OS=0x40004, fileType=0x1, subtype=0x0, date=(0, 0)),
  kids=[
    StringFileInfo([
      StringTable('0C0A04B0', [
{strings}
      ])
    ]),
    VarFileInfo([VarStruct('Translation', [0x0C0A, 1200])])
  ]
)
""",
        encoding="utf-8",
    )


def build_app_env(target: Path) -> list[str]:
    values = parse_env_file(DESKTOP / ".env")
    lines = ["# Generado por build/prepare.py: solo claves permitidas (ninguna secreta)."]
    included = []
    for key in ALLOWED_ENV_KEYS:
        if values.get(key):
            lines.append(f"{key}={values[key]}")
            included.append(key)
    target.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return included


def main() -> None:
    GENERATED.mkdir(parents=True, exist_ok=True)
    build_icon(GENERATED / "mikael.ico")
    build_version_info(GENERATED / "version_info.txt")
    included = build_app_env(GENERATED / ".env")
    print(f"Versión {__version__}: icono, información de versión y .env generados.")
    if "FIREBASE_PROJECT_ID" not in included:
        print("AVISO: falta FIREBASE_PROJECT_ID en desktop/.env: la app no podrá actualizarse.")


if __name__ == "__main__":
    main()
