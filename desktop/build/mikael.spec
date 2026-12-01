# -*- mode: python ; coding: utf-8 -*-
"""Especificación de PyInstaller para Mikael Antivirus.

Genera UNA carpeta (modo onedir) con varios programas que comparten las librerías:

* MikaelAntivirus.exe  - la app de ventana (sin consola).
* mikael-cli.exe       - la línea de comandos (scan, update, quarantine...).
* mikael-web-host.exe  - el puente de la extensión del navegador.
* mikael-service.exe   - el servicio de Windows (protección como SYSTEM, Fase 19).

Por qué onedir y no onefile: un .exe "onefile" se descomprime en %TEMP% cada vez que
arranca. Es más lento y es justo lo que muchos antivirus (incluida la heurística de
Mikael) consideran sospechoso. El instalador ya entrega un único archivo al usuario.

Uso (desde desktop/):  python -m PyInstaller build/mikael.spec
Normalmente se ejecuta con build/build.ps1, que antes corre build/prepare.py.
"""

from pathlib import Path

DESKTOP = Path(SPECPATH).resolve().parent  # noqa: F821 - SPECPATH lo define PyInstaller
GENERATED = DESKTOP / "build" / "generated"

# Recursos de solo lectura, en las mismas rutas relativas que en desktop/: así el código
# los encuentra igual en desarrollo y en la app instalada.
datas = [
    (str(DESKTOP / "config" / "settings.toml"), "config"),
    (str(DESKTOP / "database" / "schema.sql"), "database"),
    (str(DESKTOP / "gui" / "resources"), "gui/resources"),
    (str(GENERATED / ".env"), "."),  # solo claves permitidas (ver build/prepare.py)
]
datas += [(str(p), "database/rules") for p in (DESKTOP / "database" / "rules").glob("*.yar")]
# Aprendizaje automático: catálogo de avisos de pefile y licencia de EMBER2024 (Apache-2.0).
datas += [
    (str(DESKTOP / "engine" / "ml" / "pefile_warnings.txt"), "engine/ml"),
    (str(DESKTOP / "engine" / "ml" / "LICENSE-EMBER2024.txt"), "engine/ml"),
]
# signify (firma Authenticode) lee al importarse los certificados raíz de Microsoft que
# trae mscerts (authroot.stl...). PyInstaller no copia datos por su cuenta.
from PyInstaller.utils.hooks import collect_data_files  # noqa: E402

datas += collect_data_files("mscerts") + collect_data_files("signify")
# Proveedor AMSI (C++), compilado antes por native/amsi/build.ps1. Va como "datos" y no
# como binario: la app no lo carga, solo lo copia a Archivos de programa ("amsi install").
for arch in ("x64", "x86"):
    amsi_dll = DESKTOP / "native" / "amsi" / "out" / arch / "MikaelAmsi.dll"
    if amsi_dll.is_file():
        datas.append((str(amsi_dll), f"amsi/{arch}"))
    else:
        print(f"AVISO: falta {amsi_dll}: el instalador no podrá activar AMSI ({arch}).")

# Extensión de Chrome/Edge (Fase 15): el usuario la carga desde esta carpeta.
datas.append((str(DESKTOP / "browser" / "extension"), "browser/extension"))

hiddenimports = [
    # watchdog elige el observador de Windows en tiempo de ejecución.
    "watchdog.observers.read_directory_changes",
    # pywin32: el servicio lo necesita y PyInstaller no siempre lo ve (Fase 19).
    "win32timezone",
    "servicemanager",
    "win32serviceutil",
]
excludes = [
    "tkinter", "pytest", "_pytest", "mypy", "ruff", "pytestqt",
    # Solo para ENTRENAR (requirements-ml.txt): la app evalúa el modelo sin ellas.
    "training", "lightgbm", "sklearn", "scipy", "huggingface_hub", "matplotlib", "polars",
]  # fmt: skip


def analysis(script: Path) -> Analysis:  # noqa: F821
    return Analysis(  # noqa: F821
        [str(script)],
        pathex=[str(DESKTOP)],
        datas=datas,
        hiddenimports=hiddenimports,
        excludes=excludes,
        noarchive=False,
    )


gui = analysis(DESKTOP / "build" / "gui_entry.py")
cli = analysis(DESKTOP / "main.py")
# Puente de la extensión del navegador: lo arranca Chrome/Edge (native messaging).
host = analysis(DESKTOP / "build" / "web_host_entry.py")
# Servicio de Windows: lo arranca el administrador de servicios (sin consola).
service = analysis(DESKTOP / "build" / "service_entry.py")

common = {
    "exclude_binaries": True,
    "icon": str(GENERATED / "mikael.ico"),
    "version": str(GENERATED / "version_info.txt"),
    "upx": False,  # UPX dispara falsos positivos en antivirus (y en nuestra heurística)
}
gui_exe = EXE(PYZ(gui.pure), gui.scripts, [], name="MikaelAntivirus", console=False, **common)  # noqa: F821
cli_exe = EXE(PYZ(cli.pure), cli.scripts, [], name="mikael-cli", console=True, **common)  # noqa: F821
# De consola: el navegador le habla por la entrada/salida estándar (no abre ventana).
host_exe = EXE(PYZ(host.pure), host.scripts, [], name="mikael-web-host", console=True, **common)  # noqa: F821
service_exe = EXE(  # noqa: F821
    PYZ(service.pure), service.scripts, [], name="mikael-service", console=False, **common  # noqa: F821
)

coll = COLLECT(  # noqa: F821
    gui_exe,
    gui.binaries,
    gui.datas,
    cli_exe,
    cli.binaries,
    cli.datas,
    host_exe,
    host.binaries,
    host.datas,
    service_exe,
    service.binaries,
    service.datas,
    name="MikaelAntivirus",
)
