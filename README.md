# Mikael Antivirus

Antivirus para Windows con interfaz de escritorio (Python + PySide6) y página web oficial
con panel de administración (Next.js + Firebase). Monorepo.

> Estado: **Fase 1 completada**: motor base con detección por hash SHA-256 y CLI.

## Estructura

```
MikaelAntivirus/
├── desktop/                 App de escritorio (Python)
│   ├── engine/              Motor: hash, firmas, detección, escáner
│   ├── database/            SQLite local (schema.sql, db.py, rules/)
│   ├── config/              settings.toml + carga tipada
│   ├── protection/          (Fase 5) tiempo real
│   ├── updater/             (Fase 7) actualizador de firmas
│   ├── gui/                 (Fase 6) interfaz PySide6
│   ├── build/               (Fase 10) PyInstaller + Inno Setup
│   ├── tests/               pytest
│   └── main.py              CLI
├── web/                     (Fase 8-9) Next.js
├── firebase/                (Fase 7) reglas de seguridad
└── docs/
```

## Requisitos

- Windows 10/11
- Python 3.12 o superior (`python --version`)

## Instalación (app de escritorio)

Todos los comandos se ejecutan en PowerShell **dentro de `desktop/`**.

```powershell
cd desktop
python -m venv .venv                       # 1. crear el entorno virtual
.\.venv\Scripts\Activate.ps1               # 2. activarlo (verás "(.venv)" en el prompt)
python -m pip install --upgrade pip
pip install -r requirements-dev.txt        # 3. dependencias (app + pruebas)
```

> Si PowerShell bloquea `Activate.ps1`, ejecuta una vez:
> `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`
>
> En VS Code: `Ctrl+Shift+P` → *Python: Select Interpreter* → elige `desktop\.venv`.

- `requirements.txt`: lo que la app necesita para funcionar (se empaquetará).
- `requirements-dev.txt`: además, herramientas de pruebas y calidad (no se empaquetan).

## Uso de la CLI

```powershell
python main.py --help
python main.py scan C:\Users\TuUsuario\Downloads      # escanear carpeta
python main.py scan archivo.exe otra\carpeta          # varios objetivos
python main.py scan C:\ruta --show-issues             # ver omitidos/errores
python main.py scan C:\ruta --json                    # salida JSON
python main.py hash archivo.exe                       # ver SHA-256
python main.py signatures count                       # nº de firmas
python main.py signatures add <sha256> "Nombre.Amenaza"
python main.py signatures import firmas.txt           # formato: sha256;nombre
```

Códigos de salida de `scan`: `0` limpio, `1` amenazas encontradas, `2` error de uso.

La base de datos se crea automáticamente en `desktop/data/mikael.db` (configurable en
`config/settings.toml` o con `--db`). Trae incorporada la firma de prueba EICAR.

### Probar una detección real de punta a punta

Windows Defender borra el archivo EICAR en cuanto se escribe, así que para ver una detección
en tu equipo usa un archivo inofensivo y registra su hash como "firma":

```powershell
"esto es un malware de mentira" | Out-File -Encoding ascii prueba\falso.exe   # crea la carpeta 'prueba' antes
python main.py hash prueba\falso.exe                     # copia el hash
python main.py signatures add <hash> "Test.Demo"
python main.py scan prueba                               # -> AMENAZAS ENCONTRADAS
```

## Pruebas y calidad

```powershell
pytest                                   # todas las pruebas
pytest -v tests/test_scanner.py          # un archivo, con detalle
pytest --cov=engine --cov-report=term-missing
pytest -m "not eicar_disk"               # evita escribir EICAR en disco
ruff check .                             # estilo y errores comunes
ruff format .                            # formateo automático
mypy                                     # verificación de tipos (modo estricto)
```

La prueba `test_eicar_file_on_disk_is_detected` aparecerá como **skipped** si tu antivirus
intercepta EICAR (es lo normal con Defender activo). La detección del hash EICAR se verifica
igualmente en memoria.

## Seguridad

- Solo se usa el archivo de prueba estándar **EICAR** (inofensivo). Nunca malware real.
- Las credenciales van en `.env` (ignorado por git); nunca en el código.
