# Empaquetado y distribución

```powershell
cd desktop
.\build\build.ps1                 # pruebas + ejecutables + instalador
.\build\build.ps1 -SkipTests      # más rápido (pruebas locales)
.\build\build.ps1 -SkipInstaller  # solo los ejecutables
```

Requisitos: el entorno `desktop\.venv` con `requirements-dev.txt` (incluye PyInstaller),
[Inno Setup 6](https://jrsoftware.org/isdl.php) (puedes instalarlo solo para tu usuario) y,
desde la Fase 13, **Visual Studio 2022 o Build Tools con "Desarrollo para el escritorio con
C++"** para compilar el proveedor AMSI (`native\amsi\build.ps1`, lo llama `build.ps1`).

| Archivo | Para qué |
|---------|----------|
| `prepare.py` | Genera en `generated/` el icono, la información de versión del `.exe` y un `.env` con **solo** las claves permitidas |
| `mikael.spec` | PyInstaller: una carpeta con `MikaelAntivirus.exe` (ventana) y `mikael-cli.exe` (consola) |
| `gui_entry.py` | Punto de entrada de `MikaelAntivirus.exe` |
| `installer.iss` | Inno Setup: instalador por usuario, inicio con Windows opcional y desinstalador |
| `build.ps1` | Ejecuta todo en orden y prueba los ejecutables antes de crear el instalador |

Resultado:

- `dist/MikaelAntivirus/`: la app lista para ejecutar (unos 143 MB).
- `dist/installer/MikaelAntivirus-X.Y.Z.exe`: el instalador (unos 45 MB). El script muestra
  su SHA-256.

## Publicar una versión nueva

1. Cambia el número en `desktop/version.py` (por ejemplo `1.0.1`).
2. Ejecuta `.\build\build.ps1`.
3. En la web, entra en `/admin` → **Versiones**, escribe la versión, elige el instalador y
   pulsa **Publicar versión**. La página Descargar lo mostrará en alrededor de un minuto.

## Dónde guarda las cosas la app instalada

| Qué | Dónde |
|-----|-------|
| Programa | `%LOCALAPPDATA%\Programs\Mikael Antivirus` (no requiere administrador) |
| Datos: base, cuarentena, clave, registros | `%LOCALAPPDATA%\MikaelAntivirus` |
| Inicio con Windows | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` → `MikaelAntivirus` |
| Señuelos anti-ransomware (ocultos; se quitan al desinstalar) | `!!!_mikael_senuelo.docx` y `zzz_mikael_senuelo.pdf` en Documentos, Escritorio e Imágenes |
| Puente de la extensión del navegador | `HKCU\Software\Google\Chrome\NativeMessagingHosts\com.mikael.antivirus` (y el de Edge) → `%LOCALAPPDATA%\MikaelAntivirus\data\com.mikael.antivirus.json` → `mikael-web-host.exe` |
| Proveedor AMSI (casilla opcional, pide administrador) | `C:\Program Files\Mikael Antivirus\AMSI\{x64,x86}\MikaelAmsi.dll` + `HKLM\SOFTWARE\Microsoft\AMSI\Providers` |

Al desinstalar se pregunta si borrar los datos. Por defecto se conservan, porque la
cuarentena podría contener archivos del usuario.

## Avisos esperables

- **SmartScreen** ("Windows protegió su PC"): el instalador no está firmado con un
  certificado de firma de código, que es de pago. Es normal en proyectos nuevos. La página
  Descargar explica cómo comprobar el SHA-256 y continuar.
- **Falsos positivos de otros antivirus**: algunos marcan cualquier ejecutable creado con
  PyInstaller. Si pasa, envía el archivo a Microsoft como falso positivo en
  https://www.microsoft.com/wdsi/filesubmission.

## Decisiones

- **onedir y no onefile:** un `.exe` *onefile* se descomprime en `%TEMP%` cada vez que se
  abre. Es más lento y es justo lo que la heurística de Mikael (y otros antivirus)
  consideran sospechoso.
- **Sin UPX:** comprimir ejecutables con UPX provoca falsos positivos.
- **Una sola versión:** `desktop/version.py` es la única fuente. La leen la app, el `.exe`
  (Propiedades → Detalles) y el instalador.
