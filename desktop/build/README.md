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
| `mikael.spec` | PyInstaller: una carpeta con `MikaelAntivirus.exe` (ventana), `mikael-cli.exe` (consola), `mikael-web-host.exe` (navegador) y `mikael-service.exe` (servicio de Windows) |
| `gui_entry.py` | Punto de entrada de `MikaelAntivirus.exe` |
| `installer.iss` | Inno Setup: instalador por usuario, inicio con Windows opcional y desinstalador |
| `build.ps1` | Ejecuta todo en orden y prueba los ejecutables antes de crear el instalador |

Resultado:

- `dist/MikaelAntivirus/`: la app lista para ejecutar (unos 143 MB).
- `dist/installer/MikaelAntivirus-X.Y.Z.exe`: el instalador (unos 45 MB). El script muestra
  su SHA-256.

## Publicar una versión nueva

Desde la Fase 16 las apps instaladas **se actualizan solas** (preguntando antes al usuario),
así que cada versión publicada debe llevar una **firma Ed25519**. Sin ella, la app se niega a
instalarla.

1. Cambia el número en `desktop/version.py` (por ejemplo `1.0.1`).
2. Crea el instalador, de una de estas dos formas:
   - **En tu equipo:** `.\build\build.ps1`.
   - **En GitHub Actions** (necesario para la firma de SignPath): sube los cambios a `main`.
     El flujo **Compilar** crea el instalador. Descárgalo desde la ejecución, en
     *Artifacts* → `MikaelAntivirus-X.Y.Z`.
3. Firma la versión con tu clave privada (la misma de los paquetes de firmas, guardada
   **fuera** del repositorio):
   ```powershell
   .venv\Scripts\python main.py release sign ruta\MikaelAntivirus-1.0.1.exe --sign-key ruta\clave_privada.pem
   ```
   Firma el instalador **definitivo**. Si después lo firma SignPath, su SHA-256 cambia y hay
   que firmar el ya firmado.
4. En la web, entra en `/admin` → **Versiones**, elige el instalador, pega la salida del
   comando anterior y pulsa **Publicar versión**. El panel comprueba que el archivo es el
   firmado y verifica la firma (con `NEXT_PUBLIC_UPDATE_PUBLIC_KEY`).
5. En unas horas, o al pulsar "Buscar actualizaciones", las apps instaladas muestran
   "Actualizar a la versión X". Al aceptar, descargan el instalador, comprueban SHA-256 y
   firma, se cierran, se actualizan en silencio (`/SILENT /AUTOUPDATE=1`) y se vuelven a
   abrir.

También desde la consola: `mikael-cli self-update` (comprobar) y
`mikael-cli self-update --install`.

## Firma de código (SignPath, gratis para código abierto)

La firma Authenticode es la que quita el aviso de SmartScreen "editor desconocido".
[SignPath Foundation](https://signpath.org/) la ofrece gratis a proyectos de código abierto.
El certificado sale a nombre de "SignPath Foundation", y SmartScreen deja de avisar a medida
que el programa firmado gana reputación (no es instantáneo).

**Requisitos que ya cumple el repositorio:** licencia GPL-3.0 (aprobada por OSI), política de
firma (`CODE_SIGNING.md` y la página `/firma-de-codigo`), política de privacidad mostrada en
el instalador, compilación en GitHub Actions (`.github/workflows/build.yml`) y configuraciones
de artefactos (`.signpath/artifact-configurations/`).

**Lo que tienes que hacer tú:**

1. Haz **público** el repositorio en GitHub (Settings → General → Danger Zone).
2. Activa la **verificación en dos pasos** en tu cuenta de GitHub.
3. Activa **Private vulnerability reporting** (Settings → Code security), que es lo que
   explica `SECURITY.md`.
4. Publica al menos una versión sin firmar (por ejemplo, en *Releases* de GitHub o en la
   web): SignPath pide que el proyecto ya esté publicado.
5. Solicita el alta en <https://signpath.org/apply>.
6. Cuando te acepten, en SignPath:
   - Crea el proyecto con el slug `mikael-antivirus`.
   - Crea dos configuraciones de artefacto con los slugs `programa` e `instalador`, copiando
     los XML de `.signpath/artifact-configurations/`.
   - Conecta el repositorio de GitHub como *trusted build system*.
7. En GitHub (Settings → Secrets and variables → Actions):
   - Secreto `SIGNPATH_API_TOKEN`.
   - Variables `SIGNPATH_ORGANIZATION_ID`, `SIGNPATH_SIGNING_POLICY` (por defecto
     `release-signing`) y `FIREBASE_PROJECT_ID`.
8. En la web, cambia `CODE_SIGNING_ACTIVE` a `true` en `web/lib/site.ts` y actualiza
   `CODE_SIGNING.md`.

A partir de ahí, cada push a `main` pide la firma. La apruebas a mano en SignPath, el flujo
firma los ejecutables, crea el instalador y lo firma también.

## Dónde guarda las cosas la app instalada

| Qué | Dónde |
|-----|-------|
| Programa (instalación como administrador, para todo el equipo) | `C:\Program Files\Mikael Antivirus` |
| Servicio de Windows `MikaelAntivirus` (SYSTEM, inicio automático) | `C:\Program Files\Mikael Antivirus\mikael-service.exe` |
| Datos del servicio: base, cuarentena, clave, registros (solo SYSTEM y administradores) | `C:\ProgramData\MikaelAntivirus` |
| Datos de la app de cada usuario: historial de sus escaneos, ajustes | `%LOCALAPPDATA%\MikaelAntivirus` |
| Inicio con Windows | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` → `MikaelAntivirus` |
| Señuelos anti-ransomware (ocultos; se quitan al desinstalar) | `!!!_mikael_senuelo.docx` y `zzz_mikael_senuelo.pdf` en Documentos, Escritorio e Imágenes de cada usuario |
| Puente de la extensión del navegador | `HKCU\Software\Google\Chrome\NativeMessagingHosts\com.mikael.antivirus` (y el de Edge) → `%LOCALAPPDATA%\MikaelAntivirus\data\com.mikael.antivirus.json` → `mikael-web-host.exe` |
| Proveedor AMSI (casilla opcional) | `C:\Program Files\Mikael Antivirus\AMSI\{x64,x86}\MikaelAmsi.dll` + `HKLM\SOFTWARE\Microsoft\AMSI\Providers` |

Al desinstalar se pregunta si borrar los datos. Por defecto se conservan, porque la
cuarentena podría contener archivos del usuario.

## Avisos esperables

- **SmartScreen** ("Windows protegió su PC"): mientras SignPath no apruebe el proyecto, el
  instalador no lleva firma Authenticode (ver "Firma de código"). Es normal en proyectos
  nuevos. La página Descargar explica cómo comprobar el SHA-256 y continuar.
- **Permiso de administrador al actualizar:** si el usuario activó la protección AMSI, el
  instalador vuelve a registrar la DLL y Windows pide permiso una vez.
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
