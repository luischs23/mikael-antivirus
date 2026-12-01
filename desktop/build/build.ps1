<#
.SYNOPSIS
  Compila Mikael Antivirus: pruebas, ejecutables (PyInstaller) e instalador (Inno Setup).

.DESCRIPTION
  1. Compila el proveedor AMSI en C++ (native/amsi/build.ps1, 64 y 32 bits).
  2. Ejecuta las pruebas (se puede omitir con -SkipTests).
  3. Genera icono, información de versión y .env (build/prepare.py).
  4. Empaqueta con PyInstaller en build/dist/MikaelAntivirus.
  5. Prueba los ejecutables empaquetados (CLI y autocomprobación de la GUI).
  6. Crea el instalador con Inno Setup en build/dist/installer.
  7. Muestra el SHA-256 y el tamaño, para publicarlo desde el panel (/admin -> Versiones).

.EXAMPLE
  cd desktop
  .\build\build.ps1
  .\build\build.ps1 -SkipTests        # más rápido, para pruebas locales
  .\build\build.ps1 -SkipInstaller    # solo los ejecutables (GitHub Actions, antes de firmarlos)
  .\build\build.ps1 -InstallerOnly    # solo el instalador, con los ejecutables ya firmados
#>
param(
    [switch]$SkipTests,
    [switch]$SkipInstaller,
    [switch]$InstallerOnly
)

$ErrorActionPreference = "Stop"
$Desktop = Split-Path $PSScriptRoot -Parent
$Python = Join-Path $Desktop ".venv\Scripts\python.exe"
$Dist = Join-Path $Desktop "build\dist"
$App = Join-Path $Dist "MikaelAntivirus"

function Step([string]$Text) { Write-Host "`n==> $Text" -ForegroundColor Cyan }

# Ejecuta un programa externo y lo juzga por su CÓDIGO DE SALIDA. Muchos programas
# (PyInstaller, pytest) escriben mensajes normales por stderr; con "Stop", PowerShell 5.1
# los convertiría en errores fatales si la salida está redirigida.
function Invoke-Tool([string]$What, [scriptblock]$Command) {
    $previous = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try { & $Command 2>&1 | ForEach-Object { "$_" } }
    finally { $ErrorActionPreference = $previous }
    if ($LASTEXITCODE -ne 0) { throw "$What falló (código $LASTEXITCODE)" }
}

if (-not (Test-Path $Python)) { throw "No existe el entorno virtual: crea desktop\.venv (ver README)." }
Push-Location $Desktop
try {
    $Version = (& $Python -c "from version import __version__; print(__version__)").Trim()
    Write-Host "Mikael Antivirus $Version" -ForegroundColor Green

    if ($InstallerOnly) {
        # Los ejecutables ya existen (y quizá ya están firmados): no se vuelven a compilar.
        if (-not (Test-Path "$App\MikaelAntivirus.exe")) { throw "Falta ${App}: compila antes sin -InstallerOnly." }
        if (-not (Test-Path "build\generated\mikael.ico")) {
            Invoke-Tool "prepare.py" { & $Python build\prepare.py }
        }
    }
    else {

    # Primero el C++: así las pruebas de la DLL (tests/test_amsi_native.py) usan la recién compilada.
    Step "Compilando el proveedor AMSI (C++)"
    & (Join-Path $Desktop "native\amsi\build.ps1") -Version $Version

    if (-not $SkipTests) {
        Step "Pruebas"
        Invoke-Tool "Las pruebas" { & $Python -m pytest -q -p no:cacheprovider }
    }

    Step "Preparando icono, versión y configuración"
    Invoke-Tool "prepare.py" { & $Python build\prepare.py }

    Step "Empaquetando con PyInstaller (tarda un par de minutos)"
    Invoke-Tool "PyInstaller" {
        & $Python -m PyInstaller build\mikael.spec --noconfirm --clean `
            --distpath $Dist --workpath build\work --log-level WARN
    }

    Step "Probando los ejecutables empaquetados"
    # Carpeta de datos temporal: la prueba no toca los datos reales del usuario.
    $TestData = Join-Path ([IO.Path]::GetTempPath()) "mikael-build-test-$([guid]::NewGuid().ToString('N'))"
    $env:MIKAEL_DATA_DIR = $TestData
    $env:QT_QPA_PLATFORM = "offscreen"
    try {
        Invoke-Tool "mikael-cli.exe" { & "$App\mikael-cli.exe" signatures count }
        if (-not (Test-Path "$App\mikael-web-host.exe")) { throw "Falta mikael-web-host.exe (puente del navegador)" }
        if (-not (Test-Path "$App\mikael-service.exe")) { throw "Falta mikael-service.exe (servicio de Windows)" }
        Invoke-Tool "mikael-cli.exe service --help" { & "$App\mikael-cli.exe" service --help }
        if (-not (Test-Path "$App\_internal\browser\extension\manifest.json")) { throw "Falta la extensión del navegador" }
        foreach ($arch in "x64", "x86") {
            if (-not (Test-Path "$App\_internal\amsi\$arch\MikaelAmsi.dll")) { throw "Falta la DLL AMSI ($arch) en el paquete" }
        }
        $gui = Start-Process -FilePath "$App\MikaelAntivirus.exe" -ArgumentList "--self-test" -Wait -PassThru
        if ($gui.ExitCode -ne 0) { throw "La autocomprobación de la GUI falló (código $($gui.ExitCode))" }
        Write-Host "CLI y GUI empaquetadas: OK"
    }
    finally {
        Remove-Item Env:MIKAEL_DATA_DIR, Env:QT_QPA_PLATFORM -ErrorAction SilentlyContinue
        if (Test-Path $TestData) { Remove-Item $TestData -Recurse -Force }
    }

    }  # fin de: if (-not $InstallerOnly)

    if ($SkipInstaller) { Write-Host "`nListo (sin instalador): $App"; return }

    Step "Creando el instalador con Inno Setup"
    # Instalación por usuario o para todos; Inno Setup 6 (probado) o 7.
    $Iscc = @(
        "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe",
        "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
        "$env:ProgramFiles\Inno Setup 6\ISCC.exe",
        "$env:LOCALAPPDATA\Programs\Inno Setup 7\ISCC.exe",
        "$env:ProgramFiles\Inno Setup 7\ISCC.exe"
    ) | Where-Object { Test-Path $_ } | Select-Object -First 1
    if (-not $Iscc) {
        throw "No se encontró Inno Setup 6. Instálalo desde https://jrsoftware.org/isdl.php y vuelve a ejecutar."
    }
    Invoke-Tool "Inno Setup" { & $Iscc "/DMyAppVersion=$Version" "/Q" "build\installer.iss" }

    $Installer = Join-Path $Dist "installer\MikaelAntivirus-$Version.exe"
    $Hash = (Get-FileHash $Installer -Algorithm SHA256).Hash.ToLower()
    $SizeMb = [math]::Round((Get-Item $Installer).Length / 1MB, 1)
    Step "Instalador listo"
    Write-Host "Archivo : $Installer"
    Write-Host "Tamaño  : $SizeMb MB"
    Write-Host "SHA-256 : $Hash"
    Write-Host "`nPublícalo en la web desde /admin -> Versiones (versión $Version)."
}
finally {
    Pop-Location
}
