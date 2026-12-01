<#
.SYNOPSIS
  Compila el proveedor AMSI (MikaelAmsi.dll) para 64 y 32 bits.

.DESCRIPTION
  Necesita Visual Studio 2022 (o Build Tools) con "Desarrollo para el escritorio con C++".
  Usa el CMake que trae Visual Studio si no hay otro en el PATH.

  Resultado:
    native\amsi\out\x64\MikaelAmsi.dll  y  amsi_harness.exe
    native\amsi\out\x86\MikaelAmsi.dll  y  amsi_harness.exe

  La carpeta out\ no se sube a git: se genera en cada compilación.

.EXAMPLE
  cd desktop
  .\native\amsi\build.ps1
  .\native\amsi\build.ps1 -Arch x64
#>
param(
    [ValidateSet("x64", "x86")]
    [string[]]$Arch = @("x64", "x86"),
    [string]$Version = ""
)

$ErrorActionPreference = "Stop"
$Root = $PSScriptRoot
$Desktop = Split-Path (Split-Path $Root -Parent) -Parent

function Invoke-Tool([string]$What, [scriptblock]$Command) {
    $previous = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try { & $Command 2>&1 | ForEach-Object { "$_" } }
    finally { $ErrorActionPreference = $previous }
    if ($LASTEXITCODE -ne 0) { throw "$What falló (código $LASTEXITCODE)" }
}

function Find-CMake {
    $onPath = Get-Command cmake -ErrorAction SilentlyContinue
    if ($onPath) { return $onPath.Source }
    $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
    if (Test-Path $vswhere) {
        $vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
        if ($vs) {
            $cmake = Join-Path $vs "Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe"
            if (Test-Path $cmake) { return $cmake }
        }
    }
    throw "No se encontró CMake ni Visual Studio con C++. Instala 'Desarrollo para el escritorio con C++'."
}

if (-not $Version) {
    $Python = Join-Path $Desktop ".venv\Scripts\python.exe"
    $Version = if (Test-Path $Python) {
        (& $Python -c "import sys; sys.path.insert(0, r'$Desktop'); from version import __version__; print(__version__)").Trim()
    } else { "0.0.0" }
}

# Generador de CMake según el Visual Studio instalado. GitHub Actions actualiza sus
# servidores a versiones nuevas (p. ej. 2026), así que no se fija una versión concreta.
function Find-VsGenerator {
    $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
    if (-not (Test-Path $vswhere)) { throw "No se encontró Visual Studio (falta vswhere.exe)." }
    $version = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationVersion
    if (-not $version) { throw "No se encontró Visual Studio con 'Desarrollo para el escritorio con C++'." }
    $major = [int]($version.Split(".")[0])
    $years = @{ 16 = "2019"; 17 = "2022"; 18 = "2026" }
    if (-not $years.ContainsKey($major)) { throw "Versión de Visual Studio no reconocida: $version" }
    return "Visual Studio $major $($years[$major])"
}

$CMake = Find-CMake
$Generator = Find-VsGenerator
Write-Host "Usando $Generator"
foreach ($a in $Arch) {
    $platform = if ($a -eq "x86") { "Win32" } else { "x64" }
    $build = Join-Path $Root "out\build-$a"
    Write-Host "`n==> MikaelAmsi.dll ($a, versión $Version)" -ForegroundColor Cyan
    Invoke-Tool "CMake (configurar $a)" {
        & $CMake -S $Root -B $build -G $Generator -A $platform "-DMIKAEL_VERSION=$Version"
    }
    Invoke-Tool "CMake (compilar $a)" { & $CMake --build $build --config Release -- /nologo /verbosity:minimal }
    $dest = Join-Path $Root "out\$a"
    New-Item -ItemType Directory -Force $dest | Out-Null
    Copy-Item (Join-Path $build "Release\MikaelAmsi.dll"), (Join-Path $build "Release\amsi_harness.exe") $dest -Force
    Write-Host "Listo: $dest\MikaelAmsi.dll"
}
