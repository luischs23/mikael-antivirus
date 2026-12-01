; Instalador de Mikael Antivirus (Inno Setup 6).
;
; Se compila con build/build.ps1, que pasa la versión desde desktop/version.py:
;   ISCC.exe /DMyAppVersion=1.0.0 build\installer.iss
;
; Decisiones:
;  - Instalación PARA TODO EL EQUIPO, como administrador (Fase 19), en
;    C:\Program Files\Mikael Antivirus. Lo exige el servicio de Windows: corre como
;    SYSTEM, así que su programa debe estar en una carpeta que solo un administrador
;    pueda modificar (si no, cualquier programa podría cambiarlo y ejecutarse como SYSTEM).
;  - Servicio "MikaelAntivirus": protección en tiempo real aunque la ventana esté
;    cerrada, con autoprotección (solo un administrador puede detenerlo) y reinicio
;    automático si se cae. Lo instala "mikael-cli service install".
;  - Inicio con Windows opcional (marcado por defecto) en HKCU\...\Run, el mismo valor
;    que gestiona la app desde Configuración.
;  - Al desinstalar se PREGUNTA si borrar los datos (historial, cuarentena, ajustes).
;    Por defecto se conservan: la cuarentena podría contener archivos del usuario.
;  - Protección de scripts (AMSI), opcional: registra una DLL para todo el equipo.

#ifndef MyAppVersion
  #define MyAppVersion "0.0.0"
#endif
#define MyAppName "Mikael Antivirus"
#define MySourceUrl "https://github.com/luischs23/mikael-antivirus"
#define MyAppExe "MikaelAntivirus.exe"
#define MyDataDir "{localappdata}\MikaelAntivirus"
; Datos del servicio (base, cuarentena, firmas): solo SYSTEM y administradores.
#define MyServiceDataDir "{commonappdata}\MikaelAntivirus"
#define MyServiceName "MikaelAntivirus"

[Setup]
; El AppId identifica a la app para actualizar y desinstalar: NUNCA debe cambiar.
AppId={{231F9B71-53B5-40A6-A2AC-D4C27DE1B967}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher=Mikael Antivirus
AppPublisherURL={#MySourceUrl}
AppSupportURL={#MySourceUrl}
VersionInfoVersion={#MyAppVersion}
VersionInfoDescription=Instalador de {#MyAppName}
; Nombre y versión del producto: SignPath exige que coincidan en todo lo que firma.
VersionInfoProductName={#MyAppName}
VersionInfoProductVersion={#MyAppVersion}
VersionInfoCompany=Mikael Antivirus
VersionInfoCopyright=Software libre, licencia GPL-3.0-or-later
; Licencia (software libre) y aviso de privacidad y cambios en el sistema ANTES de
; instalar: SignPath Foundation exige anunciar ambos durante la instalación.
LicenseFile=..\..\LICENSE
InfoBeforeFile=installer_info.txt
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
PrivilegesRequired=admin
; El inicio con Windows y el puente del navegador son de la persona que instala (HKCU).
UsedUserAreasWarning=no
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
OutputDir=dist\installer
OutputBaseFilename=MikaelAntivirus-{#MyAppVersion}
SetupIconFile=generated\mikael.ico
UninstallDisplayIcon={app}\{#MyAppExe}
UninstallDisplayName={#MyAppName}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
; Si la app está abierta (p. ej. al actualizar), Windows la cierra y la vuelve a abrir.
CloseApplications=yes
RestartApplications=yes

[Languages]
Name: "spanish"; MessagesFile: "compiler:Languages\Spanish.isl"

[Tasks]
Name: "startup"; Description: "Iniciar {#MyAppName} con Windows (recomendado)"; GroupDescription: "Protección:"
Name: "amsi"; Description: "Analizar scripts de PowerShell y macros antes de ejecutarse (AMSI)"; GroupDescription: "Protección:"
Name: "desktopicon"; Description: "Crear un acceso directo en el escritorio"; GroupDescription: "Accesos directos:"; Flags: unchecked

[Files]
Source: "dist\MikaelAntivirus\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
; Software libre: la licencia y los avisos de autoría viajan con el programa.
Source: "..\..\LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"; Flags: ignoreversion
Source: "..\..\THIRD_PARTY_NOTICES.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\PRIVACY.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExe}"
Name: "{group}\Desinstalar {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExe}"; Tasks: desktopicon
; La extensión de Chrome/Edge se carga desde esta carpeta (modo desarrollador).
Name: "{group}\Extensión del navegador (carpeta)"; Filename: "{app}\_internal\browser\extension"

[Registry]
; Mismo valor que core/autostart.py. uninsdeletevalue: se borra al desinstalar.
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "MikaelAntivirus"; ValueData: """{app}\{#MyAppExe}"" --minimized"; Flags: uninsdeletevalue; Tasks: startup

[Run]
; Registra el puente de la extensión en Chrome y Edge (HKCU: no pide permisos).
Filename: "{app}\mikael-cli.exe"; Parameters: "web install-host"; Flags: runhidden waituntilterminated; StatusMsg: "Preparando la protección web..."
; Copia la DLL a Archivos de programa y la registra en HKLM (ver protection/amsi_registration.py).
Filename: "{app}\mikael-cli.exe"; Parameters: "amsi install"; Flags: runhidden waituntilterminated; Tasks: amsi; StatusMsg: "Activando la protección de scripts (AMSI)..."
; El servicio de Windows (o su actualización): permisos, recuperación y arranque.
Filename: "{app}\mikael-cli.exe"; Parameters: "service install"; Flags: runhidden waituntilterminated; StatusMsg: "Instalando el servicio de protección..."
Filename: "{app}\{#MyAppExe}"; Description: "Abrir {#MyAppName}"; Flags: nowait postinstall skipifsilent
; Actualización desde la propia app (updater/app_updater.py la lanza con /SILENT
; /AUTOUPDATE=1 y se cierra): al terminar, volver a abrirla.
Filename: "{app}\{#MyAppExe}"; Flags: nowait; Check: IsAutoUpdate

[UninstallRun]
; Primero el servicio: detenerlo y quitarlo (si no, sus archivos estarían en uso).
Filename: "{app}\mikael-cli.exe"; Parameters: "service uninstall"; Flags: runhidden waituntilterminated; RunOnceId: "QuitarServicio"
; Cerrar la app (y la protección en tiempo real) antes de borrar sus archivos.
Filename: "{sys}\taskkill.exe"; Parameters: "/IM {#MyAppExe} /F"; Flags: runhidden; RunOnceId: "CerrarMikael"
; Quitar los archivos señuelo anti-ransomware de Documentos, Escritorio e Imágenes.
Filename: "{app}\mikael-cli.exe"; Parameters: "ransomware remove-decoys"; Flags: runhidden waituntilterminated; RunOnceId: "QuitarSenuelos"
; Quitar el puente de la extensión de Chrome y Edge.
Filename: "{app}\mikael-cli.exe"; Parameters: "web uninstall-host"; Flags: runhidden waituntilterminated; RunOnceId: "QuitarPuenteWeb"

[Code]
const
  // El mismo CLSID que protection/amsi_registration.py (AMSI_CLSID).
  AmsiProviderKey = 'SOFTWARE\Microsoft\AMSI\Providers\{5D3A9C47-8E21-4F6B-9B0D-2C7E41A86F13}';

// /AUTOUPDATE=1: lo pasa la app al actualizarse a sí misma.
function IsAutoUpdate: Boolean;
begin
  Result := ExpandConstant('{param:AUTOUPDATE|0}') = '1';
end;

// Al actualizar, el servicio tiene mikael-service.exe abierto: hay que detenerlo antes
// de copiar los archivos nuevos ("net stop" espera a que se detenga del todo). Después,
// "service install" lo vuelve a configurar y a arrancar.
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  Exec(ExpandConstant('{sys}\net.exe'), 'stop {#MyServiceName}', '', SW_HIDE,
       ewWaitUntilTerminated, ResultCode);
  Result := '';
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  DataDir: String;
  ResultCode: Integer;
begin
  // Antes de borrar los archivos: quitar el proveedor AMSI si está registrado (pide
  // permiso de administrador; si el usuario lo rechaza, se puede quitar después con
  // "mikael-cli amsi uninstall" o reinstalando y desinstalando de nuevo).
  if CurUninstallStep = usUninstall then
  begin
    if RegKeyExists(HKLM64, AmsiProviderKey) or RegKeyExists(HKLM32, AmsiProviderKey) then
      ShellExec('runas', ExpandConstant('{app}\mikael-cli.exe'), 'amsi uninstall', '',
                SW_HIDE, ewWaitUntilTerminated, ResultCode);
  end;

  if CurUninstallStep = usPostUninstall then
  begin
    DataDir := ExpandConstant('{#MyDataDir}');
    if DirExists(DataDir) or DirExists(ExpandConstant('{#MyServiceDataDir}')) then
    begin
      if MsgBox('¿Eliminar también tus datos de Mikael Antivirus?' + #13#10#13#10 +
                'Incluye el historial, la configuración y los archivos en cuarentena.' + #13#10 +
                'Si eliges No, se conservan en:' + #13#10 + DataDir + #13#10 +
                ExpandConstant('{#MyServiceDataDir}'),
                mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
      begin
        DelTree(DataDir, True, True, True);
        DelTree(ExpandConstant('{#MyServiceDataDir}'), True, True, True);
      end;
    end;
  end;
end;
