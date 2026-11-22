; Instalador de Mikael Antivirus (Inno Setup 6).
;
; Se compila con build/build.ps1, que pasa la versión desde desktop/version.py:
;   ISCC.exe /DMyAppVersion=1.0.0 build\installer.iss
;
; Decisiones:
;  - Instalación POR USUARIO (PrivilegesRequired=lowest): no pide permisos de
;    administrador. Se instala en %LOCALAPPDATA%\Programs\Mikael Antivirus.
;  - Inicio con Windows opcional (marcado por defecto) en HKCU\...\Run, el mismo valor
;    que gestiona la app desde Configuración.
;  - Al desinstalar se PREGUNTA si borrar los datos (historial, cuarentena, ajustes).
;    Por defecto se conservan: la cuarentena podría contener archivos del usuario.

#ifndef MyAppVersion
  #define MyAppVersion "0.0.0"
#endif
#define MyAppName "Mikael Antivirus"
#define MyAppExe "MikaelAntivirus.exe"
#define MyDataDir "{localappdata}\MikaelAntivirus"

[Setup]
; El AppId identifica a la app para actualizar y desinstalar: NUNCA debe cambiar.
AppId={{231F9B71-53B5-40A6-A2AC-D4C27DE1B967}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher=Mikael Antivirus
VersionInfoVersion={#MyAppVersion}
VersionInfoDescription=Instalador de {#MyAppName}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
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
Name: "desktopicon"; Description: "Crear un acceso directo en el escritorio"; GroupDescription: "Accesos directos:"; Flags: unchecked

[Files]
Source: "dist\MikaelAntivirus\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExe}"
Name: "{group}\Desinstalar {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExe}"; Tasks: desktopicon

[Registry]
; Mismo valor que core/autostart.py. uninsdeletevalue: se borra al desinstalar.
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "MikaelAntivirus"; ValueData: """{app}\{#MyAppExe}"" --minimized"; Flags: uninsdeletevalue; Tasks: startup

[Run]
Filename: "{app}\{#MyAppExe}"; Description: "Abrir {#MyAppName}"; Flags: nowait postinstall skipifsilent

[UninstallRun]
; Cerrar la app (y la protección en tiempo real) antes de borrar sus archivos.
Filename: "{sys}\taskkill.exe"; Parameters: "/IM {#MyAppExe} /F"; Flags: runhidden; RunOnceId: "CerrarMikael"

[Code]
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  DataDir: String;
begin
  if CurUninstallStep = usPostUninstall then
  begin
    DataDir := ExpandConstant('{#MyDataDir}');
    if DirExists(DataDir) then
    begin
      if MsgBox('¿Eliminar también tus datos de Mikael Antivirus?' + #13#10#13#10 +
                'Incluye el historial, la configuración y los archivos en cuarentena.' + #13#10 +
                'Si eliges No, se conservan en:' + #13#10 + DataDir,
                mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
        DelTree(DataDir, True, True, True);
    end;
  end;
end;
