[Setup]
AppId={{D2D96CA3-11BA-4C3B-AE2A-4E91CC1E76AB}}
AppName=GEN2FA
AppVersion=0.11.0
AppVerName=GEN2FA 0.11.0
AppPublisher=GEN2FA
AppCopyright=Copyright (C) 2026 GEN2FA

DefaultDirName={localappdata}\Programs\GEN2FA
DefaultGroupName=GEN2FA
DisableProgramGroupPage=yes
UsePreviousAppDir=yes

PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible

OutputDir=..\..\..\bin
OutputBaseFilename=GEN2FA-Setup-0.11.0-x64

SetupIconFile=..\..\..\build\windows\icon.ico
UninstallDisplayName=GEN2FA 0.11.0
UninstallDisplayIcon={app}\GEN2FA.exe

WizardStyle=modern
Compression=lzma2
SolidCompression=yes

CloseApplications=yes
CloseApplicationsFilter=GEN2FA.exe
RestartApplications=no

Uninstallable=yes
SetupLogging=yes

VersionInfoVersion=0.11.0.0
VersionInfoCompany=GEN2FA
VersionInfoDescription=Instalador de GEN2FA
VersionInfoProductName=GEN2FA
VersionInfoProductVersion=0.11.0.0

[Languages]
Name: "spanish"; MessagesFile: "compiler:Languages\Spanish.isl"

[Tasks]
Name: "desktopicon"; Description: "Crear un acceso directo en el escritorio"; GroupDescription: "Accesos directos adicionales:"

[Files]
Source: "..\..\..\build\windows\nsis\MicrosoftEdgeWebview2Setup.exe"; Flags: dontcopy
Source: "..\..\..\bin\GEN2FA.exe"; DestDir: "{app}"; Flags: ignoreversion; BeforeInstall: BackupUserData

[Icons]
Name: "{autoprograms}\GEN2FA\GEN2FA"; Filename: "{app}\GEN2FA.exe"; WorkingDir: "{app}"
Name: "{autoprograms}\GEN2FA\Desinstalar GEN2FA"; Filename: "{uninstallexe}"
Name: "{autodesktop}\GEN2FA"; Filename: "{app}\GEN2FA.exe"; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
Filename: "{app}\GEN2FA.exe"; Description: "Iniciar GEN2FA"; Flags: postinstall nowait skipifsilent

[Code]
function WinGetFileAttributes(const FileName: String): DWORD;
external 'GetFileAttributesW@kernel32.dll stdcall';

function WinGetLastError: DWORD;
external 'GetLastError@kernel32.dll stdcall';

function IsUsableWebView2Version(const Version: String): Boolean;
begin
  Result := (Version <> '') and (Version <> '0.0.0.0');
end;

function CheckWebView2RegistryKey(
  const RootKey: Integer;
  const SubKey: String): Boolean;
var
  Version: String;
begin
  Result := False;
  Version := '';

  if RegQueryStringValue(RootKey, SubKey, 'pv', Version) then
  begin
    if IsUsableWebView2Version(Version) then
    begin
      Log('WebView2 Runtime detectado. Version: ' + Version);
      Result := True;
    end;
  end;
end;

function IsWebView2Installed: Boolean;
var
  WebView2Key: String;
begin
  Result := False;

  WebView2Key :=
    'Microsoft\EdgeUpdate\Clients\' +
    '{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}';

  if IsWin64 then
  begin
    if CheckWebView2RegistryKey(
      HKEY_LOCAL_MACHINE_32,
      'SOFTWARE\' + WebView2Key) then
    begin
      Result := True;
      Exit;
    end;
  end
  else
  begin
    if CheckWebView2RegistryKey(
      HKEY_LOCAL_MACHINE,
      'SOFTWARE\' + WebView2Key) then
    begin
      Result := True;
      Exit;
    end;
  end;

  if CheckWebView2RegistryKey(
    HKEY_CURRENT_USER_64,
    'Software\Microsoft\EdgeUpdate\Clients\' +
    '{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}') then
  begin
    Result := True;
    Exit;
  end;

  if CheckWebView2RegistryKey(
    HKEY_CURRENT_USER_32,
    'Software\Microsoft\EdgeUpdate\Clients\' +
    '{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}') then
  begin
    Result := True;
    Exit;
  end;

  Log('WebView2 Runtime no detectado.');
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  BootstrapperPath: String;
  ResultCode: Integer;
begin
  Result := '';
  NeedsRestart := False;
  ResultCode := 0;

  if IsWebView2Installed then
  begin
    Log('Se omite WebView2 porque ya esta instalado.');
    Exit;
  end;

  Log('Preparando instalacion del WebView2 Runtime.');

  try
    ExtractTemporaryFile('MicrosoftEdgeWebview2Setup.exe');
  except
    Result := 'No se pudo extraer el instalador de WebView2.';
    Exit;
  end;

  BootstrapperPath :=
    ExpandConstant('{tmp}\MicrosoftEdgeWebview2Setup.exe');

  if not FileExists(BootstrapperPath) then
  begin
    Result := 'No se encontro el instalador temporal de WebView2.';
    Exit;
  end;

  if not Exec(
    BootstrapperPath,
    '/silent /install',
    ExpandConstant('{tmp}'),
    SW_HIDE,
    ewWaitUntilTerminated,
    ResultCode) then
  begin
    Result :=
      'No se pudo iniciar el instalador Microsoft WebView2. ' +
      SysErrorMessage(ResultCode);
    Exit;
  end;

  Log('Codigo de salida WebView2: ' + IntToStr(ResultCode));

  if IsWebView2Installed then
  begin
    Log('WebView2 Runtime instalado y verificado.');
    Exit;
  end;

  if (ResultCode = 3010) or (ResultCode = 1641) then
  begin
    NeedsRestart := True;
    Result :=
      'WebView2 requiere reiniciar Windows. Reinicia y vuelve ' +
      'a ejecutar el instalador de GEN2FA.';
    Exit;
  end;

  Result :=
    'No se pudo confirmar la instalacion de WebView2. ' +
    'Comprueba la conexion a Internet y vuelve a intentarlo. ' +
    'Codigo de salida: ' + IntToStr(ResultCode);
end;

function BackupOneFile(const SourceFile, BackupFile, Description: String;
  var ErrorMessage: String): Boolean;
var
  SourceHash: String;
  BackupHash: String;
begin
  Result := True;

  if not FileExists(SourceFile) then
  begin
    Log('No existe el archivo de datos: ' + SourceFile);
    Exit;
  end;

  SourceHash := GetSHA256OfFile(SourceFile);

  if not CopyFile(SourceFile, BackupFile, True) then
  begin
    ErrorMessage := 'No se pudo respaldar: ' + Description;
    Result := False;
    Exit;
  end;

  BackupHash := GetSHA256OfFile(BackupFile);

  if not SameText(SourceHash, BackupHash) then
  begin
    ErrorMessage := 'La comprobacion SHA-256 fallo para: ' + Description;
    Result := False;
    Exit;
  end;

  Log('Respaldo verificado: ' + BackupFile);
  Log('SHA-256: ' + BackupHash);
end;

procedure BackupDirectory(const SourceDir, TargetDir: String;
  const IsDataRoot: Boolean; var ErrorMessage: String);
var
  FindRec: TFindRec;
  SourcePath: String;
  TargetPath: String;
  SearchError: DWORD;
begin
  if ErrorMessage <> '' then
    Exit;

  if not ForceDirectories(TargetDir) then
  begin
    ErrorMessage := 'No se pudo crear el directorio de respaldo: ' + TargetDir;
    Exit;
  end;

  if not FindFirst(AddBackslash(SourceDir) + '*', FindRec) then
  begin
    SearchError := WinGetLastError;
    if SearchError <> 2 then
      ErrorMessage := 'No se pudo enumerar el directorio de datos: ' + SourceDir;
    Exit;
  end;

  try
    repeat
      if (FindRec.Name <> '.') and (FindRec.Name <> '..') then
      begin
        SourcePath := AddBackslash(SourceDir) + FindRec.Name;
        TargetPath := AddBackslash(TargetDir) + FindRec.Name;

        if (FindRec.Attributes and FILE_ATTRIBUTE_REPARSE_POINT) <> 0 then
        begin
          ErrorMessage :=
            'Se detecto un enlace simbolico o junction en los datos: ' + SourcePath;
        end
        else if IsDataRoot and (CompareText(FindRec.Name, 'installer-backups') = 0) then
        begin
          Log('Se omite el directorio de respaldos anteriores: ' + SourcePath);
        end
        else if (FindRec.Attributes and FILE_ATTRIBUTE_DIRECTORY) <> 0 then
        begin
          BackupDirectory(SourcePath, TargetPath, False, ErrorMessage);
        end
        else
        begin
          if not BackupOneFile(SourcePath, TargetPath, SourcePath, ErrorMessage) then
            Exit;
        end;
      end;

      if ErrorMessage <> '' then
        Exit;
    until not FindNext(FindRec);
    SearchError := WinGetLastError;
    if SearchError <> 18 then
      ErrorMessage := 'No se pudo completar la enumeracion del directorio: ' + SourceDir;
  finally
    FindClose(FindRec);
  end;
end;

procedure BackupUserData;
var
  DataDir: String;
  BackupRoot: String;
  BackupDir: String;
  Timestamp: String;
  ErrorMessage: String;
  Suffix: Integer;
  DataAttributes: DWORD;
  BackupAttributes: DWORD;
  WinError: LongInt;
begin
  DataDir := ExpandConstant('{userappdata}\GEN2FA');

  DataAttributes := WinGetFileAttributes(DataDir);
  if DataAttributes = $FFFFFFFF then
  begin
    WinError := DLLGetLastError;
    if (WinError = 2) or (WinError = 3) then
    begin
      Log('No existe un directorio de datos previo. Se omite el respaldo.');
      Exit;
    end;
    RaiseException('No se pudo inspeccionar el directorio de datos de GEN2FA.');
  end;

  if (DataAttributes and FILE_ATTRIBUTE_REPARSE_POINT) <> 0 then
    RaiseException('El directorio de datos es un enlace o junction. Instalacion cancelada.');

  if (DataAttributes and FILE_ATTRIBUTE_DIRECTORY) = 0 then
    RaiseException('La ruta de datos de GEN2FA no es un directorio.');

  BackupRoot := AddBackslash(DataDir) + 'installer-backups';

  if not DirExists(BackupRoot) then
  begin
    if FileExists(BackupRoot) or not CreateDir(BackupRoot) then
      RaiseException('No se pudo crear el directorio de respaldos.');
  end;

  BackupAttributes := WinGetFileAttributes(BackupRoot);
  if BackupAttributes = $FFFFFFFF then
    RaiseException('No se pudo inspeccionar el directorio de respaldos.');

  if (BackupAttributes and FILE_ATTRIBUTE_REPARSE_POINT) <> 0 then
    RaiseException('El directorio de respaldos es un enlace o junction.');

  if (BackupAttributes and FILE_ATTRIBUTE_DIRECTORY) = 0 then
    RaiseException('La ruta de respaldos no es un directorio.');

  Timestamp := GetDateTimeString('yyyymmdd-hhnnss', '-', ':');
  BackupDir := AddBackslash(BackupRoot) + 'pre-install-' + Timestamp;
  Suffix := 0;

  while DirExists(BackupDir) or FileExists(BackupDir) do
  begin
    Suffix := Suffix + 1;
    BackupDir :=
      AddBackslash(BackupRoot) +
      'pre-install-' + Timestamp + '-' + IntToStr(Suffix);
  end;

  if not CreateDir(BackupDir) then
    RaiseException('No se pudo crear el destino del respaldo.');

  ErrorMessage := '';
  BackupDirectory(DataDir, BackupDir, True, ErrorMessage);

  if ErrorMessage <> '' then
    RaiseException(ErrorMessage);

  Log('Respaldo completo de GEN2FA verificado: ' + BackupDir);
end;
