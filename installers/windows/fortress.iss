#ifndef Payload
  #error Build with scripts/build-windows-installer.ps1
#endif

[Setup]
AppId={{A7C43EA2-0834-4702-AB34-BA1E780E48A8}
AppName=Fortress
AppVersion={#ProductVersion}
DefaultDirName={commonpf64}\Fortress
DisableDirPage=yes
DisableProgramGroupPage=yes
UsePreviousAppDir=no
UsePreviousTasks=yes
SetupIconFile=..\..\crates\gui\ui\icons\fortress.ico
UninstallDisplayIcon={code:PackageDir}\fortress-gui.exe
PrivilegesRequired=admin
SetupArchitecture=x64
ArchitecturesAllowed=x64os
MinVersion=10.0.17763
SetupMutex=Global\FortressSetup
UninstallLogMode=append
CloseApplications=no
RestartApplications=no
OutputBaseFilename=FORTRESS_Setup_v{#ProductVersion}
Compression=lzma2
SolidCompression=yes

[Languages]
Name: "en"; MessagesFile: "compiler:Default.isl"
Name: "ru"; MessagesFile: "compiler:Languages\Russian.isl"

[CustomMessages]
en.LaunchAtLogon=Open Fortress when a user signs in (all users)
ru.LaunchAtLogon=Открывать Fortress при входе в Windows (все пользователи)
en.OpenFortress=Open Fortress
ru.OpenFortress=Открыть Fortress
en.InstallError=Could not configure Fortress. See the setup log for details.
ru.InstallError=Не удалось настроить Fortress. Подробности в журнале установки.
en.UninstallError=Could not stop or unregister Fortress. Installed files have been kept.
ru.UninstallError=Не удалось остановить или удалить регистрацию Fortress. Файлы программы сохранены.

[Tasks]
Name: "logon"; Description: "{cm:LaunchAtLogon}"; Flags: unchecked
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; Flags: unchecked

[Files]
Source: "{#Payload}\fortress-service.exe"; DestDir: "{code:PackageDir}"; Flags: onlyifdoesntexist
Source: "{#Payload}\fortress-cli.exe"; DestDir: "{code:PackageDir}"; Flags: onlyifdoesntexist
Source: "{#Payload}\fortress-gui.exe"; DestDir: "{code:PackageDir}"; Flags: onlyifdoesntexist
Source: "{#Payload}\vcruntime140.dll"; DestDir: "{code:PackageDir}"; Flags: onlyifdoesntexist
Source: "{#Payload}\NOTICE.txt"; DestDir: "{code:PackageDir}"; Flags: onlyifdoesntexist

[Icons]
Name: "{commonprograms}\Fortress"; Filename: "{code:PackageDir}\fortress-gui.exe"; WorkingDir: "{code:PackageDir}"
Name: "{commonstartup}\Fortress"; Filename: "{code:PackageDir}\fortress-gui.exe"; WorkingDir: "{code:PackageDir}"; Tasks: logon
Name: "{commondesktop}\Fortress"; Filename: "{code:PackageDir}\fortress-gui.exe"; WorkingDir: "{code:PackageDir}"; Tasks: desktopicon

[Run]
Filename: "{code:PackageDir}\fortress-gui.exe"; WorkingDir: "{code:PackageDir}"; Description: "{cm:OpenFortress}"; Flags: postinstall skipifsilent unchecked runasoriginaluser nowait

[Code]
const
  ServiceKey = 'SYSTEM\CurrentControlSet\Services\Fortress';
  UninstallKey = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{A7C43EA2-0834-4702-AB34-BA1E780E48A8}_is1';
  ServiceSid = 'S-1-5-80-3318791657-1262190564-4234053146-1978626958-1704359907';
  LocalService = 'NT AUTHORITY\LocalService';
  ServiceStopped = 1;
  ServiceRunning = 4;
  ServiceMissing = 1060;

type
  TServiceStatus = record
    ServiceType, CurrentState, ControlsAccepted, Win32ExitCode,
    ServiceSpecificExitCode, CheckPoint, WaitHint: Cardinal;
  end;

function OpenSCManager(Machine, Database: NativeUInt; Access: Cardinal): NativeUInt;
  external 'OpenSCManagerW@advapi32.dll stdcall';
function OpenService(Manager: NativeUInt; Name: string; Access: Cardinal): NativeUInt;
  external 'OpenServiceW@advapi32.dll stdcall';
function QueryServiceStatus(Service: NativeUInt; var Status: TServiceStatus): Boolean;
  external 'QueryServiceStatus@advapi32.dll stdcall';
function CloseServiceHandle(Handle: NativeUInt): Boolean;
  external 'CloseServiceHandle@advapi32.dll stdcall';
function GetFileAttributes(Name: string): Cardinal;
  external 'GetFileAttributesW@kernel32.dll stdcall';

function ProgramRoot: string;
begin
  Result := ExpandConstant('{commonpf64}\Fortress');
end;

function PackageDir(Param: string): string;
begin
  Result := ProgramRoot + '\versions\{#PackageId}';
end;

function StateDir: string;
begin
  Result := ExpandConstant('{commonappdata}\Fortress\state');
end;

function Quoted(Value: string): string;
begin
  Result := '"' + Value + '"';
end;

function ScImage(Image: string): string;
begin
  StringChangeEx(Image, '"', '\"', True);
  Result := Quoted(Image);
end;

function PathArgument(Value: string): string;
begin
  StringChangeEx(Value, '''', '''''', True);
  Result := '''' + Value + '''';
end;

procedure RequireSuccess(Filename, Parameters: string);
var
  Code: Integer;
begin
  Code := 0;
  if not ExecAndLogOutput(Filename, Parameters, ExpandConstant('{sys}'), SW_HIDE,
       ewWaitUntilTerminated, Code, nil)
     or (Code <> 0) then
    RaiseException(Filename + ' returned ' + IntToStr(Code) + ' (' + Parameters + ')');
end;

procedure Sc(Parameters: string);
begin
  RequireSuccess(ExpandConstant('{sys}\sc.exe'), Parameters);
end;

function ServiceState: Cardinal;
var
  Manager, Service: NativeUInt;
  Status: TServiceStatus;
  Error: Cardinal;
begin
  Manager := OpenSCManager(0, 0, 1);
  if Manager = 0 then RaiseException('Cannot open SCM.');
  try
    Service := OpenService(Manager, 'Fortress', 4);
    if Service = 0 then begin
      Error := DLLGetLastError;
      if Error <> ServiceMissing then RaiseException('Cannot open Fortress service: ' + IntToStr(Error));
      Result := 0;
      exit;
    end;
    try
      if not QueryServiceStatus(Service, Status) then RaiseException('Cannot query Fortress service.');
      Result := Status.CurrentState;
    finally
      CloseServiceHandle(Service);
    end;
  finally
    CloseServiceHandle(Manager);
  end;
end;

procedure WaitService(Expected: Cardinal);
var
  Attempts: Integer;
begin
  for Attempts := 1 to 300 do begin
    if ServiceState = Expected then exit;
    Sleep(200);
  end;
  RaiseException('Fortress did not reach the required SCM state: ' + IntToStr(Expected));
end;

procedure StopFortress;
var
  State: Cardinal;
begin
  State := ServiceState;
  if (State = 0) or (State = ServiceStopped) then exit;
  if State <> 3 then Sc('stop Fortress'); // already STOP_PENDING
  WaitService(ServiceStopped);
end;

function ReadInstalledImage: string;
var
  Account, ExpectedPrefix, ExpectedSuffix, Package: string;
  Kind, StartType, SidType: Cardinal;
  Index: Integer;
begin
  ExpectedPrefix := '"' + ProgramRoot + '\versions\';
  ExpectedSuffix := '\fortress-service.exe" --service --state-dir ' + Quoted(StateDir);
  if not RegQueryStringValue(HKLM64, ServiceKey, 'ImagePath', Result) or
     not RegQueryStringValue(HKLM64, ServiceKey, 'ObjectName', Account) or
     not RegQueryDWordValue(HKLM64, ServiceKey, 'Type', Kind) or
     not RegQueryDWordValue(HKLM64, ServiceKey, 'Start', StartType) or
     not RegQueryDWordValue(HKLM64, ServiceKey, 'ServiceSidType', SidType) or
     (CompareText(Account, LocalService) <> 0) or (Kind <> 16) or (StartType <> 2) or (SidType <> 1) or
     (CompareText(Copy(Result, 1, Length(ExpectedPrefix)), ExpectedPrefix) <> 0) or
     (CompareText(Copy(Result, Length(ExpectedPrefix) + 65, Length(Result)), ExpectedSuffix) <> 0) then
    RaiseException('Existing SCM registration belongs to another Fortress installation.');
  Package := Lowercase(Copy(Result, Length(ExpectedPrefix) + 1, 64));
  for Index := 1 to Length(Package) do
    if Pos(Package[Index], '0123456789abcdef') = 0 then
      RaiseException('Invalid existing Fortress package directory.');
end;

procedure PrepareDirectories;
var
  Command, ServiceRead, ServiceModify: string;
begin
  // Create each protected directory with its final DACL in a single operation.
  // Existing directories must have the same owner and DACL before setup uses them.
  ServiceRead := '(A;;FRFX;;;' + ServiceSid + ')';
  ServiceModify := '(A;OICI;0x1301bf;;;' + ServiceSid + ')';
  Command :=
    '$ErrorActionPreference=''Stop'';' +
    'Import-Module (Join-Path $PSHOME ''Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1'');' +
    // NTFS may reorder explicit allow ACEs. Compare their complete binary forms,
    // with the owner and protected-DACL flag checked separately.
    'function Rules($acl) {' +
      '$sd=[Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(),0);' +
      'if ($null -eq $sd.DiscretionaryAcl) { throw ''Expected a non-null DACL.'' };' +
      '$entries=foreach ($ace in $sd.DiscretionaryAcl) {' +
        '$bytes=New-Object byte[] $ace.BinaryLength; $ace.GetBinaryForm($bytes,0); [Convert]::ToBase64String($bytes)' +
      '}; ($entries | Sort-Object) -join '','' ' +
    '};' +
    'function Ensure([string]$p,[string]$s) {' +
      '$acl=New-Object Security.AccessControl.DirectorySecurity;' +
      '$acl.SetSecurityDescriptorSddlForm(''O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)''+$s);' +
      '$item=Get-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue;' +
      'if (!$item) { $null=[IO.Directory]::CreateDirectory($p,$acl); $item=Get-Item -LiteralPath $p -Force };' +
      'if (!$item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) ' +
        '{ throw (''Unsafe directory path: ''+$p) };' +
      '$actual=Get-Acl -LiteralPath $p;' +
      'if (!$actual.AreAccessRulesProtected -or ' +
          '$actual.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne ''S-1-5-32-544'' -or ' +
          '(Rules $actual) -cne (Rules $acl)) { throw (''Unexpected directory owner or permissions: ''+$p) };' +
    '};' +
    'Ensure ' + PathArgument(ProgramRoot) + ' ''(A;OICI;FRFX;;;BU)(A;OICI;FRFX;;;LS)'';' +
    'Ensure ' + PathArgument(ExpandConstant('{commonappdata}\Fortress')) + ' ''' + ServiceRead + ''';' +
    'Ensure ' + PathArgument(StateDir) + ' ''' + ServiceModify + ''';' +
    'foreach ($p in @(' + PathArgument(ProgramRoot + '\versions') + ',' + PathArgument(PackageDir('')) + ')) {' +
      '$item=Get-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue;' +
      'if ($item -and (!$item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint))) ' +
        '{ throw (''Unsafe package path: ''+$p) };' +
    // A suppressed Get-Item error for the absent package can still set the
    // powershell.exe -Command exit status. All terminating checks have passed.
    '};exit 0';
  RequireSuccess(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
    '-NoLogo -NoProfile -NonInteractive -Command ' + Quoted(Command));
end;

procedure ValidatePayload(Name, Expected: string);
var
  Path: string;
  Attributes: Cardinal;
begin
  Path := PackageDir('') + '\' + Name;
  Attributes := GetFileAttributes(Path);
  if Attributes = $FFFFFFFF then begin
    if (DLLGetLastError = 2) or (DLLGetLastError = 3) then exit;
    RaiseException('Cannot inspect package file: ' + Path);
  end;
  if ((Attributes and $410) <> 0) or (CompareText(GetSHA256OfFile(Path), Expected) <> 0) then
    RaiseException('Conflicting package file: ' + Path);
end;

function PrepareToInstall(var NeedsRestart: Boolean): string;
begin
  Result := '';
  try
    if CompareText(RemoveBackslashUnlessRoot(ExpandConstant('{app}')), ProgramRoot) <> 0 then
      RaiseException('Fortress requires its fixed Program Files directory.');
    if not RegKeyExists(HKLM64, UninstallKey) and
       (FileExists(ExpandConstant('{commonprograms}\Fortress.lnk')) or
        FileExists(ExpandConstant('{commonstartup}\Fortress.lnk'))) then
      RaiseException('An existing Fortress shortcut belongs to another installation.');
    if ServiceState <> 0 then ReadInstalledImage;
    PrepareDirectories;
    ValidatePayload('fortress-service.exe', '{#ServiceHash}');
    ValidatePayload('fortress-cli.exe', '{#CliHash}');
    ValidatePayload('fortress-gui.exe', '{#GuiHash}');
    ValidatePayload('vcruntime140.dll', '{#CrtHash}');
    ValidatePayload('NOTICE.txt', '{#NoticeHash}');
  except
    Log(GetExceptionMessage);
    Result := CustomMessage('InstallError') + #13#10 + GetExceptionMessage;
  end;
end;

procedure CurStepChanged(Step: TSetupStep);
var
  OldImage, NewImage, Failure: string;
  InitialState: Cardinal;
  Created, Changed: Boolean;
begin
  if Step <> ssPostInstall then exit;
  InitialState := ServiceState;
  NewImage := Quoted(PackageDir('') + '\fortress-service.exe') + ' --service --state-dir ' + Quoted(StateDir);
  Created := False;
  Changed := False;
  try
    if InitialState = 0 then begin
      Sc('create Fortress binPath= ' + ScImage(NewImage) +
         ' start= auto obj= ' + Quoted(LocalService) + ' DisplayName= Fortress');
      Created := True;
      Sc('sidtype Fortress unrestricted');
      Sc('failure Fortress reset= 86400 actions= restart/5000/restart/15000/none/0');
      Sc('failureflag Fortress 1');
    end else begin
      OldImage := ReadInstalledImage;
      if CompareText(OldImage, NewImage) <> 0 then begin
        StopFortress;
        Sc('config Fortress binPath= ' + ScImage(NewImage));
        Changed := True;
      end;
    end;
    if ServiceState <> ServiceRunning then begin
      Sc('start Fortress');
      WaitService(ServiceRunning);
    end;
    RequireSuccess(PackageDir('') + '\fortress-cli.exe', '--endpoint system --json status');
    if not WizardIsTaskSelected('logon') then
      DeleteFile(ExpandConstant('{commonstartup}\Fortress.lnk'));
  except
    Failure := GetExceptionMessage;
    try
      if Created then begin
        StopFortress;
        Sc('delete Fortress');
        WaitService(0);
      end else if Changed then begin
        StopFortress;
        Sc('config Fortress binPath= ' + ScImage(OldImage));
      end;
      if not Created and (InitialState = ServiceRunning) and (ServiceState = ServiceStopped) then begin
        Sc('start Fortress');
        WaitService(ServiceRunning);
      end;
    except
      Failure := Failure + #13#10 + 'SCM rollback: ' + GetExceptionMessage;
    end;
    Log(Failure);
    RaiseException(CustomMessage('InstallError') + #13#10 + Failure);
  end;
end;

procedure CurUninstallStepChanged(Step: TUninstallStep);
begin
  if (Step <> usUninstall) or (ServiceState = 0) then exit;
  try
    ReadInstalledImage;
    StopFortress;
    Sc('delete Fortress');
    WaitService(0);
  except
    Log(GetExceptionMessage);
    MsgBox(CustomMessage('UninstallError') + #13#10 + GetExceptionMessage, mbError, MB_OK);
    Abort;
  end;
end;
