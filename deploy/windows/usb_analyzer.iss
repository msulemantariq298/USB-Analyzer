; USB Analyzer Windows Installer (Inno Setup 6)
; Installer recipe for the staged standalone bundle built by deploy\windows\build_bundle.ps1.
; Unsigned unless Authenticode-signed during the release pipeline.
;
; Upgrade / rollback sequence:
;   PrepareToInstall (before any file is replaced) -> preinstall.ps1 from {tmp}:
;       Python >= 3.11 x64 preflight, stop Scheduled Tasks + processes, code snapshot,
;       verified WAL-safe database backup.  Failure aborts setup with nothing changed.
;   [Files] copies the new code (writers are stopped).
;   ssPostInstall -> post_install.ps1: MANIFEST.sha256 verification, venv create/upgrade,
;       bytecode precompile, migration, Scheduled Tasks, /api/v1/health + monitor heartbeat;
;       on failure restores code snapshot, previous venv and (if the schema changed) the DB.
; Data never lives under Program Files: the per-user %LOCALAPPDATA%\USBAnalyzer of the
; interactive desktop user (also when setup was elevated with a different admin account).
; Uninstall never deletes user data unless the user explicitly answers "Yes" to the purge prompt.

#ifndef MyAppVersion
  #define MyAppVersion "0.2.0"
#endif
#ifndef StageDir
  #define StageDir "..\..\dist\usb-analyzer-win64"
#endif
#ifndef OutDir
  #define OutDir "..\..\dist"
#endif
#if FileExists(AddBackslash(StageDir) + "wheels\wheelhouse.json")
  #define HasWheelhouse
#endif

[Setup]
AppId={{8C9129E6-6C21-4E53-9B3C-6E299E13A420}
AppName=USB Analyzer
AppVersion={#MyAppVersion}
AppVerName=USB Analyzer {#MyAppVersion}
AppPublisher=USB Analyzer Contributors
DefaultDirName={autopf}\USB Analyzer
DefaultGroupName=USB Analyzer
DisableProgramGroupPage=yes
AllowNoIcons=yes
PrivilegesRequired=admin
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir={#OutDir}
OutputBaseFilename=usb-analyzer-setup-{#MyAppVersion}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
UninstallDisplayName=USB Analyzer ({#MyAppVersion})
; Processes are stopped by preinstall.ps1; do not let Restart Manager prompt for them.
CloseApplications=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
; Scheduled Tasks need administrative install mode (they run elevated at the user's logon).
Name: "installtasks"; Description: "Run USB Analyzer automatically at logon (elevated Scheduled Tasks for the desktop user, balanced mode)"; Check: IsAdminInstallMode

[Files]
; Extracted to {tmp} by PrepareToInstall before any installed file is touched.
Source: "{#StageDir}\deploy\windows\preinstall.ps1"; Flags: dontcopy
Source: "{#StageDir}\deploy\windows\UsbAnalyzerDeploy.psm1"; Flags: dontcopy
Source: "{#StageDir}\deploy\common\deploy_helpers.py"; Flags: dontcopy
#ifdef HasWheelhouse
Source: "{#StageDir}\wheels\wheelhouse.json"; Flags: dontcopy
#endif
Source: "{#StageDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
; The launcher resolves %LOCALAPPDATA%\USBAnalyzer via usb_analyzer_layout.cmd and opens the
; dashboard through `python -m usb_analyzer.service open` (one-time launch ticket), never a bare URL.
Name: "{group}\Start USB Analyzer Console"; Filename: "{app}\start_usb_analyzer.bat"; Parameters: "--open"; WorkingDir: "{app}"
Name: "{group}\Stop USB Analyzer"; Filename: "{app}\stop_usb_analyzer.bat"; WorkingDir: "{app}"
Name: "{group}\Uninstall USB Analyzer"; Filename: "{uninstallexe}"

[Run]
; Runs as the original (non-elevated) user so the dashboard opens in that user's profile.
Filename: "{app}\start_usb_analyzer.bat"; Parameters: "--open"; WorkingDir: "{app}"; Description: "Open the USB Analyzer dashboard"; Flags: postinstall nowait skipifsilent runasoriginaluser; Check: PostInstallSucceeded

[UninstallDelete]
; Generated at install time (venv, bytecode, rollback material, launcher layout). User data in
; %LOCALAPPDATA%\USBAnalyzer is NOT listed here and is never removed by these entries.
Type: filesandordirs; Name: "{app}\code"
Type: filesandordirs; Name: "{app}\.rollback"
Type: filesandordirs; Name: "{app}\deploy"
Type: files; Name: "{app}\usb_analyzer_layout.cmd"

[Code]
var
  PostInstallFailed: Boolean;
  HadUninstallKey: Boolean;
  HasPrevDisplayName, HasPrevDisplayVersion, HasPrevInstallDate: Boolean;
  HasPrevVersionMajor, HasPrevVersionMinor, HasPrevMajorVersion, HasPrevMinorVersion: Boolean;
  PrevDisplayName, PrevDisplayVersion, PrevInstallDate: String;
  PrevVersionMajor, PrevVersionMinor, PrevMajorVersion, PrevMinorVersion: Cardinal;

function UninstallRegKey(): String;
begin
  Result := 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{8C9129E6-6C21-4E53-9B3C-6E299E13A420}_is1';
end;

procedure SnapshotUninstallMetadata();
var
  Key: String;
begin
  Key := UninstallRegKey();
  HadUninstallKey := RegKeyExists(HKA, Key);
  HasPrevDisplayName := False;
  HasPrevDisplayVersion := False;
  HasPrevInstallDate := False;
  HasPrevVersionMajor := False;
  HasPrevVersionMinor := False;
  HasPrevMajorVersion := False;
  HasPrevMinorVersion := False;
  if HadUninstallKey then
  begin
    HasPrevDisplayName := RegQueryStringValue(HKA, Key, 'DisplayName', PrevDisplayName);
    HasPrevDisplayVersion := RegQueryStringValue(HKA, Key, 'DisplayVersion', PrevDisplayVersion);
    HasPrevInstallDate := RegQueryStringValue(HKA, Key, 'InstallDate', PrevInstallDate);
    HasPrevVersionMajor := RegQueryDWordValue(HKA, Key, 'VersionMajor', PrevVersionMajor);
    HasPrevVersionMinor := RegQueryDWordValue(HKA, Key, 'VersionMinor', PrevVersionMinor);
    HasPrevMajorVersion := RegQueryDWordValue(HKA, Key, 'MajorVersion', PrevMajorVersion);
    HasPrevMinorVersion := RegQueryDWordValue(HKA, Key, 'MinorVersion', PrevMinorVersion);
  end;
end;

procedure RestoreUninstallMetadata();
var
  Key: String;
begin
  Key := UninstallRegKey();
  if not HadUninstallKey then
  begin
    RegDeleteKeyIncludingSubkeys(HKA, Key);
    Exit;
  end;
  if HasPrevDisplayName then RegWriteStringValue(HKA, Key, 'DisplayName', PrevDisplayName);
  if HasPrevDisplayVersion then RegWriteStringValue(HKA, Key, 'DisplayVersion', PrevDisplayVersion);
  if HasPrevInstallDate then RegWriteStringValue(HKA, Key, 'InstallDate', PrevInstallDate);
  if HasPrevVersionMajor then RegWriteDWordValue(HKA, Key, 'VersionMajor', PrevVersionMajor);
  if HasPrevVersionMinor then RegWriteDWordValue(HKA, Key, 'VersionMinor', PrevVersionMinor);
  if HasPrevMajorVersion then RegWriteDWordValue(HKA, Key, 'MajorVersion', PrevMajorVersion);
  if HasPrevMinorVersion then RegWriteDWordValue(HKA, Key, 'MinorVersion', PrevMinorVersion);
end;

function PostInstallSucceeded(): Boolean;
begin
  Result := not PostInstallFailed;
end;

function PowerShellPath(): String;
begin
  Result := ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe');
end;

function RunPowerShellScript(const ScriptPath, Params: String; var ResultCode: Integer): Boolean;
begin
  Result := Exec(PowerShellPath(),
    '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + ScriptPath + '" ' + Params,
    '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

function LogTail(const FileName: String): String;
var
  Content: AnsiString;
begin
  Result := '';
  if LoadStringFromFile(FileName, Content) then
  begin
    Result := String(Content);
    if Length(Result) > 1500 then
      Result := '...' + Copy(Result, Length(Result) - 1500, 1501);
  end;
end;

function SetupLogPath(const Name: String): String;
begin
  Result := AddBackslash(GetTempDir()) + Name;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
  Params, LogFile: String;
begin
  Result := '';
  PostInstallFailed := False;
  SnapshotUninstallMetadata();
  LogFile := SetupLogPath('usb-analyzer-preinstall.log');
  DeleteFile(LogFile);
  ExtractTemporaryFile('preinstall.ps1');
  ExtractTemporaryFile('UsbAnalyzerDeploy.psm1');
  ExtractTemporaryFile('deploy_helpers.py');
  Params := '-AppDir "' + ExpandConstant('{app}') + '"' +
            ' -HelperPath "' + ExpandConstant('{tmp}\deploy_helpers.py') + '"' +
            ' -LogPath "' + LogFile + '"';
#ifdef HasWheelhouse
  ExtractTemporaryFile('wheelhouse.json');
  Params := Params + ' -WheelhouseInfo "' + ExpandConstant('{tmp}\wheelhouse.json') + '"';
#endif
  if not RunPowerShellScript(ExpandConstant('{tmp}\preinstall.ps1'), Params, ResultCode) then
    Result := 'Windows PowerShell could not be started for the USB Analyzer pre-install checks.'
  else if ResultCode <> 0 then
    Result := 'USB Analyzer pre-install checks failed; nothing was changed.' + #13#10 +
              'Log: ' + LogFile + #13#10#13#10 + LogTail(LogFile);
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  ResultCode: Integer;
  Params, LogFile: String;
begin
  if CurStep = ssPostInstall then
  begin
    LogFile := SetupLogPath('usb-analyzer-postinstall.log');
    DeleteFile(LogFile);
    WizardForm.StatusLabel.Caption := 'Configuring USB Analyzer (virtual environment, database, health checks)...';
    Params := '-AppDir "' + ExpandConstant('{app}') + '" -PolicyMode balanced -PreserveConfig -LogPath "' + LogFile + '"';
    if WizardIsTaskSelected('installtasks') then
      Params := Params + ' -RegisterTasks';
    if (not RunPowerShellScript(ExpandConstant('{app}\deploy\windows\post_install.ps1'), Params, ResultCode)) or (ResultCode <> 0) then
    begin
      PostInstallFailed := True;
      RestoreUninstallMetadata();
      SuppressibleMsgBox('USB Analyzer post-install configuration failed (exit code ' + IntToStr(ResultCode) + ').' + #13#10 +
        'The previous version and Uninstall metadata were restored where possible.' + #13#10 + 'Log: ' + LogFile + #13#10#13#10 + LogTail(LogFile),
        mbError, MB_OK, IDOK);
    end;
  end;
end;

procedure CurPageChanged(CurPageID: Integer);
begin
  if (CurPageID = wpFinished) and PostInstallFailed then
  begin
    WizardForm.FinishedHeadingLabel.Caption := 'USB Analyzer configuration failed';
    WizardForm.FinishedLabel.Caption :=
      'Post-install configuration failed and changes were rolled back. Inspect the setup log in %TEMP%\usb-analyzer-postinstall.log for details.';
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  ResultCode: Integer;
  Params, LogFile: String;
begin
  if CurUninstallStep = usUninstall then
  begin
    LogFile := SetupLogPath('usb-analyzer-uninstall.log');
    Params := '-RepoRoot "' + ExpandConstant('{app}') + '" -UseLocalAppData -LogPath "' + LogFile + '"';
    { Default answer (and the answer in silent mode) is No: user data is preserved. }
    if SuppressibleMsgBox('Also PERMANENTLY delete USB Analyzer data for the current desktop user ' +
         '(event database, backups, logs, API token and Quarantine Vault in %LOCALAPPDATA%\USBAnalyzer)?' + #13#10#13#10 +
         'This cannot be undone. Choose No to keep the data.',
         mbConfirmation, MB_YESNO or MB_DEFBUTTON2, IDNO) = IDYES then
      Params := Params + ' -PurgeData -Force';
    if not RunPowerShellScript(ExpandConstant('{app}\deploy\windows\uninstall_service.ps1'), Params, ResultCode) or (ResultCode <> 0) then
      SuppressibleMsgBox('Stopping/removing the USB Analyzer Scheduled Tasks reported a problem (exit code ' + IntToStr(ResultCode) + '). Log: ' + LogFile,
        mbInformation, MB_OK, IDOK);
  end;
end;
