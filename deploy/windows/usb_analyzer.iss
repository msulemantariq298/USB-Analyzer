; USB Analyzer Windows Installer (Inno Setup 6)
; Developer installer recipe for staged standalone bundle built by deploy\windows\build_bundle.ps1.
; Unsigned unless Authenticode-signed during release pipeline CI.

#ifndef MyAppVersion
  #define MyAppVersion "0.2.0"
#endif
#ifndef StageDir
  #define StageDir "..\..\dist\usb-analyzer-win64"
#endif
#ifndef OutDir
  #define OutDir "..\..\dist"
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

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "installtasks"; Description: "Register elevated USB Analyzer Scheduled Tasks (balanced mode, LocalAppData evidence)"

[Files]
Source: "{#StageDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\Start USB Analyzer Console"; Filename: "{app}\start_usb_analyzer.bat"; Parameters: "--open"; WorkingDir: "{app}"
Name: "{group}\Stop USB Analyzer"; Filename: "{app}\stop_usb_analyzer.bat"; WorkingDir: "{app}"
Name: "{group}\Uninstall USB Analyzer"; Filename: "{uninstallexe}"

[Run]
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\deploy\windows\bootstrap_venv.ps1"" -RepoRoot ""{app}"""; Flags: runhidden waituntilterminated; StatusMsg: "Bootstrapping Python virtual environment..."
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\deploy\windows\upgrade_backup.ps1"" -RepoRoot ""{app}"" -UseLocalAppData -AllowMissing -RunMigrations"; Flags: runhidden waituntilterminated; StatusMsg: "Backing up existing SQLite database and verifying schema..."
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\deploy\windows\install_service.ps1"" -RepoRoot ""{app}"" -UseLocalAppData -PolicyMode balanced"; Tasks: installtasks; Flags: runhidden waituntilterminated; StatusMsg: "Registering USB Analyzer background Scheduled Tasks..."

[UninstallRun]
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\deploy\windows\uninstall_service.ps1"" -RepoRoot ""{app}"" -UseLocalAppData"; Flags: runhidden waituntilterminated; RunOnceId: "RemoveScheduledTasks"
