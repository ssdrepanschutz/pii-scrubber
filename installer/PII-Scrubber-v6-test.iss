#define MyAppName "PII Scrubber V6 Test"
#define MyAppVersion "6.0.0"
#define MyAppExeName "PII-Scrubber-v6-test.exe"

[Setup]
AppId={{5DBB22C8-3DE8-49E2-B5DC-E1206493089B}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
DefaultDirName={autopf}\PII Scrubber V6 Test
DefaultGroupName=PII Scrubber V6 Test
UninstallDisplayIcon={app}\{#MyAppExeName}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
OutputDir=..\installer-output-v6-test
OutputBaseFilename=PII-Scrubber-v6-test-Setup
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=lowest

[Files]
Source: "..\dist\PII-Scrubber-v6-test\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\PII Scrubber V6 Test"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\PII Scrubber V6 Test"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional icons:"; Flags: unchecked

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Launch PII Scrubber V6 Test"; Flags: nowait postinstall skipifsilent
