; Inno Setup script: per-user installer (no administrator rights).
; Build:  iscc /DAppVersion=0.1.0 /DSourceExe=..\..\target\release\clipsync-agent.exe /DOutDir=..\..\..\build\windows clipsync.iss
#ifndef AppVersion
  #define AppVersion "0.1.0"
#endif
#ifndef SourceExe
  #define SourceExe "..\..\target\release\clipsync-agent.exe"
#endif
#ifndef OutDir
  #define OutDir "..\..\..\build\windows"
#endif

[Setup]
AppId={{6F2B8A55-3C1D-4E0B-9B7A-5A0D1C0C51C1}
AppName=ClipSync
AppVersion={#AppVersion}
AppPublisher=ClipSync
DefaultDirName={autopf}\ClipSync
DefaultGroupName=ClipSync
PrivilegesRequired=lowest
DisableProgramGroupPage=yes
OutputDir={#OutDir}
OutputBaseFilename=ClipSync-Setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesInstallIn64BitMode=x64compatible
UninstallDisplayName=ClipSync
CloseApplications=force
RestartApplications=no

[Files]
Source: "{#SourceExe}"; DestDir: "{app}"; DestName: "clipsync-agent.exe"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\ClipSync"; Filename: "{app}\clipsync-agent.exe"

[Run]
; the app asks (once) whether to start at login and whether to share this computer's clipboard
Filename: "{app}\clipsync-agent.exe"; Description: "Start ClipSync now"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM clipsync-agent.exe"; Flags: runhidden; RunOnceId: "StopClipSync"

[Registry]
; things the app writes itself: launch at login and the clipsync:// link handler. Removed with the app.
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueName: "ClipSync"; Flags: uninsdeletevalue dontcreatekey
Root: HKCU; Subkey: "Software\Classes\clipsync"; Flags: dontcreatekey uninsdeletekey
