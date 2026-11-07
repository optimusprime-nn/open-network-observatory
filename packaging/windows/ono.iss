; Inno Setup script for Open Network Observatory (Windows x64).
; Built by .github/workflows/release.yml:  iscc /DVersion=<x.y.z> /DSourceExe=<path\ono.exe> ono.iss

#ifndef Version
  #define Version "0.0.0-dev"
#endif
#ifndef SourceExe
  #define SourceExe "..\..\target\release\ono.exe"
#endif

[Setup]
AppId={{6B0E8F1C-3C3B-4B6E-9B7C-0D4E5A2F1A0E}
AppName=Open Network Observatory
AppVersion={#Version}
AppPublisher=Open Network Observatory contributors
AppPublisherURL=https://github.com/optimusprime-nn/open-network-observatory
DefaultDirName={autopf}\Open Network Observatory
DefaultGroupName=Open Network Observatory
DisableProgramGroupPage=yes
LicenseFile=..\..\LICENSE
OutputBaseFilename=ono-{#Version}-windows-x64-setup
Compression=lzma2
SolidCompression=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
UninstallDisplayIcon={app}\ono.exe
WizardStyle=modern

[Tasks]
Name: service; Description: "Run ONO in the background as a Windows service (recommended)"; Flags: checkedonce
Name: firewall; Description: "Allow NetFlow exporters to reach this PC (inbound UDP 2055)"; Flags: checkedonce
Name: desktopicon; Description: "Desktop shortcut to the dashboard"; Flags: unchecked

[Files]
Source: "{#SourceExe}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\NOTICE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\target\THIRD-PARTY-NOTICES.txt"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "..\..\docs\CONFIG.md"; DestDir: "{app}\docs"; Flags: ignoreversion

[Dirs]
Name: "{commonappdata}\ONO"

[Icons]
Name: "{group}\ONO Dashboard"; Filename: "http://127.0.0.1:8787/"
Name: "{group}\ONO (run in console)"; Filename: "{app}\ono.exe"; Parameters: "serve --open"
Name: "{group}\ONO demo (invented network)"; Filename: "{app}\ono.exe"; Parameters: "demo --listen 127.0.0.1:8788"
Name: "{group}\Uninstall ONO"; Filename: "{uninstallexe}"
Name: "{autodesktop}\ONO Dashboard"; Filename: "http://127.0.0.1:8787/"; Tasks: desktopicon

[Run]
; Only SYSTEM and Administrators may read the config (token, SNMP communities,
; alert secrets), database, log and TLS key.
Filename: "{sys}\icacls.exe"; Parameters: """{commonappdata}\ONO"" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F /grant:r *S-1-5-32-544:(OI)(CI)F /T /Q"; Flags: runhidden waituntilterminated
Filename: "{app}\ono.exe"; Parameters: "--config ""{commonappdata}\ONO\ono.toml"" service install"; StatusMsg: "Installing service..."; Flags: runhidden waituntilterminated; Tasks: service
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall add rule name=""ONO NetFlow (UDP 2055)"" dir=in action=allow protocol=UDP localport=2055 program=""{app}\ono.exe"""; Flags: runhidden waituntilterminated; Tasks: firewall
Filename: "http://127.0.0.1:8787/"; Description: "Open the dashboard"; Flags: postinstall shellexec nowait skipifsilent; Tasks: service
Filename: "{app}\ono.exe"; Parameters: "serve --open --config ""{commonappdata}\ONO\ono.toml"""; Description: "Start ONO now"; Flags: postinstall nowait skipifsilent unchecked; Tasks: not service

[UninstallRun]
Filename: "{app}\ono.exe"; Parameters: "service uninstall"; Flags: runhidden waituntilterminated; RunOnceId: "RemoveService"
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""ONO NetFlow (UDP 2055)"""; Flags: runhidden waituntilterminated; RunOnceId: "RemoveFirewall"

[Messages]
FinishedLabel=Open Network Observatory is installed. The dashboard is at http://127.0.0.1:8787. Your configuration and database are kept in %ProgramData%\ONO, and are not removed on uninstall.
