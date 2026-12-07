; Bloodshot installer (Inno Setup 6, free: https://jrsoftware.org/isinfo.php)
; Build it with build_installer.bat, which first builds the app with PyInstaller.
;
; Npcap: its free licence doesn't allow bundling the Npcap installer inside ours, so if Npcap is
; missing we download the official installer from npcap.com and start it for the user to click through.

#define AppName "Bloodshot"
#define AppVersion "2.0"
#define AppExe "Bloodshot Capture.exe"
#define BuildDir "..\dist\Bloodshot Capture"
#define NpcapUrl "https://npcap.com/dist/npcap-1.89.exe"
#define NpcapPage "https://npcap.com/#download"

[Setup]
AppId={{8C1F5B0E-6A1B-4F7B-9A4E-B10D5407C0DE}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher=Bloodshot
DefaultDirName={autopf}\Bloodshot
DefaultGroupName=Bloodshot
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\installer_output
OutputBaseFilename=BloodshotSetup
SetupIconFile=..\bloodshot.ico
UninstallDisplayIcon={app}\{#AppExe}
UninstallDisplayName={#AppName}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
CloseApplications=force
; Code signing (see SIGNING.md): define a sign tool named "bloodshot" in the Inno Setup IDE, then un-comment:
; SignTool=bloodshot
; SignedUninstaller=yes

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Shortcuts:"
Name: "autostart"; Description: "Start Bloodshot with Windows (hidden in the tray, by the clock)"; GroupDescription: "Startup:"
Name: "npcap"; Description: "Download and install Npcap (needed to see network traffic)"; GroupDescription: "Required:"; Check: not NpcapInstalled

[Files]
Source: "{#BuildDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\Bloodshot"; Filename: "{app}\{#AppExe}"
Name: "{group}\Bloodshot (demo mode)"; Filename: "{app}\{#AppExe}"; Parameters: "--demo"
Name: "{group}\Uninstall Bloodshot"; Filename: "{uninstallexe}"
Name: "{autodesktop}\Bloodshot"; Filename: "{app}\{#AppExe}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#AppExe}"; Parameters: "--autostart on"; Flags: runhidden waituntilterminated; Tasks: autostart; StatusMsg: "Setting up start with Windows..."
Filename: "{app}\{#AppExe}"; Description: "Open Bloodshot now"; Flags: nowait postinstall skipifsilent runascurrentuser

[UninstallRun]
Filename: "{sys}\taskkill.exe"; Parameters: "/IM ""{#AppExe}"" /F"; Flags: runhidden waituntilterminated; RunOnceId: "BloodshotKill"
Filename: "{app}\{#AppExe}"; Parameters: "--autostart off"; Flags: runhidden waituntilterminated; RunOnceId: "BloodshotAutostartOff"
Filename: "{app}\{#AppExe}"; Parameters: "--remove-firewall-rules"; Flags: runhidden waituntilterminated; RunOnceId: "BloodshotFirewall"

[Code]
function NpcapInstalled: Boolean;
begin
  Result := FileExists(ExpandConstant('{sys}\Npcap\wpcap.dll')) or RegKeyExists(HKLM, 'SOFTWARE\Npcap')
            or RegKeyExists(HKLM, 'SOFTWARE\WOW6432Node\Npcap');
end;

function OnDownloadProgress(const Url, FileName: String; const Progress, ProgressMax: Int64): Boolean;
begin
  Result := True;
end;

procedure InstallNpcap;
var
  ResultCode: Integer;
  ErrorCode: Integer;
begin
  WizardForm.StatusLabel.Caption := 'Downloading Npcap from npcap.com...';
  try
    DownloadTemporaryFile('{#NpcapUrl}', 'npcap-setup.exe', '', @OnDownloadProgress);
    WizardForm.StatusLabel.Caption := 'Installing Npcap - please follow its setup window...';
    if not Exec(ExpandConstant('{tmp}\npcap-setup.exe'), '', '', SW_SHOW, ewWaitUntilTerminated, ResultCode) then
      MsgBox('Npcap setup could not be started. Please install it from npcap.com.', mbError, MB_OK);
  except
    if MsgBox('Npcap could not be downloaded automatically.' + #13#10#13#10 +
              'Open the Npcap download page now? Bloodshot needs it to see network traffic.',
              mbConfirmation, MB_YESNO) = IDYES then
      ShellExec('open', '{#NpcapPage}', '', '', SW_SHOWNORMAL, ewNoWait, ErrorCode);
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if (CurStep = ssPostInstall) and WizardIsTaskSelected('npcap') and not NpcapInstalled then
    InstallNpcap;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
    if MsgBox('Also delete your Bloodshot history and settings?', mbConfirmation, MB_YESNO) = IDYES then
      DelTree(ExpandConstant('{localappdata}\Bloodshot'), True, True, True);
end;
