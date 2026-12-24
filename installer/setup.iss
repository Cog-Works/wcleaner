#ifndef AppVersion
  #error Build through scripts/release/setup_preview.ps1 so versions and payloads are checked.
#endif
#ifndef Payload
  #error Build requires an explicit staged x64 payload.
#endif
#ifndef Drop
  #error Build requires an isolated artifact directory.
#endif

[Setup]
AppId={{F4E915AD-BAAB-451A-8D23-2FAC6484DB01}
AppName=WCleaner
AppVersion={#AppVersion}
AppPublisher=Cog Works
AppPublisherURL=https://github.com/suryavamsi6/wcleaner
AppUpdatesURL=https://github.com/suryavamsi6/wcleaner/releases
VersionInfoCompany=Cog Works
VersionInfoDescription=WCleaner Setup
VersionInfoVersion={#AppVersion}.0
WizardStyle=modern dark
SetupIconFile=WCleaner.ico
UninstallDisplayIcon={app}\wcleaner-desktop.exe
DefaultDirName={autopf}\WCleaner
DisableDirPage=yes
UsePreviousAppDir=no
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64os
ArchitecturesInstallIn64BitMode=x64os
MinVersion=10.0
CloseApplications=no
RestartApplications=no
OutputDir={#Drop}
OutputBaseFilename=WCleaner-{#AppVersion}-Setup-x64-UNSIGNED
; The three programs share most of their code. This window is large enough to
; find it again in the next one.
Compression=lzma2/ultra64
LZMAUseSeparateProcess=yes
SolidCompression=yes

[Files]
Source: "{#Payload}\wcleaner-desktop.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Payload}\wcleaner-cli.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Payload}\wcleaner-elevated-worker.exe"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{commonprograms}\WCleaner"; Filename: "{app}\wcleaner-desktop.exe"; WorkingDir: "{app}"

[Run]
; Setup is elevated and WCleaner must not be, so it starts as the user who opened setup.
Filename: "{app}\wcleaner-desktop.exe"; Description: "{cm:LaunchProgram,WCleaner}"; WorkingDir: "{app}"; Flags: postinstall nowait skipifsilent runasoriginaluser

[Code]
const
  MsiUpgradeCode = '{A7E3C9F1-4B2D-4E5A-9C6F-1D8B3A5E7F20}';
  InnoUninstallKey = 'Software\Microsoft\Windows\CurrentVersion\Uninstall\{F4E915AD-BAAB-451A-8D23-2FAC6484DB01}_is1';
  NoMoreMsiItems = 259;

function MsiEnumRelatedProducts(UpgradeCode: String; Reserved, ProductIndex: Cardinal; ProductCode: String): Cardinal;
  external 'MsiEnumRelatedProductsW@{sys}\msi.dll stdcall setuponly';

function PreparationProblem: String;
var
  ProductCode, Prior: String;
  MsiResult: Cardinal;
  CurrentPacked, PriorPacked: Int64;
begin
  Result := '';
  SetLength(ProductCode, 39);
  MsiResult := MsiEnumRelatedProducts(MsiUpgradeCode, 0, 0, ProductCode);
  if (MsiResult <> NoMoreMsiItems) or RegValueExists(HKLM64, 'Software\WCleaner', 'installed') then
  begin
    Result := 'An older Windows Installer edition was detected, or its status cannot be verified. ' +
      'Close WCleaner and uninstall the MSI edition in Settings > Apps before running this setup. ' +
      'This setup does not remove or migrate an existing MSI installation.';
    exit;
  end;
  if CompareText(ExpandConstant('{app}'), ExpandConstant('{autopf}\WCleaner')) <> 0 then
  begin
    Result := 'WCleaner must use its managed Program Files location.';
    exit;
  end;
  if RegKeyExists(HKLM64, InnoUninstallKey) then
  begin
    if not RegQueryStringValue(HKLM64, InnoUninstallKey, 'DisplayVersion', Prior) or
       not StrToVersion(Prior + '.0', PriorPacked) or not StrToVersion('{#AppVersion}.0', CurrentPacked) then
      Result := 'Cannot verify the installed WCleaner version.'
    else if ComparePackedVersion(PriorPacked, CurrentPacked) > 0 then
      Result := 'A newer version of WCleaner is already installed.';
  end
  else if DirExists(ExpandConstant('{app}')) then
    Result := 'The WCleaner folder already exists without an Inno installation record. ' +
      'Keep any data you need and remove that old installation before continuing.';
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := PreparationProblem;
end;
