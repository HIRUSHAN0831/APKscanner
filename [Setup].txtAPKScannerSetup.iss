[Setup]
AppId=Hirushan.APKScanner
AppName=APKScanner
AppVersion=1.0.1
AppPublisher= hirushanrajapaksha.dev
DefaultDirName={localappdata}\Programs\APKScanner
DisableDirPage=yes
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ChangesEnvironment=yes
OutputDir=release
OutputBaseFilename=APKScannerSetup
Compression=lzma2
SolidCompression=yes
UninstallDisplayIcon={app}\apkscan.exe

[Files]
Source: "dist\apkscan\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Code]
procedure UpdateUserPath(AddIt: Boolean);
var
  P, AppDir, Wrapped, Token: String;
  I: Integer;
begin
  P := '';
  AppDir := ExpandConstant('{app}');

  if not RegQueryStringValue(HKCU, 'Environment', 'Path', P) then
  begin
    if RegValueExists(HKCU, 'Environment', 'Path') then
    begin
      MsgBox('Could not read the user PATH. No PATH change was made.',
        mbError, MB_OK);
      Exit;
    end;
  end;

  Wrapped := ';' + P + ';';
  Token := ';' + AppDir + ';';
  I := Pos(Lowercase(Token), Lowercase(Wrapped));

  if AddIt then
  begin
    if I > 0 then Exit;
    if P <> '' then
    begin
      if P[Length(P)] <> ';' then P := P + ';';
    end;
    P := P + AppDir;
  end
  else
  begin
    if I = 0 then Exit;
    while I > 0 do
    begin
      Delete(Wrapped, I, Length(Token) - 1);
      I := Pos(Lowercase(Token), Lowercase(Wrapped));
    end;
    if Length(Wrapped) <= 2 then P := ''
    else P := Copy(Wrapped, 2, Length(Wrapped) - 2);
  end;

  if not RegWriteStringValue(HKCU, 'Environment', 'Path', P) then
    MsgBox('Could not update the user PATH.', mbError, MB_OK);
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then UpdateUserPath(True);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then UpdateUserPath(False);
end;