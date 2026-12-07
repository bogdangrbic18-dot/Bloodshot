@echo off
REM Builds "Bloodshot Capture.exe" (dist\Bloodshot Capture\) and puts a shortcut on your Desktop.
REM   build_app.bat            normal build
REM   build_app.bat nopause    used by build_installer.bat
cd /d "%~dp0"
echo.
echo  == BLOODSHOT // CAPTURE  -  building the app ==
echo.
python -m pip install -r requirements.txt pyinstaller || goto :fail
python make_icon.py || goto :fail

REM bundle the country database so the app knows countries offline from the first second
set GEO=
python geoip.py --update --bundle
if exist dbip-country-ipv4.npz set GEO=--add-data "dbip-country-ipv4.npz;."

python -m PyInstaller --noconfirm --clean --windowed --uac-admin --name "Bloodshot Capture" --icon bloodshot.ico ^
  --add-data "bloodshot.ico;." --add-data "bloodshot.png;." %GEO% ^
  --collect-submodules scapy --hidden-import scapy.all --hidden-import psutil ^
  --hidden-import PySide6.QtNetwork capture_app.py || goto :fail

if /i "%~1"=="nopause" exit /b 0
powershell -NoProfile -Command "$s=(New-Object -COM WScript.Shell).CreateShortcut([Environment]::GetFolderPath('Desktop')+'\Bloodshot Capture.lnk');$s.TargetPath='%CD%\dist\Bloodshot Capture\Bloodshot Capture.exe';$s.WorkingDirectory='%CD%\dist\Bloodshot Capture';$s.IconLocation='%CD%\bloodshot.ico';$s.Save()"
echo.
echo  Done!  Double-click "Bloodshot Capture" on your Desktop.
echo  (app folder: dist\Bloodshot Capture\)
echo  Want a one-file installer for other people? Run build_installer.bat
echo.
pause
exit /b 0
:fail
echo.
echo  Build failed - copy the error above and send it to Claude.
if /i not "%~1"=="nopause" pause
exit /b 1
