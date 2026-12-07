@echo off
REM Makes installer_output\BloodshotSetup.exe - one file you can give to anyone.
cd /d "%~dp0"
echo.
echo  == BLOODSHOT  -  building the installer ==
echo.
call build_app.bat nopause || goto :fail

call :findiscc
if not defined ISCC (
  echo  Inno Setup 6 ^(free^) is needed to make the installer. Installing it with winget...
  winget install -e --id JRSoftware.InnoSetup --accept-package-agreements --accept-source-agreements
  call :findiscc
)
if not defined ISCC (
  echo  Couldn't find Inno Setup. Install it from https://jrsoftware.org/isdl.php and run this again.
  goto :fail
)
"%ISCC%" installer\BloodshotSetup.iss || goto :fail
echo.
echo  Done!  Your installer is:  installer_output\BloodshotSetup.exe
echo  (Not code-signed yet, so Windows will show "Windows protected your PC" - see SIGNING.md)
echo.
pause
exit /b 0

:findiscc
set ISCC=
for %%P in ("%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe" "%ProgramFiles%\Inno Setup 6\ISCC.exe" "%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe") do (
  if exist %%P set "ISCC=%%~P"
)
exit /b 0

:fail
echo.
echo  Installer build failed - copy the error above and send it to Claude.
pause
exit /b 1
