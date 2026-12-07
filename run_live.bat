@echo off
REM Re-launches itself as Administrator (needed to sniff packets)
net session >nul 2>&1 || (powershell -Command "Start-Process -Verb RunAs -FilePath \"%~f0\"" & exit /b)
cd /d "%~dp0"
python bloodshot.py --live
pause
