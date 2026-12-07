@echo off
cd /d "%~dp0"
start "" pythonw capture_app.py --demo %*
