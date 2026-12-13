@echo off
setlocal
cd /d "%~dp0\.."
".venv\Scripts\python.exe" research\prepare.py
if errorlevel 1 exit /b 1
".venv\Scripts\python.exe" research\train.py
if errorlevel 1 exit /b 1
".venv\Scripts\python.exe" research\challenge.py
exit /b %errorlevel%
