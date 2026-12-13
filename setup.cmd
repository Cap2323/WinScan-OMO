@echo off
setlocal
cd /d "%~dp0"
py -3.14 --version
if errorlevel 1 goto failed
if not exist ".venv\Scripts\python.exe" goto createenv
".venv\Scripts\python.exe" -c "import sys; sys.exit(0 if sys.version_info[:2] == (3, 14) else 1)"
if errorlevel 1 (
 echo Existing .venv uses another Python version. Extract this release into a new folder.
 exit /b 1
)
:createenv
py -3.14 -m venv .venv
if errorlevel 1 goto failed
".venv\Scripts\python.exe" -m pip install -r requirements-windows-lock.txt
if errorlevel 1 goto failed
".venv\Scripts\python.exe" scripts\check_setup.py
if errorlevel 1 goto failed
if exist winscan.exe goto ready
go build -buildvcs=false -trimpath -o winscan.exe .
if errorlevel 1 goto failed
:ready
echo.
echo Setup complete. Run launch.cmd for the desktop interface.
echo Or: scan.cmd --path "C:\path\to\folder"
exit /b 0
:failed
echo Setup failed. Read the error above. Python 3.14 x64 is required.
exit /b 1
