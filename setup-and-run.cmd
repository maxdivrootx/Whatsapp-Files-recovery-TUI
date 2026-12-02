@echo off
setlocal
cd /d "%~dp0"

if exist ".venv\Scripts\wa-tui.exe" (
    ".venv\Scripts\wa-tui.exe" %*
    exit /b %ERRORLEVEL%
)

where uv >nul 2>nul
if %ERRORLEVEL%==0 (
    uv venv --python 3.12 .venv
    if errorlevel 1 exit /b 1
    uv pip install --python ".venv\Scripts\python.exe" -e .
    if errorlevel 1 exit /b 1
    ".venv\Scripts\wa-tui.exe" %*
    exit /b %ERRORLEVEL%
)

where python >nul 2>nul
if %ERRORLEVEL%==0 (
    python -m venv .venv
    if errorlevel 1 exit /b 1
    ".venv\Scripts\python.exe" -m pip install --upgrade pip
    ".venv\Scripts\python.exe" -m pip install -e .
    if errorlevel 1 exit /b 1
    ".venv\Scripts\wa-tui.exe" %*
    exit /b %ERRORLEVEL%
)

echo Neither uv nor Python 3.11+ was found in PATH. Install Python or uv first.
pause
exit /b 1
