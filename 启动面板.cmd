@echo off
rem Start the browser-go panel from this folder (no hard-coded drive letters).
cd /d "%~dp0"
where python >nul 2>nul
if errorlevel 1 (
  echo [browser-go] python.exe not found in PATH, trying the py launcher...
  py -3 server.py
) else (
  python server.py
)
echo.
echo [browser-go] panel exited (code %errorlevel%).
pause
