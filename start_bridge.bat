@echo off
REM Starts the Ghidra bridge for Jix. Usage: start_bridge.bat C:\path\to\driver.dll
if "%GHIDRA_INSTALL_DIR%"=="" (
  echo Set GHIDRA_INSTALL_DIR first, e.g. set GHIDRA_INSTALL_DIR=C:\ghidra_11.x_PUBLIC
  exit /b 1
)
if "%~1"=="" (
  echo Usage: start_bridge.bat C:\path\to\driver.dll
  exit /b 1
)
if not exist .venv ( py -m venv .venv && .venv\Scripts\pip install -r requirements.txt )
.venv\Scripts\python -m bridge %1
