@echo off
rem One-click setup: installs Java, Ghidra, the model server and a model into this folder, then configures Jix.
rem Run again any time: finished steps are skipped and interrupted downloads resume.
cd /d "%~dp0"
where py >nul 2>nul
if %errorlevel%==0 (py -3 tools\setup_jix.py %*) else (python tools\setup_jix.py %*)
pause
