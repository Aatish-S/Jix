@echo off
rem Starts Jix. It starts the model server and the Ghidra bridge by itself.
cd /d "%~dp0"
if exist build\jix.exe (start "" build\jix.exe %*) else if exist jix.exe (start "" jix.exe %*) else (echo jix.exe not found. Download a release zip, or build it with: make & pause)
