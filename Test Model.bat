@echo off
rem Measures how reliably the installed model drives Jix's tools (valid calls, right tool, recovery, resisting injected text).
rem Close Jix first: this starts its own copy of the model. The report is written to conformance-out\.
cd /d "%~dp0"
where py >nul 2>nul
if %errorlevel%==0 (py -3 tools\setup_jix.py --conformance %*) else (python tools\setup_jix.py --conformance %*)
pause
