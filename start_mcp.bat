@echo off
rem Jix as an MCP server (stdio). Usage:  start_mcp.bat --workspace D:\binaries [--program x.apk] [--edits none^|safe^|all]
rem Uses the project's virtual environment if there is one. stdout is the protocol channel: do not echo anything to it.
set "HERE=%~dp0"
if exist "%HERE%.venv\Scripts\python.exe" (
    "%HERE%.venv\Scripts\python.exe" "%HERE%jix_mcp.py" %*
) else (
    python "%HERE%jix_mcp.py" %*
)
