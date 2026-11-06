# What is in this build, and how to use it

This build has two sets of features that were developed apart and are now one program. Everything is reachable from the
window (menus, Ctrl+K) and from `jix_mcp.py` for AI harnesses such as Hermes.

## In the window

| Want to ... | Do this | More |
|---|---|---|
| Get oriented in a program | Select no function: the code pane shows the **overview** (what it is, imports by capability, findings, next steps) | `get_overview` over MCP |
| Name every unnamed function | **Analyze > Auto-annotate unnamed functions (AI)...**, pick *Names to improve* (Auto works for Windows and for Android/Dex), start with **Dry run** | [annotation.md](annotation.md) |
| See the program's shape | **Map** tab in the left pane (or Ctrl+K: *Show the code map*); *Build the code map* the first time | [code-map.md](code-map.md) |
| Write AI summaries of what functions do | Ctrl+K: *Code map: write summaries (AI)...* | [code-map.md](code-map.md) |
| Share the map as a web page | Ctrl+K: *Code map: export map.html and open it* | [code-map.md](code-map.md) |
| Remember interesting functions | **Marks** tab; **Ctrl+D** marks the shown function | |
| Find a command | **Ctrl+K** (command palette: type a few letters of anything) | |
| Follow calls visually | **View > Call graph window** | |
| Run a scan | **Analyze** menu: PE facts, memory map, risky calls, crypto constants, IOCTLs, function tables | [driver-tools.md](driver-tools.md) |
| Use a model without installing anything | Run `Setup Jix.bat` once, then `Start Jix.bat` | [setup.md](setup.md) |
| Watch what Hermes (or any MCP client) is doing | **View > Agent activity** (or Ctrl+K: *Agent activity*); it opens by itself the first time an agent calls a tool | [agent-activity.md](agent-activity.md) |

If auto-annotate says "nothing to annotate", the status line now says why and which *Names to improve* setting to change
(the Dex programs are the usual case: their names are minified or real, not `FUN_xxxx`).

## From a script or an AI harness

```bat
.venv\Scripts\python jix_mcp.py --attach 127.0.0.1:9876 --edits none     (shares the program open in the window; read-only)
.venv\Scripts\python jix_mcp.py --workspace D:\bins --edits safe          (standalone; do not use while the window has the program open)
.venv\Scripts\python -m bridge.annotate_cli --attach 127.0.0.1:9876 --llm-model <model> --dry-run -o proposals.json
.venv\Scripts\python -m bridge.batch --workspace D:\drivers --out out     (a whole folder, unattended)
```

The MCP server offers 37 tools read-only (more with `--edits safe|all`), including the four code map tools
(`build_code_map`, `code_map_overview`, `code_map_find`, `code_map_explain`). See [mcp.md](mcp.md).
Small local models call tools more reliably when the harness loads them directly instead of behind a tool-search step.
`Test Model.bat` tells you whether your model can drive the tools at all ([conformance.md](conformance.md)).

## Optional: learn from your own sessions

`py -m learning.logging_proxy --upstream-port 1234` records conversations for later; the proxy answers only local JSON
requests ([learning.md](learning.md)).

## Not wired in

`bridge/mcp_server_http_draft.py` and `bridge/rag_experience_buffer.py` are unfinished drafts that nothing uses.
`bridge/sandbox_runner.py` runs code with the caller's rights (it is not a security sandbox) and nothing calls it yet.
