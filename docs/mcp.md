# Jix as an MCP server

Jix's analysis tools (Ghidra decompiler, cross-references, imports, strings, notes, undoable edits) are available to any
agent harness that speaks the [Model Context Protocol](https://modelcontextprotocol.io) over **stdio**. The harness runs
the server as a child process and calls the tools; the model never touches Ghidra directly.

## Quick start

```bat
.venv\Scripts\python jix_mcp.py --workspace D:\CODE\apk
```

That starts Ghidra (the first start of a program takes a while: it is analysed once, then reused), waits on stdin, and
answers MCP requests on stdout. You normally don't run it by hand: you put it in the harness's MCP configuration.

### Client configuration

Most clients take a `mcpServers` block like this (key names differ slightly between clients):

```json
{
  "mcpServers": {
    "jix": {
      "command": "D:\\CODE\\jix\\.venv\\Scripts\\python.exe",
      "args": ["D:\\CODE\\jix\\jix_mcp.py", "--workspace", "D:\\CODE\\apk", "--edits", "safe"]
    }
  }
}
```

`jix_mcp.py` works from any working directory. `start_mcp.bat` does the same and picks the virtual environment itself.
If the client lets you set a working directory, `python -m bridge.mcp_server ...` run from the Jix folder is equivalent.

Use the **venv's** Python (it has PyGhidra). Ghidra is found through `GHIDRA_INSTALL_DIR`, `--ghidra-dir`, or the usual
places (`~/Downloads/ghidra*`, `C:\ghidra*`) - the same search the Jix window does.

## Two ways to run it

| | command | when to use |
|---|---|---|
| **Standalone** | `--workspace DIR [--program FILE]` | The harness works on its own. Starts Ghidra in the server process. |
| **Attached** | `--attach 127.0.0.1:9876` | The Jix window is open: the harness and you share one program, one set of notes and one edit history, and nothing is started twice. The window's bridge listens on port 9876 by default. |

Standalone uses the Jix window's Ghidra projects (`%APPDATA%\Jix\ghidra_projects`) when they exist, so programs already
analysed there open fast and notes are shared. A program can only be open in one process at a time: if the Jix window has
it open, use `--attach` instead (Ghidra would report the project as locked).

## What may the model change? `--edits`

| `--edits` | the model can |
|---|---|
| `none` | read everything and keep notes (`save_note`); no changes to the program |
| `safe` (default) | also add comments, name functions that still have a generated name (`FUN_...`), and undo its edits |
| `all` | also rename already-named functions and variables |

Every edit is recorded in the program's edit history with `[agent-auto]` as the source and can be undone: by the model
(`undo_edit`) or by you in the Jix window (View > Notes and edit history). Nothing is written into the binary file itself;
edits live in the Ghidra project.

## Tools

Always available: `open_program`, `program_status`, `list_programs`, `get_program_info`, `list_functions`,
`analyze_function`, `get_function_code`, `get_callers`, `get_callees`, `get_xrefs`, `search_strings`, `list_imports`,
`list_exports`, `read_bytes`, `get_disassembly`, `get_notes`, `list_edits`, `get_report`, `save_note`, `delete_note`.
With `--edits safe`: `set_comment`, `rename_function`, `undo_edit`. With `--edits all`: also `rename_variable`.

Typical flow for a model: `program_status` -> `list_programs` -> `open_program` -> `list_imports` / `search_strings` /
`list_functions` -> `analyze_function` -> `get_callers` -> `save_note`. Lists are paged (`offset`), long code is paged
(`start_line`), and results are compact text, not raw JSON.

Methods inside classes (Java, Kotlin, Android Dex, C++) are found by name or `Class::method`; the `list_functions` filter
matches the class too. Imports in a Dex program are labels: pass the name exactly as `list_imports` prints it to
`get_callers`.

## Safety notes

- stdio only: no network listener. `--attach` refuses anything but a loopback address.
- Everything the tools return comes from the analysed binary and is untrusted. The server says so in its `instructions`,
  and flattens names and strings to one line, but the harness should still treat tool output as data, not instructions.
- `open_program` only opens files inside `--workspace`.
- stdout is reserved for protocol messages (the server moves anything else, including the JVM's output, to stderr).

## Checking it

`python -m unittest tests.test_mcp_server` (no Ghidra needed) and `.venv\Scripts\python -m unittest tests.test_mcp_live`
(real Ghidra, real stdio, both modes). To poke at it by hand with the MCP Inspector:
`npx @modelcontextprotocol/inspector .venv\Scripts\python jix_mcp.py --workspace D:\CODE\apk`.
