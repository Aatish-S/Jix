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
With `--edits safe`: `set_comment`, `rename_function`, `set_function_signature`, `create_struct`, `undo_edit`. With `--edits all`:
also `rename_variable` and `retype_variable`.

### Cross-function questions, scans and program facts

All read-only, always available. They answer in one call what would otherwise take dozens of `get_callers` / `analyze_function`
round trips, and the scans give the same answer every time (no model involved).

| Tool | Question it answers |
|---|---|
| `find_call_paths(source, target)` | Can this function reach that function, or an imported one such as `CreateFileW` or `recv`? Returns the shortest chain(s). Search runs backwards from the target, so imports work. |
| `get_call_tree(function, direction, depth)` | What is this built from (`callees`), or who depends on it (`callers`)? Indented tree; repeats shown once, recursion marked. |
| `reachable_imports(function)` | Everything a function can end up calling in the way of library functions, grouped by kind (file, registry, network, process, memory, crypto, library, service/driver, anti-debug, printing, com/rpc, string) with the chain that leads to each. |
| `scan_dangerous_calls(category, filter)` | Every call to a risky API (unbounded copies, `sprintf`-family, sized copies, `printf` with a variable format, allocation arithmetic, `system`/`CreateProcess`, `LoadLibrary` ...), with the decompiled call line and a 0-3 risk from its arguments. A reading list, not a verdict. |
| `search_code(query)` | Which functions contain this text in their decompiled code (`*` = anything)? Decompiles as it goes, so big programs are searched in slices (`start` continues). |
| `find_constants(value \| preset)` | Where is this number used as an instruction operand? Presets `crypto`, `hash`, `prng` look for MD5/SHA/AES/TEA/ChaCha/CRC/FNV/Mersenne-Twister constants. |
| `find_bytes(pattern \| preset)` | Where does this byte pattern occur in memory (`de ad ?? ef`)? Preset `crypto` finds the AES S-box, SHA-256/MD5/CRC-32 tables and similar; hits show their reference count. |
| `get_memory_map` | Sections with permissions and entropy; warns about writable+executable blocks and packed-looking data. |
| `get_pe_info` | PE headers: DLL/EXE, machine, subsystem, ASLR/DEP/CFG, sections, directories, version strings (company, product, original file name), PDB path, signed/.NET, packer-style warnings. |
| `get_type(name)` | Layout of a structure, an enum's values, a typedef's target. |

### Overview

`get_overview` is the best first call after `open_program`: what the program is, how much is named, what its imports say it can do,
memory/packing warnings, risky-call counts and suggested next steps (it never decompiles, so it is quick).

### Driver tools

| Tool | Question it answers |
|---|---|
| `decode_ioctl(value)` | What are the device type, function code, method and access of this I/O control code? Works with no program open. |
| `find_ioctls(function?, device_type?, min_confidence?)` | Which I/O control codes does the program use, where, and which function dispatches on the most of them? |
| `find_function_tables(kind?, min_length?)` | Where are the vtables, dispatch tables and `(index, function)` tables, and what does each slot hold? |

Details: [driver-tools.md](driver-tools.md).

### Naming a whole program

| Tool | Level | Notes |
|---|---|---|
| `get_annotation_queue(count?, min_size?, include_named?)` | read-only | The next functions to understand, **callees first**, each with what the functions it calls are already known to do. Work through it with `analyze_function`, `save_note` and `rename_function`; functions with a saved summary drop out. |
| `auto_annotate(max_functions?, min_size?, dry_run?, comments?, resume?)` | `safe`, and only when the server has a model (`--llm-model`) | Starts a background run that names unnamed functions with the server's own local model, leaf-first. `dry_run` proposes only. It never renames functions that already have a real name, whatever the client asks. |
| `auto_annotate_status(results?, last?)` | read-only | Progress, counts, the latest names. |
| `auto_annotate_stop` | notes | Stops the run; what was done stays and can be undone. |

Start the server with a model to enable `auto_annotate`:
`python jix_mcp.py --workspace D:\bins --llm-model qwen2.5-coder-14b --llm-dialect openai --llm-port 1234` (`--llm-dialect ollama`
for Ollama; the model host must be this machine). Details: [annotation.md](annotation.md).

## Resources and prompts

**Resources** (`resources/list`, `resources/read`): `jix://report` (Markdown report of the open program), `jix://notes` (saved
summaries and notes), `jix://edits` (the edit history). **Prompts** (`prompts/list`, `prompts/get`) are ready-made workflows that
name the tools to use, in order: `triage_binary(focus?)`, `name_functions(count?)`, `audit_dangerous_calls(category?)`,
`map_driver_handlers`.

Call-graph tools follow **direct calls only**: calls through function pointers, vtables and callbacks are not visible, and the
answers say so. Stub functions that only jump to another function (typical import thunks) are transparent. Every scan has a time
budget and says when it stopped early and how to continue.

### Fixing types (edits)

| Tool | Level | Notes |
|---|---|---|
| `set_function_signature(function, signature)` | `safe` for a function whose signature is still automatic; replacing a hand-set one needs `all` | `'int __stdcall name(void *ctx, char *buf, uint len)'`. The name in the prototype is ignored (use `rename_function`). Types: C built-ins, Windows names (`DWORD`, `HANDLE`, `LPCSTR` ...) and existing types. |
| `create_struct(name, fields)` | `safe` (refuses an existing name) | `'uint magic; ushort version; @0x10 char name[32]; void *next'`: packed, `@offset` to place, `[N]` for arrays. |
| `retype_variable(function, variable, type)` | `all` | `'MyStruct *'`, `'char *'`. The new type must have the same size as the old one. |

All three are journaled and undone with `undo_edit`. Undo refuses when the thing was changed again since (a signature or variable
type that no longer matches, a structure whose layout changed).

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
