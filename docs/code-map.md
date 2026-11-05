# Code map

A map of the open program: its classes and functions, who calls whom, what the functions do, and short summaries
written by your local model. The AI agent uses it to get oriented in a big program (an APK of 46,000 functions maps
in about 12 seconds); you use it to see the shape of a program before reading any code.

The map is built from Ghidra's own data, never from a model: names, sizes and call edges are exact. Summaries are
written by the model you set in File > Settings > Connections, from the decompiled code, and every one is marked
with the model that wrote it. A summary is **stale** when the function's bytes changed since it was written and
**unverified** when it names something that was not in the code the model was shown.

## What the map contains

- **Folders and classes:** Java and Dex packages become folders and classes become the "files" of the map; C++
  namespaces likewise. Functions without a class are grouped by memory block and 64 KB address range.
- **Functions:** address, size, a role when they call library functions of a known kind (network, crypto, file,
  process, dynamic loading, anti-debug, registry ...), and `thunk` for stubs.
- **Calls:** the program's own call graph (thunks are transparent), so every edge is exact. Verified against
  `function_refs` on 38 sampled functions of a real APK: callers and callees identical in all 38.
- **Imports:** library functions the program calls, filed under `imports/` by library (or, for Dex, by Java class).
  They are not program code and never get summaries.

## In Jix's window

- **Map tab** (left pane, next to Files and Functions; also View > Map tab). It loads a map saved earlier by itself;
  otherwise it offers **Build the code map** (about 15 seconds for a 46,000-function program). The tree shows folders,
  classes and functions, with `[lib]` on well-known library code and `*` where a summary exists (`*old` when the
  code changed since, `*?` when the summary mentions something not in the code). Click a folder or class to open or
  close it and read about it; big folders load 200 at a time (click the "more" row). **Find** searches names and
  summaries; clicking a result opens the tree down to it. The details box shows the summary, callers and callees
  (click one to jump to it), **Go to code**, **Save as note** and **Summarise...**.
- **Summaries...** opens the *Write summaries* window: pick what to cover (the program's own code, the whole program,
  or the selected folder, class or function), what to write (functions, classes, folders, overview), an optional
  limit, and whether to rewrite existing ones. The count and time estimate update as you change the choices. It uses
  the model and server from File > Settings > Connections, writes in the background, shows progress and time left,
  and **Stop** keeps what is written. The first run defaults to 100 summaries so the estimate for "all" is a choice,
  not a surprise.
- **Above the decompiled code**, one line shows the map's summary of that function, with **Show in map**.
- **Export map.html** (button, or Analyze > Code map) writes the offline page and opens it in your browser; the
  dependency graph stays there.
- Analyze > Code map has shortcuts for the tab, the summaries window and the export.

## Using it

**The agent** has four read-only tools: `build_code_map` (once per program; saved afterwards), `code_map_overview`,
`code_map_find` and `code_map_explain`. They work in the in-app agent and over MCP.

**The bridge** (JSON-RPC) has `map_build`, `map_status`, `map_overview`, `map_children`, `map_node`, `map_find`,
`map_plan`, `map_summarize`, `map_job`, `map_stop`, `map_pin` (copy a summary into the program's Jix notes), `map_scopes`, `map_path` (the way to an item, for "show in map") and
`map_export` (writes `map.html`, `MAP.md`, `graph.json` and `summaries.json`).

**Summaries** are written by `map_summarize`: choose a scope (a folder or class path from the map), what to write
(functions, classes, folders, the overview), a limit, and the model server (this machine only). `map_plan` first
gives the counts and a rough time. It runs in the background, saves as it goes, and can be stopped; a rerun writes
only what is missing or stale. Models that always think (some Qwen builds) are driven through raw ChatML with the
thinking block closed, which is selected automatically for Qwen names.

"App code only" leaves out the known library packages (`LIBRARY_PACKAGES` in `codemap/binary.py`: Android and Kotlin
runtime, Google, and the common advertising and analytics SDKs). Protocol buffer classes (a `protobuf` folder, or
`...OrBuilder`) are generated code and are never summarised, in any scope. `map_plan` also returns the biggest
vendor-level folders in what would be written (`groups`), so a scope that is mostly somebody else's code is visible
before it starts. An answer of "unclear" is retried once with a looser prompt that asks for a "Probably ..." guess;
a second "unclear" is kept.

**Where it is kept:** `%APPDATA%\Jix\maps\<program>-<md5>\` (override with `JIX_MAPS_DIR`). The saved map is reused
while the program, the map format version and the function count match; `build_code_map force=true` rebuilds, which
is worth doing after renaming functions (the status says when names were edited since the build).

`map.html` is one offline page: folder tree, a dependency graph of the current folder, and details with summaries.

## Limits

- Summaries take about 3 seconds each including decompiling, so a whole big program is hours (the APK above:
  about 15,000 summaries, roughly 11 hours). Most of an APK is library code; scope the run to the program's own
  packages.
- The role labels know Windows/C library names and a table of Java/Android ones; other APIs show no role.
- The exported `map.html` of a 46,000-function program is about 49 MB.
- Function names come from Ghidra: obfuscated programs have short meaningless package names, and the map shows
  them as they are.

## Tests

`py tests\test_map_binary.py` (fake program and fake model server, includes 50,000 functions), `tests\test_codemap.py`,
`tests\test_summarize.py`, `tests\test_panel.py`, and the C tests (`py tests\run_c_tests.py`): the agent tools, the map
view logic (`mapview.c`, unit tests with a fake bridge) and a socket test of the whole panel against the real bridge.
The panels can be drawn off-screen to BMP files with `tests\c\test_render.c` (build line in its header comment).
