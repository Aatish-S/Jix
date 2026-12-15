# Jix - MCP-Powered Binary Analysis Dashboard

Offline, private bridge between **Ghidra** and a **local LLM** for reverse engineering Windows DLLs
(for example, old drivers with no source). Nothing leaves the machine: every socket is loopback-only and the
clients refuse non-loopback hosts.

## What's in here for agent work

- **Tool-calling conformance suite** ([docs/conformance.md](docs/conformance.md)): 13 scenarios that check whether a model
  can drive the tools, using the real tool definitions through the real MCP layer. Scoring is deterministic and covers
  schema-valid arguments, recovery from errors, loops, and whether the model obeys instructions hidden inside a binary.
  So far it has been run on a real model only once (Qwen3-0.6B).
- **Evaluation harness** ([docs/evaluation.md](docs/evaluation.md)): scores function naming against an answer key.
- **Agent with approvals**: a tool loop in the app, plus an MCP server so other clients can use the same tools.

![screenshot](docs/screenshot.png)
*(Screenshot uses mock data from fake services, not a real binary.)*

```
 Ghidra (PyGhidra, headless) --JSON-RPC/TCP--> Nuklear UI (C, Win32 GDI) --HTTP/NDJSON--> Ollama (local)
   bridge/  (Python)                            src/  (single thread, non-blocking)
```

| Component | Where | Notes |
|---|---|---|
| 1. Extraction bridge | `bridge/` | PyGhidra + `ghidra.app.decompiler`, newline-delimited JSON-RPC 2.0 on 127.0.0.1:9876 |
| 2. MCP / LLM layer | `src/jsonrpc.c`, `mcp.c`, `llm.c`, `analysis.c` | cJSON; tools `refactor_binary_logic`, `flag_buffer_overflows` |
| 3. Command Center | `src/main.c` | Nuklear + `nuklear_gdi.h`, three panes, no threads |

## Quick start (Windows 11)

```
Setup Jix.bat      once: installs Java, Ghidra, the model server and a model sized to your GPU, and configures Jix
Start Jix.bat      Jix starts the model and the Ghidra bridge by itself; open a folder of binaries and go
```

Details, what it chooses for your hardware, and troubleshooting: [docs/setup.md](docs/setup.md). The manual route is below.

When no function is selected the centre pane shows an **Overview** of the program (naming progress, what the imports say it can do,
packing and memory warnings, risky-call counts, suggested next steps). **Ctrl+K** opens a command palette for every action and every
function; *View > Call graph window* shows who calls the selected function and what it calls (click a box to go there); the function list
filters All / Named / Unnamed and dims generated names. To find out whether your model can be trusted to call tools on its own, run `Test Model.bat` ([docs/conformance.md](docs/conformance.md)). For a whole folder unattended: `python -m bridge.batch --workspace D:\drivers --out out`.

## Run it by hand (Windows 11)

1. **Bridge (Ghidra)** - needs JDK 21+, Ghidra 11.3+ and Python 3.10+. **Jix starts the bridge for you** when it opens
   (hidden, log in `%APPDATA%\Jix\bridge.log`) and stops it when it closes, so Ghidra is ready as soon as the window is.
   One-time setup, from this folder:
   ```
   py -m venv .venv
   .venv\Scripts\pip install --find-links <ghidra>\Ghidra\Features\PyGhidra\pypkg\dist pyghidra
   ```
   (the `--find-links` folder is the PyGhidra that ships inside Ghidra; plain `pip install pyghidra` works too).
   Jix finds Ghidra itself (`GHIDRA_INSTALL_DIR`, `Downloads\ghidra*`, `C:\ghidra*`, ...) and prefers `.venv\Scripts\python.exe`;
   override either in File > Settings > Connections, where **Test connection** and the "Using: ..." lines show what was found.
   File > Restart Ghidra Bridge / Show Bridge Log help if it fails; the error and a fix hint (missing PyGhidra, wrong
   Ghidra folder, port in use, no JDK) also appear in the analysis pane. To run it by hand instead, turn off auto-start and use
   `set GHIDRA_INSTALL_DIR=...` then `py -m bridge [binary | --workspace DIR]` (see `start_bridge.bat`).
   Analysis is cached per program in `%APPDATA%\Jix\ghidra_projects`; the last program is reopened on the next start.
2. **Model** - `Setup Jix.bat` installs a built-in one. Or install [Ollama](https://ollama.com) and e.g. `ollama pull qwen3:8b`, or LM Studio.
   Check VRAM first (`nvidia-smi`): laptop RTX 4070 = 8 GB (use a 7-8B model at Q4_K_M), desktop = 12 GB.
3. **UI** - build with MSYS2 MinGW-64 (`pacman -S mingw-w64-x86_64-gcc make`, then `make`) or download the CI
   artifact, then `build\jix.exe`. Options: `--workspace DIR`, `--model`, `--ctx`, `--bridge-port`, `--llm-port`,
   `--think 0|1`, `--trace mcp.jsonl` (records every MCP `tools/call` the model produced).

**Workspace**: the bridge no longer needs a binary on the command line (`py -m bridge` alone, or `--workspace DIR`).
In the UI use **File > Open Folder...** (Ctrl+O) or **Open File...**; the left pane's **Files** tab lists the
binaries under that folder (View > Show all file types for the rest), and clicking one makes the bridge load it
in the background (status bar shows progress; the previous program stays usable until the new one is ready).
Recent folders are kept in `%APPDATA%\Jix\recent.txt` and the last one is reopened on connect. The bridge only
opens files inside the workspace folder. `py -m bridge path\to\x.dll` still works and uses its folder.

**Settings** (File > Settings, Ctrl+,; stored in `%APPDATA%\Jix\settings.json`, command-line options override them per run):
- *Connections* - Ghidra bridge host/port, and the model server: **Ollama**, **LM Studio** (OpenAI-compatible, default
  port 1234) or a **custom** OpenAI-compatible server (host, port, path, optional API key). **Test connection** checks
  the bridge, and for the model server fetches its model list so you can click a model to use it. Only loopback
  addresses are accepted (decompiled code never leaves the machine). The API key is stored sealed with Windows DPAPI (readable only by your Windows account on this machine); older plain-text files are read and rewritten sealed.
- *Tools* - up to 4 external programs for the Tools menu, e.g. `notepad.exe {code}`. Placeholders: `{file}` (open
  program), `{code}` (shown code, written to a temp file), `{func}`, `{addr}`.
- *Editor* - zoom, line numbers, syntax highlighting.

**Editor features**: line numbers and C syntax colouring in the code pane; Ctrl+F find (F3 / Shift+F3, match count,
highlights); Ctrl+G go to a line, a `0x` address (the function containing it) or a function name; Back/Forward through
viewed functions (Alt+Left/Right or the `<` `>` buttons); Ctrl+S save the shown code, File > Save Analysis Log;
Ctrl+= / Ctrl+- / Ctrl+0 or Ctrl+wheel zoom (remembered). Help > Keyboard Shortcuts lists everything.

## Use Jix from another agent (MCP server)

The same analysis tools are available to any MCP-capable agent harness over stdio, so an external model can drive Ghidra
through Jix: `python jix_mcp.py --workspace D:\binaries` (or `--attach 127.0.0.1:9876` to share the running window).
Edits are off, safe-only (default) or full with `--edits none|safe|all`, and every edit is journaled and undoable. Client
configuration, the tool list and safety notes: [docs/mcp.md](docs/mcp.md).

### Deeper analysis and type tools (MCP server)

Beyond the one-function tools, the MCP server answers whole-program questions and fixes types: `find_call_paths`,
`get_call_tree`, `reachable_imports` (what can this entry point do, and through which chain?); deterministic scans
`scan_dangerous_calls`, `search_code`, `find_constants` / `find_bytes` (crypto constants and tables), `get_pe_info`,
`get_memory_map` (what kind of file, packed?); and edits `set_function_signature`, `create_struct`, `retype_variable`
(all journaled and undoable). Details and safety levels: [docs/mcp.md](docs/mcp.md). They are implemented in
`bridge/ghidra_analysis.py` on top of pure-Python modules (`graph.py`, `triage.py`, `ctypes_parse.py`, `pe.py`); the
in-app agent (`src/agent.c`) offers the same 13 tools through the bridge's `tool_call` (same argument checks and same text as
the MCP server; the three edits ask for your approval first), and the **Analyze** menu runs PE facts, the memory map, the
risky-call scan and the crypto scans in one click and prints them in the AI pane. **View > Animations** turns the moving
gradient, pulses and start-up fade off.

## Name a whole program: auto-annotation

**Analyze > Auto-annotate unnamed functions** names and summarises every function that still has a generated name, **callees
before callers**, so each prompt can say what the functions below it already do. Progress and the latest names update live; every
change is journaled (source `agent-auto`) and undoable; *dry run* proposes without touching the program; *resume* continues a
stopped run. The same engine runs from a script (`python -m bridge.annotate_cli ...`) and from MCP clients (`auto_annotate`,
`get_annotation_queue`). How it works and how to tune it: [docs/annotation.md](docs/annotation.md).

**Is it any good?** The evaluation harness strips a program that has real names, lets the annotator name it again in dry-run mode,
and scores each proposal against the truth (exact / equivalent / partial, calibration of the model's confidence, accuracy by call depth,
against a no-model baseline), then compares two runs with a significance check. A small real PE corpus is included
(`eval_corpus/`). See [docs/evaluation.md](docs/evaluation.md).

**Drivers and printer drivers**: *Analyze > Find I/O control codes*, *Find function-pointer tables* (vtables, dispatch tables, DRVFN-style
`(index, function)` tables), and `python -m bridge.diffing` to carry names from one build of a driver to the next. See
[docs/driver-tools.md](docs/driver-tools.md). **Bookmarks**: Ctrl+D marks the shown function; the *Marks* tab lists them (kept per
program in `%APPDATA%\Jix`).

## AI agent (the model uses tools by itself)

Tick **Agent mode** in the AI pane and the model stops being a one-function chat: it can explore the whole open
program and propose changes, calling these tools on its own (each one is a single Ghidra request):

| Tool | What it does |
|---|---|
| `get_program_info`, `list_functions`, `analyze_function`, `get_function_code`, `get_callers`, `get_callees`, `get_xrefs`, `search_strings`, `list_imports`, `list_exports`, `read_bytes`, `get_disassembly` | read-only, run immediately |
| `get_notes`, `save_note` | the app's own memory of the program (see below); no approval needed |
| `set_comment`, `rename_function` | applied at once when they are *safe* (a comment, or naming a function that still has a generated `FUN_...` name); otherwise they wait for **Approve / Deny / Allow all** |
| `rename_variable` | **changes the program** - always waits for your approval |

What the newer read-only tools are for:

- `analyze_function`: the best first look. One call returns the decompiled code, callers, callees, the library functions it calls
  and the strings it uses (long code is paged with `start_line`, in `get_function_code` too).
- `list_imports` / `list_exports`: the quickest triage of a DLL or exe (file, registry, network, crypto, process APIs). The
  model can then ask `get_callers` for an import's name to see who uses it. Imports have no code here; asking for it gives
  an explanatory error instead.
- `read_bytes`: up to 256 raw bytes (hex + ASCII) at an address or function: headers, tables, constants.
- **Java, Kotlin, C++ and Android (Dex) programs**: methods live inside classes, so functions are found by `name` or
  `Class::name` (the filter in `list_functions` matches the class too, and results show it); when two classes share a method
  name the error lists the addresses so the model can pick one. In a Dex program every import is a plain label rather than a
  function: `get_callers` / `get_xrefs` take the import's name exactly as `list_imports` prints it, which also shows how many
  places use it. An address that is data, not code (a string, a table), is explained instead of just rejected.
- The app pings the bridge every minute so an idle connection is not closed by the bridge's 5-minute idle timeout.
- Every list takes `offset` for the next page and says how to ask for it; `list_functions` also takes `only_unnamed`
  (FUN_... only) and `min_size`. A function that is not found comes back with similar names to try.

Ask things like "find what `entry` calls and name the first callee" or "look for crypto-related strings and tell me
which functions use them". The chat pane shows every call (`>>`) and result (`<<`); approved edits are written to the
Ghidra project at once (they survive a crash or kill) and the function list and code view refresh. *Cancel* stops a run;
*New chat* forgets the conversation (it also resets when another program is opened).

**Notes, edit history and undo**

- **Notes** are kept inside the Ghidra project (so they survive restarts and a force-kill). The AI saves a one-line summary of each
  function it understands (`save_note`) and checks `get_notes` / the saved summary shown by `analyze_function` before reading code
  again. **View > Notes and edit history** lists them (click a row to read it, *Go* jumps to the function, *Delete* removes one).
- **Safe edits are applied by themselves** (Settings > *Apply safe AI edits at once*, on by default): a comment, or a name for a
  function that still has a generated name. A rename of an already-named function, or of a variable, still asks you first (if
  the AI tries to rename a named function the app notices and shows the Approve card). Turn the setting off to approve everything.
- **Every edit is journaled** (who made it: you, the AI after approval, or the AI automatically). **Edit > Undo Last Edit** or the
  *Undo* button next to an entry puts back what it replaced; undo refuses when the thing was changed again since, so it never
  overwrites newer work.
- **File > Export Report (Markdown)** writes the function summaries, notes, edits and imports as a report.
- **Right-click a function** in the list: *Explain with the AI* and *Suggest a name (AI)* (the app gathers the code, callers,
  strings and imports itself and hands them to the model, which only has to explain or name), *Who calls this*, *What does it
  call*, *Copy address*.

- **Safety**: the model can only call that fixed tool set - no shell, files or network. Code, names, strings and comments
  coming back from the binary are untrusted (they could contain "ignore your instructions"): the system prompt says so, tool
  output is flattened to single lines, names must be plain identifiers, and edits need your approval. *Auto-approve* (off by
  default; Settings or the checkbox) removes the prompts - only use it with a model and binaries you trust.
- **Limits**: 25 model turns per message by default (Settings > Max steps). When a run stops at the limit, **Continue the
  last run** appears above the chat and picks up where it left off. Calling the same read-only tool with the same arguments
  again is answered locally ("you already did that"), and a model that keeps doing it is stopped. Long tool output is clipped,
  and a tool that fails tells the model why so it can adjust.
- **Runaway replies**: a small model sometimes gets stuck writing the same paragraph forever (one real run produced 7,900
  tokens of it, about half an hour, until the context was full). Two guards: *Settings > Max reply* (default 3072 tokens, 0 =
  no limit) caps every agent reply, and text or reasoning that starts repeating itself is cut off after a few repeats, dropped
  from the conversation, and the model is told to do something different (it gets two such second chances per run, then the
  run stops with a message). A reply that stops at the cap with nothing to show (all spent thinking) is handled the same way;
  a half-written answer is shown as it is with a note. Raise *Max reply* for models that think at length.
- **Context window**: set *Context size* in Settings to what the model was **loaded** with (LM Studio fixes it at load time;
  16k-32k is comfortable, 8k is tight). As the conversation nears 70% of it the agent asks the model to summarise the older
  part, keeps the last two turns and your open request verbatim, and carries on (switch off with *Summarise long
  conversations*; if the summary fails, old tool output is shortened instead).
- **AI thinking window** (View > AI thinking window; it opens by itself the first time a model reasons): shows the reasoning
  that models stream separately (`reasoning_content`, Ollama `thinking`) or inline in `<think>...</think>`. Reasoning is never
  sent back to the model and never mixed into the answer.
- **Reasoner (optional second model)**: put a model name in Settings > Reasoner (same server, e.g. a thinking model such as
  Qwen3 or DeepSeek-R1 distill, while the main model is a good tool caller such as Qwen2.5/Qwen3-Instruct). The main model
  gets a `consult_reasoner` tool: it passes a question, the reasoner (no tools) sees the evidence gathered so far and answers,
  and its thinking shows in the thinking window. Both models must fit in memory (LM Studio loads the second on demand).
- **Models**: it needs a model with tool calling (Qwen 2.5/3, Llama 3.1+, Mistral, ... in Ollama or LM Studio). Models that
  write their call as text (`<tool_call>{...}</tool_call>`) are understood too. Small models make more mistakes; keep
  approvals on.

Workflow: pick a function (left) -> pseudocode appears (centre) -> **Refactor** / **Overflows** / ask a
question (right) -> **Inject refactored code** or **Inject overflow annotations** write the result back into
the centre pane; **Revert** restores the original.

## Two-agent pipeline: Reasoner (AirLLM) -> Coder (LM Studio)

```
pseudocode --POST /analyze--> reasoner/ (FastAPI + AirLLM, :8808) --JSON map--> sanitise
           --POST /v1/chat/completions--> LM Studio (:1234) --> RefactorResult (same type the UI already injects)
```
Stages run strictly one after the other (`src/orchestrator.c`, libcurl, blocking `orch_run()`).

```
pip install -r requirements-reasoner.txt
python -m reasoner --model <hf-id> --prepare         # once: download + split into per-layer shards
python -m reasoner --model <hf-id> --port 8808        # serve (loopback only)
python -m reasoner --backend mock --mock-delay 2      # no GPU: exercise the pipeline
make orch-cli && build/orch_cli func.c --name FUN_10001a30 --model <lm-studio-model-id>
```
LM Studio: Developer tab -> start server (port 1234), then `GET /v1/models` for the model id.

- **Timeouts** are per stage (`connect_timeout_s`, `reasoner_timeout_s`, `coder_timeout_s`) and reported distinctly:
  unreachable vs timed out vs HTTP error (409 busy, 4xx/5xx with the server's message) vs bad reply vs cancelled.
  If the Reasoner fails and `fallback_without_reasoner` is set (default) the Coder still runs and the result is
  `ORCH_DEGRADED`; with `--strict` it aborts. When the C client times out or is cancelled it hangs up and the
  service stops generating (checked in the tests), so the GPU is freed.
- **Never call `orch_run()` on the UI thread**: it blocks for the full Reasoner time. Run it on a worker thread and use
  `cfg.cancel` / `cfg.on_progress`. (UI wiring is not done yet.)
- **Privacy**: only loopback `http://` URLs are accepted; proxies and redirects are disabled in libcurl.
- **Untrusted data**: the Reasoner map comes from an untrusted binary and is pasted into the Coder prompt, so it is
  rebuilt from validated fields (identifier syntax, lengths, counts) in Python *and* again in C.

### Feasibility warning: AirLLM speed
AirLLM streams the **entire model from SSD for every generated token**. Lower bound per token = model bytes / SSD read
speed: a 70B model is ~140 GB in fp16 or ~35 GB at 4-bit, i.e. >=10 s/token at 3.5 GB/s *before* dequantisation and
compute, so a 700-token JSON map is >=2 h at best. The service reports `tokens_per_s`; **measure with a small
`max_new_tokens` before committing to a model size**. With 32 GB RAM, a ~32B Q4 model split between RAM and the 8 GB
GPU (llama.cpp / LM Studio partial offload) is typically orders of magnitude faster than SSD streaming, and the
Reasoner backend interface (`reasoner/backends.py`) can take such a backend if AirLLM proves too slow.
Also: LM Studio keeps its model resident in VRAM unless JIT loading + an auto-unload TTL are enabled, so enable those
if you need the Coder out of the way while AirLLM runs.

## Design notes
- **MCP**: the analysis tools are declared once in MCP shape (`name`, `description`, `inputSchema`) and served
  as a `tools/list` result, translated to Ollama function-calling tools, and recorded as `tools/call` JSON-RPC.
  Ollama itself is not an MCP server, so the app acts as the MCP host and uses tool-calling to force
  schema-shaped output. Results are validated (`analysis.c`): stringified arrays, markdown fences and bad
  severities are tolerated; unusable results are rejected, never injected.
- **Plain-text fallback**: if a model writes its JSON as text instead of a tool call, it is recovered.
- **Prompt injection**: decompiled code is treated as untrusted data in the system prompt, and model output is only
  ever displayed or inserted as text - never executed.
- **Concurrency**: `select()` with zero timeout inside `nb_pump()`, called each frame between Win32 message
  dispatch and Nuklear drawing. Large replies are drained in bounded slices so frames stay fluid.
- The request is sent as HTTP/1.0 so Ollama streams an un-chunked NDJSON body (chunked decoding is still supported).

## Tests
```
make test        # Python tests + C unit/socket/agent tests + orchestrator tests, under ASan/UBSan
```
The C socket tests run the real bridge server (fake backend) and a scripted fake Ollama, including split
packets, chunked encoding, plain-text fallback, errors and an unreachable service.

## Status / not yet verified
- Reasoner `AirLLMBackend`: written against AirLLM's documented API, **never run** (no GPU/model here); everything else in
  the pipeline is tested with a mock backend. Pin and verify the airllm/transformers versions on your machine.
- Orchestrator is not yet wired into the UI (needs a worker thread, and libcurl for Windows in the exe build).
- Agent: the loop, tools and approvals are tested against scripted models in both the Ollama and the OpenAI/LM Studio dialect
  (history validity is checked server-side), and the bridge tools run against a real Ghidra
  (`.venv\Scripts\python -m unittest tests.test_ghidra_live`, skipped when PyGhidra/Ghidra are absent). A real LLM driving it
  has not been tried here; quality depends on the model.
- Settings/workspace/editor UI verified on Windows 11 against fake bridge + fake Ollama/LM Studio servers (connection
  tests, streamed tool calls, find/go-to/history/zoom, tools menu); the native folder/file/save dialogs and real
  Ghidra/LM Studio sessions are not yet exercised.
- Bridge Ghidra backend: written against the PyGhidra API but **not yet run against a real Ghidra install**. The newer
  analysis/type tools (`bridge/ghidra_analysis.py`) are covered by pure-Python tests and a fake-Ghidra adapter test, plus live
  tests (`tests/test_ghidra_analysis_live.py`) that have not been run yet.
- UI: verified under Wine + Xvfb with fake services (full select -> analyse -> inject flow), not yet on native
  Windows 11 or with a real model. Expect to tune fonts/layout and prompts (model quality is unmeasured).
- Batch annotation, the evaluation harness and the driver tools are tested against fakes (fake program, fake model server, fake
  Ghidra object model) and the window was run under Wine against a fake bridge; none of it has run against a real Ghidra or a real
  model yet.
- Possible next steps: wire the orchestrator into the UI, COM interface recovery (known IIDs), feeding table/IOCTL context into the
  annotation prompts, token-by-token tool-argument streaming.

## Licence

MIT (`LICENSE`). `third_party/` holds cJSON (MIT) and Nuklear (MIT or public domain), each
under its own licence as stated in the file.
