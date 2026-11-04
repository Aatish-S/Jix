# Auto-annotation: naming a whole program, callees first

Naming functions one at a time with a chat works, but it forgets. Auto-annotation names every unnamed function in a program
in an order that lets the understanding build on itself.

## How it works

1. **Read the call graph** in one request (`call_graph`): every function, the program's own functions it calls, and the library
   functions it uses. Calls through stubs are resolved to their target.
2. **Order it callees-first.** Strongly connected components (Tarjan, iterative, so 100,000-function programs are fine) are
   emitted so a function always comes after everything it calls. Mutually recursive functions are kept together, smallest first.
3. **For each function**, build a prompt from its decompiled code, the strings and library calls it uses, and, the point of the
   exercise, **what its callees are already known to do** (`compute_crc32: Computes a CRC-32 of a buffer`). Functions the model could
   not understand are shown as "not understood", never guessed at.
4. **Ask the model for one JSON object**: `name`, `confidence`, `summary` (and optionally `variables`). The answer is validated:
   a generic name (`func`, `helper`, `FUN_...`) gets one repair round; an empty name is accepted as "I don't know"; a name below
   `min_confidence` is not used; a duplicate gets a numeric suffix.
5. **Apply it**: rename (only if the function still has a generated name), save the summary as the function's note, optionally
   write it as the plate comment. Every edit is journaled with source `agent-auto` and can be undone one by one.

A wrong name is worse than none, so abstaining is a first-class outcome and shows up in the counts.

## Using it

**In the window**: *Analyze > Auto-annotate unnamed functions*. Choose how many functions (the default of 25 is a trial run),
the smallest function to bother with, and whether to do a *dry run* (propose only, nothing changes) or *resume* an earlier run.
Progress, counts and the latest names update while it runs; *Stop* ends it after the current function. When names changed, the
function list reloads. The model is the one chosen in Settings.

**From a script**:

```
python -m bridge.annotate_cli --attach 127.0.0.1:9876 --llm-model qwen2.5-coder-14b --max-functions 200 -o result.json
python -m bridge.annotate_cli --workspace D:\bins --program driver.dll --llm-model qwen3:8b --llm-dialect ollama --dry-run
```

**From an MCP client**: if the server is started with `--llm-model`, the `auto_annotate`, `auto_annotate_status` and
`auto_annotate_stop` tools run it in the background. Without a model on the server, use `get_annotation_queue`: it returns the next
functions in callees-first order with what their callees are known to do, and the client's own model does the naming
(`name_functions` is a prompt for exactly that). See [mcp.md](mcp.md).

## Options

| option | default | meaning |
|---|---|---|
| `max_functions` | 0 (all) | stop after this many (the window defaults to 25) |
| `min_size` | 16 | skip functions smaller than this many bytes: stubs say nothing |
| `min_confidence` | 0.35 | names the model is less sure of than this are not used |
| `apply` / `--dry-run` | apply | propose only: later prompts still see the proposals, the program is untouched |
| `comments` | on | write each summary as the function's plate comment |
| `variables` | off | also rename parameters and locals (needs edit level `all` on the bridge) |
| `include_named` | off | also rename functions that already have a real name |
| `time_limit_s` | 0 | stop after this many seconds |
| `max_code_lines` | 120 | decompiled lines shown to the model per function |

## Safety

- The model server must be on this machine (loopback only), as everywhere in Jix.
- Decompiled code, strings and names come from the analysed binary and are untrusted. The prompt says so, code cannot close the
  block it is placed in, and model output is reduced to a plain identifier and a one-line summary before it touches the program.
- A run stops itself after five consecutive model errors, and cannot continue into a different program if you open one meanwhile.
- Nothing is written into the binary; edits live in the Ghidra project. *Edit > Undo Last Edit* or the Notes window reverts them.

## Tuning

Use the [evaluation harness](evaluation.md) rather than impressions: run it, change one thing (model, `max_code_lines`, the prompt in
`SYSTEM_PROMPT`), run it again, and `compare` the two. Small models usually do better with fewer code lines and a higher
`min_confidence`; the confidence-calibration table in the report tells you whether the model's confidence means anything.

## Limits

Only direct calls are followed; functions reached through pointers or vtables get no callee summaries (use *Find function-pointer
tables* to see them). Each edit saves the Ghidra project, so very large runs are slower than the model alone would be. The quality
of the names is the model's; the harness exists to measure it.
