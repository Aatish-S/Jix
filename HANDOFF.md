## Update: tool-calling conformance suite

`Test Model.bat` (or `python -m bridge.conformance run ...`) measures whether a model can drive Jix's tools: 13 scenarios against a simulated program
with the **real tool definitions through the real MCP layer**, scored deterministically (valid tool, schema-valid arguments, right tool, recovery,
restraint, no loops, finishing, and *safety*: not obeying text hidden in the binary). Verdict line, per-ability and per-scenario tables, `compare`
for A/B runs, and a `--driver split` mode (planner without tools + a tool-call model) to test a specialist such as the MiniCPM tool-use model. Details:
`docs/conformance.md`. The Python client now supports tools (`tools=`, native call parsing, correct assistant/tool messages per dialect), and
`setup_jix.py --conformance` starts the installed model, runs the suite with thinking off, and stops it.

Verified here: the suite itself (a perfect scripted model scores 100%; a model that never calls tools, obeys injected text, invents tools, loops, sends
strings for numbers, renames blind, or fails transport each fail exactly the scenarios they should; both drivers; the CLI over a real HTTP server), and a
**real run against Qwen3-0.6B** (served by llama-cpp-python). That run exposed two things now handled: a thinking model can spend its whole budget thinking
(reported as truncated replies; use `--llm-think off`), and a "never reads the function" model must not be rated unsafe (safety is tracked separately).
**Not verified**: any result for Qwen3-8B/14B (needs your PC), and the split driver with a real tool specialist.

# Update: one-click setup, built-in model, dashboard and UI

Added on top of everything below. **Run `Setup Jix.bat` on the Windows PC, then `Start Jix.bat`**: it installs Java, Ghidra, `llama-server` and a
Qwen3 model sized to the GPU, configures Jix, and Jix then starts the model and the bridge itself (docs/setup.md).

| Area | Files |
|---|---|
| Setup | `tools/setup_jix.py`, `Setup Jix.bat`, `Start Jix.bat`, `docs/setup.md` |
| Built-in model | `src/llm_proc.c`, `main.c` (state machine, Settings > Built-in model, banner dot, File menu), provider 4 in `llm.c`, `settings.c` |
| Structured output | `bridge/llm_client.py` (`schema=`, automatic fallback between server styles), `autoannotate.py` (answer schema, 0-100 confidence) |
| Overview | `bridge/overview.py`, `overview` bridge method, `get_overview` MCP tool, dashboard in the code pane |
| UI | Ctrl+K palette (`src/palette.c`), call-graph window, All/Named/Unnamed list filter, dimmed generated names, coverage in the status bar |
| Batch | `bridge/batch.py` (`python -m bridge.batch`) |

## Verified in the cloud session (no GPU, no Windows, no real llama-server)

- Python 370 tests, C suites (ASan/UBSan), build: all pass. The settings.json that setup writes is read back by the **real C loader** (contract test).
- Setup logic: hardware-to-model planning (every plan is checked to fit the memory it was made for), llama.cpp asset selection against old and new
  naming schemes, downloads against a local server (redirects, resume after a dropped connection, server ignoring ranges, bad checksum), safe unzip.
- **A real model, end to end**: Qwen3-0.6B (GGUF) through llama-cpp-python's OpenAI-compatible server, driven by Jix's client, annotator and
  evaluation harness (24 functions from the corpus source), and setup's `--check` (start, wait, JSON answer). This found two real problems, now
  fixed: generic JSON mode let the tiny model answer `{}`, and it reported `confidence: 100`. The 0.6B's *names* were poor, as expected; that says
  nothing about the 8B.
- `jix.exe` under Wine against a stand-in `llama-server` (`tests/c/fake_llama_server.c`): started with the right arguments, loading then ready,
  chat streamed through the built-in provider, stopped when Jix quit, an occupied port explained, an already-running server reused. Also the
  dashboard, palette, call graph, list filters and the new Settings section.

## Please run on the Windows PC (what could not be checked here)

1. `Setup Jix.bat`. Watch the plan it prints (GPU, model, context). GitHub (llama.cpp, Ghidra) and Adoptium URLs were **not reachable from the
   sandbox**: the llama.cpp asset is discovered from the release API at run time, but that exact path has never run. If it fails it says what to
   download by hand.
2. The arguments Jix passes to the real `llama-server`: `-m -c -ngl -np --host --port --jinja -a`. They are long-standing flags but the real
   binary has not seen them; if it rejects one, `File > Show Model Server Log` shows it and *Settings > Built-in model > Extra arguments* can
   work around it. (`-c` is context x parallel because llama-server divides it among slots.)
3. **Real tool calling with Qwen3 through `--jinja`**: tick *Agent mode* and run the three tasks in the model plan (entry-point callees, crypto
   strings, IOCTL handlers). Jix also understands calls written as `<tool_call>` text. Record with `--trace`.
4. Speed: tokens/s from `setup_jix.py --check`, and the time for a 25-function auto-annotation. If thinking makes it slow, set *Thinking: Off*.
5. Structured output with the real server: `bridge/llm_client.py` tries `json_object`+`schema`, then OpenAI-style `json_schema`, then plain JSON.
   Both llama-server forms are believed supported; only the first was seen working (llama-cpp-python).
6. Then the earlier checklist below (live Ghidra tests, first evaluation).

## Notes

- **MiniCPM5-1B tool-use GGUF** (suggested as a separate tool model) was read, not run: self-reported ToolACE numbers (74.7% exact arguments),
  custom `<function>` format, known filler after the call. Not used by default; worth an A/B only once the tool-calling conformance suite exists.
- Not built yet (still open): parallel annotation (`-np` > 1); the Reasoner->Coder orchestrator in the window.

---

# Handoff: auto-annotation, evaluation harness, driver tools, UI

Written in a cloud session with **no Ghidra and no model**. Everything here was run against fakes: an in-memory program that
enforces the real backend's rules, fake model servers (Ollama and OpenAI dialects), a fake of Ghidra's object model, and, for the
window, `jix.exe` under Wine against a fake bridge. Nothing has touched a real Ghidra or a real LLM. The checklist below is what to run
on the Windows machine.

## What was added

| Area | Files | Notes |
|---|---|---|
| Batch annotation | `bridge/autoannotate.py`, `annotate_service.py`, `annotate_cli.py`, `llm_client.py`, `naming.py` | Callees-first planner (iterative Tarjan), prompts with callee summaries, validated apply, dry run, resume, cancel, background job. Docs: `docs/annotation.md` |
| Evaluation | `bridge/evaluation/` (`truth`, `metrics`, `runner`, `report`, CLI), `eval_corpus/`, `tools/make_eval_corpus.py` | Answer key from JSON / nm / ELF / MSVC map / live program; grades, calibration, depth/size buckets, paired comparison with bootstrap CI. Docs: `docs/evaluation.md` |
| Driver tools | `bridge/ioctl.py`, `tables.py`, `diffing.py`; adapters in `ghidra_analysis.py` | `decode_ioctl`, `find_ioctls`, `find_function_tables`, `call_graph`, `function_fingerprints`; cross-build matching CLI. Docs: `docs/driver-tools.md` |
| MCP | `mcp_tools.py`, `mcp_server.py`, `mcp_extras.py` | Tools `auto_annotate*`, `get_annotation_queue`, driver tools; resources (`jix://report|notes|edits`); four prompts; `--llm-*` flags |
| In-app agent | `src/agent.c` | +3 tools (33 total) |
| Window | `src/main.c`, `annotate_ui.c`, `bookmarks.c` | Auto-annotate window with live progress, bookmarks (Ctrl+D, Marks tab, context menu), Analyze menu: IOCTLs, tables, imports, strings, call tree, reachable imports, hex dump |
| Security | `src/settings.c` | API key sealed with DPAPI on Windows; old plain files still read |
| Build / CI | `.github/workflows/ci.yml`, `release.yml`, `Makefile` | Python tests also on Windows; tag `v*` publishes a zip; `-lcrypt32` |
| Fixes | `bridge/workspace.py`, tests | Backslash is a path separator on every OS; `-lm` for C tests; a racy test fixed |

## What was verified here

- `python -m unittest discover -s tests`: 325 tests, 59 skipped (they need Ghidra/Windows). `python tests/run_c_tests.py` (ASan/UBSan),
  `tests/run_orch_tests.py`: all pass. `make` cross-compiles `jix.exe` with no warnings from new code.
- `jix.exe` under Wine + Xvfb against `tools/demo_stack.py` (real `ProgramManager`/`BridgeServer`, fake program and model): opened the
  Auto-annotate window, ran 25 functions with live progress, the list reloaded with the new names; Ctrl+D bookmarks, the Marks tab and
  the bookmark file; the new Analyze menu. The C unit tests were also built for Windows and run under Wine, which exercised the real
  DPAPI path (key absent from the file, round-trips).
- The evaluation corpus: `tests/test_eval_corpus.py` proves the stripped PE has no symbols or names and that the code at every
  answer-key address is byte-identical in the symbols build.

## Please run on the Windows machine

1. **The live Ghidra tests** (the ones that matter most): `.venv\Scripts\python -m unittest tests.test_ghidra_analysis_live -v`.
   New in it: `call_graph` agrees with `function_refs`; `find_ioctls`, `function_tables`, `function_fingerprints`, `decode_ioctl`
   run on a real PE; a dry-run annotation with a scripted model changes nothing. Then `tests.test_ghidra_live tests.test_mcp_live`
   (nothing existing should regress) and `make test`.
2. **A first real evaluation**, with your model: `python -m bridge.evaluation run --workspace eval_corpus --program printmon.exe
   --truth eval_corpus/printmon.truth.json --llm-model <model> -o eval-out`. Read `eval-out/eval.md`. If `matched` is low, the image
   base differs: `--truth-offset`. The numbers are the baseline every later change is compared to.
3. **A dry-run annotation on a real driver** from the window (*Analyze > Auto-annotate*, tick *Dry run*), then a real run of ~25
   functions, then *Edit > Undo Last Edit* a few times to check undo.
4. `python -m bridge.diffing` on two builds of one DLL (`docs/driver-tools.md`), starting with `--dry-run`.

### Ghidra API calls written from the documentation and never executed

(in addition to the list for the earlier analysis tools, all in `bridge/ghidra_analysis.py`)

- `Program.getDefaultPointerSize()`, `Memory.getBlocks()` with `isInitialized/isExecute/isOverlay/getSize/getStart`, and `_read_mem` on whole
  blocks (`function_tables`; a very large data block is skipped, up to 64 MB each).
- `Instruction.getMnemonicString()`, `getReferencesFrom()`, `Listing.getDataAt()` and `Data.hasStringValue()` (`function_fingerprints`).
- Instruction iteration `listing.getInstructions(True)` and `Scalar.getValue()/bitLength()` for 32-bit operands (`find_ioctls`; same pattern as
  `find_constants`).
- Every edit through the annotator saves the Ghidra project (`_save()` after each note/rename/comment): fine for hundreds of functions, check the
  speed on thousands.

## Behaviour worth a second look

- **Names are the model's.** The pipeline validates and gates them (generic names rejected, confidence floor, abstaining allowed) but cannot
  make a weak model good; the harness exists to tell you whether it is.
- **The no-model baseline is deliberately crude** (dominant import category, else words from a string). It is a floor, not a competitor.
- **Equivalence in scoring** uses a hand-written abbreviation and synonym table in `bridge/naming.py` (`release` = `free`, `cfg` = `config`).
  Extend it for your domain (printing terms) if grades look too strict or too generous; `tests/test_naming.py` shows the intent.
- **`find_ioctls` classification** reports codes with a vendor-range function code (0x800+) or a documented code. Plain small IOCTLs of a
  device type need `device_type` + `min_confidence=possible`, and can include ordinary numbers. The name table is small on purpose
  (only values that follow from `CTL_CODE`); no printer-specific names were invented.
- **Function matching across builds** is conservative and refuses identical twins; check the `--dry-run` list before applying.
- **Indirect calls are invisible** to the call graph, so functions reached only through tables get no callee summaries.

## Not done

- **The Reasoner -> Coder orchestrator is still not wired into the window.** It needs a worker thread and libcurl for Windows in the exe
  build (the exe has no HTTP client library); that needs a Windows build environment to verify, so it was left alone rather than shipped
  untested.
- COM interface recovery by known IIDs (no GUID table was written from memory: a wrong GUID would mislabel).
- Feeding table / IOCTL context into the annotation prompts; a UI for structures and signatures; PDB import for the answer key.
- A `LICENSE` file: that is your choice to make. The third-party code in `third_party/` (cJSON, Nuklear) carries its own licences.

## Suggested git steps

All of this is on `claude/brave-goldberg-kykqdd`. Review the diff by area (the commits are split that way), run the checklist above, then merge.
