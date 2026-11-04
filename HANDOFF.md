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
