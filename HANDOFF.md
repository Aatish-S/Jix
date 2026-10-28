# Handoff: deeper-analysis and type tools

Written in a cloud session with no Ghidra, so the Ghidra-facing parts are **untested against a real Ghidra**. Everything
else was run. Please run the verification below on the Windows machine before merging.

## What was added

13 MCP tools (all in the stdio MCP server; documented in `docs/mcp.md`):

| Group | Tools | Edit level |
|---|---|---|
| Call graph | `find_call_paths`, `get_call_tree`, `reachable_imports` | read-only |
| Scans | `scan_dangerous_calls`, `search_code`, `find_constants`, `find_bytes` | read-only |
| Program facts | `get_memory_map`, `get_pe_info`, `get_type` | read-only |
| Type edits | `set_function_signature`, `create_struct` | `--edits safe` (signature only if still automatic) |
| | `retype_variable` | `--edits all` |

Type edits are written to the existing edit journal and undone by the existing `undo_edit` / `journal_undo`.

### Files

New (pure Python, no Ghidra): `bridge/graph.py` (BFS paths, call tree, reachability), `bridge/triage.py` (API categories,
dangerous-call rules and argument assessment, constant/byte presets, pattern parsing, entropy), `bridge/ctypes_parse.py`
(type / prototype / struct-field parsing and layout), `bridge/pe.py` (PE header, sections, directories, version info, PDB path).

New (needs Ghidra): `bridge/ghidra_analysis.py` (`AnalysisMixin`, mixed into `GhidraBackend`).

Changed: `bridge/ghidra_backend.py` (mixin, `methods()`, undo of the three new edit kinds, report labels, cache clearing after
edits), `bridge/workspace.py` (new methods routed to the open program), `bridge/mcp_tools.py` (tool definitions and
renderers), `bridge/mcp_server.py` (edit policy for `set_function_signature`, instructions text), `README.md`,
`docs/mcp.md`.

Tests: `tests/test_analysis_core.py` (46 tests), `tests/test_analysis_adapter.py` (22, fake Ghidra object model),
new class `AnalysisToolsTest` in `tests/test_mcp_server.py`, and `tests/test_ghidra_analysis_live.py` (17, real Ghidra).

## Verified in the cloud session

- `python -m unittest tests.test_analysis_core tests.test_analysis_adapter tests.test_mcp_server` : all pass (46 + 22 + 48).
- The whole Python suite (`python -m unittest discover -s tests`): 189 tests, 53 skipped (they need Ghidra/Windows).
  `test_reasoner` could not be imported (no `fastapi` installed in the cloud session; unrelated). `test_workspace.
  test_path_must_stay_inside_workspace` fails on Linux **with or without these changes** (it feeds a backslash path).
- Not run: the C build / C tests (`make test`), any Ghidra code, any real model.

## Please verify on the Windows machine

1. `.venv\Scripts\python -m unittest tests.test_ghidra_analysis_live -v` : the important one. It copies
   `hostname.exe` into a scratch workspace; set `JIX_SAMPLE` to a printer DLL (or any other PE) to test on your own binary.
   Anything failing here is most likely one of the Ghidra API calls listed below.
2. `.venv\Scripts\python -m unittest tests.test_ghidra_live tests.test_mcp_live -v` : make sure nothing existing regressed
   (the backend base class and `journal_undo` were touched).
3. `make test` : unchanged C code, but confirm.
4. By hand through an MCP client (or `npx @modelcontextprotocol/inspector`): `get_pe_info`, `reachable_imports` on an entry
   point, `find_call_paths` entry -> some import, `scan_dangerous_calls`, then `create_struct` + `retype_variable` +
   `set_function_signature` + `undo_edit` on a scratch copy of a real binary.

### Ghidra API calls written from the documentation and never executed

If a live test fails, look here first (all in `bridge/ghidra_analysis.py`):

- `Function.getThunkedFunction(True)`, `getFunctionThunkAddresses(True)` (falls back to no argument)
- `Memory.findBytes(start, end, bytes, masks, True, monitor)` and the `jpype.JArray(jpype.JByte)` conversion (`find_bytes`)
- `DataTypeManager.findDataTypes(name, ArrayList)`, `BuiltInDataTypeManager.getDataTypeManager()` (type lookup)
- `ApplyFunctionSignatureCmd(addr, FunctionDefinitionDataType, SourceType.USER_DEFINED).applyTo(program)`,
  `FunctionDefinitionDataType.setArguments / setVarArgs / setCallingConvention`, `ParameterDefinitionImpl`
- `HighFunctionDBUtil.updateDBVariable(symbol, None, dataType, source)` for retyping (rename already used the name form)
- `StructureDataType(CategoryPath.ROOT, name, size)`, `replaceAtOffset`, `dtm.addDataType`, `dtm.remove(dt, monitor)`
- `Function.getSignatureSource()` string values (`DEFAULT` / `ANALYSIS` are treated as "still automatic")
- `Instruction.getScalar(i)`, `Scalar.getValue()` / `bitLength()` (`find_constants`)

### Behaviour worth a second look

- **Call graph** follows direct calls only (indirect calls through pointers/vtables are invisible) and treats import stubs
  (`jmp [IAT]` thunks) as transparent. On a real PE check that `reachable_imports` and `get_callers` agree.
- **`scan_dangerous_calls` risk scores** are heuristics from the decompiled call line (`bridge/triage.py`, `assess_call`).
  Expect false positives; the rule table (`DANGEROUS`) is easy to extend.
- **Signature undo** re-applies the old prototype from text. Exotic old types (templates, function pointers) cannot be restored
  automatically and the undo says so instead of guessing.
- `search_code` and the scans hold the same lock as the decompiler: each has a time budget (default 20-25 s) and reports
  where to continue, but a long scan still delays other requests meanwhile.

## Not done (deliberately)

- The in-app C agent (`src/agent.c`) does not offer these tools; only the MCP server does.
- Batch / leaf-first auto-annotation mode, printer-driver specific tools (IOCTL / dispatch-table / COM-interface recovery),
  and the evaluation harness (ground-truth scoring against symbols) were discussed but are not part of this change.

## Suggested git steps

```
git checkout -b feature/analysis-tools
git add -A
git commit -m "Add call-graph, triage, PE and type tools to the MCP server"
git push -u origin feature/analysis-tools
```
