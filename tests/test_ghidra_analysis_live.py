"""Exercises the deeper-analysis and type tools (bridge/ghidra_analysis.py) against a real Ghidra (PyGhidra).

Skipped unless PyGhidra is importable and a Ghidra install is found (GHIDRA_INSTALL_DIR, or a ghidra* folder in
~/Downloads). Run it with the Python that has PyGhidra, from the repository folder:

    .venv\\Scripts\\python -m unittest tests.test_ghidra_analysis_live -v

The sample is a copy of C:\\Windows\\System32\\hostname.exe. To run against another Windows binary (a printer driver DLL,
say) set JIX_SAMPLE to its path first; the tests only assume it is a normal PE file with some functions and imports.

These tests are the ones that matter most for the new tools: the Ghidra API calls in ghidra_analysis.py were written
against the documented API and could not be run where they were written.
"""

import glob
import os
import re
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))  # pyghidra.start() can change the cwd

try:
    import pyghidra  # noqa: F401

    HAVE_PYGHIDRA = True
except ImportError:
    HAVE_PYGHIDRA = False

from bridge import protocol as P  # noqa: E402


def find_ghidra():
    env = os.environ.get("GHIDRA_INSTALL_DIR")
    if env and Path(env, "Ghidra", "application.properties").is_file():
        return env
    pattern = str(Path.home() / "Downloads" / "ghidra*" / "**" / "Ghidra" / "application.properties")
    for hit in glob.glob(pattern, recursive=True):
        return str(Path(hit).parent.parent)
    return None


SAMPLE = Path(os.environ.get("JIX_SAMPLE") or Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "hostname.exe")
GHIDRA = find_ghidra() if HAVE_PYGHIDRA else None


@unittest.skipUnless(HAVE_PYGHIDRA and GHIDRA and SAMPLE.is_file(), "needs PyGhidra, a Ghidra install and a sample PE file (JIX_SAMPLE)")
class GhidraAnalysisLiveTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.environ["GHIDRA_INSTALL_DIR"] = GHIDRA
        import pyghidra as pg

        pg.start()
        from bridge.__main__ import make_opener
        from bridge.workspace import ProgramManager

        cls.tmp = tempfile.mkdtemp(prefix="jix_analysis_live_")
        ws = Path(cls.tmp, "ws")
        ws.mkdir()
        shutil.copy(SAMPLE, ws / SAMPLE.name)
        cls.mgr = ProgramManager(make_opener(pg, Path(cls.tmp, "proj"), True))
        cls.m = cls.mgr.methods()
        cls.m["workspace_open"]({"path": str(ws)})
        cls.m["workspace_open_program"]({"path": SAMPLE.name})
        st = {}
        for _ in range(1200):
            st = cls.m["workspace_status"]({})
            if st["state"] != "loading":
                break
            time.sleep(0.5)
        if st.get("state") != "ready":
            raise RuntimeError(f"program did not load: {st}")

    @classmethod
    def tearDownClass(cls):
        cls.mgr.close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def call(self, method, **params):
        return self.m[method](params)

    def fails(self, method, code=None, **params):
        with self.assertRaises(P.BridgeError) as cm:
            self.call(method, **params)
        if code is not None:
            self.assertEqual(cm.exception.code, code)
        return cm.exception.message

    def a_function(self, min_size=40):
        rows = self.call("list_functions", limit=500)["functions"]
        return next(r for r in rows if not r["thunk"] and not r["external"] and r["size"] >= min_size)

    def entry(self):
        exports = self.call("list_exports", limit=200)["exports"]
        self.assertTrue(exports, "the sample has no entry point")
        return next((e for e in exports if e["name"].lower() == "entry"), exports[0])

    def test_driver_tools_run_on_a_real_program(self):
        r = self.call("find_ioctls", time_budget_s=20)
        self.assertGreater(r["scanned"], 0)
        for e in r["ioctls"]:
            self.assertIn(e["confidence"], ("known", "likely"))
        t = self.call("function_tables", time_budget_s=20)
        self.assertIn(t["pointer_size"], (4, 8))
        for tab in t["tables"]:
            self.assertGreaterEqual(tab["distinct_targets"], 2)
        fp = self.call("function_fingerprints", limit=20)
        self.assertGreater(fp["count"], 0)
        self.assertEqual(fp["functions"][0]["hash"], self.call("function_fingerprints", limit=1)["functions"][0]["hash"])
        self.assertEqual(self.call("decode_ioctl", value="0x222000")["device_name"], "UNKNOWN")

    # -- call graph -----------------------------------------------------------------------------------------------------

    def test_whole_program_call_graph_agrees_with_per_function_callees(self):
        g = self.call("call_graph", limit=400)
        self.assertGreater(g["total"], 0)
        self.assertEqual(g["offset"], 0)
        addrs = {f["address"] for f in g["functions"]}
        self.assertTrue(all(not f["external"] for f in g["functions"]))
        # every edge points at a function the program has, and a sample of functions agrees with get_callees
        known = {f["address"] for f in self.call("list_functions", limit=500)["functions"]}
        for f in g["functions"]:
            for c in f["callees"]:
                self.assertIn(c, known | addrs, f"{f['name']} -> {c}")
        for f in [f for f in g["functions"] if f["callees"]][:5]:
            direct = {r["address"] for r in self.call("function_refs", function=f["address"], direction="callees", limit=200)["functions"]
                      if not r["address"].startswith("EXTERNAL")}
            self.assertTrue(set(f["callees"]) <= direct | addrs, f["name"])
        second = self.call("call_graph", offset=1, limit=2)
        self.assertEqual(second["functions"][0]["address"], g["functions"][1]["address"])

    def test_batch_annotation_dry_run_with_a_scripted_model_changes_nothing(self):
        from bridge import autoannotate as A

        class Llm:
            requests = prompt_tokens = completion_tokens = 0

            def chat(self, messages, json_mode=False, max_tokens=None, schema=None):
                from bridge.llm_client import Reply
                return Reply(text='{"name": "probe_function", "confidence": 0.9, "summary": "Probe."}')

        caller = type("C", (), {"call": lambda self, m, p: self_m[m](p)})()
        self_m = self.m
        before = self.call("journal_list", limit=1)["total"]
        res = A.Annotator(caller, Llm(), A.AnnotateConfig(apply=False, max_functions=3, min_size=16)).run()
        self.assertEqual(res["stopped"], "finished")
        self.assertGreaterEqual(res["counts"]["proposed"] + res["counts"]["skipped"] + res["counts"]["abstained"], 1)
        self.assertEqual(self.call("journal_list", limit=1)["total"], before)

    def test_reachable_imports_from_the_entry_point(self):
        e = self.entry()
        r = self.call("reachable_imports", function=e["address"], max_depth=8)
        self.assertEqual(r["root"]["address"], e["address"])
        self.assertGreater(r["functions_explored"], 0)
        for x in r["imports"]:
            self.assertTrue({"name", "library", "category", "depth", "via"} <= set(x))
            self.assertEqual(x["via"][0]["name"], r["root"]["name"])

    def test_a_reachable_import_has_a_call_path_from_the_entry_point(self):
        e = self.entry()
        r = self.call("reachable_imports", function=e["address"], max_depth=8, limit=100)
        if not r["imports"]:
            self.skipTest("no import is reachable from the entry point in this sample")
        target = r["imports"][0]
        p = self.call("call_paths", source=e["address"], target=target["name"], max_depth=10)
        self.assertTrue(p["paths"], f"reachable_imports found {target['name']} but call_paths did not")
        path = p["paths"][0]
        self.assertEqual(path[0]["address"], e["address"])
        self.assertTrue(path[-1]["external"])
        self.assertEqual(path[-1]["name"], target["name"])
        self.assertEqual(len(path) - 1, target["depth"])  # both search for the shortest chain

    def test_call_paths_between_functions_and_errors(self):
        f = self.a_function()
        same = self.call("call_paths", source=f["address"], target=f["address"])
        self.assertEqual(len(same["paths"][0]), 1)
        self.fails("call_paths", P.NOT_FOUND, source="no_such_function_zz", target=f["address"])
        imports = self.call("list_imports", limit=1)["imports"]
        if imports:
            self.fails("call_paths", P.INVALID_PARAMS, source=imports[0]["name"], target=f["address"])

    def test_call_tree_both_directions(self):
        e = self.entry()
        t = self.call("call_tree", function=e["address"], depth=3, max_nodes=60)
        self.assertEqual(t["lines"][0]["level"], 0)
        self.assertEqual(t["lines"][0]["node"]["address"], e["address"])
        callers = self.call("call_tree", function=e["address"], direction="callers", depth=2)
        self.assertEqual(callers["lines"][0]["node"]["address"], e["address"])
        self.fails("call_tree", P.INVALID_PARAMS, function=e["address"], direction="up")

    # -- triage ---------------------------------------------------------------------------------------------------------

    def test_dangerous_calls_shape(self):
        r = self.call("dangerous_calls", limit=50, max_decompile=10)
        self.assertEqual(r["offset"], 0)
        for g in r["rows"]:
            self.assertTrue({"api", "category", "severity", "function", "sites", "calls", "risk", "assessed"} <= set(g))
            self.assertTrue(all(re.fullmatch(r"0x[0-9a-f]+", s) for s in g["sites"]))
            self.assertTrue(0 <= g["risk"] <= 3)
            self.assertEqual(len(g["sites"]), len(set(g["sites"])), f"{g['api']}: a call site is listed twice")  # stubs are referenced twice
        risks = [g["risk"] for g in r["rows"]]
        self.assertEqual(risks, sorted(risks, reverse=True))  # worst first
        self.fails("dangerous_calls", P.INVALID_PARAMS, category="nonsense")

    def test_dangerous_calls_finds_known_imports_when_the_sample_has_them(self):
        imports = {i["name"].lower() for i in self.call("list_imports", limit=200)["imports"]}
        risky = [n for n in imports if re.sub(r"[aw]$", "", n.lstrip("_")) in ("strcpy", "lstrcpy", "strcat", "lstrcat", "wcscpy", "sprintf", "wsprintf", "memcpy", "system")]
        if not risky:
            self.skipTest("the sample imports none of the usual risky functions")
        apis = {g["api"].lower() for g in self.call("dangerous_calls", limit=200, show_code=False)["rows"]}
        self.assertTrue(apis & set(risky), f"imports {risky} are present but no group was reported (got {apis})")

    def test_search_code_slices(self):
        r = self.call("search_code", query="return", max_functions=15)
        self.assertGreater(r["scanned"], 0)
        self.assertLessEqual(r["scanned"], 15)
        for m in r["matches"]:
            self.assertTrue(all("return" in h["text"].lower() for h in m["hits"]))
        if r["next_start"] is not None:
            more = self.call("search_code", query="return", start=r["next_start"], max_functions=5)
            self.assertEqual(more["start"], r["next_start"])
        self.fails("search_code", P.INVALID_PARAMS, query="a*b*c*d*e")

    def test_find_constants(self):
        r = self.call("find_constants", preset="crypto", limit=5)
        self.assertGreater(r["scanned"], 0)
        some = self.call("find_constants", value="1", limit=3)  # the number 1 is used everywhere
        self.assertTrue(some["matches"])
        self.assertTrue(re.fullmatch(r"0x[0-9a-f]+", some["matches"][0]["address"]))
        self.assertEqual(some["matches"][0]["label"], "0x1")
        f = self.a_function()
        scoped = self.call("find_constants", value="0", function=f["address"], limit=50)
        for hit in scoped["matches"]:
            self.assertEqual(hit["function"]["address"], f["address"])
        self.fails("find_constants", P.INVALID_PARAMS)  # neither value nor preset
        self.fails("find_constants", P.INVALID_PARAMS, value="1", preset="crypto")
        self.fails("find_constants", P.INVALID_PARAMS, value="not a number")

    def test_find_bytes(self):
        r = self.call("find_bytes", pattern="4d 5a", limit=5)  # 'MZ': the DOS header is in the program's memory
        self.assertTrue(r["matches"], "no MZ header found in memory")
        base = int(self.call("pe_info")["image_base_in_ghidra"], 16)
        self.assertIn(base, [int(m["address"], 16) for m in r["matches"]])  # the DOS header sits at the image base
        wild = self.call("find_bytes", pattern="4d ?? 90", limit=2)
        self.assertIn("complete", wild)
        self.assertIn("matches", self.call("find_bytes", preset="crypto", limit=3))
        self.fails("find_bytes", P.INVALID_PARAMS, pattern="4d")  # needs two exact bytes
        self.fails("find_bytes", P.INVALID_PARAMS)

    # -- program facts --------------------------------------------------------------------------------------------------

    def test_memory_map(self):
        r = self.call("memory_map")
        self.assertTrue(r["blocks"])
        names = {b["name"].lower() for b in r["blocks"]}
        self.assertTrue(any(n in names for n in (".text", "text", "code")), names)
        text = next(b for b in r["blocks"] if b["execute"])
        self.assertTrue(text["read"] and text["initialized"])
        self.assertGreater(text["size"], 0)
        self.assertTrue(0 < text.get("entropy", 5) < 8)
        no_entropy = self.call("memory_map", entropy=False)
        self.assertTrue(all("entropy" not in b for b in no_entropy["blocks"]))

    def test_pe_info(self):
        r = self.call("pe_info")
        self.assertIn(r["format"], ("PE32", "PE32+"))
        self.assertIn(r["machine"], ("x86", "x64", "ARM64", "ARMv7 (Thumb-2)"))
        self.assertTrue(r["sections"])
        self.assertTrue(any(s["execute"] for s in r["sections"]))
        self.assertIsInstance(r["warnings"], list)
        if SAMPLE.suffix.lower() == ".exe":
            self.assertFalse(r["is_dll"])
        elif SAMPLE.suffix.lower() == ".dll":
            self.assertTrue(r["is_dll"])
        entry = self.entry()
        if entry["name"].lower() == "entry":
            base = int(r["image_base_in_ghidra"], 16)
            self.assertEqual(base + r["entry_rva"], int(entry["address"], 16))  # the PE header agrees with what Ghidra found

    # -- types ----------------------------------------------------------------------------------------------------------

    def test_get_type(self):
        t = self.call("get_type", name="int")
        self.assertEqual(t["size"], 4)
        self.assertEqual(self.call("get_type", name="uint")["size"], 4)
        self.assertEqual(self.call("get_type", name="char *")["size"], 1)  # the base type is described
        msg = self.fails("get_type", P.NOT_FOUND, name="NoSuchTypeAnywhere")
        self.assertIn("no type named", msg)
        self.fails("get_type", P.INVALID_PARAMS, name="int;drop")

    def test_create_struct_get_type_and_undo(self):
        r = self.call("create_struct", name="JixTestStruct", fields="uint magic; ushort version; @0x10 char name[16]; void *next", source="user")
        self.addCleanup(lambda: self._remove_struct("JixTestStruct"))
        layout = {f["name"]: (f["offset"], f["length"]) for f in r["fields"]}
        self.assertEqual(layout["magic"], ("0x0", 4))
        self.assertEqual(layout["version"], ("0x4", 2))
        self.assertEqual(layout["name"], ("0x10", 16))
        self.assertEqual(layout["next"][0], "0x20")
        self.assertEqual(r["size"], 0x20 + layout["next"][1])
        t = self.call("get_type", name="JixTestStruct")
        self.assertEqual((t["kind"], t["size"]), ("struct", r["size"]))
        by_name = {f["name"]: f for f in t["fields"] if f["name"]}
        self.assertEqual((by_name["magic"]["offset"], by_name["name"]["offset"], by_name["name"]["length"]), (0, 0x10, 16))
        self.fails("create_struct", P.INVALID_PARAMS, name="JixTestStruct", fields="int a")  # exists already
        self.fails("create_struct", P.INVALID_PARAMS, name="JixOverlap", fields="int a; @2 int b")
        self.fails("create_struct", P.NOT_FOUND, name="JixBadType", fields="NoSuchTypeAnywhere x")
        self.fails("create_struct", P.INVALID_PARAMS, name="bad name", fields="int a")
        undone = self.call("journal_undo", id=r["journal_id"])
        self.assertEqual(undone["kind"], "create_struct")
        self.fails("get_type", P.NOT_FOUND, name="JixTestStruct")
        self.fails("journal_undo", P.INVALID_PARAMS, id=r["journal_id"])  # already undone

    def _remove_struct(self, name):
        try:
            self.call("get_type", name=name)
        except P.BridgeError:
            return
        for e in self.call("journal_list", limit=50)["entries"]:
            if e["kind"] == "create_struct" and e["new"] == name and not e["undone"]:
                self.call("journal_undo", id=e["id"])

    def test_set_signature_journal_and_undo(self):
        f = self.a_function()
        before = self.call("analyze_function", function=f["address"])["signature"]
        r = self.call("set_signature", function=f["address"], signature="int __stdcall jix_ignored_name(void *jix_ctx, uint jix_len)", source="user")
        self.assertTrue(r["name_ignored"])
        self.assertIn("jix_ctx", r["new"])
        self.assertIn("jix_len", r["new"])
        self.assertIn("void *", r["new"])
        after = self.call("analyze_function", function=f["address"])["signature"]
        self.assertIn("jix_ctx", after)
        self.assertEqual(self.call("analyze_function", function=f["address"])["name"], f["name"])  # the name is left alone
        code = self.call("decompile", function=f["address"], no_cache=True)["code"]
        self.assertIn("jix_ctx", code)
        # a hand-set signature is protected in safe mode
        msg = self.fails("set_signature", P.INVALID_PARAMS, function=f["address"], signature="void g(void)", only_if_default=True)
        self.assertIn("needs approval", msg)
        entry = next(e for e in self.call("journal_list", limit=20)["entries"] if e["id"] == r["journal_id"])
        self.assertEqual((entry["kind"], entry["undone"]), ("set_signature", False))
        undone = self.call("journal_undo", id=r["journal_id"])
        self.assertEqual(undone["kind"], "set_signature")
        self.assertNotIn("jix_ctx", self.call("analyze_function", function=f["address"])["signature"])
        self.assertEqual(self.call("analyze_function", function=f["address"])["signature"].count(","), before.count(","))

    def test_set_signature_rejections(self):
        f = self.a_function()
        for bad in ("not a prototype", "int f(int a;)", "int f(int (*cb)(int))"):
            self.fails("set_signature", P.INVALID_PARAMS, function=f["address"], signature=bad)
        self.fails("set_signature", P.NOT_FOUND, function=f["address"], signature="NoSuchTypeAnywhere f(void)")
        self.fails("set_signature", P.INVALID_PARAMS, function=f["address"], signature="int __weirdcall f(void)")
        imports = self.call("list_imports", limit=1)["imports"]
        if imports:
            self.fails("set_signature", None, function=imports[0]["name"], signature="void f(void)")

    def test_retype_variable_and_undo(self):
        f = self.a_function(min_size=80)
        code = self.call("decompile", function=f["address"], no_cache=True)["code"]
        candidates = re.findall(r"\b([iu]Var\d+|[iu]Stack_[0-9a-f]+|param_\d+|local_[0-9a-f]+)\b", code)
        if not candidates:
            self.skipTest("no suitable variable in the first large function of this sample")
        done = None
        for var in dict.fromkeys(candidates):
            for new_type in ("uint", "int"):
                try:
                    done = self.call("retype_variable", function=f["address"], variable=var, type=new_type, source="user")
                    break
                except P.BridgeError as e:  # a size mismatch (Ghidra refuses) or a variable the decompiler has since merged: try the next
                    last = e.message
            if done:
                break
        if not done:
            self.skipTest(f"Ghidra refused every retype attempt on this sample ({last})")
        self.assertEqual(done["variable"], var)
        entry = next(e for e in self.call("journal_list", limit=20)["entries"] if e["id"] == done["journal_id"])
        self.assertEqual(entry["kind"], "retype_variable")
        undone = self.call("journal_undo", id=done["journal_id"])
        self.assertEqual(undone["kind"], "retype_variable")
        self.fails("retype_variable", P.NOT_FOUND, function=f["address"], variable="no_such_variable", type="int")
        self.fails("retype_variable", P.INVALID_PARAMS, function=f["address"], variable=var, type="int;")

    def test_undoing_a_signature_edit_makes_the_signature_automatic_again(self):
        """Applying a prototype marks the signature as set by hand; undo must put the old state back, or safe mode would
        refuse to touch the function ever again."""
        prog = self.mgr._backend._program
        f = self.a_function()
        func = prog.getFunctionManager().getFunctionAt(prog.getAddressFactory().getAddress(f["address"]))
        before = str(func.getSignatureSource())
        if before not in ("DEFAULT", "ANALYSIS"):
            self.skipTest(f"the first function of this sample already has a {before} signature")
        r = self.call("set_signature", function=f["address"], signature="int jix_undo_src(void *a)", source="user")
        self.assertNotIn(str(func.getSignatureSource()), ("DEFAULT", "ANALYSIS"))
        self.call("journal_undo", id=r["journal_id"])
        self.assertEqual(str(func.getSignatureSource()), before)
        again = self.call("set_signature", function=f["address"], signature="int jix_again(void *a)", source="agent-auto", only_if_default=True)
        self.addCleanup(lambda: self.call("journal_undo", id=again["journal_id"]))

    def test_retype_refuses_a_type_of_a_different_size(self):
        f = self.a_function(min_size=80)
        code = self.call("decompile", function=f["address"], no_cache=True)["code"]
        refused = False
        for var in dict.fromkeys(re.findall(r"\b([iu]Var\d+|param_\d+|local_[0-9a-f]+)\b", code)):
            try:
                done = self.call("retype_variable", function=f["address"], variable=var, type="char", source="user")
            except P.BridgeError as e:
                if e.code == P.INVALID_PARAMS and "same size" in e.message:
                    refused = True
                    break
                continue
            self.call("journal_undo", id=done["journal_id"])
            if done["old_type"] not in ("char", "uchar", "bool", "undefined1", "byte"):
                self.fail(f"{var} was {done['old_type']} and was retyped to a 1-byte type without a complaint")
        if not refused:
            self.skipTest("no variable bigger than one byte was found in the first large function of this sample")

    def test_tool_call_gives_the_in_app_agent_the_same_text_as_the_mcp_server(self):
        """The window's agent calls the analysis tools through tool_call; check the real chain on a real program."""
        r = self.call("tool_call", tool="get_pe_info", arguments={})
        self.assertFalse(r["edit"])
        self.assertIn("Sections:", r["text"])
        r = self.call("tool_call", tool="get_memory_map", arguments={})
        self.assertIn("memory blocks", r["text"])
        e = self.entry()
        r = self.call("tool_call", tool="reachable_imports", arguments={"function": e["address"], "limit": 5})
        self.assertIn("library functions reachable from", r["text"])
        r = self.call("tool_call", tool="create_struct", arguments={"name": "JixToolCallProbe", "fields": "uint magic; ushort v"})
        self.assertTrue(r["edit"])
        self.assertIn("Created structure JixToolCallProbe", r["text"])
        entry = next(x for x in self.call("journal_list", limit=20)["entries"] if x["new"] == "JixToolCallProbe")
        self.assertEqual(entry["source"], "agent")  # the edit history says the AI did it
        self.call("journal_undo", id=entry["id"])
        self.assertIn("no type named", self.fails("get_type", P.NOT_FOUND, name="JixToolCallProbe"))
        self.assertIn("is not a tool", self.fails("tool_call", P.INVALID_PARAMS, tool="rename_function", arguments={}))
        self.assertIn("signature", self.fails("tool_call", P.INVALID_PARAMS, tool="set_function_signature", arguments={"function": "x"}))

    def test_report_names_the_new_edit_kinds(self):
        f = self.a_function()
        r = self.call("set_signature", function=f["address"], signature="void jix_report_test(void)", source="user")
        self.addCleanup(lambda: self.call("journal_undo", id=r["journal_id"]))
        self.assertIn("changed signature", self.call("report")["markdown"])


if __name__ == "__main__":
    unittest.main()
