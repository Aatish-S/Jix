"""The Ghidra adapters in bridge/ghidra_analysis.py, run against a tiny fake of Ghidra's object model (no Ghidra needed).

The fake models just what the call-graph code touches: functions with callees, thunks that jump to external functions,
imports that are used through labels (as in a PE import table), and canned decompiler text. It cannot prove the real Ghidra
API calls are right (test_ghidra_analysis_live.py does that); it proves the logic around them.
"""

import sys
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from bridge import protocol as P  # noqa: E402
from bridge.ghidra_analysis import AnalysisMixin  # noqa: E402


class Addr:
    def __init__(self, off):
        self.off = off

    def getOffset(self):
        return self.off


class NS:
    def isGlobal(self):
        return True


class Body:
    def __init__(self, n):
        self.n = n

    def getNumAddresses(self):
        return self.n


class FFunc:
    def __init__(self, world, name, off, external=False, thunk_of=None, size=40):
        self.world, self.name, self.off, self.external, self.thunk_of, self.size = world, name, off, external, thunk_of, size
        self.calls = []
        world.funcs.append(self)
        world.by_off[off] = self

    def isThunk(self):
        return self.thunk_of is not None

    def getThunkedFunction(self, recursive):
        f = self.thunk_of
        while recursive and f is not None and f.thunk_of is not None:
            f = f.thunk_of
        return f

    def isExternal(self):
        return self.external

    def getName(self):
        return self.name

    def getEntryPoint(self):
        return Addr(self.off)

    def getParentNamespace(self):
        return NS()

    def getBody(self):
        return Body(self.size)

    def getCalledFunctions(self, mon):
        return set(self.calls)

    def getCallingFunctions(self, mon):
        return {f for f in self.world.funcs if self in f.calls}

    def getFunctionThunkAddresses(self, recursive=True):
        return [Addr(t.off) for t in self.world.funcs if t.thunk_of is self]


class Sym:
    def __init__(self, name, lib, callers):
        self.name, self.lib, self.callers = name, lib, callers  # callers: functions that reference the import

    def isExternal(self):
        return True

    def getName(self):
        return self.name


class World:
    def __init__(self):
        self.funcs, self.by_off, self.syms = [], {}, []


def make_world():
    w = World()
    main = FFunc(w, "main", 0x1000)
    parse = FFunc(w, "parse", 0x2000)
    log = FFunc(w, "log", 0x3000)
    copy_in = FFunc(w, "copy_in", 0x4000)
    ext_printf = FFunc(w, "printf", 0xE000, external=True)
    t_printf = FFunc(w, "printf", 0x5000, thunk_of=ext_printf, size=6)
    orphan = FFunc(w, "orphan", 0x6000)
    main.calls = [parse, log]
    parse.calls = [copy_in]
    copy_in.calls = [parse]  # recursion
    log.calls = [t_printf]  # calls printf through a stub
    w.syms = [Sym("strcpy", "msvcrt.dll", [copy_in]), Sym("CreateFileW", "KERNEL32.DLL", [parse]), Sym("printf", "msvcrt.dll", [t_printf])]
    return w


class FakeTable:
    def __init__(self, w):
        self.w = w

    def getSymbols(self, name):
        return [s for s in self.w.syms if s.name == name]


class FakeFunctionManager:
    def __init__(self, w):
        self.w = w

    def getFunctionAt(self, addr):
        return self.w.by_off.get(addr.getOffset())


class FakeProgram:
    def __init__(self, w):
        self.w = w

    def getFunctionManager(self):
        return FakeFunctionManager(self.w)

    def getSymbolTable(self):
        return FakeTable(self.w)


class FakeBackend(AnalysisMixin):
    """The helpers GhidraBackend normally provides, over the fake world."""

    def __init__(self, w):
        self.w = w
        self._lock = threading.RLock()
        self._dummy_monitor = None
        self._program = FakeProgram(w)
        self.code = {}
        self.decompiled = []
        self._init_analysis()

    def _gfunc(self, off):
        return self.w.by_off.get(off)

    def _get_import_index(self):
        return sorted(((s.lib, s.name, s) for s in self.w.syms), key=lambda r: (r[0].lower(), r[1]))

    def _label_callers(self, sym):
        return {f.off: f for f in sym.callers}

    def _functions_named(self, name):
        return [f for f in self.w.funcs if f.name == name]

    def _label_named(self, name):
        return next((s for s in self.w.syms if s.name == name), None)

    def _resolve_ref(self, text):
        text = text.strip()
        found = [f for f in self.w.funcs if f.name == text or (text.startswith("0x") and f.off == int(text, 16))]
        if not found:
            raise P.BridgeError(P.NOT_FOUND, f"no function named {text!r}")
        return found[0]

    def _row(self, f):
        return {"name": f.name, "address": f"0x{f.off:08x}"}

    def _get_function_index(self):
        return [{"name": f.name, "namespace": "", "address": f"0x{f.off:08x}", "size": f.size, "external": f.external, "thunk": f.isThunk()}
                for f in self.w.funcs]

    def _code_text(self, off):
        self.decompiled.append(off)
        return self.code.get(off)

    def _raw_sites_to_symbol(self, sym):
        return [(f.off + 0x10 + i, f) for i, f in enumerate(sym.callers)]

    def _raw_sites_to_function(self, func):
        return [(f.off + 0x20, f) for f in self.w.funcs if func in f.calls]


def names(path):
    return [n["name"] for n in path]


class CallGraphTest(unittest.TestCase):
    def setUp(self):
        self.b = FakeBackend(make_world())

    def test_path_to_an_internal_function(self):
        r = self.b.call_paths({"source": "main", "target": "copy_in"})
        self.assertEqual([names(p) for p in r["paths"]], [["main", "parse", "copy_in"]])
        self.assertEqual((r["source"]["name"], r["target"]["address"]), ("main", "0x00004000"))
        self.assertFalse(r["truncated"])

    def test_path_to_an_import_used_through_a_label(self):
        r = self.b.call_paths({"source": "main", "target": "strcpy"})
        self.assertEqual([names(p) for p in r["paths"]], [["main", "parse", "copy_in", "strcpy"]])
        last = r["paths"][0][-1]
        self.assertTrue(last["external"])
        self.assertEqual(last["library"], "msvcrt.dll")

    def test_stubs_are_transparent(self):
        r = self.b.call_paths({"source": "main", "target": "printf"})
        self.assertEqual([names(p) for p in r["paths"]], [["main", "log", "printf"]])  # not main -> log -> stub -> printf
        self.assertTrue(r["paths"][0][-1]["external"])

    def test_no_path_is_reported_as_exhaustive(self):
        r = self.b.call_paths({"source": "main", "target": "orphan"})
        self.assertEqual((r["paths"], r["reason"]), ([], None))
        r = self.b.call_paths({"source": "orphan", "target": "strcpy"})
        self.assertEqual(r["paths"], [])

    def test_depth_limit_is_reported(self):
        r = self.b.call_paths({"source": "main", "target": "strcpy", "max_depth": 2})
        self.assertEqual((r["paths"], r["reason"]), ([], "depth limit"))

    def test_same_function(self):
        r = self.b.call_paths({"source": "parse", "target": "parse"})
        self.assertEqual([names(p) for p in r["paths"]], [["parse"]])

    def test_bad_inputs(self):
        with self.assertRaises(P.BridgeError):
            self.b.call_paths({"source": "CreateFileW", "target": "main"})  # an import has no code to follow
        with self.assertRaises(P.BridgeError) as cm:
            self.b.call_paths({"source": "nosuch", "target": "main"})
        self.assertEqual(cm.exception.code, P.NOT_FOUND)
        with self.assertRaises(P.BridgeError):
            self.b.call_paths({"source": "main"})

    def test_call_tree_callees_with_recursion_and_imports(self):
        r = self.b.call_tree({"function": "main", "depth": 4})
        lines = [(ln["level"], ln["node"]["name"], ln["flag"]) for ln in r["lines"]]
        self.assertEqual(lines[0], (0, "main", ""))
        self.assertIn((1, "parse", ""), lines)
        self.assertIn((2, "copy_in", ""), lines)
        self.assertIn((3, "parse", "cycle"), lines)
        self.assertIn((3, "strcpy", ""), lines)  # imports used through labels are callees too
        self.assertIn((2, "printf", ""), lines)

    def test_call_tree_callers_of_an_import(self):
        r = self.b.call_tree({"function": "strcpy", "direction": "callers", "depth": 4})
        self.assertEqual([ln["node"]["name"] for ln in r["lines"][:3]], ["strcpy", "copy_in", "parse"])
        with self.assertRaises(P.BridgeError):
            self.b.call_tree({"function": "main", "direction": "sideways"})

    def test_reachable_imports_with_chain_and_categories(self):
        r = self.b.reachable_imports({"function": "main"})
        by = {x["name"]: x for x in r["imports"]}
        self.assertEqual(set(by), {"strcpy", "CreateFileW", "printf"})
        self.assertEqual(by["CreateFileW"]["category"], "file")
        self.assertEqual(by["strcpy"]["category"], "string")
        self.assertEqual([v["name"] for v in by["strcpy"]["via"]], ["main", "parse", "copy_in"])
        self.assertEqual(by["strcpy"]["depth"], 3)
        self.assertEqual(r["counts"], {"file": 1, "string": 1, "other": 1})
        only_file = self.b.reachable_imports({"function": "main", "category": "file"})
        self.assertEqual([x["name"] for x in only_file["imports"]], ["CreateFileW"])
        lib = self.b.reachable_imports({"function": "main", "filter": "msvcrt"})
        self.assertEqual({x["name"] for x in lib["imports"]}, {"strcpy", "printf"})
        with self.assertRaises(P.BridgeError):
            self.b.reachable_imports({"function": "main", "category": "bogus"})
        self.assertEqual(self.b.reachable_imports({"function": "orphan"})["imports"], [])


class WholeGraphTest(unittest.TestCase):
    def setUp(self):
        self.b = FakeBackend(make_world())

    def rows(self, **p):
        return {r["name"]: r for r in self.b.call_graph(p)["functions"]}

    def test_every_internal_function_with_its_callees_and_imports(self):
        res = self.b.call_graph({})
        by = {r["name"]: r for r in res["functions"]}
        self.assertEqual(res["total"], len(res["functions"]))
        self.assertNotIn("0x0000e000", [r["address"] for r in res["functions"]])  # the external printf itself is not a node
        self.assertEqual(by["main"]["callees"], ["0x00002000", "0x00003000"])
        self.assertEqual(by["parse"]["callees"], ["0x00004000"])
        self.assertEqual(by["copy_in"]["callees"], ["0x00002000"])  # the recursion is visible
        self.assertEqual(by["copy_in"]["imports"], ["strcpy"])
        self.assertEqual(by["parse"]["imports"], ["CreateFileW"])
        self.assertEqual((by["log"]["callees"], by["log"]["imports"]), ([], ["printf"]))  # a stub resolves to its import
        self.assertEqual(by["orphan"]["callees"], [])

    def test_paging_and_min_size(self):
        first = self.b.call_graph({"limit": 2})
        self.assertEqual((len(first["functions"]), first["offset"]), (2, 0))
        rest = self.b.call_graph({"offset": 2, "limit": 100})
        self.assertEqual(first["total"], len(first["functions"]) + len(rest["functions"]))
        self.assertEqual(set(self.rows(min_size=41)), set())  # nothing is bigger than the default size
        self.assertNotIn("printf", self.rows(min_size=7))  # the 6-byte stub is dropped by min_size


class DangerousCallsTest(unittest.TestCase):
    def setUp(self):
        self.w = make_world()
        self.b = FakeBackend(self.w)
        # strcpy is used by copy_in (0x4000); memcpy by parse (0x2000) twice would need two syms, so use one
        self.w.syms.append(Sym("memcpy", "msvcrt.dll", [self.w.by_off[0x2000]]))
        self.b.code[0x4000] = "void copy_in(char *param_1) {\n  char local_40 [64];\n  strcpy(local_40,param_1);\n  return;\n}\n"
        self.b.code[0x2000] = "void parse(char *p, int n) {\n  memcpy(buf,p,0x20);\n  CreateFileW(p,0,0,0,0,0,0);\n}\n"

    def test_groups_by_api_and_function_with_calls_and_risk(self):
        r = self.b.dangerous_calls({})
        by = {g["api"]: g for g in r["rows"]}
        self.assertEqual(set(by), {"strcpy", "memcpy", "printf"})
        s = by["strcpy"]
        self.assertEqual((s["category"], s["function"]["name"], s["risk"], s["assessed"]), ("unbounded-copy", "copy_in", 3, True))
        self.assertEqual(s["calls"][0]["line"], 3)
        self.assertIn("strcpy(local_40,param_1)", s["calls"][0]["text"])
        self.assertEqual(by["memcpy"]["risk"], 1)  # constant size
        self.assertIn("constant size 32", by["memcpy"]["calls"][0]["why"])
        self.assertEqual(r["rows"][0]["api"], "strcpy")  # highest risk first
        self.assertEqual(r["total"], 3)
        self.assertEqual(by["printf"]["function"]["name"], "log")  # the call is attributed to the caller, not to the import stub

    def test_category_and_filter_and_paging(self):
        self.assertEqual({g["api"] for g in self.b.dangerous_calls({"category": "sized-copy"})["rows"]}, {"memcpy"})
        self.assertEqual({g["api"] for g in self.b.dangerous_calls({"filter": "STR"})["rows"]}, {"strcpy"})
        self.assertEqual(len(self.b.dangerous_calls({"limit": 1})["rows"]), 1)
        self.assertEqual(len(self.b.dangerous_calls({"limit": 1, "offset": 2})["rows"]), 1)
        with self.assertRaises(P.BridgeError):
            self.b.dangerous_calls({"category": "nonsense"})

    def test_without_code_nothing_is_decompiled(self):
        self.b.decompiled.clear()
        r = self.b.dangerous_calls({"show_code": False})
        self.assertEqual(self.b.decompiled, [])
        self.assertTrue(all(not g["assessed"] for g in r["rows"]))
        self.assertEqual(r["rows"][0]["risk"], 3)  # falls back to the rule's severity

    def test_decompile_budget_is_respected(self):
        self.b.decompiled.clear()
        r = self.b.dangerous_calls({"max_decompile": 1})
        self.assertEqual(len(set(self.b.decompiled)), 1)
        self.assertEqual(sum(1 for g in r["rows"] if g["assessed"]), 1)

    def test_a_call_the_decompiler_hid_is_noted_and_an_undecompilable_caller_too(self):
        self.b.code[0x4000] = "void copy_in(void) {\n  helper();\n}\n"
        del self.b.code[0x2000]
        by = {g["api"]: g for g in self.b.dangerous_calls({})["rows"]}
        self.assertIn("not visible in the decompiled code", by["strcpy"]["note"])
        self.assertIn("could not be decompiled", by["memcpy"]["note"])

    def test_library_code_inside_the_program_counts_too(self):
        lib = FFunc(self.w, "_strcpy", 0x7000)
        self.w.by_off[0x7000] = lib
        self.w.by_off[0x1000].calls.append(lib)
        self.b.code[0x1000] = "void main(void) {\n  _strcpy(a,\"literal\");\n}\n"
        rows = [g for g in self.b.dangerous_calls({"filter": "strcpy"})["rows"] if g["library"] is None]
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["function"]["name"], rows[0]["risk"]), ("main", 0))  # literal source


class SearchCodeTest(unittest.TestCase):
    def setUp(self):
        self.b = FakeBackend(make_world())
        self.b.code = {0x1000: "int main(void) {\n  if (x == 0x5a4d) {\n    return 1;\n  }\n}\n", 0x2000: "void parse(void) {\n  y = 0x5a4d;\n}\n",
                       0x3000: "void log(void) {}\n", 0x4000: "void copy_in(void) {\n  if (a == 0x5a4d) {}\n}\n"}

    def test_matches_with_wildcard_and_line_numbers(self):
        r = self.b.search_code({"query": "if (*== 0x5a4d)"})
        self.assertEqual([m["function"]["name"] for m in r["matches"]], ["main", "copy_in"])
        self.assertEqual(r["matches"][0]["hits"], [{"line": 2, "text": "if (x == 0x5a4d) {"}])
        self.assertIsNone(r["next_start"])
        self.assertEqual(r["total_candidates"], 5)  # externals and stubs are not candidates

    def test_slices_can_be_continued(self):
        first = self.b.search_code({"query": "0x5a4d", "max_functions": 2})
        self.assertEqual((first["scanned"], first["next_start"]), (2, 2))
        self.assertEqual([m["function"]["name"] for m in first["matches"]], ["main", "parse"])
        rest = self.b.search_code({"query": "0x5a4d", "start": first["next_start"], "max_functions": 50})
        self.assertEqual([m["function"]["name"] for m in rest["matches"]], ["copy_in"])
        self.assertIsNone(rest["next_start"])

    def test_match_limit_stops_early_with_a_resume_point(self):
        r = self.b.search_code({"query": "0x5a4d", "limit": 1})
        self.assertEqual((len(r["matches"]), r["next_start"]), (1, 1))

    def test_filter_min_size_and_skipped_functions(self):
        self.assertEqual([m["function"]["name"] for m in self.b.search_code({"query": "0x5a4d", "filter": "PARSE"})["matches"]], ["parse"])
        self.w_funcs = self.b.w.funcs
        self.b.w.by_off[0x4000].size = 4
        self.assertEqual(self.b.search_code({"query": "0x5a4d", "min_size": 10})["total_candidates"], 4)
        del self.b.code[0x3000]
        self.assertEqual(self.b.search_code({"query": "nothing-here"})["skipped"], 2)  # log (no text now) and orphan (never had any)

    def test_bad_queries(self):
        for q in ("", "a*b*c*d*e"):
            with self.assertRaises(P.BridgeError):
                self.b.search_code({"query": q})


class CacheTest(unittest.TestCase):
    def test_edits_drop_cached_names_and_text(self):
        b = FakeBackend(make_world())
        b._text_cache[1] = "old"
        b._ginfo(("f", 0x1000))
        self.assertTrue(b._ginfo_cache)
        b._clear_analysis_caches()
        self.assertEqual((len(b._text_cache), len(b._ginfo_cache)), (0, 0))


if __name__ == "__main__":
    unittest.main()
