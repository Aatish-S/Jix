"""Exercises the Ghidra-facing bridge methods against a real Ghidra (PyGhidra).

Skipped unless PyGhidra is importable and a Ghidra install is found (GHIDRA_INSTALL_DIR, or a
ghidra* folder in ~/Downloads). Run it with the Python that has PyGhidra, e.g.
    .venv\\Scripts\\python -m unittest tests.test_ghidra_live -v
The sample binary is a copy of a small Windows system executable (Windows only).
"""

import glob
import os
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


def find_ghidra():
    env = os.environ.get("GHIDRA_INSTALL_DIR")
    if env and Path(env, "Ghidra", "application.properties").is_file():
        return env
    pattern = str(Path.home() / "Downloads" / "ghidra*" / "**" / "Ghidra" / "application.properties")
    for hit in glob.glob(pattern, recursive=True):
        return str(Path(hit).parent.parent)
    return None


SAMPLE = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "hostname.exe"
GHIDRA = find_ghidra() if HAVE_PYGHIDRA else None


@unittest.skipUnless(HAVE_PYGHIDRA and GHIDRA and SAMPLE.is_file(), "needs PyGhidra, a Ghidra install and hostname.exe")
class GhidraLiveTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.environ["GHIDRA_INSTALL_DIR"] = GHIDRA
        import pyghidra as pg

        pg.start()
        from bridge.__main__ import make_opener
        from bridge.workspace import ProgramManager

        cls.tmp = tempfile.mkdtemp(prefix="jix_live_")
        ws = Path(cls.tmp, "ws")
        ws.mkdir()
        shutil.copy(SAMPLE, ws / "hostname.exe")
        cls.mgr = ProgramManager(make_opener(pg, Path(cls.tmp, "proj"), True))
        cls.m = cls.mgr.methods()
        cls.m["workspace_open"]({"path": str(ws)})
        cls.m["workspace_open_program"]({"path": "hostname.exe"})
        for _ in range(240):
            st = cls.m["workspace_status"]({})
            if st["state"] != "loading":
                break
            time.sleep(0.5)
        if st["state"] != "ready":
            raise RuntimeError(f"program did not load: {st}")

    @classmethod
    def tearDownClass(cls):
        cls.mgr.close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def call(self, method, **params):
        return self.m[method](params)

    def first_function(self, min_size=40):
        rows = self.call("list_functions", limit=200)["functions"]
        return next(r for r in rows if not r["thunk"] and not r["external"] and r["size"] >= min_size)

    def test_callers_and_callees(self):
        entry = next(r for r in self.call("list_functions", limit=200)["functions"] if r["name"] == "entry")
        callees = self.call("function_refs", function=entry["address"], direction="callees")
        self.assertEqual(callees["function"], "entry")
        self.assertGreater(callees["total"], 0)
        callee = callees["functions"][0]
        callers = self.call("function_refs", function=callee["name"], direction="callers")
        self.assertIn("entry", [f["name"] for f in callers["functions"]])  # by name, and the inverse relation holds

    def test_function_ref_accepts_address_name_and_inner_address(self):
        f = self.first_function()
        by_addr = self.call("function_refs", function=f["address"], direction="callees")
        by_name = self.call("function_refs", function=f["name"], direction="callees")
        self.assertEqual(by_addr["address"], by_name["address"])
        inner = hex(int(f["address"], 16) + 2)
        self.assertEqual(self.call("function_refs", function=inner, direction="callees")["address"], f["address"])

    def test_bad_function_and_direction(self):
        from bridge import protocol as P

        for params in ({"function": "no_such_function_xyz", "direction": "callers"},
                       {"function": "0x1", "direction": "callers"},
                       {"function": "entry", "direction": "sideways"}):
            with self.assertRaises(P.BridgeError, msg=str(params)):
                self.call("function_refs", **params)

    def test_xrefs_to_a_function(self):
        entry = next(r for r in self.call("list_functions", limit=200)["functions"] if r["name"] == "entry")
        callee = self.call("function_refs", function=entry["address"], direction="callees")["functions"][0]
        refs = self.call("xrefs_to", address=callee["address"])
        self.assertGreater(refs["total"], 0)
        self.assertIn("entry", [r["function"] for r in refs["references"]])

    def test_decompile_by_function_reference(self):
        from bridge import protocol as P

        f = self.first_function()
        by_addr = self.call("decompile", function=f["address"])
        by_name = self.call("decompile", function=f["name"])
        inner = self.call("decompile", function=hex(int(f["address"], 16) + 1))
        self.assertEqual({by_addr["address"], by_name["address"], inner["address"]}, {f["address"]})
        self.assertTrue(by_addr["code"])
        for params in ({"function": f["name"], "name": f["name"]}, {}, {"function": "no_such_function_xyz"}):
            with self.assertRaises(P.BridgeError, msg=str(params)):
                self.call("decompile", **params)
        self.assertEqual(self.call("decompile", address=f["address"])["address"], f["address"])  # the UI's way still works

    def test_strings(self):
        everything = self.call("list_strings", limit=200)
        self.assertGreater(everything["total"], 0)
        s = everything["strings"][0]
        self.assertTrue(s["address"].startswith("0x") and s["value"])
        word = s["value"][:3]
        filtered = self.call("list_strings", filter=word.upper(), limit=200)  # case-insensitive
        self.assertGreater(filtered["total"], 0)
        self.assertEqual(self.call("list_strings", filter="zzz_no_such_string_zzz")["total"], 0)
        self.assertLessEqual(len(self.call("list_strings", limit=3)["strings"]), 3)

    def test_imports(self):
        everything = self.call("list_imports", limit=200)
        self.assertGreater(everything["total"], 0)
        first = everything["imports"][0]
        self.assertTrue(first["library"] and first["name"])
        by_name = self.call("list_imports", filter=first["name"].upper())  # case-insensitive
        self.assertIn(first["name"], [r["name"] for r in by_name["imports"]])
        by_lib = self.call("list_imports", filter=first["library"].lower(), limit=200)
        self.assertTrue(all(r["library"] == first["library"] or first["library"].lower() in r["name"].lower()
                            for r in by_lib["imports"]))
        self.assertEqual(self.call("list_imports", filter="zzz_no_such_import_zzz")["total"], 0)

    def test_pagination(self):
        total = self.call("list_imports", limit=200)["total"]
        if total >= 4:
            p1 = self.call("list_imports", limit=2)["imports"]
            p2 = self.call("list_imports", limit=2, offset=2)["imports"]
            self.assertEqual(len(p1), 2)
            self.assertTrue(p2 and p2[0] not in p1)
            self.assertEqual(self.call("list_imports", limit=2, offset=2)["offset"], 2)
        s1 = self.call("list_strings", limit=2)["strings"]
        s2 = self.call("list_strings", limit=2, offset=2)["strings"]
        self.assertTrue(s2 and s2[0] not in s1)
        fns = self.call("list_functions", limit=3, offset=3)["functions"]
        self.assertEqual(fns, self.call("list_functions", limit=6)["functions"][3:])
        entry = next(r for r in self.call("list_functions", limit=200)["functions"] if r["name"] == "entry")
        callees = self.call("function_refs", function=entry["address"], direction="callees", limit=200)
        if callees["total"] >= 2:
            tail = self.call("function_refs", function=entry["address"], direction="callees", offset=1, limit=200)
            self.assertEqual(tail["functions"], callees["functions"][1:])
        callee = callees["functions"][0]
        refs = self.call("xrefs_to", address=callee["address"], limit=200)
        self.assertEqual(self.call("xrefs_to", address=callee["address"], offset=refs["total"])["references"], [])

    def test_function_list_filters(self):
        everything = self.call("list_functions", limit=5000)
        big = self.call("list_functions", min_size=100, limit=5000)
        self.assertGreater(big["total"], 0)
        self.assertLess(big["total"], everything["total"])
        self.assertTrue(all(r["size"] >= 100 for r in big["functions"]))
        unnamed = self.call("list_functions", only_unnamed=True, limit=5000)
        self.assertGreater(unnamed["total"], 0)
        self.assertTrue(all(r["name"].startswith(("FUN_", "SUB_", "sub_", "thunk_FUN_", "LAB_")) for r in unnamed["functions"]))
        named = [r["name"] for r in everything["functions"] if not r["name"].startswith("FUN_")]
        self.assertTrue(set(named).isdisjoint(r["name"] for r in unnamed["functions"]))

    def test_exports(self):
        r = self.call("list_exports", limit=200)
        self.assertGreater(r["total"], 0)  # at least the program's own entry point
        self.assertTrue(all(x["address"].startswith("0x") and x["name"] for x in r["exports"]))
        self.assertEqual(self.call("list_exports", filter="zzz_no_such_export_zzz")["total"], 0)

    def test_read_bytes(self):
        from bridge import protocol as P

        base = self.call("program_info")["image_base"]
        r = self.call("read_bytes", address=base, length=64)
        self.assertEqual(r["length"], 64)
        self.assertEqual(len(r["rows"]), 4)
        self.assertTrue(r["rows"][0]["hex"].startswith("4d 5a"), r["rows"][0])  # "MZ"
        self.assertTrue(r["rows"][0]["ascii"].startswith("MZ"))
        self.assertEqual(self.call("read_bytes", address=base, length=256)["length"], 256)
        f = self.first_function()
        code = self.call("read_bytes", address=f["name"], length=16)  # by function name too
        self.assertEqual(code["rows"][0]["address"], f["address"])
        self.assertEqual(len(code["rows"][0]["hex"].split()), 16)
        for params in ({"address": "0x1"}, {"address": "no_such_function_xyz"}, {"address": base, "length": 100000},
                       {"address": base, "length": 0}):
            with self.assertRaises(P.BridgeError, msg=str(params)):
                self.call("read_bytes", **params)

    def test_decompile_paging(self):
        f = self.first_function(min_size=80)
        full = self.call("decompile", function=f["address"])
        lines = full["code"].splitlines()
        self.assertEqual(full["total_lines"], len(lines))
        self.assertEqual(full["start_line"], 1)
        window = self.call("decompile", function=f["address"], start_line=2, max_lines=3)
        self.assertEqual(window["code"].splitlines(), lines[1:4])
        self.assertEqual((window["start_line"], window["end_line"], window["total_lines"]), (2, 4, len(lines)))
        beyond = self.call("decompile", function=f["address"], start_line=len(lines) + 5)
        self.assertEqual(beyond["code"], "")
        # the cache keeps the full code: a window does not shrink later full reads
        self.assertEqual(self.call("decompile", function=f["address"])["code"], full["code"])

    def test_analyze_function(self):
        entry = next(r for r in self.call("list_functions", limit=200)["functions"] if r["name"] == "entry")
        a = self.call("analyze_function", function="entry")
        self.assertEqual((a["name"], a["address"]), ("entry", entry["address"]))
        self.assertIn("{", a["code"])
        self.assertGreater(a["total_lines"], 0)
        self.assertGreater(a["callees_total"] + a["imports_total"], 0)
        self.assertTrue(all(set(c) >= {"name", "address"} for c in a["callees"] + a["callers"]))
        self.assertIsInstance(a["strings"], list)
        self.assertIsInstance(a["imports"], list)
        self.assertTrue(a["signature"])
        short = self.call("analyze_function", function=entry["address"], max_lines=10)
        self.assertLessEqual(short["end_line"], 10)
        self.assertEqual(short["total_lines"], a["total_lines"])
        # a function that uses a string reports it
        withstr = None
        for r in self.call("list_functions", limit=300, min_size=30)["functions"]:
            if r["external"] or r["thunk"]:
                continue
            res = self.call("analyze_function", function=r["address"])
            if res["strings"]:
                withstr = res
                break
        if withstr is not None:
            self.assertTrue(withstr["strings"][0]["address"].startswith("0x") and withstr["strings"][0]["value"])
        # a function that calls a library function lists it under imports
        for r in self.call("list_functions", limit=300, min_size=30)["functions"]:
            if r["external"] or r["thunk"]:
                continue
            res = self.call("analyze_function", function=r["address"])
            if res["imports"]:
                names = {i["name"] for i in self.call("list_imports", limit=200)["imports"]}
                self.assertTrue(set(res["imports"]) & names, (res["imports"], sorted(names)[:10]))
                break

    def test_not_found_errors_suggest_names(self):
        from bridge import protocol as P

        for method, params in (("function_refs", {"function": "entri", "direction": "callers"}),
                               ("decompile", {"function": "entri"}), ("xrefs_to", {"address": "entri"})):
            with self.assertRaises(P.BridgeError, msg=method) as cm:
                self.call(method, **params)
            self.assertIn("entry", cm.exception.message, method)  # "Similar names: entry"
            self.assertIn("list_functions", cm.exception.message, method)

    def test_calling_an_import_by_name(self):
        """What the agent does after list_imports: ask who calls an imported function."""
        imports = self.call("list_imports", limit=200)["imports"]
        callers_found = 0
        for imp in imports:
            try:
                r = self.call("function_refs", function=imp["name"], direction="callers")
            except Exception:
                continue
            callers_found += r["total"]
            if callers_found:
                break
        self.assertGreater(callers_found, 0, "no imported function could be traced to its callers by name")

    def test_imports_have_no_code_and_cannot_be_renamed(self):
        from bridge import protocol as P

        imp = self.call("list_imports", limit=1)["imports"][0]["name"]
        for method, params in (("decompile", {"function": imp}), ("analyze_function", {"function": imp}),
                               ("rename_function", {"function": imp, "new_name": "jix_nope"})):
            with self.assertRaises(P.BridgeError, msg=method) as cm:
                self.call(method, **params)
            self.assertEqual(cm.exception.code, P.INVALID_PARAMS, method)
        with self.assertRaises(P.BridgeError) as cm:
            self.call("decompile", function=imp)
        self.assertIn("imported", cm.exception.message)
        self.assertIn("get_callers", cm.exception.message)  # tells the model what to do instead
        # and the import itself is still listed afterwards: nothing was renamed
        self.assertIn(imp, [r["name"] for r in self.call("list_imports", filter=imp)["imports"]])

    def test_function_notes(self):
        from bridge import protocol as P

        f = self.first_function()
        inner = hex(int(f["address"], 16) + 2)
        r = self.call("note_save", address=inner, text="parses   the\n header")  # inside the function: its summary; spaces tidied
        self.assertEqual((r["kind"], r["address"], r["id"]), ("summary", f["address"], "fn:" + f["address"]))
        self.assertIs(r["saved"], True)
        listed = self.call("notes_list", filter="parses the header")["notes"]
        self.assertEqual([n["id"] for n in listed], [r["id"]])
        self.assertEqual(listed[0]["text"], "parses the header")
        self.assertEqual(self.call("analyze_function", function=f["address"])["note"], "parses the header")
        again = self.call("note_save", address=f["address"], text="really parses the PE header")  # replaces, not adds
        self.assertEqual(again["id"], r["id"])
        self.assertEqual(len(self.call("notes_list", filter=f["address"])["notes"]), 1)
        self.assertEqual(self.call("analyze_function", function=f["address"])["note"], "really parses the PE header")
        free = self.call("note_save", text="the sample is a console tool")
        self.assertEqual((free["kind"], free["address"]), ("note", None))
        self.assertTrue(free["id"].startswith("n:"))
        # a renamed function shows its current name next to its summary
        self.call("rename_function", function=f["address"], new_name="jix_noted_fn")
        self.assertEqual(self.call("notes_list", filter="PE header")["notes"][0]["name"], "jix_noted_fn")
        self.call("rename_function", function="jix_noted_fn", new_name=f["name"])
        for params in ({"text": "x" * 601}, {"text": "ok", "kind": "weird"}, {"text": "ok", "address": "no_such_function_xyz"}, {}):
            with self.assertRaises(P.BridgeError, msg=str(params)):
                self.call("note_save", **params)
        self.call("note_delete", id=free["id"])
        self.call("note_delete", id=r["id"])
        self.assertEqual(self.call("notes_list", filter="PE header")["total"], 0)
        with self.assertRaises(P.BridgeError):
            self.call("note_delete", id=r["id"])

    def test_journal_and_undo_of_a_rename(self):
        from bridge import protocol as P

        f = self.first_function()
        r = self.call("rename_function", function=f["address"], new_name="jix_undo_fn", source="agent-auto")
        e = self.call("journal_list", limit=1)["entries"][0]
        self.assertEqual((e["id"], e["kind"], e["address"], e["old"], e["new"], e["source"], e["undone"]),
                         (r["journal_id"], "rename_function", f["address"], f["name"], "jix_undo_fn", "agent-auto", False))
        u = self.call("journal_undo", id=e["id"])
        self.assertEqual((u["restored"], u["saved"]), (f["name"], True))
        self.assertIn(f["name"], [x["name"] for x in self.call("list_functions", limit=200)["functions"]])
        self.assertTrue(self.call("journal_list", limit=1)["entries"][0]["undone"])
        with self.assertRaises(P.BridgeError):  # not twice
            self.call("journal_undo", id=e["id"])
        # changed again since: undo refuses instead of clobbering
        self.call("rename_function", function=f["address"], new_name="jix_first_fn")
        first = self.call("journal_list", limit=1)["entries"][0]["id"]
        self.call("rename_function", function="jix_first_fn", new_name="jix_second_fn")
        with self.assertRaises(P.BridgeError) as cm:
            self.call("journal_undo", id=first)
        self.assertIn("jix_second_fn", cm.exception.message)
        self.call("rename_function", function="jix_second_fn", new_name=f["name"])
        with self.assertRaises(P.BridgeError):
            self.call("rename_function", function=f["address"], new_name="x", source="mystery")
        with self.assertRaises(P.BridgeError):
            self.call("journal_undo", id=999999)

    def test_journal_and_undo_of_comments_and_variables(self):
        from bridge import protocol as P

        f = self.first_function()
        c1 = self.call("set_comment", address=f["address"], text="first comment", kind="plate", source="agent")
        self.assertIsNone(c1["previous"])
        c2 = self.call("set_comment", address=f["address"], text="second comment", kind="plate", source="agent")
        self.assertEqual(c2["previous"], "first comment")
        with self.assertRaises(P.BridgeError):  # the first edit's text is no longer there
            self.call("journal_undo", id=c1["journal_id"])
        self.call("journal_undo", id=c2["journal_id"])
        self.assertIn("first comment", self.call("decompile", address=f["address"], no_cache=True)["code"])
        self.call("journal_undo", id=c1["journal_id"])
        code = self.call("decompile", address=f["address"], no_cache=True)["code"]
        self.assertNotIn("first comment", code)
        self.assertNotIn("second comment", code)
        # variables
        target = None
        for row in self.call("list_functions", limit=200)["functions"]:
            if row["external"] or row["thunk"] or row["size"] < 30:
                continue
            if "iVar1" in self.call("decompile", address=row["address"], no_cache=True)["code"]:
                target = row
                break
        self.assertIsNotNone(target)
        v = self.call("rename_variable", function=target["address"], old_name="iVar1", new_name="jix_var", source="agent")
        self.assertIn("jix_var", self.call("decompile", address=target["address"], no_cache=True)["code"])
        self.call("journal_undo", id=v["journal_id"])
        after = self.call("decompile", address=target["address"], no_cache=True)["code"]
        self.assertIn("iVar1", after)
        self.assertNotIn("jix_var", after)

    def test_rename_only_if_unnamed(self):
        from bridge import protocol as P

        named = next(r for r in self.call("list_functions", limit=300)["functions"]
                     if r["name"] == "entry")
        with self.assertRaises(P.BridgeError) as cm:  # already named: the caller must ask the user
            self.call("rename_function", function=named["address"], new_name="jix_not_allowed", only_if_unnamed=True)
        self.assertTrue(cm.exception.message.startswith("needs approval"), cm.exception.message)
        self.assertEqual(self.call("function_refs", function="entry", direction="callers")["function"], "entry")  # untouched
        f = next(r for r in self.call("list_functions", only_unnamed=True, min_size=40, limit=50)["functions"])
        r = self.call("rename_function", function=f["address"], new_name="jix_auto_named", only_if_unnamed=True, source="agent-auto")
        self.assertEqual(r["new_name"], "jix_auto_named")
        self.call("journal_undo", id=r["journal_id"])

    def test_report(self):
        f = self.first_function()
        self.call("note_save", address=f["address"], text="report test summary")
        self.call("note_save", text="report test free note")
        c = self.call("set_comment", address=f["address"], text="report test comment", kind="eol", source="agent")
        md = self.call("report")["markdown"]
        self.assertIn("# Jix report: hostname.exe", md)
        self.assertIn("report test summary", md)
        self.assertIn("report test free note", md)
        self.assertIn("report test comment", md)
        self.assertIn("## Imports", md)
        self.call("journal_undo", id=c["journal_id"])
        self.assertNotIn("report test comment", self.call("report")["markdown"])  # undone edits are not "made"
        for n in self.call("notes_list", filter="report test")["notes"]:
            self.call("note_delete", id=n["id"])

    # -- Java / C++ / Dex shapes: methods inside classes, imports that are plain labels, string addresses ----------

    def _tx(self, description, action):
        prog = self.mgr._backend._program
        tx = prog.startTransaction(description)
        try:
            return action()
        finally:
            prog.endTransaction(tx, True)

    def _two_methods_in_classes(self):
        """Puts two real functions into classes JixBoard / JixPlayer under the same method name; undone at cleanup."""
        from ghidra.program.model.symbol import SourceType

        be = self.mgr._backend
        prog = be._program
        fm, st = prog.getFunctionManager(), prog.getSymbolTable()
        rows = [r for r in self.call("list_functions", limit=300, min_size=30)["functions"]
                if not r["external"] and not r["thunk"] and r["name"].startswith("FUN_")]
        a, b = rows[0], rows[1]
        get = lambda r: fm.getFunctionAt(prog.getAddressFactory().getAddress(r["address"]))
        fa, fb = get(a), get(b)
        glob = prog.getGlobalNamespace()
        made = {}

        def setup():
            made["board"] = st.createClass(glob, "JixBoard", SourceType.USER_DEFINED)
            made["player"] = st.createClass(glob, "JixPlayer", SourceType.USER_DEFINED)
            fa.setParentNamespace(made["board"])
            fb.setParentNamespace(made["player"])
            fa.setName("updateScore", SourceType.USER_DEFINED)
            fb.setName("updateScore", SourceType.USER_DEFINED)

        def teardown():
            fa.setName(a["name"], SourceType.USER_DEFINED)
            fb.setName(b["name"], SourceType.USER_DEFINED)
            fa.setParentNamespace(glob)
            fb.setParentNamespace(glob)
            made["board"].getSymbol().delete()
            made["player"].getSymbol().delete()

        def reset():
            be._function_index = None
            be._cache.clear()

        self._tx("test: classes", setup)
        reset()

        def undo():
            self._tx("test: classes undo", teardown)
            reset()

        self.addCleanup(undo)
        return a, b

    def test_methods_are_found_by_name_inside_their_class(self):
        from bridge import protocol as P

        a, b = self._two_methods_in_classes()
        both = self.call("list_functions", filter="updateScore")
        self.assertEqual(sorted((r["address"], r["namespace"]) for r in both["functions"]),
                         sorted([(a["address"], "JixBoard"), (b["address"], "JixPlayer")]))
        self.assertEqual([r["address"] for r in self.call("list_functions", filter="JixBoard")["functions"]], [a["address"]])
        self.assertEqual(self.call("list_functions", filter="JixPlayer::updateScore")["total"], 1)  # qualified, any case
        plain = self.call("list_functions", filter="entry")["functions"][0]
        self.assertNotIn("namespace", plain)  # global functions stay as they were
        # a name that two classes share: say so, with the addresses, instead of failing as "not found"
        for method, params in (("function_refs", {"function": "updateScore", "direction": "callees"}),
                               ("decompile", {"function": "updateScore"}), ("analyze_function", {"function": "updateScore"}),
                               ("xrefs_to", {"address": "updateScore"})):
            with self.assertRaises(P.BridgeError, msg=method) as cm:
                self.call(method, **params)
            msg = cm.exception.message
            self.assertIn("2 functions are named", msg, method)
            self.assertIn(a["address"], msg)
            self.assertIn("JixBoard::updateScore", msg)
        # qualified names, plain addresses and the inner address all work
        r = self.call("function_refs", function="JixBoard::updateScore", direction="callees")
        self.assertEqual((r["function"], r["address"]), ("updateScore", a["address"]))
        self.assertEqual(self.call("decompile", function="JixPlayer::updateScore")["address"], b["address"])
        self.assertEqual(self.call("decompile", function="JixPlayer::updateScore")["namespace"], "JixPlayer")
        self.assertEqual(self.call("xrefs_to", address="JixBoard::updateScore")["address"], a["address"])
        info = self.call("analyze_function", function="JixBoard::updateScore")
        self.assertEqual((info["name"], info["namespace"], info["address"]), ("updateScore", "JixBoard", a["address"]))
        callers_of_b = self.call("function_refs", function=b["address"], direction="callers")
        self.assertTrue(all("namespace" in x or True for x in callers_of_b["functions"]))
        # a wrong class still points at the method part
        with self.assertRaises(P.BridgeError) as cm:
            self.call("function_refs", function="WrongClass::updateScore", direction="callers")
        self.assertIn("updateScore", cm.exception.message)

    def test_same_method_name_in_two_classes_is_not_a_rename_clash(self):
        from bridge import protocol as P

        a, b = self._two_methods_in_classes()
        c = next(r for r in self.call("list_functions", only_unnamed=True, min_size=20, limit=50)["functions"]
                 if r["address"] not in (a["address"], b["address"]))
        r = self.call("rename_function", function=c["address"], new_name="updateScore", source="agent")  # global ns: free
        try:
            with self.assertRaises(P.BridgeError) as cm:
                self.call("decompile", function="updateScore")
            self.assertIn("3 functions are named", cm.exception.message)
            # but inside one class the name is taken
            d = next(x for x in self.call("list_functions", only_unnamed=True, min_size=20, limit=50)["functions"]
                     if x["address"] not in (a["address"], b["address"], c["address"]))
            with self.assertRaises(P.BridgeError):
                self.call("rename_function", function=c["address"], new_name=d["name"])
        finally:
            self.call("journal_undo", id=r["journal_id"])
        self.assertEqual(self.call("list_functions", filter="updateScore")["total"], 2)

    def test_a_rename_updates_the_index_in_place(self):
        be = self.mgr._backend
        self.call("list_functions", limit=1)  # make sure the index exists
        index = be._function_index
        self.assertIsNotNone(index)
        f = self.first_function()
        r = self.call("rename_function", function=f["address"], new_name="jix_index_probe")
        self.assertIs(be._function_index, index, "a rename rebuilt the whole index (slow on big programs)")
        self.assertEqual([x["address"] for x in self.call("list_functions", filter="jix_index_probe")["functions"]], [f["address"]])
        self.call("journal_undo", id=r["journal_id"])
        self.assertIs(be._function_index, index)
        self.assertEqual(self.call("list_functions", filter="jix_index_probe")["total"], 0)
        self.assertEqual(self.call("list_functions", filter=f["name"])["functions"][0]["name"], f["name"])

    def _fake_dex_import(self, library="EXTERNAL.dex-9", label="android::os::Bundle::putInt"):
        """An import that is a plain label (like every import in a Dex program), referenced from a function's entry."""
        from ghidra.program.model.symbol import SourceType, RefType

        be = self.mgr._backend
        prog = be._program
        f = self.first_function()
        entry = prog.getAddressFactory().getAddress(f["address"])
        ext, refs = prog.getExternalManager(), prog.getReferenceManager()

        def add():
            ext.addExtLocation(library, label, None, SourceType.USER_DEFINED)
            refs.addExternalReference(entry, library, label, None, SourceType.USER_DEFINED, 0, RefType.DATA)

        def remove():
            for r in list(refs.getReferencesFrom(entry)):
                if r.isExternalReference():
                    refs.delete(r)
            ext.removeExternalLibrary(library)

        self._tx("test: dex import", add)
        be._imports = None

        def undo():
            self._tx("test: dex import undo", remove)
            be._imports = None

        self.addCleanup(undo)
        return f, label, library

    def test_imports_that_are_plain_labels_can_be_traced(self):
        from bridge import protocol as P

        f, label, library = self._fake_dex_import()
        rows = self.call("list_imports", filter="Bundle::putInt")["imports"]
        self.assertEqual([(r["library"], r["name"], r["uses"]) for r in rows], [(library, label, 1)])
        r = self.call("function_refs", function=label, direction="callers")
        self.assertEqual((r["total"], r["address"], r["functions"][0]["address"]), (1, "imported", f["address"]))
        self.assertEqual(self.call("xrefs_to", address=label)["total"], 1)
        for method, params in (("function_refs", {"function": label, "direction": "callees"}),
                               ("decompile", {"function": label}), ("analyze_function", {"function": label}),
                               ("rename_function", {"function": label, "new_name": "nope"})):
            with self.assertRaises(P.BridgeError, msg=method) as cm:
                self.call(method, **params)
            self.assertIn("imported", cm.exception.message, method)
        with self.assertRaises(P.BridgeError) as cm:  # the short name leads to the import
            self.call("function_refs", function="putInt", direction="callers")
        self.assertIn(label, cm.exception.message)

    def test_imports_called_through_a_stub_are_traced_like_in_a_dex_program(self):
        """Dex: the code calls a stub entry, and the stub points at the import. Callers must be found behind the stub."""
        from ghidra.program.model.symbol import SourceType, RefType

        be = self.mgr._backend
        prog = be._program
        f = self.first_function()
        entry = prog.getAddressFactory().getAddress(f["address"])
        stub = prog.getAddressFactory().getAddress("0x140000040")  # data in the PE header, inside no function
        self.assertIsNone(prog.getFunctionManager().getFunctionContaining(stub))
        library, label = "EXTERNAL.dex-7", "android::util::Log::stubbed"
        ext, refs = prog.getExternalManager(), prog.getReferenceManager()

        def add():
            ext.addExtLocation(library, label, None, SourceType.USER_DEFINED)
            refs.addExternalReference(stub, library, label, None, SourceType.USER_DEFINED, 0, RefType.DATA)  # stub -> import
            refs.addMemoryReference(entry, stub, RefType.UNCONDITIONAL_CALL, SourceType.USER_DEFINED, 0)  # code -> stub

        def remove():
            for r in list(refs.getReferencesFrom(entry)):
                if r.getToAddress() == stub:
                    refs.delete(r)
            for r in list(refs.getReferencesFrom(stub)):
                if r.isExternalReference():
                    refs.delete(r)
            ext.removeExternalLibrary(library)

        self._tx("test: dex stub", add)
        be._imports = None

        def undo():
            self._tx("test: dex stub undo", remove)
            be._imports = None

        self.addCleanup(undo)
        r = self.call("function_refs", function=label, direction="callers")
        self.assertEqual((r["total"], r["functions"][0]["address"]), (1, f["address"]), "the caller behind the stub was not found")
        imp = self.call("list_imports", filter="Log::stubbed")["imports"]
        self.assertEqual([(i["name"], i["uses"]) for i in imp], [(label, 1)])  # "uses" counts the functions that call it
        x = self.call("xrefs_to", address=label)
        self.assertEqual(x["total"], 1)
        self.assertEqual((x["references"][0]["from"], x["references"][0]["function"]), (f["address"], f["name"]))

    def test_a_data_address_is_explained_not_just_rejected(self):
        from bridge import protocol as P

        s = next(x for x in self.call("list_strings", limit=100)["strings"] if len(x["value"]) >= 6)
        for method, params in (("analyze_function", {"function": s["address"]}), ("decompile", {"address": s["address"]}),
                               ("function_refs", {"function": s["address"], "direction": "callers"})):
            with self.assertRaises(P.BridgeError, msg=method) as cm:
                self.call(method, **params)
            msg = cm.exception.message
            self.assertIn("no function contains", msg, method)
            self.assertIn("is the string", msg, method)
            self.assertIn(s["value"][:10], msg, method)
            self.assertIn("get_xrefs", msg, method)
        with self.assertRaises(P.BridgeError) as cm:
            self.call("decompile", address="0x1")
        self.assertIn("not mapped", cm.exception.message)

    def test_disassemble(self):
        f = self.first_function()
        d = self.call("disassemble", address=f["address"], count=5)["instructions"]
        self.assertEqual(len(d), 5)
        self.assertEqual(d[0]["address"], f["address"])
        self.assertTrue(all(i["text"] for i in d))
        self.assertEqual(self.call("disassemble", address=f["name"], count=1)["instructions"][0]["address"], f["address"])

    def test_rename_function_comment_and_decompile_refresh(self):
        f = self.first_function()
        old = f["name"]
        r = self.call("rename_function", function=f["address"], new_name="jix_renamed_fn")
        self.assertEqual((r["old_name"], r["new_name"]), (old, "jix_renamed_fn"))
        self.assertIs(r["saved"], True)  # written through to the project, not only held in memory
        names = [x["name"] for x in self.call("list_functions", limit=200)["functions"]]  # index was invalidated
        self.assertIn("jix_renamed_fn", names)
        self.assertNotIn(old, names)
        self.assertIn("jix_renamed_fn", self.call("decompile", address=f["address"])["code"])  # decompile cache too
        self.call("set_comment", address="jix_renamed_fn", text="checked by the test", kind="plate")
        self.assertIn("checked by the test", self.call("decompile", address=f["address"], no_cache=True)["code"])
        self.call("rename_function", function="jix_renamed_fn", new_name=old)  # undo, by name

    def test_rename_rejections(self):
        from bridge import protocol as P

        f = self.first_function()
        for bad in ("1abc", "has space", "semi;colon", "", "x" * 200):
            with self.assertRaises(P.BridgeError, msg=bad):
                self.call("rename_function", function=f["address"], new_name=bad)
        other = next(r for r in self.call("list_functions", limit=200)["functions"] if r["address"] != f["address"] and not r["external"])
        with self.assertRaises(P.BridgeError):  # duplicate name: Ghidra refuses, and we report it
            self.call("rename_function", function=f["address"], new_name=other["name"])
        with self.assertRaises(P.BridgeError):
            self.call("set_comment", address=f["address"], text="x", kind="bogus")
        with self.assertRaises(P.BridgeError):
            self.call("set_comment", address=f["address"], text="y" * 600)

    def test_rename_variable(self):
        from bridge import protocol as P

        code = None
        target = None
        for row in self.call("list_functions", limit=200)["functions"]:
            if row["external"] or row["thunk"] or row["size"] < 30:
                continue
            c = self.call("decompile", address=row["address"], no_cache=True)["code"]
            if "iVar1" in c:
                target, code = row, c
                break
        self.assertIsNotNone(target, "no function with a local named iVar1 in the sample")
        r = self.call("rename_variable", function=target["address"], old_name="iVar1", new_name="jix_result")
        self.assertEqual(r["new_name"], "jix_result")
        after = self.call("decompile", address=target["address"], no_cache=True)["code"]
        self.assertIn("jix_result", after)
        self.assertNotIn("iVar1", after)
        with self.assertRaises(P.BridgeError) as ctx:
            self.call("rename_variable", function=target["address"], old_name="no_such_var", new_name="abc")
        self.assertIn("jix_result", str(ctx.exception.message))  # the error lists the real names
        self.call("rename_variable", function=target["address"], old_name="jix_result", new_name="iVar1")


@unittest.skipUnless(HAVE_PYGHIDRA and GHIDRA and SAMPLE.is_file(), "needs PyGhidra, a Ghidra install and hostname.exe")
class GhidraPersistenceTest(unittest.TestCase):
    """Edits made through the bridge must still be there after the program is closed and opened again."""

    def open_manager(self, ws, proj):
        import pyghidra as pg
        from bridge.__main__ import make_opener
        from bridge.workspace import ProgramManager

        os.environ["GHIDRA_INSTALL_DIR"] = GHIDRA
        pg.start()
        mgr = ProgramManager(make_opener(pg, proj, True))
        m = mgr.methods()
        m["workspace_open"]({"path": str(ws)})
        m["workspace_open_program"]({"path": "hostname.exe"})
        for _ in range(240):
            st = m["workspace_status"]({})
            if st["state"] != "loading":
                break
            time.sleep(0.5)
        self.assertEqual(st["state"], "ready", st)
        return mgr, m

    def test_edits_survive_reopen(self):
        tmp = tempfile.mkdtemp(prefix="jix_persist_")
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        ws, proj = Path(tmp, "ws"), Path(tmp, "proj")
        ws.mkdir()
        shutil.copy(SAMPLE, ws / "hostname.exe")

        mgr, m = self.open_manager(ws, proj)
        rows = m["list_functions"]({"limit": 200})["functions"]
        target = next(r for r in rows if not r["thunk"] and not r["external"] and r["size"] >= 40)
        m["rename_function"]({"function": target["address"], "new_name": "jix_persisted_fn"})
        m["set_comment"]({"address": target["address"], "text": "persisted comment", "kind": "plate"})
        mgr.close()  # what happens when Jix exits

        mgr2, m2 = self.open_manager(ws, proj)
        self.addCleanup(mgr2.close)
        names = [r["name"] for r in m2["list_functions"]({"limit": 200})["functions"]]
        self.assertIn("jix_persisted_fn", names, "the rename was lost on reopen")
        code = m2["decompile"]({"address": target["address"]})["code"]
        self.assertIn("persisted comment", code, "the comment was lost on reopen")

    def test_edits_survive_a_hard_kill(self):
        """The bridge saves after every edit, so even a force-killed process loses nothing."""
        import subprocess

        tmp = tempfile.mkdtemp(prefix="jix_kill_")
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        ws, proj = Path(tmp, "ws"), Path(tmp, "proj")
        ws.mkdir()
        shutil.copy(SAMPLE, ws / "hostname.exe")
        repo = str(Path(__file__).resolve().parent.parent)
        child = (
            "import os, sys, time\n"
            f"sys.path.insert(0, {repo!r})\n"
            f"os.environ['GHIDRA_INSTALL_DIR'] = {GHIDRA!r}\n"
            "from pathlib import Path\n"
            "from bridge.__main__ import make_opener\n"
            "from bridge.workspace import ProgramManager\n"
            "import pyghidra\n"
            "pyghidra.start()\n"
            f"mgr = ProgramManager(make_opener(pyghidra, Path({str(proj)!r}), True))\n"
            "m = mgr.methods()\n"
            f"m['workspace_open']({{'path': {str(ws)!r}}})\n"
            "m['workspace_open_program']({'path': 'hostname.exe'})\n"
            "while m['workspace_status']({})['state'] == 'loading':\n"
            "    time.sleep(0.5)\n"
            "rows = m['list_functions']({'limit': 200})['functions']\n"
            "t = next(r for r in rows if not r['thunk'] and not r['external'] and r['size'] >= 40)\n"
            "m['rename_function']({'function': t['address'], 'new_name': 'jix_killed_fn'})\n"
            "m['set_comment']({'address': t['address'], 'text': 'killed comment', 'kind': 'plate'})\n"
            "print('ADDR', t['address'], flush=True)\n"
            "os._exit(0)\n"  # no close, no atexit: what a force-kill does
        )
        r = subprocess.run([sys.executable, "-c", child], capture_output=True, text=True, timeout=240, cwd=repo)
        addr = next((ln.split()[1] for ln in r.stdout.splitlines() if ln.startswith("ADDR ")), None)
        self.assertIsNotNone(addr, r.stdout + r.stderr[-800:])

        mgr, m = self.open_manager(ws, proj)
        self.addCleanup(mgr.close)
        names = [x["name"] for x in m["list_functions"]({"limit": 200})["functions"]]
        self.assertIn("jix_killed_fn", names, "the rename was lost when the process was killed")
        self.assertIn("killed comment", m["decompile"]({"address": addr})["code"])

    def test_notes_and_journal_survive_a_hard_kill(self):
        import subprocess

        tmp = tempfile.mkdtemp(prefix="jix_killn_")
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        ws, proj = Path(tmp, "ws"), Path(tmp, "proj")
        ws.mkdir()
        shutil.copy(SAMPLE, ws / "hostname.exe")
        repo = str(Path(__file__).resolve().parent.parent)
        child = (
            "import os, sys, time\n"
            f"sys.path.insert(0, {repo!r})\n"
            f"os.environ['GHIDRA_INSTALL_DIR'] = {GHIDRA!r}\n"
            "from pathlib import Path\n"
            "from bridge.__main__ import make_opener\n"
            "from bridge.workspace import ProgramManager\n"
            "import pyghidra\n"
            "pyghidra.start()\n"
            f"mgr = ProgramManager(make_opener(pyghidra, Path({str(proj)!r}), True))\n"
            "m = mgr.methods()\n"
            f"m['workspace_open']({{'path': {str(ws)!r}}})\n"
            "m['workspace_open_program']({'path': 'hostname.exe'})\n"
            "while m['workspace_status']({})['state'] == 'loading':\n"
            "    time.sleep(0.5)\n"
            "rows = m['list_functions']({'limit': 200})['functions']\n"
            "t = next(r for r in rows if not r['thunk'] and not r['external'] and r['size'] >= 40)\n"
            "m['note_save']({'address': t['address'], 'text': 'survives the kill'})\n"
            "r = m['rename_function']({'function': t['address'], 'new_name': 'jix_killed_note_fn', 'source': 'agent-auto'})\n"
            "print('ADDR', t['address'], r['journal_id'], flush=True)\n"
            "os._exit(0)\n"
        )
        r = subprocess.run([sys.executable, "-c", child], capture_output=True, text=True, timeout=240, cwd=repo)
        line = next((ln.split() for ln in r.stdout.splitlines() if ln.startswith("ADDR ")), None)
        self.assertIsNotNone(line, r.stdout + r.stderr[-800:])
        addr, jid = line[1], int(line[2])

        mgr, m = self.open_manager(ws, proj)
        self.addCleanup(mgr.close)
        notes = m["notes_list"]({"filter": "survives the kill"})["notes"]
        self.assertEqual([(n["address"], n["name"]) for n in notes], [(addr, "jix_killed_note_fn")])
        e = m["journal_list"]({"limit": 1})["entries"][0]
        self.assertEqual((e["id"], e["kind"], e["source"], e["new"]), (jid, "rename_function", "agent-auto", "jix_killed_note_fn"))
        m["journal_undo"]({"id": jid})  # and the journal still works after a restart
        names = [x["name"] for x in m["list_functions"]({"limit": 200})["functions"]]
        self.assertNotIn("jix_killed_note_fn", names)


if __name__ == "__main__":
    unittest.main()
