"""The program overview: aggregation, graceful gaps, findings and next steps."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from bridge import overview as O  # noqa: E402
from bridge import protocol as P  # noqa: E402


class Stub:
    def __init__(self, results):
        self.results, self.calls = results, []

    def call(self, method, params):
        self.calls.append((method, dict(params)))
        r = self.results.get(method)
        if r is None:
            raise P.BridgeError(P.METHOD_NOT_FOUND, f"no {method}")
        return r(params) if callable(r) else r


def imports(names):
    rows = [{"library": "X.DLL", "name": n, "uses": i + 1} for i, n in enumerate(names)]
    return lambda p: {"total": len(rows), "offset": p["offset"], "imports": rows[p["offset"]:p["offset"] + p["limit"]]}


FULL = {
    "program_info": {"name": "pm.dll", "format": "Portable Executable (PE)", "language": "x86:LE:64:default", "compiler": "windows",
                     "image_base": "0x180000000", "function_count": 120},
    "list_functions": lambda p: {"total": 100 if p.get("only_unnamed") else 120, "offset": 0, "functions": []},
    "list_imports": imports(["CreateFileW", "WriteFile", "send", "recv", "RegOpenKeyExW", "CryptEncrypt", "IsDebuggerPresent", "malloc", "foo"]),
    "pe_info": {"is_dll": True, "machine": "x64", "subsystem": "Windows GUI", "dll_characteristics": ["DEP (NX)"], "is_signed": False,
                "warnings": ["the .text section has very high entropy"], "version_info": {"strings": {"CompanyName": "Acme", "ProductName": "Port Monitor"}}},
    "memory_map": {"blocks": [1, 2, 3], "warnings": [".data is writable and executable"]},
    "dangerous_calls": {"total": 7, "apis": {"strcpy": 4, "sprintf": 3}, "rows": []},
    "notes_list": {"total": 3, "notes": []},
    "journal_list": {"total": 9, "entries": []},
}


class BuildTest(unittest.TestCase):
    def test_everything_present(self):
        ov = O.build(Stub(FULL))
        self.assertEqual(ov["program"]["name"], "pm.dll")
        self.assertEqual(ov["functions"], {"total": 120, "unnamed": 100, "named": 20, "named_share": round(20 / 120, 4)})
        imp = ov["imports"]
        self.assertEqual(imp["total"], 9)
        self.assertTrue({"file", "network", "registry", "crypto", "anti-debug"} <= set(imp["by_category"]))
        self.assertNotIn("other", imp["by_category"])
        self.assertEqual(imp["most_used"][0], "foo")  # the most-used import first
        self.assertEqual((ov["pe"]["kind"], ov["pe"]["aslr"], ov["pe"]["dep"], ov["pe"]["company"]), ("DLL", False, True, "Acme"))
        self.assertEqual(ov["risky"], {"groups": 7, "apis": {"strcpy": 4, "sprintf": 3}})
        self.assertEqual(ov["work"], {"notes": 3, "edits": 9})

    def test_the_scan_is_cheap_and_never_decompiles(self):
        stub = Stub(FULL)
        O.build(stub)
        scan = next(p for m, p in stub.calls if m == "dangerous_calls")
        self.assertEqual((scan["max_decompile"], scan["show_code"]), (0, False))

    def test_findings_and_next_steps(self):
        ov = O.build(Stub(FULL))
        texts = [f["text"] for f in ov["findings"]]
        self.assertEqual(ov["findings"][0]["level"], "warn")
        self.assertIn(".data is writable and executable", texts)
        self.assertTrue(any("very high entropy" in t for t in texts))
        self.assertTrue(any("No ASLR" in t for t in texts))
        self.assertTrue(any("talks to the network" in t and "uses cryptography" in t for t in texts))
        self.assertTrue(any("debugger" in t for t in texts))
        self.assertTrue(any("7 risky call groups: strcpy (4), sprintf (3)" in t for t in texts))
        self.assertTrue(any("20 of 120 functions have names (17%)" in t for t in texts))
        self.assertTrue(any("Acme / Port Monitor" in t for t in texts))
        steps = " ".join(ov["next_steps"])
        self.assertIn("Auto-annotate the 100 unnamed", steps)
        self.assertIn("risky calls", steps)
        self.assertIn("crypto", steps)
        self.assertIn("Memory warnings", steps)

    def test_a_program_without_pe_or_scans_still_gets_an_overview(self):
        only = {k: FULL[k] for k in ("program_info", "list_functions", "list_imports")}
        ov = O.build(Stub(only))
        self.assertNotIn("pe", ov)
        self.assertNotIn("risky", ov)
        self.assertNotIn("memory", ov)
        self.assertEqual(ov["functions"]["total"], 120)
        self.assertTrue(O.render(ov).startswith("pm.dll"))
        empty = O.build(Stub({}))
        self.assertEqual(empty["program"]["name"], None)
        self.assertEqual(empty["findings"], [])

    def test_a_named_program_gets_no_annotate_suggestion(self):
        res = dict(FULL, list_functions=lambda p: {"total": 120, "offset": 0, "functions": []})  # nothing unnamed
        res["list_functions"] = lambda p: {"total": 0 if p.get("only_unnamed") else 120}
        steps = O.build(Stub(res))["next_steps"]
        self.assertFalse(any("Auto-annotate" in s for s in steps))

    def test_time_budget_skips_the_slow_part(self):
        now = {"t": 0.0}

        def slow_memory_map(p):
            now["t"] = 99.0  # this step "took" far longer than the whole budget
            return FULL["memory_map"]
        stub = Stub(dict(FULL, memory_map=slow_memory_map))
        ov = O.build(stub, budget_s=5, clock=lambda: now["t"])
        self.assertNotIn("risky", ov)  # over budget: the risky-call scan is not even started
        self.assertNotIn("dangerous_calls", [m for m, _ in stub.calls])
        self.assertIn("functions", ov)
        self.assertIn("work", ov)  # the cheap parts still run

    def test_driver_like_programs_are_pointed_at_the_driver_tools(self):
        res = dict(FULL, list_imports=imports(["StartServiceW", "DeviceIoControl", "OpenPrinterW"]))
        steps = " ".join(O.build(Stub(res))["next_steps"])
        self.assertIn("driver-like", steps)

    def test_paging_through_many_imports(self):
        names = [f"Api{i}" for i in range(450)]
        res = dict(FULL, list_imports=imports(names))
        self.assertEqual(O.build(Stub(res))["imports"]["total"], 450)

    def test_render_is_plain_text(self):
        text = O.render(O.build(Stub(FULL)))
        self.assertIn("Findings:", text)
        self.assertIn("Suggested next steps:", text)
        self.assertIn("Functions: 120 (20 named, 100 not yet)", text)


if __name__ == "__main__":
    unittest.main()
