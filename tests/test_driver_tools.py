"""IOCTL decoding, function-pointer table recovery, and cross-build function matching (all pure Python)."""

import random
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from bridge import diffing as D  # noqa: E402
from bridge import ioctl as I  # noqa: E402
from bridge import tables as Tb  # noqa: E402
from fake_program import FakeProgram, fn  # noqa: E402


class IoctlTest(unittest.TestCase):
    def test_decode_fields_and_known_codes_follow_from_the_macro(self):
        d = I.decode(0x002D1400)
        self.assertEqual((d["device_type"], d["function"], d["method"], d["access"], d["name"]),
                         (0x2D, 0x500, "BUFFERED", "ANY", "IOCTL_STORAGE_QUERY_PROPERTY"))
        self.assertEqual(d["device_name"], "MASS_STORAGE")
        for value, (dev, func, method, access) in {0x4D004: (4, 0x401, 0, 3), 0x4D014: (4, 0x405, 0, 3), 0x70000: (7, 0, 0, 0)}.items():
            self.assertEqual(I.ctl_code(dev, func, method, access), value)
            self.assertIn(value, I.KNOWN)
        self.assertEqual(I.decode(0x222003)["method"], "NEITHER")
        self.assertEqual(I.decode(0x80002007)["device_name"], "custom (vendor)")

    def test_round_trip_of_the_macro(self):
        rng = random.Random(3)
        for _ in range(500):
            dev, func, method, access = rng.randrange(1, 0xFFFF), rng.randrange(0, 0x1000), rng.randrange(4), rng.randrange(4)
            d = I.decode(I.ctl_code(dev, func, method, access))
            self.assertEqual((d["device_type"], d["function"], I.METHODS.index(d["method"]), I.ACCESS.index(d["access"])), (dev, func, method, access))

    def test_classification_keeps_ordinary_numbers_out(self):
        self.assertEqual(I.classify(0x222000), "likely")  # UNKNOWN device, first vendor function code
        self.assertEqual(I.classify(0x80002004), "likely")
        self.assertEqual(I.classify(0x2D1400), "known")
        for plain in (0, 1, 0xFFFF, 0x20000, 0x100000, 0x7FFFFFFF, 0xDEADBEEF & 0x0FFF0000):
            self.assertIsNone(I.classify(plain), hex(plain))
        self.assertEqual(I.classify(0x180004, device_type=0x18), "possible")
        self.assertIsNone(I.classify(0x180004))

    def test_summary_groups_uses_and_finds_the_dispatcher(self):
        hits = [(0x222000, "0x1000", "dispatch"), (0x222004, "0x1010", "dispatch"), (0x222008, "0x1020", "dispatch"),
                (0x222000, "0x2000", "helper"), (0x20000, "0x3000", "dispatch"), (0x80002000, "0x1030", "dispatch")]
        s = I.summarize(hits)
        self.assertEqual([i["hex"] for i in s["ioctls"]], ["0x00222000", "0x00222004", "0x00222008", "0x80002000"])
        self.assertEqual(s["ioctls"][0]["uses"], [{"address": "0x1000", "function": "dispatch"}, {"address": "0x2000", "function": "helper"}])
        self.assertEqual(s["dispatchers"][0], {"function": "dispatch", "distinct_codes": 4})
        self.assertEqual(I.summarize(hits, min_confidence="known")["ioctls"], [])


def pack(ptrs, size=8):
    return b"".join(p.to_bytes(size, "little") for p in ptrs)


class TablesTest(unittest.TestCase):
    ENTRIES = {0x401000, 0x401100, 0x401200, 0x401300, 0x401400}

    def find(self, data, start=0x500000, **kw):
        return Tb.find_tables([(start, data)], lambda a: a in self.ENTRIES, **kw)

    def test_finds_a_vtable_among_unrelated_data(self):
        data = pack([0x1234, 0, 0x401000, 0x401100, 0x401200, 0x401300, 0, 7])
        (t,) = self.find(data)
        self.assertEqual((t.address, t.kind, len(t.entries), t.stride), (0x500000 + 16, "pointers", 4, 8))
        self.assertEqual([a for _, a in t.entries], [0x401000, 0x401100, 0x401200, 0x401300])
        self.assertEqual(Tb.describe(t, lambda a: f"fn_{a:x}")["first_entries"][0]["name"], "fn_401000")

    def test_short_runs_and_repeated_stub_tables_are_ignored(self):
        self.assertEqual(self.find(pack([0x401000, 0x401100, 0, 0x401000, 0x401000, 0x401000, 0])), [])
        self.assertEqual(self.find(pack([0x401000, 0x401100]), min_len=3), [])
        self.assertEqual(len(self.find(pack([0x401000, 0x401100]), min_len=2)), 1)

    def test_x86_pointers_and_alignment(self):
        data = pack([0x401000, 0x401100, 0x401200], 4)
        (t,) = Tb.find_tables([(0x600000, data)], lambda a: a in self.ENTRIES, ptr_size=4)
        self.assertEqual(t.stride, 4)
        # pointers must be naturally aligned: the same bytes at a misaligned address are not a table
        data = pack([0x401000, 0x401100, 0x401200])
        self.assertEqual(self.find(b"\0" * 6 + data, start=0x500002)[0].address, 0x500008)  # 6 bytes of padding realign it
        self.assertEqual(self.find(b"\0" * 4 + data, start=0x500000), [])  # a 4-byte shift: pointers straddle slots

    def test_indexed_ddi_style_table(self):
        # {ULONG iFunc; PFN pfn} records, 16 bytes each on x64: indexes need not be sorted but must be distinct
        recs = b"".join(struct.pack("<IIQ", idx, 0, target) for idx, target in [(0, 0x401000), (2, 0x401100), (1, 0x401200), (5, 0x401300)])
        found = self.find(b"\0" * 16 + recs + b"\0" * 16, kinds=("indexed",))
        self.assertEqual(len(found), 1)
        t = found[0]
        self.assertEqual((t.kind, t.stride, [i for i, _ in t.entries]), ("indexed", 16, [0, 2, 1, 5]))
        dup = b"".join(struct.pack("<IIQ", idx, 0, target) for idx, target in [(1, 0x401000), (1, 0x401100), (1, 0x401200)])
        self.assertEqual(self.find(dup, kinds=("indexed",)), [])

    def test_x86_indexed(self):
        recs = b"".join(struct.pack("<II", idx, target) for idx, target in [(0, 0x401000), (3, 0x401100), (4, 0x401200)])
        (t,) = Tb.find_tables([(0x600000, recs)], lambda a: a in self.ENTRIES, ptr_size=4, kinds=("indexed",))
        self.assertEqual((t.stride, [i for i, _ in t.entries]), (8, [0, 3, 4]))

    def test_large_input_is_scanned(self):
        data = b"\0" * 8 * 50000 + pack([0x401000, 0x401100, 0x401200]) + b"\0" * 8 * 50000
        (t,) = self.find(data)
        self.assertEqual(t.address, 0x500000 + 8 * 50000)


# ---- diffing ---------------------------------------------------------------------------------------------------------


def seq(seed, n=40):
    rng = random.Random(seed)
    ops = ["mov", "push", "pop", "call", "cmp", "jz", "jnz", "lea", "add", "sub", "xor", "test", "ret", "imul", "shl", "and"]
    return [rng.choice(ops) for _ in range(n)]


def fp(addr, name, mn, imports=(), strings=(), callees=(), size=None, thunk=False):
    return D.fingerprint(addr, name, size or len(mn) * 4, mn, list(imports), list(strings), list(callees), thunk)


def export(rows, notes=None):
    return {"format": 1, "program": {}, "functions": rows, "notes": notes or {}}


class DiffTest(unittest.TestCase):
    def old_build(self):
        return export([
            fp(0x1000, "FUN_00001000", seq(1, 60), strings=["config.ini", "bad header"], callees=[0x2000, 0x3000], imports=["CreateFileW"]),
            fp(0x2000, "parse_header", seq(2, 50), callees=[0x3000]),
            fp(0x3000, "compute_crc32", seq(3, 45)),
            fp(0x4000, "send_job", seq(4, 70), imports=["WriteFile", "CloseHandle"]),
            fp(0x5000, "FUN_00005000", seq(5, 30)),
            fp(0x6000, "stub", seq(6, 3), thunk=True),
        ], notes={"0x00003000": "Computes a CRC-32 of a buffer."})

    def new_build(self, shift=0x300):
        a = lambda x: x + shift  # noqa: E731  (every address moves)
        mn_header = seq(2, 50)
        mn_header[10] = "xor"  # a small change
        return export([
            fp(a(0x1000), "FUN_%08x" % a(0x1000), seq(1, 60), strings=["config.ini", "bad header"], callees=[a(0x2000), a(0x3000)], imports=["CreateFileW"]),
            fp(a(0x2000), "FUN_%08x" % a(0x2000), mn_header, callees=[a(0x3000)]),
            fp(a(0x3000), "FUN_%08x" % a(0x3000), seq(3, 45)),
            fp(a(0x4000), "FUN_%08x" % a(0x4000), seq(4, 70) + ["nop", "nop"], imports=["WriteFile", "CloseHandle"]),
            fp(a(0x7000), "FUN_%08x" % a(0x7000), seq(99, 80)),  # new in this build
        ])

    def by_old(self, ms):
        return {m.old: m for m in ms}

    def test_matches_moved_and_slightly_changed_functions(self):
        ms = self.by_old(D.match_functions(self.old_build(), self.new_build()))
        self.assertEqual(ms["0x00003000"].new, "0x00003300")
        self.assertEqual(ms["0x00003000"].method, "identical code")
        self.assertEqual(ms["0x00001000"].new, "0x00001300")
        self.assertEqual(ms["0x00002000"].new, "0x00002300")  # one changed instruction: still the same function
        self.assertEqual(ms["0x00004000"].new, "0x00004300")
        self.assertNotIn("0x00005000", ms)  # removed in the new build
        self.assertNotIn("0x00006000", ms)  # thunks are not matched
        self.assertNotIn("0x00007300", {m.new for m in ms.values()})

    def test_matching_is_one_to_one_and_refuses_ambiguity(self):
        same = seq(8, 40)
        old = export([fp(0x1000, "a", same), fp(0x2000, "b", same)])
        new = export([fp(0x1100, "FUN_1", same), fp(0x2100, "FUN_2", same)])
        self.assertEqual(D.match_functions(old, new), [])  # identical twins cannot be told apart
        ms = D.match_functions(self.old_build(), self.new_build())
        self.assertEqual(len({m.new for m in ms}), len(ms))

    def test_propagation_reaches_functions_with_nothing_distinctive(self):
        # the middle function changed so much that only the call graph still links it
        old = export([fp(0x1000, "top", seq(1, 60), strings=["x1", "x2"], callees=[0x2000]), fp(0x2000, "middle", seq(2, 30))])
        new = export([fp(0x1100, "FUN_a", seq(1, 60), strings=["x1", "x2"], callees=[0x2100]), fp(0x2100, "FUN_b", seq(77, 32))])
        ms = self.by_old(D.match_functions(old, new))
        self.assertEqual(ms["0x00002000"].new, "0x00002100")
        self.assertEqual(ms["0x00002000"].method, "neighbour of a matched function")
        self.assertLess(ms["0x00002000"].confidence, ms["0x00001000"].confidence)

    def test_transfer_plan_and_apply(self):
        old, new = self.old_build(), self.new_build()
        ms = D.match_functions(old, new)
        plan = D.plan_transfer(old, new, ms, 0.8)
        names = {p["address"]: p["name"] for p in plan}
        self.assertEqual(names["0x00003300"], "compute_crc32")
        self.assertEqual(names["0x00002300"], "parse_header")
        self.assertNotIn("0x00001300", names)  # the old FUN_ name is not a real name: nothing to carry
        self.assertEqual(next(p for p in plan if p["address"] == "0x00003300")["summary"], "Computes a CRC-32 of a buffer.")
        prog = FakeProgram([fn(0x3300), fn(0x2300), fn(0x4300, name="already_named")])
        self.assertNotIn("0x00004300", names)  # a fuzzy match under the 0.8 threshold is reported but not transferred
        extra = {"address": "0x00004300", "name": "send_job", "summary": None, "confidence": 0.9, "method": "x", "from": "0x00004000"}
        res = D.apply_transfer(prog, [p for p in plan if p["address"] in ("0x00003300", "0x00002300")] + [extra])
        self.assertEqual((res["applied"], len(res["failed"])), (2, 1))  # 0x4300 already has a real name: refused, not overwritten
        self.assertEqual(prog.f[0x4300]["name"], "already_named")
        self.assertEqual(prog.f[0x3300]["name"], "compute_crc32")
        self.assertEqual(prog.notes[0x3300], "Computes a CRC-32 of a buffer.")
        self.assertIn("Carried over", prog.comments[0x3300])
        self.assertTrue(all(j[4] == "agent-auto" for j in prog.journal))

    def test_apply_never_overwrites_a_real_name_and_dry_run_touches_nothing(self):
        plan = [{"address": "0x00004300", "name": "send_job", "summary": None, "confidence": 0.9, "method": "x", "from": "0x4000"}]
        prog = FakeProgram([fn(0x4300, name="already_named")])
        res = D.apply_transfer(prog, plan)
        self.assertEqual(len(res["failed"]), 1)
        self.assertEqual(prog.f[0x4300]["name"], "already_named")
        before = list(prog.calls)
        D.apply_transfer(prog, plan, dry_run=True)
        self.assertEqual(prog.calls, before)

    def test_plan_ignores_low_confidence_and_wrongly_named_targets(self):
        old, new = self.old_build(), self.new_build()
        low = [D.Match("0x00003000", "0x00003300", 0.5, "x")]
        self.assertEqual(D.plan_transfer(old, new, low, 0.8), [])
        new["functions"][2]["name"] = "someone_named_this"
        self.assertEqual(D.plan_transfer(old, new, [D.Match("0x00003000", "0x00003300", 0.95, "x")], 0.8), [])

    def test_export_via_a_caller(self):
        class C:
            def call(self, m, p):
                if m == "program_info":
                    return {"name": "a.dll", "format": "PE", "image_base": "0x400000"}
                if m == "function_fingerprints":
                    rows = [fp(0x1000 + i, f"f{i}", seq(i, 10)) for i in range(5)]
                    return {"total": 5, "offset": p["offset"], "count": len(rows[p["offset"]:p["offset"] + p["limit"]]),
                            "functions": rows[p["offset"]:p["offset"] + p["limit"]]}
                if m == "notes_list":
                    return {"total": 1, "notes": [{"kind": "summary", "address": "0x00001000", "text": "hi"}]}
        exp = D.export_program(C(), page=2)
        self.assertEqual(len(exp["functions"]), 5)
        self.assertEqual(exp["notes"], {"0x00001000": "hi"})

    def test_sketch_properties(self):
        a = D.sketch(seq(1, 50))
        self.assertEqual(a, D.sketch(seq(1, 50)))
        self.assertLessEqual(len(a), D.SKETCH)
        self.assertEqual(D.sketch([]), [])
        self.assertEqual(len(D.sketch(["ret"])), 1)


if __name__ == "__main__":
    unittest.main()
