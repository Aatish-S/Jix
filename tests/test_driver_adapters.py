"""The Ghidra adapters for the driver tools (find_ioctls, function_tables, function_fingerprints) over a tiny fake listing."""

import struct
import sys
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from bridge import protocol as P  # noqa: E402
from bridge.ghidra_analysis import AnalysisMixin  # noqa: E402
from test_analysis_adapter import Addr, FFunc, World, make_world  # noqa: E402


class Scalar:
    def __init__(self, v, bits=32):
        self.v, self.bits = v, bits

    def getValue(self):
        return self.v

    def bitLength(self):
        return self.bits


class Ref:
    def __init__(self, off, mem=True):
        self.off, self.mem = off, mem

    def getToAddress(self):
        r = self

        class A(Addr):
            def isMemoryAddress(self_):
                return r.mem
        return A(self.off)

    def getFromAddress(self):
        return Addr(self.off)


class Ins:
    def __init__(self, off, mnem, scalars=(), refs=()):
        self.off, self.mnem, self.scalars, self.refs = off, mnem, scalars, refs

    def getAddress(self):
        return Addr(self.off)

    def getNumOperands(self):
        return max(1, len(self.scalars))

    def getScalar(self, i):
        return self.scalars[i] if i < len(self.scalars) else None

    def getMnemonicString(self):
        return self.mnem

    def getReferencesFrom(self):
        return self.refs

    def getNext(self):
        return None

    def __str__(self):
        return self.mnem


class Data:
    def __init__(self, text):
        self.text = text

    def hasStringValue(self):
        return True

    def getValue(self):
        return self.text


class Listing:
    def __init__(self, ins, strings=None):
        self.ins, self.strings = ins, strings or {}

    def getInstructions(self, *args):
        body = next((a for a in args if hasattr(a, "lo")), None)
        return iter([i for i in self.ins if body is None or body.lo <= i.off < body.hi])

    def getDataAt(self, addr):
        t = self.strings.get(addr.getOffset())
        return Data(t) if t is not None else None


class RangeBody:
    def __init__(self, lo, hi):
        self.lo, self.hi = lo, hi

    def getNumAddresses(self):
        return self.hi - self.lo


class Block:
    def __init__(self, start, data, execute=False):
        self.start, self.data, self.execute = start, data, execute

    def isInitialized(self):
        return True

    def isExecute(self):
        return self.execute

    def isOverlay(self):
        return False

    def getSize(self):
        return len(self.data)

    def getStart(self):
        return Addr(self.start)


class Memory:
    def __init__(self, blocks):
        self.blocks = blocks

    def getBlocks(self):
        return self.blocks


class FM:
    def __init__(self, w):
        self.w = w

    def getFunctionContaining(self, addr):
        return next((f for f in self.w.funcs if not f.external and f.off <= addr.getOffset() < f.off + f.size), None)


class Space:
    def getAddress(self, off):
        return Addr(off)


class Factory:
    def getDefaultAddressSpace(self):
        return Space()


class Prog:
    def __init__(self, w, listing, memory, ptr=8):
        self.w, self.listing, self.memory, self.ptr = w, listing, memory, ptr

    def getListing(self):
        return self.listing

    def getFunctionManager(self):
        return FM(self.w)

    def getMemory(self):
        return self.memory

    def getDefaultPointerSize(self):
        return self.ptr

    def getAddressFactory(self):
        return Factory()


class Backend(AnalysisMixin):
    def __init__(self, w, ins=(), blocks=(), strings=None):
        self.w = w
        self._lock = threading.RLock()
        self._dummy_monitor = None
        for f in w.funcs:
            f.getBody = (lambda f=f: RangeBody(f.off, f.off + f.size))
        self._program = Prog(w, Listing(list(ins), strings), Memory(list(blocks)))
        self._init_analysis()
        self.refs = {}

    def _gfunc(self, off):
        return self.w.by_off.get(off)

    def _get_function_index(self):
        return [{"name": f.name, "namespace": "", "address": f"0x{f.off:08x}", "size": f.size, "external": f.external, "thunk": f.isThunk()}
                for f in self.w.funcs]

    def _get_import_index(self):
        return sorted(((s.lib, s.name, s) for s in self.w.syms), key=lambda r: (r[0].lower(), r[1]))

    def _label_callers(self, sym):
        return {f.off: f for f in sym.callers}

    def _resolve_ref(self, text):
        found = [f for f in self.w.funcs if f.name == text.strip() or (text.strip().startswith("0x") and f.off == int(text, 16))]
        if not found:
            raise P.BridgeError(P.NOT_FOUND, f"no function {text!r}")
        return found[0]

    def _no_code(self, func):
        pass

    def _address_of(self, text):
        return Addr(int(text, 16))

    def _read_mem(self, off, n):
        for b in self._program.memory.blocks:
            if b.start == off:
                return b.data[:n]
        raise ValueError("unmapped")

    def _refs_to(self, addr):
        return self.refs.get(addr.getOffset(), [])


class FindIoctlsTest(unittest.TestCase):
    def backend(self):
        w = make_world()  # main 0x1000, parse 0x2000, log 0x3000, copy_in 0x4000 (each 40 bytes)
        ins = [
            Ins(0x2000, "cmp", [Scalar(0x222000)]), Ins(0x2004, "cmp", [Scalar(0x222004)]), Ins(0x2008, "cmp", [Scalar(0x80002000)]),
            Ins(0x200C, "mov", [Scalar(0x20000)]),                       # an ordinary number
            Ins(0x2010, "cmp", [Scalar(0x2D1400)]),                      # a documented code
            Ins(0x3000, "cmp", [Scalar(0x222000)]),                      # the same code elsewhere
            Ins(0x4000, "cmp", [Scalar(0x180004)]),                      # printer device type, small function code
            Ins(0x4004, "mov", [Scalar(0x222000, bits=64)]),             # 64-bit operand: ignored
            Ins(0x4008, "ret"),
        ]
        return Backend(w, ins)

    def test_groups_codes_and_finds_the_dispatcher(self):
        r = self.backend().find_ioctls({})
        hexes = {e["hex"] for e in r["ioctls"]}
        self.assertEqual(hexes, {"0x00222000", "0x00222004", "0x80002000", "0x002D1400"})
        e = next(e for e in r["ioctls"] if e["hex"] == "0x00222000")
        self.assertEqual({u["function"] for u in e["uses"]}, {"parse", "log"})
        self.assertEqual(r["dispatchers"][0], {"function": "parse", "distinct_codes": 4})
        self.assertEqual(next(e for e in r["ioctls"] if e["hex"] == "0x002D1400")["confidence"], "known")

    def test_device_type_adds_smaller_codes_only_when_asked(self):
        b = self.backend()
        self.assertNotIn("0x00180004", {e["hex"] for e in b.find_ioctls({})["ioctls"]})
        r = b.find_ioctls({"device_type": "0x18", "min_confidence": "possible"})
        self.assertIn("0x00180004", {e["hex"] for e in r["ioctls"]})
        with self.assertRaises(P.BridgeError):
            b.find_ioctls({"min_confidence": "possible"})
        with self.assertRaises(P.BridgeError):
            b.find_ioctls({"min_confidence": "bogus"})
        with self.assertRaises(P.BridgeError):
            b.find_ioctls({"device_type": "zz"})

    def test_scope_to_one_function_and_limit(self):
        b = self.backend()
        r = b.find_ioctls({"function": "log"})
        self.assertEqual([e["hex"] for e in r["ioctls"]], ["0x00222000"])
        self.assertEqual(len(b.find_ioctls({"limit": 2})["ioctls"]), 2)


class FunctionTablesTest(unittest.TestCase):
    def test_finds_and_names_tables_and_their_references(self):
        w = make_world()
        data = b"\0" * 16 + b"".join(struct.pack("<Q", a) for a in (0x1000, 0x2000, 0x3000)) + b"\0" * 16
        code_block = Block(0x1000, b"\x90" * 64, execute=True)  # code is not scanned
        b = Backend(w, blocks=[code_block, Block(0x500000, data)])
        b.refs[0x500010] = [Ref(0x1004)]
        r = b.function_tables({})
        self.assertEqual((r["pointer_size"], r["total"]), (8, 1))
        t = r["tables"][0]
        self.assertEqual((t["address"], t["kind"], t["entries"]), ("0x00500010", "pointers", 3))
        self.assertEqual([e["name"] for e in t["first_entries"]], ["main", "parse", "log"])
        self.assertEqual(t["referenced_from"], [{"from": "0x00001004", "function": "main"}])

    def test_indexed_kind_and_bad_arguments(self):
        w = make_world()
        recs = b"".join(struct.pack("<IIQ", i, 0, a) for i, a in [(0, 0x1000), (3, 0x2000), (1, 0x3000)])
        b = Backend(w, blocks=[Block(0x500000, recs)])
        r = b.function_tables({"kind": "indexed"})
        self.assertEqual(r["tables"][0]["kind"], "indexed")
        self.assertEqual(r["tables"][0]["first_entries"][1]["index"], 3)
        with self.assertRaises(P.BridgeError):
            b.function_tables({"kind": "weird"})


class FingerprintTest(unittest.TestCase):
    def test_page_of_fingerprints(self):
        w = make_world()
        ins = [Ins(0x1000, "push"), Ins(0x1001, "mov", refs=[Ref(0x9000)]), Ins(0x1003, "call"), Ins(0x1008, "ret"),
               Ins(0x2000, "xor"), Ins(0x2002, "ret")]
        b = Backend(w, ins, strings={0x9000: "config.ini"})
        r = b.function_fingerprints({"limit": 2})
        self.assertEqual((r["total"], r["offset"], r["count"]), (6, 0, 2))  # main, parse, log, copy_in, thunk, orphan (externals left out)
        main = r["functions"][0]
        self.assertEqual((main["name"], main["ninstr"], main["strings"]), ("main", 4, ["config.ini"]))
        self.assertEqual(main["callees"], ["0x00002000", "0x00003000"])
        self.assertEqual(r["functions"][1]["imports"], ["CreateFileW"])
        again = b.function_fingerprints({"limit": 2})
        self.assertEqual(again["functions"][0]["hash"], main["hash"])  # deterministic
        nxt = b.function_fingerprints({"offset": 2, "limit": 100})
        self.assertEqual(nxt["count"], 4)


class RenderTest(unittest.TestCase):
    def test_tools_render_and_route_through_tool_call(self):
        from bridge import mcp_tools as MT
        from bridge import workspace as W

        ioctls = FindIoctlsTest().backend().find_ioctls({})
        text = MT.r_ioctls(ioctls)
        self.assertIn("0x00222000 [likely] UNKNOWN func 0x800", text)
        self.assertIn("IOCTL_STORAGE_QUERY_PROPERTY", text)
        self.assertIn("likely dispatchers", text)
        self.assertIn("No I/O control codes", MT.r_ioctls({"ioctls": [], "scanned": 5}))
        tables = Backend(make_world(), blocks=[Block(0x500000, b"".join(struct.pack("<Q", a) for a in (0x1000, 0x2000, 0x3000)))]).function_tables({})
        self.assertIn("slot 1: parse", MT.r_function_tables(tables))
        self.assertIn("No tables", MT.r_function_tables({"tables": []}))
        mgr = W.ProgramManager(lambda path: None)
        r = mgr.methods()["tool_call"]({"tool": "decode_ioctl", "arguments": {"value": "0x2D1400"}})  # needs no open program
        self.assertIn("IOCTL_STORAGE_QUERY_PROPERTY", r["text"])
        self.assertFalse(r["edit"])
        with self.assertRaises(P.BridgeError):
            mgr.methods()["decode_ioctl"]({"value": "banana"})


if __name__ == "__main__":
    unittest.main()
