"""An in-memory stand-in for the Ghidra backend, enforcing the same rules the real one does (names, clashes, journal)."""

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from bridge import protocol as P  # noqa: E402
from bridge.naming import needs_name  # noqa: E402

NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
UNNAMED_RE = re.compile(r"^(FUN_|SUB_|sub_|thunk_FUN_|thunk_SUB_|LAB_)")


def fn(addr, name=None, size=64, code=None, callees=(), imports=(), strings=(), thunk=False):
    return {"addr": addr, "name": name or f"FUN_{addr:08x}", "size": size, "thunk": thunk,
            "code": code if code is not None else f"void f_{addr:x}(void)\n{{\n  param_1 = 0;\n}}\n",
            "callees": list(callees), "imports": list(imports), "strings": list(strings)}


class FakeProgram:
    """Quacks like the `caller` the MCP server uses: call(method, params)."""

    def __init__(self, functions, page_limit=None):
        self.f = {x["addr"]: dict(x) for x in functions}
        self.notes = {}
        self.journal = []
        self.comments = {}
        self.calls = []
        self.page_limit = page_limit
        self.fail = {}  # method -> BridgeError to raise

    def close(self):
        pass

    @staticmethod
    def hx(a):
        return f"0x{a:08x}"

    def _find(self, ref):
        ref = str(ref)
        if ref.lower().startswith("0x"):
            a = int(ref, 16)
            if a in self.f:
                return self.f[a]
        for x in self.f.values():
            if x["name"] == ref:
                return x
        raise P.BridgeError(P.NOT_FOUND, f"no function {ref}")

    def call(self, method, params):
        self.calls.append((method, dict(params)))
        if method in self.fail:
            raise self.fail[method]
        return getattr(self, "m_" + method)(params)

    def m_call_graph(self, p):
        rows = [x for x in sorted(self.f.values(), key=lambda x: x["addr"]) if x["size"] >= p.get("min_size", 0)]
        off, lim = p.get("offset", 0), min(p.get("limit", 1000), self.page_limit or 5000)
        return {"total": len(rows), "offset": off, "functions": [
            {"name": x["name"], "namespace": "", "address": self.hx(x["addr"]), "size": x["size"], "external": False,
             "thunk": x["thunk"], "callees": [self.hx(c) for c in x["callees"]], "imports": x["imports"]}
            for x in rows[off:off + lim]]}

    def m_list_functions(self, p):
        rows = sorted(self.f.values(), key=lambda x: x["addr"])
        if p.get("only_unnamed"):
            rows = [x for x in rows if UNNAMED_RE.match(x["name"])]
        off, lim = p.get("offset", 0), min(p.get("limit", 500), 500)
        return {"total": len(rows), "offset": off, "functions": [
            {"name": x["name"], "address": self.hx(x["addr"]), "size": x["size"], "external": False, "thunk": x["thunk"]}
            for x in rows[off:off + lim]]}

    def m_function_refs(self, p):
        x = self._find(p["function"])
        if p["direction"] == "callees":
            found = [self.f[c] for c in x["callees"] if c in self.f]
        else:
            found = [o for o in self.f.values() if x["addr"] in o["callees"]]
        rows = [{"name": o["name"], "address": self.hx(o["addr"])} for o in sorted(found, key=lambda o: o["addr"])]
        off, lim = p.get("offset", 0), p.get("limit", 50)
        return {"function": x["name"], "address": self.hx(x["addr"]), "direction": p["direction"], "total": len(rows), "offset": off,
                "functions": rows[off:off + lim]}

    def m_analyze_function(self, p):
        x = self._find(p["function"])
        return {"name": x["name"], "address": self.hx(x["addr"]), "signature": f"void {x['name']}(void)", "size": x["size"],
                "code": x["code"], "total_lines": x["code"].count("\n"), "end_line": x["code"].count("\n"),
                "callers": [], "callees": [], "imports": x["imports"],
                "strings": [{"address": "0x1", "value": s} for s in x["strings"]]}

    def m_rename_function(self, p):
        x = self._find(p["function"])
        new = p["new_name"]
        if not NAME_RE.match(new):
            raise P.BridgeError(P.INVALID_PARAMS, "new_name must be an identifier")
        if p.get("only_if_unnamed") and not UNNAMED_RE.match(x["name"]):
            raise P.BridgeError(P.INVALID_PARAMS, f"needs approval: {x['name']} already has a name")
        if p.get("name_mode") in ("unnamed", "obfuscated") and not needs_name(x["name"], p["name_mode"]):
            raise P.BridgeError(P.INVALID_PARAMS, f"needs approval: {x['name']} already has a name")
        if any(o["name"] == new for o in self.f.values() if o is not x):
            raise P.BridgeError(P.INVALID_PARAMS, f"a function named {new!r} already exists")
        old, x["name"] = x["name"], new
        self.journal.append(("rename_function", self.hx(x["addr"]), old, new, p.get("source")))
        return {"address": self.hx(x["addr"]), "old_name": old, "new_name": new, "saved": True, "journal_id": len(self.journal)}

    def m_set_comment(self, p):
        x = self._find(p["address"])
        self.comments[x["addr"]] = p["text"]
        self.journal.append(("set_comment", self.hx(x["addr"]), None, p["text"], p.get("source")))
        return {"address": self.hx(x["addr"]), "kind": p.get("kind"), "journal_id": len(self.journal)}

    def m_rename_variable(self, p):
        x = self._find(p["function"])
        if not re.search(rf"\b{re.escape(p['old_name'])}\b", x["code"]):
            raise P.BridgeError(P.NOT_FOUND, f"no variable {p['old_name']}")
        x["code"] = re.sub(rf"\b{re.escape(p['old_name'])}\b", p["new_name"], x["code"])
        self.journal.append(("rename_variable", self.hx(x["addr"]), p["old_name"], p["new_name"], p.get("source")))
        return {"journal_id": len(self.journal)}

    def m_note_save(self, p):
        x = self._find(p["address"])
        self.notes[x["addr"]] = p["text"]
        return {"id": "fn:" + self.hx(x["addr"]), "kind": "summary"}

    def m_notes_list(self, p):
        rows = [{"id": "fn:" + self.hx(a), "address": self.hx(a), "name": self.f[a]["name"], "kind": "summary", "text": t}
                for a, t in sorted(self.notes.items())]
        off, lim = p.get("offset", 0), p.get("limit", 30)
        return {"total": len(rows), "offset": off, "notes": rows[off:off + lim]}

    def m_program_info(self, p):
        return {"name": "fake.dll", "function_count": len(self.f)}
