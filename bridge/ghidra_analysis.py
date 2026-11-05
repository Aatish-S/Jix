"""Deeper analysis for the Ghidra backend: transitive call-graph questions, deterministic triage scans, PE/memory facts and
data-type edits.

``AnalysisMixin`` is mixed into ``GhidraBackend`` (ghidra_backend.py) and uses its helpers (``_lock``, ``_program``,
``_resolve_ref``, ``_label_callers`` ...). The algorithms live in pure-Python modules that are tested without Ghidra
(graph.py, triage.py, ctypes_parse.py, pe.py); this file only adapts them to Ghidra's API. Like the rest of the backend,
everything here must run with ``self._lock`` held, and every scan has a time budget so that one request cannot hold the
lock (and the decompiler) for long.
"""

from __future__ import annotations

import logging
import re
import time
from collections import OrderedDict
from typing import Any, Callable

from . import ctypes_parse as C
from . import diffing as DF
from . import graph
from . import ioctl as IO
from . import pe as PE
from . import tables as TB
from . import protocol as P
from . import triage as T

log = logging.getLogger("bridge.analysis")

SEARCH_DECOMPILE_TIMEOUT_S = 8  # per function, when scanning many
TEXT_CACHE_SIZE = 4000  # decompiled functions kept for search_code / scan_dangerous_calls
MAX_ROWS = 200
ENTROPY_SAMPLE = 65536

# Windows typedefs that are often not in the program's own type manager, as the C they stand for
WINDOWS_ALIASES = {
    "DWORD": "uint", "ULONG": "ulong", "LONG": "long", "WORD": "ushort", "USHORT": "ushort", "SHORT": "short", "BYTE": "uchar",
    "UCHAR": "uchar", "CHAR": "char", "BOOL": "int", "BOOLEAN": "uchar", "UINT": "uint", "INT": "int", "FLOAT": "float",
    "ULONGLONG": "ulonglong", "LONGLONG": "longlong", "QWORD": "ulonglong", "DWORD64": "ulonglong", "UINT64": "ulonglong",
    "INT64": "longlong", "UINT32": "uint", "INT32": "int", "UINT16": "ushort", "INT16": "short", "UINT8": "uchar", "INT8": "char",
    "HRESULT": "long", "NTSTATUS": "long", "WCHAR": "wchar_t", "TCHAR": "wchar_t",
    "HANDLE": "void *", "HMODULE": "void *", "HINSTANCE": "void *", "HWND": "void *", "HDC": "void *", "HKEY": "void *",
    "PVOID": "void *", "LPVOID": "void *", "LPCVOID": "void *", "PBYTE": "uchar *", "LPBYTE": "uchar *",
    "PCHAR": "char *", "LPSTR": "char *", "LPCSTR": "char *", "PSTR": "char *", "PCSTR": "char *",
    "PWSTR": "wchar_t *", "LPWSTR": "wchar_t *", "LPCWSTR": "wchar_t *", "PCWSTR": "wchar_t *",
    "PDWORD": "uint *", "LPDWORD": "uint *", "PULONG": "ulong *", "PBOOL": "int *", "LPBOOL": "int *",
}


class AnalysisMixin:
    # -- setup ------------------------------------------------------------------------------------------------------

    def _init_analysis(self) -> None:
        self._gfuncs: dict = {}  # entry offset -> Function
        self._ginfo_cache: dict = {}  # graph node -> description
        self._import_uses_cache: dict | None = None  # entry offset -> set of imported names it uses
        self._import_lib_cache: dict | None = None  # imported name -> library
        self._text_cache: OrderedDict = OrderedDict()  # entry offset -> decompiled text ("" = could not decompile)

    def _clear_analysis_caches(self) -> None:
        """After an edit: names and decompiled text are out of date (references and imports are not)."""
        self._ginfo_cache.clear()
        self._text_cache.clear()
        code_map = getattr(self, "_map", None)
        if code_map is not None:
            code_map.invalidate_names()

    def analysis_methods(self) -> dict:
        return {
            "call_graph": self.call_graph,
            "find_ioctls": self.find_ioctls,
            "function_tables": self.function_tables,
            "function_fingerprints": self.function_fingerprints,
            "call_paths": self.call_paths,
            "call_tree": self.call_tree,
            "reachable_imports": self.reachable_imports,
            "dangerous_calls": self.dangerous_calls,
            "search_code": self.search_code,
            "find_constants": self.find_constants,
            "find_bytes": self.find_bytes,
            "memory_map": self.memory_map,
            "pe_info": self.pe_info,
            "get_type": self.get_type,
            "set_signature": self.set_signature,
            "retype_variable": self.retype_variable,
            "create_struct": self.create_struct,
        }

    @staticmethod
    def _deadline(seconds: float) -> Callable[[], bool]:
        end = time.monotonic() + seconds
        return lambda: time.monotonic() > end

    # -- call graph --------------------------------------------------------------------------------------------------
    # A node is ("f", entry offset) for a function with code in this program, or ("x", name) for an imported function.
    # Thunks (stubs that only jump to another function) are transparent: a call to one counts as a call to its target.

    def _gfunc(self, off: int) -> Any:
        f = self._gfuncs.get(off)
        if f is None:
            addr = self._program.getAddressFactory().getDefaultAddressSpace().getAddress(off)
            f = self._program.getFunctionManager().getFunctionAt(addr)
            if f is not None:
                self._gfuncs[off] = f
        return f

    def _gn(self, func: Any) -> tuple:
        if func.isThunk():
            target = func.getThunkedFunction(True)
            if target is not None:
                func = target
        if func.isExternal():
            return ("x", str(func.getName()))
        off = int(func.getEntryPoint().getOffset())
        self._gfuncs[off] = func
        return ("f", off)

    @staticmethod
    def _gsort(node: tuple) -> tuple:
        return (0, node[1]) if node[0] == "f" else (1, node[1].lower())

    def _import_lib(self) -> dict:
        if self._import_lib_cache is None:
            self._import_lib_cache = {}
            for lib, name, _sym in self._get_import_index():
                self._import_lib_cache.setdefault(name, lib)
        return self._import_lib_cache

    def _import_uses(self) -> dict:
        """entry offset of a function -> the imported names it uses (built once; references to imports never change)."""
        if self._import_uses_cache is None:
            uses: dict = {}
            for _lib, name, sym in self._get_import_index():
                for off in self._label_callers(sym):
                    uses.setdefault(int(off), set()).add(name)
            self._import_uses_cache = uses
            log.info("indexed import uses in %d functions", len(uses))
        return self._import_uses_cache

    def _ginfo(self, node: tuple) -> dict:
        info = self._ginfo_cache.get(node)
        if info is None:
            if node[0] == "x":
                info = {"name": node[1], "external": True, "library": self._import_lib().get(node[1])}
            else:
                f = self._gfunc(node[1])
                info = {**self._row(f), "external": False}
            self._ginfo_cache[node] = info
        return info

    def _g_callees(self, node: tuple) -> list:
        if node[0] == "x":
            return []
        func = self._gfunc(node[1])
        found: dict = {}
        for g in func.getCalledFunctions(self._dummy_monitor):
            found[self._gn(g)] = None
        for name in self._import_uses().get(node[1], ()):
            found.setdefault(("x", name), None)
        found.pop(node, None)
        return sorted(found, key=self._gsort)

    def _callers_through_thunks(self, func: Any, depth: int = 0) -> list:
        """The functions that call ``func``; a caller that is only a stub is replaced by the stub's own callers."""
        out = []
        for c in func.getCallingFunctions(self._dummy_monitor):
            if c.isThunk() and depth < 4:
                out.extend(self._callers_through_thunks(c, depth + 1))
            else:
                out.append(c)
        return out

    def _thunk_functions_of(self, func: Any) -> list:
        fm = self._program.getFunctionManager()
        addrs: list = []
        for args in ((True,), ()):  # the flag was added in a later Ghidra version
            try:
                addrs = list(func.getFunctionThunkAddresses(*args) or [])
                break
            except Exception:
                continue
        return [t for t in (fm.getFunctionAt(a) for a in addrs) if t is not None]

    def _g_callers(self, node: tuple) -> list:
        found: dict = {}
        if node[0] == "x":
            name = node[1]
            for sym in self._program.getSymbolTable().getSymbols(name):
                if sym.isExternal():
                    for off, fn in self._label_callers(sym).items():
                        if fn.isThunk():
                            for c in self._callers_through_thunks(fn):
                                found[self._gn(c)] = None
                        else:
                            found[self._gn(fn)] = None
            for fn in self._functions_named(name):
                for c in self._callers_through_thunks(fn):
                    found[self._gn(c)] = None
        else:
            func = self._gfunc(node[1])
            for c in self._callers_through_thunks(func):
                found[self._gn(c)] = None
            for t in self._thunk_functions_of(func):  # callers of a stub that jumps here
                for c in self._callers_through_thunks(t):
                    found[self._gn(c)] = None
        found.pop(node, None)
        return sorted(found, key=self._gsort)

    def call_graph(self, params: dict) -> dict:
        """The direct call graph of the whole program, a page of functions at a time (for batch annotation and exports).

        Each function lists the entry addresses of the program's own functions it calls (stubs resolved to their target)
        and the names of the library functions it uses.
        params: offset (int, 0), limit (int, 1000), min_size (int, 0)
        """
        offset = P.int_param(params, "offset", 0, 0, 1 << 31)
        limit = P.int_param(params, "limit", 1000, 1, 5000)
        min_size = P.int_param(params, "min_size", 0, 0, 1 << 31)
        with self._lock:
            rows = [f for f in self._get_function_index() if not f["external"] and f["size"] >= min_size]
            out = []
            for f in rows[offset : offset + limit]:
                off = int(f["address"], 16)
                callees = self._g_callees(("f", off))
                out.append({
                    **f,
                    "callees": [_hex(n[1]) for n in callees if n[0] == "f"],
                    "imports": [n[1] for n in callees if n[0] == "x"],
                })
            return {"total": len(rows), "offset": offset, "functions": out}

    # -- driver and printer-driver helpers -------------------------------------------------------------------------------

    def find_ioctls(self, params: dict) -> dict:
        """I/O control codes used as instruction operands, grouped by value, with the function that handles the most of them.

        params: function (str, limit the search), device_type (int or 0x..., also report that device type's smaller codes),
                min_confidence ('known' | 'likely' | 'possible'), start (str address, to continue), time_budget_s (int, 25),
                limit (int, 60)
        """
        func_ref, start_ref = P.str_param(params, "function"), P.str_param(params, "start")
        level = P.str_param(params, "min_confidence") or "likely"
        if level not in ("known", "likely", "possible"):
            raise P.BridgeError(P.INVALID_PARAMS, "'min_confidence' must be known, likely or possible")
        device = params.get("device_type")
        try:
            device = None if device in (None, "") else T.parse_int(str(device))
        except ValueError as e:
            raise P.BridgeError(P.INVALID_PARAMS, str(e))
        if level == "possible" and device is None:
            raise P.BridgeError(P.INVALID_PARAMS, "min_confidence 'possible' needs a device_type (e.g. 0x18 for printers)")
        limit = P.int_param(params, "limit", 60, 1, MAX_ROWS)
        stop = self._deadline(P.int_param(params, "time_budget_s", 25, 1, 120))
        with self._lock:
            listing = self._program.getListing()
            fm = self._program.getFunctionManager()
            if func_ref is not None:
                func = self._resolve_ref(func_ref)
                self._no_code(func)
                it = listing.getInstructions(func.getBody(), True)
            elif start_ref is not None:
                it = listing.getInstructions(self._address_of(start_ref), True)
            else:
                it = listing.getInstructions(True)
            hits: list = []
            scanned, next_addr = 0, None
            for ins in it:
                scanned += 1
                if scanned % 512 == 0 and stop():
                    next_addr = _hex(ins.getAddress().getOffset())
                    break
                for i in range(ins.getNumOperands()):
                    sc = ins.getScalar(i)
                    if sc is None or int(sc.bitLength()) > 32:
                        continue
                    raw = int(sc.getValue()) & 0xFFFFFFFF
                    if IO.classify(raw, device) is None:
                        continue
                    fn = fm.getFunctionContaining(ins.getAddress())
                    hits.append((raw, _hex(ins.getAddress().getOffset()), str(fn.getName()) if fn is not None else None))
            out = IO.summarize(hits, level, device)
            out["ioctls"] = out["ioctls"][:limit]
            out.update(scanned=scanned, next_start=next_addr, truncated_to=limit if len(out["ioctls"]) == limit else None)
            return out

    def function_tables(self, params: dict) -> dict:
        """Tables of function pointers in the program's data (vtables, COM interfaces, dispatch and callback tables) and
        (index, function) record tables such as a display or printer driver's DRVFN array.

        params: kind ('any' | 'pointers' | 'indexed'), min_length (int, 3), limit (int, 25), time_budget_s (int, 30)
        """
        kind = P.str_param(params, "kind") or "any"
        if kind not in ("any", "pointers", "indexed"):
            raise P.BridgeError(P.INVALID_PARAMS, "'kind' must be any, pointers or indexed")
        min_len = P.int_param(params, "min_length", 3, 2, 64)
        limit = P.int_param(params, "limit", 25, 1, 100)
        stop = self._deadline(P.int_param(params, "time_budget_s", 30, 1, 120))
        kinds = ("pointers", "indexed") if kind == "any" else (kind,)
        with self._lock:
            index = self._get_function_index()
            entries = {int(f["address"], 16): f["name"] for f in index if not f["external"]}
            ptr = int(self._program.getDefaultPointerSize())
            mem = self._program.getMemory()
            blocks, skipped = [], 0
            for b in mem.getBlocks():
                if not b.isInitialized() or b.isExecute() or b.isOverlay() or int(b.getSize()) > (64 << 20):
                    continue
                if stop():
                    skipped += 1
                    continue
                try:
                    blocks.append((int(b.getStart().getOffset()), self._read_mem(int(b.getStart().getOffset()), int(b.getSize()))))
                except Exception:
                    skipped += 1
            found = TB.find_tables(blocks, entries.__contains__, ptr_size=ptr, min_len=min_len, kinds=kinds)
            fm = self._program.getFunctionManager()
            rows = []
            for t in found[:limit]:
                row = TB.describe(t, lambda a: entries.get(a, f"0x{a:08x}"))
                refs = []
                try:
                    space = self._program.getAddressFactory().getDefaultAddressSpace()
                    for r in self._refs_to(space.getAddress(t.address)):
                        fn = fm.getFunctionContaining(r.getFromAddress())
                        refs.append({"from": _hex(r.getFromAddress().getOffset()), "function": str(fn.getName()) if fn is not None else None})
                        if len(refs) >= 4:
                            break
                except Exception:
                    pass
                row["referenced_from"] = refs
                rows.append(row)
            return {"pointer_size": ptr, "total": len(found), "tables": rows, "blocks_skipped": skipped}

    def function_fingerprints(self, params: dict) -> dict:
        """Position-independent fingerprints of a page of functions, for matching two builds of a program (diffing.py).

        params: offset (int, 0), limit (int, 200), time_budget_s (int, 60)
        """
        offset = P.int_param(params, "offset", 0, 0, 1 << 31)
        limit = P.int_param(params, "limit", 200, 1, 1000)
        stop = self._deadline(P.int_param(params, "time_budget_s", 60, 1, 300))
        with self._lock:
            index = [f for f in self._get_function_index() if not f["external"]]
            listing = self._program.getListing()
            uses = self._import_uses()
            rows = []
            for f in index[offset : offset + limit]:
                if stop():
                    break
                off = int(f["address"], 16)
                func = self._gfunc(off)
                mnemonics, strings, seen = [], [], set()
                for ins in listing.getInstructions(func.getBody(), True):
                    if len(mnemonics) < 3000:
                        mnemonics.append(str(ins.getMnemonicString()))
                    if len(strings) < 20:
                        for r in ins.getReferencesFrom():
                            to = r.getToAddress()
                            if to.isMemoryAddress() and to.getOffset() not in seen:
                                seen.add(to.getOffset())
                                data = listing.getDataAt(to)
                                if data is not None and data.hasStringValue():
                                    strings.append(str(data.getValue()))
                callees = [n[1] for n in self._g_callees(("f", off)) if n[0] == "f"]
                rows.append(DF.fingerprint(off, f["name"], f["size"], mnemonics, sorted(uses.get(off, ())), strings, callees, f["thunk"]))
            return {"total": len(index), "offset": offset, "count": len(rows), "functions": rows}

    def _node_for(self, text: str) -> tuple:
        try:
            func = self._resolve_ref(text)
        except P.BridgeError:
            label = self._label_named(text.strip())
            if label is None:
                raise
            return ("x", str(label.getName()))
        return self._gn(func)

    def call_paths(self, params: dict) -> dict:
        """Shortest call chain(s) from one function to another function or to an imported function.

        params: source (function), target (function or imported name), max_depth (int, 8), max_paths (int, 3),
                max_nodes (int, 20000), time_budget_s (int, 20)
        """
        src_ref = P.str_param(params, "source", required=True)
        tgt_ref = P.str_param(params, "target", required=True)
        max_depth = P.int_param(params, "max_depth", 8, 1, 30)
        max_paths = P.int_param(params, "max_paths", 3, 1, 10)
        max_nodes = P.int_param(params, "max_nodes", 20000, 100, 200000)
        budget = P.int_param(params, "time_budget_s", 20, 1, 120)
        with self._lock:
            src, tgt = self._node_for(src_ref), self._node_for(tgt_ref)
            if src[0] == "x":
                raise P.BridgeError(P.INVALID_PARAMS, f"{src[1]} is imported and has no code here, so nothing can be followed from it")
            # search backwards from the target: that works for imports too, whose callers are all we can look up
            res = graph.bfs_paths(tgt, lambda n: n == src, self._g_callers, max_depth, max_paths, max_nodes, self._deadline(budget))
            return {
                "source": self._ginfo(src), "target": self._ginfo(tgt), "max_depth": max_depth,
                "paths": [[self._ginfo(n) for n in reversed(p)] for p in res["paths"]],
                "explored": res["explored"], "truncated": res["truncated"], "reason": res["reason"],
            }

    def call_tree(self, params: dict) -> dict:
        """Callees (or callers) of a function, several levels deep, as an indented tree.

        params: function, direction ('callees' | 'callers', default callees), depth (int, 3), max_nodes (int, 80),
                time_budget_s (int, 20)
        """
        ref = P.str_param(params, "function", required=True)
        direction = P.str_param(params, "direction") or "callees"
        if direction not in ("callees", "callers"):
            raise P.BridgeError(P.INVALID_PARAMS, "'direction' must be 'callees' or 'callers'")
        depth = P.int_param(params, "depth", 3, 1, 10)
        max_nodes = P.int_param(params, "max_nodes", 80, 5, 600)
        budget = P.int_param(params, "time_budget_s", 20, 1, 120)
        with self._lock:
            root = self._node_for(ref)
            nbrs = self._g_callees if direction == "callees" else self._g_callers
            res = graph.call_tree(root, nbrs, depth, max_nodes, self._deadline(budget))
            return {
                "root": self._ginfo(root), "direction": direction, "depth": depth,
                "lines": [{"level": lv, "node": self._ginfo(n), "flag": flag, "hidden": hidden} for lv, n, flag, hidden in res["lines"]],
                "truncated": res["truncated"], "reason": res["reason"],
            }

    def reachable_imports(self, params: dict) -> dict:
        """Everything a function can end up calling in the way of library functions, however deep, with the chain to each.

        params: function, filter (str: name or library), category (str), max_depth (int, 6), max_nodes (int, 5000),
                limit (int, 60), offset (int, 0), time_budget_s (int, 20)
        """
        ref = P.str_param(params, "function", required=True)
        needle = (P.str_param(params, "filter") or "").lower()
        category = P.str_param(params, "category")
        if category is not None and category not in T.CATEGORY_NAMES:
            raise P.BridgeError(P.INVALID_PARAMS, f"'category' must be one of: {', '.join(T.CATEGORY_NAMES)}")
        max_depth = P.int_param(params, "max_depth", 6, 1, 20)
        max_nodes = P.int_param(params, "max_nodes", 5000, 50, 100000)
        limit = P.int_param(params, "limit", 60, 1, MAX_ROWS)
        offset = P.int_param(params, "offset", 0, 0, 1 << 31)
        budget = P.int_param(params, "time_budget_s", 20, 1, 120)
        with self._lock:
            root = self._node_for(ref)
            if root[0] == "x":
                raise P.BridgeError(P.INVALID_PARAMS, f"{root[1]} is imported and has no code here")
            res = graph.reachable(root, self._g_callees, max_depth, max_nodes, self._deadline(budget))
            rows, counts = [], {}
            for n in res["order"]:
                if n[0] != "x":
                    continue
                name, lib = n[1], self._import_lib().get(n[1])
                cat = T.categorize_import(name)
                if category is not None and cat != category:
                    continue
                if needle and needle not in name.lower() and needle not in (lib or "").lower():
                    continue
                counts[cat] = counts.get(cat, 0) + 1
                chain = [self._ginfo(x) for x in graph.path_to(res["parent"], n)[:-1]]
                rows.append({"name": name, "library": lib, "category": cat, "depth": res["depth"][n],
                             "via": [{"name": c["name"], "address": c.get("address")} for c in chain]})
            order = {c: i for i, c in enumerate(T.CATEGORY_NAMES)}
            rows.sort(key=lambda r: (order[r["category"]], r["depth"], r["name"].lower()))
            return {
                "root": self._ginfo(root), "total": len(rows), "offset": offset, "counts": counts,
                "functions_explored": sum(1 for n in res["order"] if n[0] == "f"),
                "imports": rows[offset: offset + limit], "truncated": res["truncated"], "reason": res["reason"],
            }

    # -- deterministic triage ----------------------------------------------------------------------------------------

    def _code_text(self, off: int) -> str | None:
        """Decompiled text of the function at ``off`` (cached); None when it cannot be decompiled."""
        text = self._text_cache.get(off)
        if text is None:
            func = self._gfunc(off)
            text = ""
            if func is not None and not func.isExternal():
                try:
                    res = self._ifc.decompileFunction(func, SEARCH_DECOMPILE_TIMEOUT_S, self._dummy_monitor)
                    if res.decompileCompleted():
                        text = str(res.getDecompiledFunction().getC())
                except Exception:
                    log.debug("decompiling %#x failed", off, exc_info=True)
            self._text_cache[off] = text
            while len(self._text_cache) > TEXT_CACHE_SIZE:
                self._text_cache.popitem(last=False)
        else:
            self._text_cache.move_to_end(off)
        return text or None

    def _raw_sites_to_symbol(self, sym: Any) -> list:
        """[(call site offset, Function containing it)] for the references to an imported symbol."""
        fm = self._program.getFunctionManager()
        sites = []
        for r in self._refs_to(sym.getAddress()):
            frm = r.getFromAddress()
            fn = fm.getFunctionContaining(frm)
            if fn is not None:
                sites.append((int(frm.getOffset()), fn))
        return sites

    def _raw_sites_to_function(self, func: Any) -> list:
        fm = self._program.getFunctionManager()
        rm = self._program.getReferenceManager()
        sites = []
        for r in rm.getReferencesTo(func.getEntryPoint()):
            frm = r.getFromAddress()
            if not frm.isMemoryAddress():
                continue
            fn = fm.getFunctionContaining(frm)
            if fn is not None:
                sites.append((int(frm.getOffset()), fn))
        return sites

    def _expand_stubs(self, sites: list, depth: int = 0) -> list:
        """A reference that sits in a stub (``jmp [import]``) is really a reference from whoever calls the stub."""
        out, seen = [], set()
        for site, fn in sites:
            # a stub is usually referenced twice (by the import table entry and by its own jump): count each place once
            for s, f in (self._expand_stubs(self._raw_sites_to_function(fn), depth + 1) if fn.isThunk() and depth < 4 else [(site, fn)]):
                if s not in seen:
                    seen.add(s)
                    out.append((s, f))
        return out

    def _call_sites_of_symbol(self, sym: Any) -> list:
        return self._expand_stubs(self._raw_sites_to_symbol(sym))

    def _call_sites_of_function(self, func: Any) -> list:
        return self._expand_stubs(self._raw_sites_to_function(func))

    def dangerous_calls(self, params: dict) -> dict:
        """Every call to a risky library function (unbounded copies, format strings, sized copies, allocations, process
        creation ...), with the decompiled call and a first judgement of how worrying it looks.

        params: category (str), filter (str: API name), show_code (bool, true), max_decompile (int, 40), limit (int, 30),
                offset (int, 0)
        """
        category = P.str_param(params, "category")
        if category in ("any", "all"):
            category = None
        if category is not None and category not in T.DANGEROUS_CATEGORIES:
            raise P.BridgeError(P.INVALID_PARAMS, f"'category' must be one of: any, {', '.join(T.DANGEROUS_CATEGORIES)}")
        needle = (P.str_param(params, "filter") or "").lower()
        show_code = bool(params.get("show_code", True))
        max_decompile = P.int_param(params, "max_decompile", 40, 0, 400)
        limit = P.int_param(params, "limit", 30, 1, MAX_ROWS)
        offset = P.int_param(params, "offset", 0, 0, 1 << 31)
        with self._lock:
            targets = []  # (symbol name as it appears, library or None, rule key, rule, sites)
            for lib, name, sym in self._get_import_index():
                hit = T.dangerous_rule(name)
                if hit and (category is None or hit[1][0] == category) and (not needle or needle in name.lower()):
                    targets.append((name, lib, hit[0], hit[1], self._call_sites_of_symbol(sym)))
            for row in self._get_function_index():  # library code that is part of the program (identified or named)
                if row["external"] or row["thunk"]:
                    continue
                hit = T.dangerous_rule(row["name"])
                if hit and (category is None or hit[1][0] == category) and (not needle or needle in row["name"].lower()):
                    f = self._gfunc(int(row["address"], 16))
                    if f is not None:
                        targets.append((row["name"], None, hit[0], hit[1], self._call_sites_of_function(f)))
            groups: dict = {}  # (api, caller offset) -> row
            for name, lib, key, rule, sites in targets:
                for site, fn in sites:
                    off = int(fn.getEntryPoint().getOffset())
                    g = groups.get((name, off))
                    if g is None:
                        g = groups[(name, off)] = {"api": name, "library": lib, "key": key, "category": rule[0], "severity": rule[1],
                                                   "note": rule[2], "rule": rule, "function": self._row(fn), "_off": off, "sites": []}
                    g["sites"].append(f"0x{site:08x}")
            rows = sorted(groups.values(), key=lambda g: (-g["severity"], -len(g["sites"]), g["api"].lower(), g["_off"]))
            decompiled: set = set()  # entry offsets of the callers that were decompiled for this answer
            for g in rows:
                g["calls"], g["risk"], g["assessed"] = [], g["severity"], False
                if not show_code or (g["_off"] not in decompiled and len(decompiled) >= max_decompile):
                    continue
                code = self._code_text(g["_off"])
                decompiled.add(g["_off"])
                if code is None:
                    g["note"] += " (could not be decompiled)"
                    continue
                seen_lines: set = set()
                for sym in {g["api"], g["api"].lstrip("_"), re.sub(r"@\d+$", "", g["api"])}:
                    for call in T.find_calls(code, sym):
                        if call["line"] in seen_lines:
                            continue
                        seen_lines.add(call["line"])
                        a = T.assess_call(g["rule"], call["args"])
                        g["calls"].append({"line": call["line"], "text": call["text"][:200], "risk": a["risk"], "why": a["why"]})
                g["assessed"] = True
                if g["calls"]:
                    g["risk"] = max(c["risk"] for c in g["calls"])
                else:
                    g["note"] += " (call not visible in the decompiled code: inlined or through a pointer)"
            rows.sort(key=lambda g: (-g["risk"], -g["severity"], -len(g["sites"]), g["api"].lower(), g["_off"]))
            apis: dict = {}
            for g in rows:
                apis[g["api"]] = apis.get(g["api"], 0) + 1
            out_rows = []
            for g in rows[offset: offset + limit]:
                out_rows.append({k: v for k, v in g.items() if k not in ("rule", "_off", "key")})
            return {"total": len(rows), "offset": offset, "rows": out_rows, "apis": apis, "decompiled": len(decompiled),
                    "show_code": show_code, "max_decompile": max_decompile}

    def search_code(self, params: dict) -> dict:
        """Search the decompiled code of many functions for a text ('*' matches anything). Decompiles as it goes, so it is
        done in slices: when time or the function limit runs out, ``next_start`` says where to continue.

        params: query (str), filter (str: function name), min_size (int, 0), start (int, 0), max_functions (int, 300),
                limit (int, 40 matching functions), time_budget_s (int, 25)
        """
        query = P.str_param(params, "query", required=True)
        try:
            rx = T.compile_query(query)
        except ValueError as e:
            raise P.BridgeError(P.INVALID_PARAMS, str(e))
        needle = (P.str_param(params, "filter") or "").lower()
        min_size = P.int_param(params, "min_size", 0, 0, 1 << 31)
        start = P.int_param(params, "start", 0, 0, 1 << 31)
        max_functions = P.int_param(params, "max_functions", 300, 1, 5000)
        limit = P.int_param(params, "limit", 40, 1, MAX_ROWS)
        budget = P.int_param(params, "time_budget_s", 25, 1, 120)
        stop = self._deadline(budget)
        with self._lock:
            index = [f for f in self._get_function_index()
                     if not f["external"] and not f["thunk"] and f["size"] >= min_size
                     and (not needle or needle in (f["namespace"] + "::" + f["name"] if f["namespace"] else f["name"]).lower())]
            matches, scanned, skipped, i = [], 0, 0, start
            while i < len(index) and scanned < max_functions and len(matches) < limit and not stop():
                row = index[i]
                i += 1
                scanned += 1
                code = self._code_text(int(row["address"], 16))
                if code is None:
                    skipped += 1
                    continue
                hits = []
                for n, line in enumerate(code.replace("\r", "").split("\n"), 1):
                    if rx.search(line[:400]):
                        hits.append({"line": n, "text": line.strip()[:200]})
                        if len(hits) >= 6:
                            break
                if hits:
                    matches.append({"function": {k: v for k, v in row.items() if k in ("name", "address", "namespace", "size")}, "hits": hits})
            return {"query": query, "total_candidates": len(index), "start": start, "scanned": scanned, "skipped": skipped,
                    "next_start": i if i < len(index) else None, "matches": matches}

    def find_constants(self, params: dict) -> dict:
        """Where an instruction uses a given number as an immediate operand (magic numbers, IOCTL codes, algorithm constants),
        or any of a preset group of well-known constants (crypto, hash, prng).

        params: value (str: 0x... or decimal) | preset (str), function (str, limit the search), start (str address, to
                continue), limit (int, 40), time_budget_s (int, 25)
        """
        value, preset = P.str_param(params, "value"), P.str_param(params, "preset")
        if (value is None) == (preset is None):
            raise P.BridgeError(P.INVALID_PARAMS, "give exactly one of 'value' or 'preset'")
        if preset is not None:
            if preset not in T.CONSTANT_PRESETS:
                raise P.BridgeError(P.INVALID_PARAMS, f"'preset' must be one of: {', '.join(T.CONSTANT_PRESETS)}")
            wanted = dict(T.CONSTANT_PRESETS[preset])
        else:
            try:
                wanted = {T.parse_int(value): f"{T.parse_int(value):#x}"}
            except ValueError as e:
                raise P.BridgeError(P.INVALID_PARAMS, str(e))
        func_ref, start_ref = P.str_param(params, "function"), P.str_param(params, "start")
        limit = P.int_param(params, "limit", 40, 1, MAX_ROWS)
        budget = P.int_param(params, "time_budget_s", 25, 1, 120)
        stop = self._deadline(budget)
        lookup: dict = {}
        for w, label in wanted.items():
            lookup.setdefault(w & 0xFFFFFFFF, []).append((w, label))
        with self._lock:
            listing = self._program.getListing()
            fm = self._program.getFunctionManager()
            if func_ref is not None:
                func = self._resolve_ref(func_ref)
                self._no_code(func)
                it = listing.getInstructions(func.getBody(), True)
            elif start_ref is not None:
                it = listing.getInstructions(self._address_of(start_ref), True)
            else:
                it = listing.getInstructions(True)
            hits, scanned, next_addr = [], 0, None
            for ins in it:
                scanned += 1
                if scanned % 512 == 0 and stop():
                    next_addr = _hex(ins.getAddress().getOffset())
                    break
                for i in range(ins.getNumOperands()):
                    sc = ins.getScalar(i)
                    if sc is None:
                        continue
                    raw, bits = int(sc.getValue()), int(sc.bitLength())
                    for w, label in lookup.get(raw & 0xFFFFFFFF, ()):
                        if T.scalar_matches(raw, bits, w):
                            fn = fm.getFunctionContaining(ins.getAddress())
                            hits.append({"address": _hex(ins.getAddress().getOffset()), "label": label, "text": str(ins),
                                         "function": self._row(fn) if fn is not None else None})
                if len(hits) >= limit:
                    next_addr = _hex(ins.getAddress().getOffset()) if ins.getNext() is None else _hex(ins.getNext().getAddress().getOffset())
                    break
            return {"wanted": [f"{w:#x}" for w in wanted][:12], "preset": preset, "scanned": scanned, "matches": hits,
                    "next_start": next_addr, "scope": func_ref}

    def find_bytes(self, params: dict) -> dict:
        """Where a byte pattern occurs in the program's memory (tables, headers, embedded data). '??' matches any byte.

        params: pattern (str: hex bytes) | preset ('crypto'), limit (int, 20), time_budget_s (int, 25)
        """
        import jpype

        pattern, preset = P.str_param(params, "pattern"), P.str_param(params, "preset")
        if (pattern is None) == (preset is None):
            raise P.BridgeError(P.INVALID_PARAMS, "give exactly one of 'pattern' or 'preset'")
        if preset is not None:
            if preset not in T.BYTE_PRESETS:
                raise P.BridgeError(P.INVALID_PARAMS, f"'preset' must be one of: {', '.join(T.BYTE_PRESETS)}")
            wanted = [(label, data, b"\xff" * len(data)) for label, data in T.BYTE_PRESETS[preset]]
        else:
            try:
                data, mask = T.parse_hex_pattern(pattern)
            except ValueError as e:
                raise P.BridgeError(P.INVALID_PARAMS, str(e))
            wanted = [("pattern", data, mask)]
        limit = P.int_param(params, "limit", 20, 1, MAX_ROWS)
        stop = self._deadline(P.int_param(params, "time_budget_s", 25, 1, 120))

        def java(b: bytes):
            return jpype.JArray(jpype.JByte)([x - 256 if x > 127 else x for x in b])

        with self._lock:
            mem = self._program.getMemory()
            fm = self._program.getFunctionManager()
            st = self._program.getSymbolTable()
            rm = self._program.getReferenceManager()
            hits, complete = [], True
            for block in mem.getBlocks():
                if not block.isInitialized() or block.isOverlay():
                    continue
                for label, data, mask in wanted:
                    jd, jm = java(data), java(mask)
                    cur, end = block.getStart(), block.getEnd()
                    while True:
                        if stop() or len(hits) >= limit:
                            complete = False
                            break
                        a = mem.findBytes(cur, end, jd, jm, True, self._dummy_monitor)
                        if a is None:
                            break
                        fn = fm.getFunctionContaining(a)
                        sym = st.getPrimarySymbol(a)
                        hits.append({"address": _hex(a.getOffset()), "label": label, "block": str(block.getName()),
                                     "symbol": str(sym.getName()) if sym is not None else None,
                                     "function": str(fn.getName()) if fn is not None else None,
                                     "references": sum(1 for _ in rm.getReferencesTo(a))})
                        try:
                            cur = a.add(1)
                        except Exception:
                            break
                        if cur.compareTo(end) > 0:
                            break
                    if not complete:
                        break
                if not complete:
                    break
            return {"pattern": pattern, "preset": preset, "matches": hits, "complete": complete}

    # -- program facts -----------------------------------------------------------------------------------------------

    def _read_mem(self, offset: int, n: int) -> bytes:
        """Up to ``n`` bytes at ``offset`` (uninitialised memory reads as zeros); ValueError if nothing is mapped there."""
        import jpype

        mem = self._program.getMemory()
        space = self._program.getAddressFactory().getDefaultAddressSpace()
        out = bytearray()
        cur = offset
        while len(out) < n:
            addr = space.getAddress(cur)
            block = mem.getBlock(addr)
            if block is None:
                break
            take = min(n - len(out), int(block.getEnd().subtract(addr)) + 1)
            if block.isInitialized():
                buf = jpype.JArray(jpype.JByte)(take)
                got = int(mem.getBytes(addr, buf))
                out += bytes(int(b) & 0xFF for b in buf[:got])
                if got < take:
                    break
            else:
                out += bytes(take)
            cur += take
        if not out:
            raise ValueError(f"nothing is mapped at {offset:#x}")
        return bytes(out)

    def memory_map(self, params: dict) -> dict:
        """The program's memory blocks (sections): range, permissions, and how random the contents look.

        params: entropy (bool, true)
        """
        with_entropy = bool(params.get("entropy", True))
        with self._lock:
            mem = self._program.getMemory()
            rows = []
            for b in mem.getBlocks():
                size = int(b.getSize())
                row = {"name": str(b.getName()), "start": _hex(b.getStart().getOffset()), "end": _hex(b.getEnd().getOffset()),
                       "size": size, "read": bool(b.isRead()), "write": bool(b.isWrite()), "execute": bool(b.isExecute()),
                       "initialized": bool(b.isInitialized()), "overlay": bool(b.isOverlay())}
                if with_entropy and row["initialized"] and not row["overlay"] and size > 0:
                    try:
                        row["entropy"] = round(T.entropy(self._read_mem(int(b.getStart().getOffset()), min(size, ENTROPY_SAMPLE))), 2)
                    except Exception:
                        pass
                rows.append(row)
            warnings = []
            for r in rows:
                if r["write"] and r["execute"]:
                    warnings.append(f"{r['name']} is writable and executable")
                if r.get("entropy", 0) >= 7.2 and r["size"] >= 4096:
                    warnings.append(f"{r['name']} has entropy {r['entropy']} (compressed, encrypted or packed data)")
            return {"blocks": rows, "warnings": warnings, "image_base": _hex(self._program.getImageBase().getOffset())}

    def pe_info(self, params: dict) -> dict:
        """Windows PE facts read from the image headers: machine, subsystem, DLL or EXE, protections, sections,
        directories, version strings, PDB path and packer-style warnings."""
        with self._lock:
            base = int(self._program.getImageBase().getOffset())
            try:
                info = PE.parse_pe(lambda rva, n: self._read_mem(base + rva, n))
            except PE.NotPE as e:
                raise P.BridgeError(P.INVALID_PARAMS, f"{e}. Use get_memory_map for the sections of this program.")
            info["image_base_in_ghidra"] = _hex(base)
            return info

    # -- data types --------------------------------------------------------------------------------------------------

    def _dt_classes(self) -> dict:
        from ghidra.program.model.data import (ArrayDataType, BuiltInDataTypeManager, CategoryPath, DataTypeConflictHandler,
                                               PointerDataType, StructureDataType)

        return {"Array": ArrayDataType, "BuiltIn": BuiltInDataTypeManager, "Category": CategoryPath,
                "Conflict": DataTypeConflictHandler, "Pointer": PointerDataType, "Structure": StructureDataType}

    def _find_type(self, name: str) -> Any:
        """A data type by its exact name: the program's own types first, then Ghidra's built-in ones. None if unknown."""
        import jpype

        K = self._dt_classes()
        for dtm in (self._program.getDataTypeManager(), K["BuiltIn"].getDataTypeManager()):
            found = jpype.JClass("java.util.ArrayList")()
            dtm.findDataTypes(name, found)
            if found.size() > 0:
                best = [found.get(i) for i in range(found.size())]
                best.sort(key=lambda d: (str(d.getClass().getSimpleName()).startswith("Pointer"), str(d.getCategoryPath())))
                return best[0]
        return None

    def _similar_types(self, name: str) -> str:
        try:
            K = self._dt_classes()
            low = name.lower()
            names = set()
            for dtm in (self._program.getDataTypeManager(), K["BuiltIn"].getDataTypeManager()):
                it = dtm.getAllDataTypes()
                for dt in it:
                    n = str(dt.getName())
                    if low in n.lower() or (len(n) >= 4 and n.lower() in low):  # 'PE' is inside 'nosuchtype' but no help
                        names.add(n)
                    if len(names) >= 8:
                        break
            return f" Similar types: {', '.join(sorted(names)[:8])}." if names else ""
        except Exception:
            return ""

    def _resolve_type(self, te: C.TypeExpr, allow_array: bool = True, _depth: int = 0) -> Any:
        """A Ghidra DataType for a parsed type expression (pointers and arrays included)."""
        K = self._dt_classes()
        dt = self._find_type(te.base)
        if dt is None and te.base in WINDOWS_ALIASES and _depth < 2:
            alias = C.parse_type(WINDOWS_ALIASES[te.base])
            dt = self._resolve_type(C.TypeExpr(alias.base, alias.pointers, []), False, _depth + 1)
        if dt is None and te.base == "size_t":
            dt = self._find_type("ulonglong" if int(self._program.getDefaultPointerSize()) == 8 else "uint")
        if dt is None:
            raise P.BridgeError(P.NOT_FOUND, f"unknown type {te.base!r}.{self._similar_types(te.base)} Use a built-in type "
                                              "(int, uint, char, uchar, short, ushort, long, ulong, longlong, ulonglong, void, "
                                              "float, double, bool, wchar_t, undefined4 ...) or an existing type (get_type).")
        for _ in range(te.pointers):
            dt = K["Pointer"](dt)
        if te.dims:
            if not allow_array:
                raise P.BridgeError(P.INVALID_PARAMS, "an array type is not allowed here")
            for d in reversed(te.dims):
                if int(dt.getLength()) <= 0:
                    raise P.BridgeError(P.INVALID_PARAMS, f"{te.base} has no fixed size, so it cannot be used in an array")
                dt = K["Array"](dt, d, int(dt.getLength()))
        return dt

    def _elem_length(self, te: C.TypeExpr) -> int:
        """Size of one element of a type (the pointer size for a pointer; array dimensions are ignored)."""
        if te.pointers:
            return int(self._program.getDefaultPointerSize())
        dt = self._resolve_type(C.TypeExpr(te.base, 0, []))
        n = int(dt.getLength())
        if n <= 0:
            raise C.ParseError(f"type {te.base!r} has no fixed size, so it cannot be a field")
        return n

    def get_type(self, params: dict) -> dict:
        """Describe a data type: a structure's fields, an enum's values, a typedef's target.

        params: name (str)
        """
        name = P.str_param(params, "name", required=True)
        try:
            te = C.parse_type(name)
        except C.ParseError as e:
            raise P.BridgeError(P.INVALID_PARAMS, str(e))
        with self._lock:
            dt = self._find_type(te.base)
            if dt is None:
                raise P.BridgeError(P.NOT_FOUND, f"no type named {te.base!r}.{self._similar_types(te.base)}")
            cls = str(dt.getClass().getSimpleName())
            kind = ("struct" if "Structure" in cls else "union" if "Union" in cls else "enum" if "Enum" in cls else
                    "typedef" if "Typedef" in cls or "TypeDef" in cls else "pointer" if "Pointer" in cls else
                    "function" if "Function" in cls else "builtin" if "DataType" in cls else "other")
            out: dict = {"name": str(dt.getName()), "path": str(dt.getCategoryPath()), "kind": kind, "size": int(dt.getLength()),
                         "display": str(dt.getDisplayName())}
            if kind in ("struct", "union"):
                fields, pad = [], 0
                for c in dt.getComponents():
                    fname = c.getFieldName()
                    if fname is None and str(c.getDataType().getName()).startswith("undefined"):
                        pad += int(c.getLength())
                        continue
                    if pad:
                        fields.append({"offset": int(c.getOffset()) - pad, "type": "undefined", "name": None, "length": pad})
                        pad = 0
                    fields.append({"offset": int(c.getOffset()), "type": str(c.getDataType().getDisplayName()),
                                   "name": str(fname) if fname is not None else None, "length": int(c.getLength())})
                    if len(fields) >= 150:
                        break
                if pad:
                    fields.append({"offset": int(dt.getLength()) - pad, "type": "undefined", "name": None, "length": pad})
                out["fields"] = fields
            elif kind == "enum":
                names = [str(n) for n in dt.getNames()][:40]
                out["values"] = [{"name": n, "value": int(dt.getValue(n))} for n in names]
            elif kind == "typedef":
                out["target"] = str(dt.getBaseDataType().getDisplayName())
            return out

    @staticmethod
    def _convention_name(func: Any) -> str | None:
        cc = str(func.getCallingConventionName() or "").lower()
        return cc if cc in C.CALLING_CONVENTIONS else None

    def _signature_text(self, func: Any) -> str:
        """The function's prototype as text that parse_signature reads back (used for the edit history and undo)."""
        params = ", ".join(f"{p.getDataType().getDisplayName()} {p.getName()}" for p in func.getParameters())
        if func.hasVarArgs():
            params = (params + ", " if params else "") + "..."
        cc = self._convention_name(func)
        return f"{func.getReturnType().getDisplayName()}{' ' + cc if cc else ''} {func.getName()}({params or 'void'})"

    def _apply_signature(self, func: Any, sig: C.Signature) -> None:
        """Inside a transaction: give ``func`` the parameters, return type and calling convention of ``sig`` (its name is kept)."""
        import jpype
        from ghidra.app.cmd.function import ApplyFunctionSignatureCmd
        from ghidra.program.model.data import FunctionDefinitionDataType, ParameterDefinition, ParameterDefinitionImpl

        if sig.convention:
            cs = self._program.getCompilerSpec()
            if cs.getCallingConvention(sig.convention) is None:
                known = ", ".join(str(c.getName()) for c in cs.getCallingConventions())
                raise P.BridgeError(P.INVALID_PARAMS, f"this program has no calling convention {sig.convention!r} (it has: {known})")
        fd = FunctionDefinitionDataType(str(func.getName()))
        fd.setReturnType(self._resolve_type(sig.ret, allow_array=False))
        args = [ParameterDefinitionImpl(p.name or f"param_{i + 1}", self._resolve_type(p.type, allow_array=False), None)
                for i, p in enumerate(sig.params)]
        fd.setArguments(jpype.JArray(ParameterDefinition)(args))
        fd.setVarArgs(bool(sig.varargs))
        if sig.convention:
            fd.setCallingConvention(sig.convention)
        cmd = ApplyFunctionSignatureCmd(func.getEntryPoint(), fd, self._SourceType.USER_DEFINED)
        if not cmd.applyTo(self._program):
            raise P.BridgeError(P.INVALID_PARAMS, f"Ghidra refused the signature: {cmd.getStatusMsg()}")

    def set_signature(self, params: dict) -> dict:
        """Set a function's prototype (return type, parameter types and names, calling convention). The name in the prototype
        is ignored: use rename_function for that.

        params: function, signature (str), source ('user' | 'agent' | 'agent-auto'),
                only_if_default (bool: refuse unless the function still has an automatic signature)
        """
        ref = P.str_param(params, "function", required=True)
        text = P.str_param(params, "signature", required=True)
        source = self._source(params)
        try:
            sig = C.parse_signature(text)
        except C.ParseError as e:
            raise P.BridgeError(P.INVALID_PARAMS, str(e))
        with self._lock:
            func = self._resolve_ref(ref)
            self._no_code(func)
            if params.get("only_if_default"):
                src = str(func.getSignatureSource())
                if src not in ("DEFAULT", "ANALYSIS"):
                    raise P.BridgeError(P.INVALID_PARAMS, f"needs approval: {func.getName()} already has a signature set by hand or by import ({src})")
            at = _hex(func.getEntryPoint().getOffset())
            old = self._signature_text(func)
            before = str(func.getSignatureSource())  # undo puts this back, so an undone edit leaves the function "automatic" again
            ids: list = []

            def apply():
                self._apply_signature(func, sig)
                ids.append(self._journal_add("set_signature", at, old, self._signature_text(func), source, {"signature_source": before}))

            self._transact("Jix: set function signature", apply)
            saved = self._after_write()
            return {"address": at, "name": str(func.getName()), "old": old, "new": self._signature_text(func), "saved": saved,
                    "journal_id": ids[0], "name_ignored": sig.name != str(func.getName())}

    def _retype_variable(self, func: Any, var: str, type_text: str, source: Any, journal_entry: Any = None,
                         expect: str | None = None) -> tuple:
        try:
            te = C.parse_type(type_text)
        except C.ParseError as e:
            raise P.BridgeError(P.INVALID_PARAMS, str(e))
        res = self._ifc.decompileFunction(func, 60, self._monitor_cls())
        high = res.getHighFunction() if res.decompileCompleted() else None
        if high is None:
            raise P.BridgeError(P.DECOMPILE_FAILED, "could not decompile the function to find its variables")
        symbols = list(high.getLocalSymbolMap().getSymbols())
        target = next((s for s in symbols if str(s.getName()) == var), None)
        if target is None:
            names = ", ".join(sorted(str(s.getName()) for s in symbols)[:30])
            raise P.BridgeError(P.NOT_FOUND, f"no variable named {var!r} in {func.getName()} (has: {names})")
        old = str(target.getDataType().getDisplayName())
        if expect is not None and old.replace(" ", "") != expect.replace(" ", ""):
            raise P.BridgeError(P.INVALID_PARAMS, f"the variable is now {old}, not {expect}; its type was changed again")
        want, have = int(self._resolve_type(te).getLength()), int(target.getSize())
        if have > 0 and want != have:  # a different size would move the storage of a parameter and break the calling layout
            raise P.BridgeError(P.INVALID_PARAMS, f"{te.text()} is {want} bytes but {var} is {have} bytes ({old}); the new type must "
                                                  "have the same size (use a pointer, or a type of that size)")
        ids: list = []

        def apply():
            dt = self._resolve_type(te)
            dt = self._program.getDataTypeManager().resolve(dt, self._dt_classes()["Conflict"].DEFAULT_HANDLER)
            self._HighFunctionDBUtil.updateDBVariable(target, None, dt, self._SourceType.USER_DEFINED)
            if journal_entry is not None:
                self._mark_undone(*journal_entry)
            elif source is not None:
                ids.append(self._journal_add("retype_variable", _hex(func.getEntryPoint().getOffset()), old, te.text(), source, {"variable": var}))

        self._transact("Jix: retype variable", apply)
        return old, (ids[0] if ids else None)

    def retype_variable(self, params: dict) -> dict:
        """Change the data type of a local variable or parameter as shown in the decompiler output.

        params: function, variable (str), type (str, e.g. 'char *' or 'MyStruct *'), source
        """
        ref = P.str_param(params, "function", required=True)
        var = P.str_param(params, "variable", required=True)
        type_text = P.str_param(params, "type", required=True)
        source = self._source(params)
        with self._lock:
            func = self._resolve_ref(ref)
            self._no_code(func)
            old, jid = self._retype_variable(func, var, type_text, source)
            saved = self._after_write()
            return {"function": str(func.getName()), "variable": var, "old_type": old, "new_type": C.parse_type(type_text).text(),
                    "saved": saved, "journal_id": jid}

    def create_struct(self, params: dict) -> dict:
        """Define a new structure type. Fields are packed one after the other (no padding) unless '@offset' is given.

        params: name (identifier), fields (str: 'uint magic; char name[16]; @0x40 void *next'), size (int, optional), source
        """
        name = P.str_param(params, "name", required=True)
        spec = P.str_param(params, "fields", required=True)
        size = P.int_param(params, "size", 0, 0, 1 << 24) or None
        source = self._source(params)
        if not C.NAME_RE.match(name):
            raise P.BridgeError(P.INVALID_PARAMS, "name must be an identifier: letters, digits and underscores, not starting with a digit")
        try:
            decls = C.parse_fields(spec)
        except C.ParseError as e:
            raise P.BridgeError(P.INVALID_PARAMS, str(e))
        with self._lock:
            K = self._dt_classes()
            dtm = self._program.getDataTypeManager()
            if dtm.getDataType(K["Category"].ROOT, name) is not None or self._find_type(name) is not None:
                raise P.BridgeError(P.INVALID_PARAMS, f"a type named {name!r} already exists; choose another name (get_type shows it)")
            try:
                placed, total = C.layout_fields(decls, self._elem_length, size)
            except C.ParseError as e:
                raise P.BridgeError(P.INVALID_PARAMS, str(e))
            layout = ";".join(f"{f.offset}:{f.type.text()}:{f.name}" for f in placed)
            ids: list = []

            def apply():
                struct = K["Structure"](K["Category"].ROOT, name, total)
                for f in placed:
                    struct.replaceAtOffset(f.offset, self._resolve_type(f.type), f.length, f.name, None)
                dtm.addDataType(struct, K["Conflict"].DEFAULT_HANDLER)
                ids.append(self._journal_add("create_struct", "", None, name, source, {"layout": self._struct_layout(dtm, name, K)}))

            self._transact("Jix: create structure", apply)
            saved = self._after_write()
            return {"name": name, "size": total, "saved": saved, "journal_id": ids[0],
                    "fields": [{"offset": f"{f.offset:#x}", "type": f.type.text(), "name": f.name, "length": f.length} for f in placed],
                    "layout_requested": layout}

    @staticmethod
    def _struct_layout(dtm: Any, name: str, K: dict) -> str | None:
        dt = dtm.getDataType(K["Category"].ROOT, name)
        if dt is None:
            return None
        return ";".join(f"{c.getOffset()}:{c.getDataType().getDisplayName()}:{c.getFieldName()}" for c in dt.getDefinedComponents())

    def _undo_type_edit(self, eid: int, journal: dict, entry: dict) -> dict:
        """journal_undo for set_signature / retype_variable / create_struct (call with the lock held)."""
        kind = entry["kind"]
        if kind == "create_struct":
            K = self._dt_classes()
            dtm = self._program.getDataTypeManager()
            dt = dtm.getDataType(K["Category"].ROOT, entry["new"])
            if dt is None:
                raise P.BridgeError(P.NOT_FOUND, f"the structure {entry['new']} no longer exists")
            if self._struct_layout(dtm, entry["new"], K) != (entry.get("extra") or {}).get("layout"):
                raise P.BridgeError(P.INVALID_PARAMS, f"the structure {entry['new']} was changed since; remove it by hand if you want it gone")

            def revert():
                try:
                    removed = dtm.remove(dt, self._dummy_monitor)
                except TypeError:
                    removed = dtm.remove(dt)
                if removed is False:
                    raise P.BridgeError(P.INVALID_PARAMS, f"Ghidra would not remove {entry['new']}")
                self._mark_undone(journal, entry)

            self._transact("Jix: undo create structure", revert)
            return {"id": eid, "kind": kind, "address": entry["address"], "restored": "(removed)", "saved": self._after_write()}
        addr = self._address_of(entry["address"])
        func = self._program.getFunctionManager().getFunctionContaining(addr)
        if func is None:
            raise P.BridgeError(P.NOT_FOUND, f"there is no function at {entry['address']} any more")
        if kind == "set_signature":
            if self._signature_text(func) != entry["new"]:
                raise P.BridgeError(P.INVALID_PARAMS, "the signature was changed again since; edit it by hand")
            try:
                sig = C.parse_signature(entry["old"])
            except C.ParseError as e:
                raise P.BridgeError(P.INVALID_PARAMS, f"cannot restore the old signature {entry['old']!r} automatically: {e}")

            was = (entry.get("extra") or {}).get("signature_source")

            def revert():
                self._apply_signature(func, sig)
                if was in ("DEFAULT", "ANALYSIS"):  # applying a prototype marks it hand-set; it was not before
                    func.setSignatureSource(self._SourceType.valueOf(was))
                self._mark_undone(journal, entry)

            self._transact("Jix: undo signature", revert)
        else:  # retype_variable
            var = (entry.get("extra") or {}).get("variable", "")
            self._retype_variable(func, var, entry["old"], None, journal_entry=(journal, entry), expect=entry["new"])
        return {"id": eid, "kind": kind, "address": entry["address"], "restored": entry["old"], "saved": self._after_write()}


def _hex(offset: int) -> str:
    return f"0x{int(offset):08x}"
