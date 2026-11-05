"""Ghidra-facing backend: function listing and decompilation via PyGhidra.

All Ghidra / JPype objects are touched only while holding ``self._lock``. The
server is threaded (one thread per client) but a DecompInterface wraps a single
native decompiler process and is not safe for concurrent use, so Ghidra work is
serialised. Network I/O still overlaps.

``ghidra.*`` imports are deferred to __init__ because they only resolve after
``pyghidra.start()`` has booted the JVM.
"""

from __future__ import annotations

import difflib
import json
import logging
import re
import threading
import time
from collections import OrderedDict
from typing import Any

from . import protocol as P
from .naming import needs_name
from .ghidra_analysis import AnalysisMixin
from .map_methods import MapMixin

log = logging.getLogger("bridge.ghidra")

DEFAULT_DECOMPILE_TIMEOUT_S = 60
MAX_LIST_LIMIT = 5000
MAX_RESULT_ROWS = 200
# Names written back into Ghidra: plain identifiers only (the model proposes them; keep them boring and safe).
NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
HEX_RE = re.compile(r"^(0[xX])?[0-9a-fA-F]+$")
MAX_COMMENT_CHARS = 500
MAX_READ_BYTES = 256
# Notes and the edit journal live inside the Ghidra program (its "Jix" options), so they are saved with the project.
JIX_OPTIONS = "Jix"
MAX_NOTE_CHARS = 600
MAX_NOTES = 2000
MAX_JOURNAL = 500
EDIT_SOURCES = ("user", "agent", "agent-auto")
# Names Ghidra generates for functions nobody has looked at yet.
UNNAMED_RE = re.compile(r"^(FUN_|SUB_|sub_|thunk_FUN_|thunk_SUB_|LAB_)")


class GhidraBackend(AnalysisMixin, MapMixin):
    def __init__(self, program: Any, cache_size: int = 256):
        # Imports valid only once the JVM is running.
        from ghidra.app.decompiler import DecompInterface, DecompileOptions
        from ghidra.util.task import ConsoleTaskMonitor
        from ghidra.program.model.symbol import SymbolType, SourceType
        from ghidra.program.model.listing import CodeUnit
        from ghidra.program.model.pcode import HighFunctionDBUtil
        from ghidra.program.util import DefinedStringIterator
        from ghidra.util.task import TaskMonitor

        self._SymbolType = SymbolType
        self._SourceType = SourceType
        self._CodeUnit = CodeUnit
        self._HighFunctionDBUtil = HighFunctionDBUtil
        self._DefinedStringIterator = DefinedStringIterator
        self._dummy_monitor = TaskMonitor.DUMMY
        self._monitor_cls = ConsoleTaskMonitor
        self._program = program
        self._lock = threading.RLock()
        self._cache: OrderedDict[int, dict] = OrderedDict()
        self._cache_size = cache_size
        self._function_index: list[dict] | None = None
        self._imports: list[tuple] | None = None  # (library, name, symbol), sorted; imports never change
        self._init_analysis()
        self._init_map()

        self._ifc = DecompInterface()
        opts = DecompileOptions()
        opts.grabFromProgram(program)
        self._ifc.setOptions(opts)
        if not self._ifc.openProgram(program):
            msg = self._ifc.getLastMessage()
            self._ifc.dispose()
            raise RuntimeError(f"decompiler failed to open program: {msg}")

    # -- lifecycle -----------------------------------------------------------

    def close(self) -> None:
        self._map_close()
        with self._lock:
            self._ifc.dispose()

    def methods(self) -> dict:
        return {
            "ping": self.ping,
            "program_info": self.program_info,
            "list_functions": self.list_functions,
            "decompile": self.decompile,
            "function_refs": self.function_refs,
            "xrefs_to": self.xrefs_to,
            "list_strings": self.list_strings,
            "disassemble": self.disassemble,
            "list_imports": self.list_imports,
            "list_exports": self.list_exports,
            "read_bytes": self.read_bytes,
            "analyze_function": self.analyze_function,
            "note_save": self.note_save,
            "notes_list": self.notes_list,
            "note_delete": self.note_delete,
            "journal_list": self.journal_list,
            "journal_undo": self.journal_undo,
            "report": self.report,
            "rename_function": self.rename_function,
            "rename_variable": self.rename_variable,
            "set_comment": self.set_comment,
            **self.analysis_methods(),
            **self.map_methods(),
        }

    # -- RPC methods ---------------------------------------------------------

    def ping(self, params: dict) -> dict:
        return {"pong": True}

    def program_info(self, params: dict) -> dict:
        with self._lock:
            p = self._program
            return {
                "name": str(p.getName()),
                "format": str(p.getExecutableFormat()),
                "language": str(p.getLanguageID()),
                "compiler": str(p.getCompilerSpec().getCompilerSpecID()),
                "image_base": _hex(p.getImageBase().getOffset()),
                "function_count": int(p.getFunctionManager().getFunctionCount()),
            }

    def list_functions(self, params: dict) -> dict:
        """Paged, optionally substring-filtered function list.

        params: offset (int, 0), limit (int, 500), filter (str, case-insens.),
                include_external (bool, false), min_size (int, 0), only_unnamed (bool, false: FUN_/sub_ names only)
        """
        offset = P.int_param(params, "offset", 0, 0, 1 << 31)
        limit = P.int_param(params, "limit", 500, 1, MAX_LIST_LIMIT)
        needle = P.str_param(params, "filter")
        external = bool(params.get("include_external", False))
        min_size = P.int_param(params, "min_size", 0, 0, 1 << 31)
        unnamed = bool(params.get("only_unnamed", False))

        with self._lock:
            index = self._get_function_index()
        low = needle.lower() if needle is not None else None
        rows = [
            f for f in index
            if (external or not f["external"])
            and (low is None or low in (f["namespace"] + "::" + f["name"] if f["namespace"] else f["name"]).lower())
            and f["size"] >= min_size
            and (not unnamed or UNNAMED_RE.match(f["name"]))
        ]
        return {
            "total": len(rows),
            "offset": offset,
            # the class/namespace is shown only where there is one (Java, C++ and Dex programs)
            "functions": [f if f["namespace"] else {k: v for k, v in f.items() if k != "namespace"}
                          for f in rows[offset : offset + limit]],
        }

    def decompile(self, params: dict) -> dict:
        """Decompile one function, addressed by 'function' (address or name), 'address' or 'name'.

        params: function (str) | address (str, hex) | name (str), timeout (int seconds),
                no_cache (bool)
        """
        ref = P.str_param(params, "function")
        address = P.str_param(params, "address")
        name = P.str_param(params, "name")
        if sum(x is not None for x in (ref, address, name)) != 1:
            raise P.BridgeError(P.INVALID_PARAMS, "provide exactly one of 'function', 'address' or 'name'")
        timeout = P.int_param(params, "timeout", DEFAULT_DECOMPILE_TIMEOUT_S, 1, 3600)
        use_cache = not params.get("no_cache", False)

        with self._lock:
            func = self._resolve_ref(ref) if ref is not None else self._resolve(address, name)
            self._no_code(func)
            entry = func.getEntryPoint().getOffset()
            if use_cache and entry in self._cache:
                self._cache.move_to_end(entry)
                return self._page_code({**self._cache[entry], "cached": True}, params)

            monitor = self._monitor_cls()
            res = self._ifc.decompileFunction(func, timeout, monitor)
            if res.isTimedOut():
                raise P.BridgeError(P.TIMEOUT, f"decompiler timed out after {timeout}s")
            if not res.decompileCompleted():
                raise P.BridgeError(
                    P.DECOMPILE_FAILED, str(res.getErrorMessage() or "decompilation failed")
                )
            df = res.getDecompiledFunction()
            result = {
                "name": str(func.getName()),
                "namespace": self._namespace_of(func),
                "address": _hex(entry),
                "signature": str(df.getSignature()),
                "code": str(df.getC()),
                "cached": False,
            }
            self._cache[entry] = result
            while len(self._cache) > self._cache_size:
                self._cache.popitem(last=False)
            return self._page_code(result, params)

    # -- navigation (read-only) ---------------------------------------------

    def function_refs(self, params: dict) -> dict:
        """Functions that call / are called by a function.

        params: function (address or name), direction ('callers' | 'callees'), limit (int, 50), offset (int, 0)
        """
        ref = P.str_param(params, "function", required=True)
        direction = P.str_param(params, "direction", required=True)
        if direction not in ("callers", "callees"):
            raise P.BridgeError(P.INVALID_PARAMS, "'direction' must be 'callers' or 'callees'")
        limit = P.int_param(params, "limit", 50, 1, MAX_RESULT_ROWS)
        offset = P.int_param(params, "offset", 0, 0, 1 << 31)
        with self._lock:
            try:
                func = self._resolve_ref(ref)
            except P.BridgeError:
                label = self._label_named(ref.strip())
                if label is None:
                    raise
                return self._label_refs(label, direction, limit, offset)
            found = (
                func.getCallingFunctions(self._dummy_monitor)
                if direction == "callers"
                else func.getCalledFunctions(self._dummy_monitor)
            )
            rows = sorted((self._row(f) for f in found), key=lambda r: r["address"])
            return {
                "function": str(func.getName()),
                "address": _hex(func.getEntryPoint().getOffset()),
                "direction": direction,
                "total": len(rows),
                "offset": offset,
                "functions": rows[offset : offset + limit],
            }

    def xrefs_to(self, params: dict) -> dict:
        """References to an address (code, data or string): where it is used from.

        params: address (str, hex or function name), limit (int, 50), offset (int, 0)
        """
        ref = P.str_param(params, "address", required=True)
        limit = P.int_param(params, "limit", 50, 1, MAX_RESULT_ROWS)
        offset = P.int_param(params, "offset", 0, 0, 1 << 31)
        with self._lock:
            addr = self._address_of(ref)
            fm = self._program.getFunctionManager()
            rows, total = [], 0
            for r in self._refs_to(addr):
                total += 1
                if total <= offset or len(rows) >= limit:
                    continue
                frm = r.getFromAddress()
                fn = fm.getFunctionContaining(frm)
                rows.append(
                    {
                        "from": _hex(frm.getOffset()),
                        "type": str(r.getReferenceType()),
                        "function": str(fn.getName()) if fn is not None else None,
                        "function_address": _hex(fn.getEntryPoint().getOffset()) if fn is not None else None,
                    }
                )
            return {"address": _hex(addr.getOffset()), "total": total, "offset": offset, "references": rows}

    def list_strings(self, params: dict) -> dict:
        """Defined strings, optionally filtered (case-insensitive substring).

        params: filter (str), limit (int, 50), offset (int, 0)
        """
        needle = P.str_param(params, "filter")
        limit = P.int_param(params, "limit", 50, 1, MAX_RESULT_ROWS)
        offset = P.int_param(params, "offset", 0, 0, 1 << 31)
        with self._lock:
            rows, total = [], 0
            for d in self._DefinedStringIterator.forProgram(self._program):
                value = d.getValue()
                text = str(value) if value is not None else str(d.getDefaultValueRepresentation())
                if needle is not None and needle.lower() not in text.lower():
                    continue
                total += 1
                if total > offset and len(rows) < limit:
                    rows.append({"address": _hex(d.getAddress().getOffset()), "value": text[:160]})
            return {"total": total, "offset": offset, "strings": rows}

    def disassemble(self, params: dict) -> dict:
        """Instructions starting at an address (or function name).

        params: address (str), count (int, 20)
        """
        ref = P.str_param(params, "address", required=True)
        count = P.int_param(params, "count", 20, 1, MAX_RESULT_ROWS)
        with self._lock:
            addr = self._address_of(ref)
            listing = self._program.getListing()
            ins = listing.getInstructionAt(addr) or listing.getInstructionContaining(addr)
            if ins is None:
                raise P.BridgeError(P.NOT_FOUND, f"no instruction at {ref}")
            rows = []
            while ins is not None and len(rows) < count:
                rows.append({"address": _hex(ins.getAddress().getOffset()), "text": str(ins)})
                ins = ins.getNext()
            return {"instructions": rows}

    def list_imports(self, params: dict) -> dict:
        """Functions and data the program imports from other libraries.

        params: filter (str, matches the name or the library), limit (int, 50), offset (int, 0)
        """
        needle = P.str_param(params, "filter")
        limit = P.int_param(params, "limit", 50, 1, MAX_RESULT_ROWS)
        offset = P.int_param(params, "offset", 0, 0, 1 << 31)
        with self._lock:
            low = needle.lower() if needle is not None else None
            rows = [r for r in self._get_import_index() if low is None or low in r[1].lower() or low in r[0].lower()]
            return {
                "total": len(rows),
                "offset": offset,
                # how many places use it: the quickest way to pick the interesting ones
                "imports": [{"library": lib, "name": name, "uses": len(self._label_callers(sym))}
                            for lib, name, sym in rows[offset : offset + limit]],
            }

    def list_exports(self, params: dict) -> dict:
        """Entry points the program exposes (exported functions, and the program's own entry point).

        params: filter (str), limit (int, 50), offset (int, 0)
        """
        needle = P.str_param(params, "filter")
        limit = P.int_param(params, "limit", 50, 1, MAX_RESULT_ROWS)
        offset = P.int_param(params, "offset", 0, 0, 1 << 31)
        with self._lock:
            st = self._program.getSymbolTable()
            rows = []
            for addr in st.getExternalEntryPointIterator():
                sym = st.getPrimarySymbol(addr)
                name = str(sym.getName()) if sym is not None else "(no name)"
                if needle is not None and needle.lower() not in name.lower():
                    continue
                rows.append({"name": name, "address": _hex(addr.getOffset())})
            rows.sort(key=lambda r: r["address"])
            return {"total": len(rows), "offset": offset, "exports": rows[offset : offset + limit]}

    def read_bytes(self, params: dict) -> dict:
        """Raw bytes of the program's memory, as 16-byte hex/ASCII rows.

        params: address (str, hex or function name), length (int, 64, max 256)
        """
        ref = P.str_param(params, "address", required=True)
        length = P.int_param(params, "length", 64, 1, MAX_READ_BYTES)
        with self._lock:
            import jpype

            addr = self._address_of(ref)
            mem = self._program.getMemory()
            block = mem.getBlock(addr)
            if block is None:
                raise P.BridgeError(P.NOT_FOUND, f"no memory is mapped at {ref}")
            n = min(length, int(block.getEnd().subtract(addr)) + 1)
            buf = jpype.JArray(jpype.JByte)(n)
            try:
                got = int(mem.getBytes(addr, buf))
            except Exception as e:  # uninitialised blocks (.bss) and unmapped gaps
                raise P.BridgeError(P.NOT_FOUND, f"cannot read bytes at {ref}: {e}")
            data = bytes(int(b) & 0xFF for b in buf[:got])
            base = addr.getOffset()
            rows = []
            for i in range(0, len(data), 16):
                chunk = data[i : i + 16]
                rows.append(
                    {
                        "address": _hex(base + i),
                        "hex": " ".join(f"{c:02x}" for c in chunk),
                        "ascii": "".join(chr(c) if 32 <= c < 127 else "." for c in chunk),
                    }
                )
            return {
                "address": _hex(base),
                "block": str(block.getName()),
                "length": len(data),
                "clipped": len(data) < length,
                "rows": rows,
            }

    def analyze_function(self, params: dict) -> dict:
        """Everything worth knowing to understand one function, in one call: code, callers, callees, the strings it
        uses and the library functions it calls.

        params: function (address or name), max_lines (int, 150)
        """
        ref = P.str_param(params, "function", required=True)
        max_lines = P.int_param(params, "max_lines", 150, 10, 1000)
        with self._lock:
            func = self._resolve_ref(ref)
            self._no_code(func)
            entry = func.getEntryPoint()
            out: dict = {
                "name": str(func.getName()),
                "address": _hex(entry.getOffset()),
                "signature": str(func.getPrototypeString(False, False)),
                "size": int(func.getBody().getNumAddresses()),
            }
            if self._namespace_of(func):
                out["namespace"] = self._namespace_of(func)
            try:
                d = self.decompile({"address": _hex(entry.getOffset()), "max_lines": max_lines})
                out.update(code=d["code"], total_lines=d["total_lines"], end_line=d["end_line"])
            except P.BridgeError as e:
                out.update(code="", total_lines=0, end_line=0, decompile_error=e.message)

            def rows_of(found):
                return sorted(({**self._row(f), "external": bool(f.isExternal())} for f in found), key=lambda r: r["address"])
            callers = rows_of(func.getCallingFunctions(self._dummy_monitor))
            callees = rows_of(func.getCalledFunctions(self._dummy_monitor))
            out["callers_total"], out["callers"] = len(callers), callers[:15]
            internal = [r for r in callees if not r["external"]]
            imports = [r for r in callees if r["external"]]
            out["callees_total"], out["callees"] = len(internal), internal[:15]
            out["imports_total"], out["imports"] = len(imports), [r["name"] for r in imports[:20]]

            listing = self._program.getListing()
            seen, strings = set(), []
            for ins in listing.getInstructions(func.getBody(), True):
                for r in ins.getReferencesFrom():
                    to = r.getToAddress()
                    if not to.isMemoryAddress() or to.getOffset() in seen:
                        continue
                    data = listing.getDataAt(to)
                    if data is not None and data.hasStringValue():
                        seen.add(to.getOffset())
                        strings.append({"address": _hex(to.getOffset()), "value": str(data.getValue())[:120]})
                        if len(strings) >= 12:
                            break
                if len(strings) >= 12:
                    break
            out["strings"] = strings
            saved = (self._load("notes") or {}).get("fn:" + _hex(entry.getOffset()))
            if saved:
                out["note"] = saved["text"]
            return out

    # -- annotation (writes; each runs in a Ghidra transaction) --------------

    def rename_function(self, params: dict) -> dict:
        """params: function (address or name), new_name (identifier), source ('user' | 'agent' | 'agent-auto'),
        only_if_unnamed (bool: refuse unless the function still has a generated name like FUN_...),
        name_mode ("unnamed" | "obfuscated": refuse unless the current name counts as unnamed under that mode)"""
        ref = P.str_param(params, "function", required=True)
        new = self._checked_name(params)
        source = self._source(params)
        with self._lock:
            func = self._resolve_ref(ref)
            if func.isExternal():
                raise P.BridgeError(P.INVALID_PARAMS, f"{func.getName()} is an imported library function and cannot be renamed")
            old = str(func.getName())
            if params.get("only_if_unnamed") and not UNNAMED_RE.match(old):
                raise P.BridgeError(P.INVALID_PARAMS, f"needs approval: {old} already has a name")
            mode = params.get("name_mode")  # "obfuscated": minified names (a, b1) count as unnamed too
            if mode in ("unnamed", "obfuscated") and not needs_name(old, mode):
                raise P.BridgeError(P.INVALID_PARAMS, f"needs approval: {old} already has a name")
            clash = self._name_taken(new, func)
            if clash is not None:
                # Ghidra would allow it, but two functions with one name make the model's later references ambiguous
                raise P.BridgeError(
                    P.INVALID_PARAMS,
                    f"a function named {new!r} already exists at {_hex(clash.getAddress().getOffset())}",
                )
            at = _hex(func.getEntryPoint().getOffset())
            ids: list = []

            def apply():
                func.setName(new, self._SourceType.USER_DEFINED)
                ids.append(self._journal_add("rename_function", at, old, new, source))

            self._transact("Jix: rename function", apply)
            saved = self._after_write((at, new))
            return {"address": at, "old_name": old, "new_name": new, "saved": saved, "journal_id": ids[0]}

    def rename_variable(self, params: dict) -> dict:
        """Rename a local variable or parameter as shown in the decompiler output.

        params: function (address or name), old_name (str), new_name (identifier)
        """
        ref = P.str_param(params, "function", required=True)
        old = P.str_param(params, "old_name", required=True)
        new = self._checked_name(params)
        source = self._source(params)
        with self._lock:
            func = self._resolve_ref(ref)
            self._no_code(func)
            jid = self._rename_variable(func, old, new, source)
            saved = self._after_write()
            return {"function": str(func.getName()), "old_name": old, "new_name": new, "saved": saved, "journal_id": jid}

    def set_comment(self, params: dict) -> dict:
        """params: address (str, hex or function name), text (str), kind ('eol' | 'plate' | 'pre', default 'eol'),
        source ('user' | 'agent' | 'agent-auto')"""
        ref = P.str_param(params, "address", required=True)
        text = P.str_param(params, "text", required=True)
        kind = P.str_param(params, "kind") or "eol"
        source = self._source(params)
        kinds = {"eol": self._CodeUnit.EOL_COMMENT, "plate": self._CodeUnit.PLATE_COMMENT, "pre": self._CodeUnit.PRE_COMMENT}
        if kind not in kinds:
            raise P.BridgeError(P.INVALID_PARAMS, "'kind' must be 'eol', 'plate' or 'pre'")
        if len(text) > MAX_COMMENT_CHARS:
            raise P.BridgeError(P.INVALID_PARAMS, f"comment is longer than {MAX_COMMENT_CHARS} characters")
        with self._lock:
            addr = self._address_of(ref)
            listing = self._program.getListing()
            previous = listing.getComment(kinds[kind], addr)
            previous = str(previous) if previous is not None else None
            ids: list = []

            def apply():
                listing.setComment(addr, kinds[kind], text)
                ids.append(self._journal_add("set_comment", _hex(addr.getOffset()), previous, text, source, {"kind": kind}))

            self._transact("Jix: set comment", apply)
            saved = self._after_write()
            return {"address": _hex(addr.getOffset()), "kind": kind, "saved": saved, "previous": previous, "journal_id": ids[0]}

    # -- notes: what was learned about the program, kept with the project ----

    def note_save(self, params: dict) -> dict:
        """Remember something about the program. With an address inside a function the note is that function's
        summary (saving again replaces it); otherwise it is a free note.

        params: text (str, <= 600 chars), address (str, optional), kind ('summary' | 'note', optional)
        """
        text = " ".join(P.str_param(params, "text", required=True).split())
        ref = P.str_param(params, "address")
        kind = P.str_param(params, "kind")
        if kind not in (None, "summary", "note"):
            raise P.BridgeError(P.INVALID_PARAMS, "'kind' must be 'summary' or 'note'")
        if len(text) > MAX_NOTE_CHARS:
            raise P.BridgeError(P.INVALID_PARAMS, f"a note can have at most {MAX_NOTE_CHARS} characters; shorten it")
        with self._lock:
            notes = self._load("notes") or {}
            at, name, nid = None, None, None
            if ref is not None:
                addr = self._address_of(ref)
                fn = self._program.getFunctionManager().getFunctionContaining(addr)
                if fn is not None:
                    at, name = _hex(fn.getEntryPoint().getOffset()), str(fn.getName())
                    if kind in (None, "summary"):
                        kind, nid = "summary", "fn:" + at
                else:
                    at = _hex(addr.getOffset())
            if nid is None:
                kind = "note"
                top = max([int(k[2:]) for k in notes if k.startswith("n:") and k[2:].isdigit()] or [0])
                nid = f"n:{top + 1}"
            if nid not in notes and len(notes) >= MAX_NOTES:
                raise P.BridgeError(P.INVALID_PARAMS, f"there are already {MAX_NOTES} notes; delete some first")
            notes[nid] = {"id": nid, "address": at, "name": name, "kind": kind, "text": text, "time": _now()}
            self._transact("Jix: save note", lambda: self._store("notes", notes))
            saved = self._save()
            return {"id": nid, "address": at, "name": name, "kind": kind, "saved": saved}

    def notes_list(self, params: dict) -> dict:
        """params: filter (str: in the text, name or address), limit (int, 30), offset (int, 0)"""
        needle = P.str_param(params, "filter")
        limit = P.int_param(params, "limit", 30, 1, MAX_RESULT_ROWS)
        offset = P.int_param(params, "offset", 0, 0, 1 << 31)
        with self._lock:
            fm = self._program.getFunctionManager()
            rows = []
            for n in (self._load("notes") or {}).values():
                row = dict(n)
                if n.get("kind") == "summary" and n.get("address"):  # the function may have been renamed since
                    fn = fm.getFunctionAt(self._program.getAddressFactory().getAddress(n["address"]))
                    if fn is not None:
                        row["name"] = str(fn.getName())
                hay = " ".join(str(row.get(k) or "") for k in ("text", "name", "address")).lower()
                if needle is None or needle.lower() in hay:
                    rows.append(row)
            rows.sort(key=lambda r: (r.get("address") or "~", r["id"]))
            return {"total": len(rows), "offset": offset, "notes": rows[offset : offset + limit]}

    def note_delete(self, params: dict) -> dict:
        nid = P.str_param(params, "id", required=True)
        with self._lock:
            notes = self._load("notes") or {}
            if nid not in notes:
                raise P.BridgeError(P.NOT_FOUND, f"no note {nid!r}")
            del notes[nid]
            self._transact("Jix: delete note", lambda: self._store("notes", notes))
            return {"id": nid, "saved": self._save()}

    # -- edit journal: every rename and comment, with undo -------------------

    def journal_list(self, params: dict) -> dict:
        """Edits made through Jix, newest first. params: limit (int, 30), offset (int, 0)"""
        limit = P.int_param(params, "limit", 30, 1, MAX_RESULT_ROWS)
        offset = P.int_param(params, "offset", 0, 0, 1 << 31)
        with self._lock:
            entries = list(reversed((self._load("journal") or {"entries": []})["entries"]))
            return {"total": len(entries), "offset": offset, "entries": entries[offset : offset + limit]}

    def journal_undo(self, params: dict) -> dict:
        """Puts back what an edit replaced. Refuses if the thing has been changed again since.

        params: id (int)
        """
        eid = P.int_param(params, "id", -1, 0, 1 << 31)
        with self._lock:
            journal = self._load("journal") or {"next": 1, "entries": []}
            entry = next((e for e in journal["entries"] if e["id"] == eid), None)
            if entry is None:
                raise P.BridgeError(P.NOT_FOUND, f"no journal entry {eid}")
            if entry.get("undone"):
                raise P.BridgeError(P.INVALID_PARAMS, "that edit was already undone")
            kind = entry["kind"]
            if kind in ("set_signature", "retype_variable", "create_struct"):
                return self._undo_type_edit(eid, journal, entry)
            addr = self._address_of(entry["address"])
            if kind == "rename_function":
                func = self._program.getFunctionManager().getFunctionAt(addr)
                if func is None:
                    raise P.BridgeError(P.NOT_FOUND, f"there is no function at {entry['address']} any more")
                if str(func.getName()) != entry["new"]:
                    raise P.BridgeError(
                        P.INVALID_PARAMS, f"the function is now called {func.getName()}, not {entry['new']}; it was changed again"
                    )
                if self._name_taken(entry["old"], func) is not None:
                    raise P.BridgeError(P.INVALID_PARAMS, f"another function is already called {entry['old']}")

                def revert():
                    func.setName(entry["old"], self._SourceType.USER_DEFINED)
                    self._mark_undone(journal, entry)

                self._transact("Jix: undo rename", revert)
            elif kind == "set_comment":
                ctype = {"eol": self._CodeUnit.EOL_COMMENT, "plate": self._CodeUnit.PLATE_COMMENT,
                         "pre": self._CodeUnit.PRE_COMMENT}[entry["extra"]["kind"]]
                listing = self._program.getListing()
                cur = listing.getComment(ctype, addr)
                if (str(cur) if cur is not None else None) != entry["new"]:
                    raise P.BridgeError(P.INVALID_PARAMS, "the comment was changed again since; edit it by hand")

                def revert():
                    listing.setComment(addr, ctype, entry["old"])  # None removes it
                    self._mark_undone(journal, entry)

                self._transact("Jix: undo comment", revert)
            elif kind == "rename_variable":
                func = self._program.getFunctionManager().getFunctionContaining(addr)
                if func is None:
                    raise P.BridgeError(P.NOT_FOUND, f"there is no function at {entry['address']} any more")
                self._rename_variable(func, entry["new"], entry["old"], None, journal_entry=(journal, entry))
            else:
                raise P.BridgeError(P.INVALID_PARAMS, f"cannot undo a {kind} edit")
            renamed = (entry["address"], entry["old"]) if kind == "rename_function" else None
            return {"id": eid, "kind": kind, "address": entry["address"], "restored": entry["old"],
                    "saved": self._after_write(renamed)}

    def report(self, params: dict) -> dict:
        """A Markdown write-up of what is known: program, function summaries, notes and the edits made."""
        with self._lock:
            p = self._program
            lines = [f"# Jix report: {p.getName()}", ""]
            lines += [
                f"- Format: {p.getExecutableFormat()}, language {p.getLanguageID()}",
                f"- Image base: {_hex(p.getImageBase().getOffset())}, functions: {int(p.getFunctionManager().getFunctionCount())}",
                f"- Generated: {_now()}",
                "",
            ]
            notes, page = [], self.notes_list({"limit": MAX_RESULT_ROWS})
            while page["notes"]:
                notes += page["notes"]
                page = self.notes_list({"limit": MAX_RESULT_ROWS, "offset": len(notes)})
            summaries = [n for n in notes if n["kind"] == "summary"]
            free = [n for n in notes if n["kind"] != "summary"]
            lines += [f"## Function summaries ({len(summaries)})", ""]
            lines += [f"- `{n['address']}` **{n['name']}**: {n['text']}" for n in summaries] or ["(none yet)"]
            lines += ["", f"## Notes ({len(free)})", ""]
            lines += [f"- {('`' + n['address'] + '` ') if n['address'] else ''}{n['text']}" for n in free] or ["(none yet)"]
            edits = [e for e in (self._load("journal") or {"entries": []})["entries"] if not e.get("undone")]
            lines += ["", f"## Edits made ({len(edits)})", ""]
            for e in edits:
                what = {"rename_function": "renamed function", "rename_variable": "renamed variable", "set_comment": "comment",
                        "set_signature": "changed signature", "retype_variable": "retyped variable",
                        "create_struct": "created structure"}.get(e["kind"], e["kind"])
                lines.append(f"- {e['time']} [{e['source']}] {what} at `{e['address']}`: {e['old']!r} -> {e['new']!r}")
            if not edits:
                lines.append("(none)")
            imports = self.list_imports({"limit": MAX_RESULT_ROWS})
            lines += ["", f"## Imports ({imports['total']})", ""]
            lines += [f"- {i['library']}: {i['name']}" for i in imports["imports"]] or ["(none)"]
            return {"markdown": "\n".join(lines) + "\n", "summaries": len(summaries), "notes": len(free), "edits": len(edits)}

    # -- helpers (call with lock held) --------------------------------------

    def _source(self, params: dict) -> str:
        source = P.str_param(params, "source") or "user"
        if source not in EDIT_SOURCES:
            raise P.BridgeError(P.INVALID_PARAMS, f"'source' must be one of {', '.join(EDIT_SOURCES)}")
        return source

    def _load(self, key: str) -> Any:
        raw = str(self._program.getOptions(JIX_OPTIONS).getString(key, ""))
        try:
            return json.loads(raw) if raw else None
        except ValueError:
            log.warning("ignoring unreadable %r data in the program", key)
            return None

    def _store(self, key: str, value: Any) -> None:
        """Inside a transaction."""
        self._program.getOptions(JIX_OPTIONS).setString(key, json.dumps(value))

    def _journal_add(self, kind: str, address: str, old: Any, new: Any, source: str, extra: Any = None) -> int:
        """Inside the transaction of the edit it records."""
        j = self._load("journal") or {"next": 1, "entries": []}
        entry = {"id": j["next"], "time": _now(), "kind": kind, "address": address, "old": old, "new": new,
                 "source": source, "undone": False}
        if extra:
            entry["extra"] = extra
        j["next"] += 1
        j["entries"] = (j["entries"] + [entry])[-MAX_JOURNAL:]
        self._store("journal", j)
        return entry["id"]

    def _mark_undone(self, journal: dict, entry: dict) -> None:
        """Inside the transaction of the undo."""
        entry["undone"] = True
        entry["undone_time"] = _now()
        self._store("journal", journal)

    def _rename_variable(self, func: Any, old: str, new: str, source: Any, journal_entry: Any = None) -> int | None:
        res = self._ifc.decompileFunction(func, DEFAULT_DECOMPILE_TIMEOUT_S, self._monitor_cls())
        high = res.getHighFunction() if res.decompileCompleted() else None
        if high is None:
            raise P.BridgeError(P.DECOMPILE_FAILED, "could not decompile the function to find its variables")
        symbols = list(high.getLocalSymbolMap().getSymbols())
        target = next((s for s in symbols if str(s.getName()) == old), None)
        if target is None:
            names = ", ".join(sorted(str(s.getName()) for s in symbols)[:30])
            raise P.BridgeError(P.NOT_FOUND, f"no variable named {old!r} in {func.getName()} (has: {names})")
        ids: list = []

        def apply():
            self._HighFunctionDBUtil.updateDBVariable(target, new, None, self._SourceType.USER_DEFINED)
            if journal_entry is not None:
                self._mark_undone(*journal_entry)
            elif source is not None:
                ids.append(self._journal_add("rename_variable", _hex(func.getEntryPoint().getOffset()), old, new, source))

        self._transact("Jix: rename variable", apply)
        return ids[0] if ids else None

    def _save(self) -> bool:
        """Writes the program to its project; False when it could not be saved (the change is then only in memory)."""
        try:
            df = self._program.getDomainFile()
            if df.isChanged():
                df.save(self._dummy_monitor)
            return not df.isChanged()
        except Exception:
            log.warning("could not save the program", exc_info=True)
            return False

    def _page_code(self, result: dict, params: dict) -> dict:
        """Adds line counts to a decompile result and, when asked, returns only a window of its lines."""
        lines = result["code"].splitlines()
        start = P.int_param(params, "start_line", 1, 1, 1 << 31)
        count = P.int_param(params, "max_lines", len(lines) or 1, 1, 1 << 31)
        window = lines[start - 1 : start - 1 + count]
        return {
            **result,
            "code": "\n".join(window) + ("\n" if window else ""),
            "total_lines": len(lines),
            "start_line": start,
            "end_line": start - 1 + len(window),
        }

    def _similar_names(self, text: str) -> str:
        """' Similar names: a, b, c. Imports with that name: x.' for a name that matched nothing, or ''."""
        try:
            names = sorted({f["name"] for f in self._get_function_index()})
            imports = [r[1] for r in self._get_import_index()]
        except Exception:
            return ""
        simple = text.rsplit("::", 1)[-1]  # a wrong or partial 'Class::method' still has a method part to match
        low = simple.lower()
        close = difflib.get_close_matches(simple, names, n=5, cutoff=0.6) if len(names) <= 20000 else []
        close += [n for n in names if low in n.lower() and n not in close][: 5 - len(close)]
        imported = [n for n in imports if low in n.lower()][:3]
        out = f" Similar names: {', '.join(close)}." if close else ""
        if imported:
            out += f" Imports with that name: {', '.join(imported)}."
        return out

    def _checked_name(self, params: dict) -> str:
        new = P.str_param(params, "new_name", required=True)
        if not NAME_RE.match(new):
            raise P.BridgeError(
                P.INVALID_PARAMS, "new_name must be an identifier: letters, digits and underscores, not starting with a digit"
            )
        return new

    def _transact(self, description: str, action) -> None:
        program = self._program
        tx = program.startTransaction(description)
        ok = False
        try:
            action()
            ok = True
        except P.BridgeError:
            raise
        except Exception as e:  # Java exceptions (duplicate name, invalid input) surface as Python ones
            raise P.BridgeError(P.INVALID_PARAMS, f"Ghidra refused the change: {e}")
        finally:
            program.endTransaction(tx, ok)

    def _after_write(self, renamed: tuple | None = None) -> bool:
        """Drop the decompiler cache, note a function's new name in the index, and save to the Ghidra project.

        renamed: (address, new name) after a rename. The index is patched in place: on a big program (tens of
        thousands of functions) rebuilding it after every edit would make each edit slow.
        Returns whether the project file is up to date (False: the edit is only in memory)."""
        self._cache.clear()
        self._clear_analysis_caches()
        if renamed is not None and self._function_index is not None:
            for row in self._function_index:
                if row["address"] == renamed[0]:
                    row["name"] = renamed[1]
                    break
        return self._save()

    def _address_of(self, text: str) -> Any:
        """Hex address, or the entry point of a function with that name."""
        text = text.strip()
        if text.lower().startswith("0x") or (HEX_RE.match(text) and self._function_named(text) is None):
            try:
                addr = self._program.getAddressFactory().getAddress(text)
            except Exception as e:
                raise P.BridgeError(P.INVALID_PARAMS, f"bad address {text!r}: {e}")
            if addr is None:
                raise P.BridgeError(P.INVALID_PARAMS, f"bad address {text!r}")
            return addr
        func = self._one_function(text)
        if func is None:
            label = self._label_named(text)  # an imported item that is not a function (Dex imports are plain labels)
            if label is not None:
                return label.getAddress()
            raise P.BridgeError(
                P.NOT_FOUND,
                f"{text!r} is neither an address nor a function name.{self._similar_names(text)} "
                "Try list_functions with a filter.",
            )
        return func.getEntryPoint()

    def _functions_named(self, name: str) -> list:
        """Every function with this name, in any class or namespace (global ones first), as 'name' or 'Class::name'.

        Methods of Java, C++ and Dex programs live inside their class, so a name lookup limited to the global
        namespace finds none of them. Imported library functions (e.g. CreateFileW) are included."""
        fm = self._program.getFunctionManager()
        st = self._program.getSymbolTable()
        found, seen = [], set()

        def add(sym) -> None:
            if sym.getSymbolType() == self._SymbolType.FUNCTION:
                func = fm.getFunctionAt(sym.getAddress())
                if func is not None and str(func.getEntryPoint()) not in seen:
                    seen.add(str(func.getEntryPoint()))
                    found.append(func)

        for sym in st.getGlobalSymbols(name):
            add(sym)
        for sym in st.getSymbols(name):
            add(sym)
        if not found and "::" in name:  # 'Class::method': look the method up, keep those whose full path matches
            for sym in st.getSymbols(name.rsplit("::", 1)[1]):
                if str(sym.getName(True)) == name:
                    add(sym)
        return found

    def _function_named(self, name: str) -> Any:
        """The first function with this name (global ones first), or None."""
        found = self._functions_named(name)
        return found[0] if found else None

    def _one_function(self, name: str) -> Any:
        """The one function with this name, None if there is none; an error listing them when several share it."""
        found = self._functions_named(name)
        if len(found) > 1:
            where = ", ".join(f"{_hex(f.getEntryPoint().getOffset())} ({self._qualified(f)})" for f in found[:8])
            raise P.BridgeError(
                P.INVALID_PARAMS,
                f"{len(found)} functions are named {name!r}: {where}{', ...' if len(found) > 8 else ''}. "
                "Use the address, or Class::name.",
            )
        return found[0] if found else None

    def _label_named(self, name: str) -> Any:
        """An imported item that is a plain label rather than a function (every import in a Dex program)."""
        for sym in self._program.getSymbolTable().getSymbols(name):
            if sym.isExternal():
                return sym
        return None

    def _label_refs(self, label: Any, direction: str, limit: int, offset: int) -> dict:
        """function_refs for an imported label: callers are the functions containing a reference to it."""
        name = str(label.getName())
        if direction != "callers":
            raise P.BridgeError(P.INVALID_PARAMS, f"{name} is imported and has no code here, so it calls nothing we can see; "
                                                  "use get_callers to see who uses it.")
        rows = sorted((self._row(f) for f in self._label_callers(label).values()), key=lambda r: r["address"])
        return {"function": name, "address": "imported", "direction": direction, "total": len(rows), "offset": offset,
                "functions": rows[offset : offset + limit]}

    def _refs_to(self, addr: Any) -> list:
        """References to an address (only those from real memory addresses).

        For an imported item, a reference from a stub or table entry that is not inside any function stands for the
        import itself (Dex programs call imports through such stubs), so who references the stub counts too."""
        rm = self._program.getReferenceManager()
        fm = self._program.getFunctionManager()
        out = []
        for r in rm.getReferencesTo(addr):
            frm = r.getFromAddress()
            if not frm.isMemoryAddress():
                continue  # "Entry Point" markers and the like are not places in the program
            if addr.isExternalAddress() and fm.getFunctionContaining(frm) is None:
                out.extend(x for x in rm.getReferencesTo(frm) if x.getFromAddress().isMemoryAddress())
            else:
                out.append(r)
        return out

    def _label_callers(self, label: Any) -> dict:
        """offset -> function, for the functions that use an imported item (directly or through a stub)."""
        fm = self._program.getFunctionManager()
        funcs: dict = {}
        for r in self._refs_to(label.getAddress()):
            fn = fm.getFunctionContaining(r.getFromAddress())
            if fn is not None:
                funcs[fn.getEntryPoint().getOffset()] = fn
        return funcs

    def _namespace_of(self, func: Any) -> str:
        """'Outer::Class' for a method, '' for a global function."""
        ns = func.getParentNamespace()
        return "" if ns is None or ns.isGlobal() else str(ns.getName(True))

    def _qualified(self, func: Any) -> str:
        ns = self._namespace_of(func)
        return f"{ns}::{func.getName()}" if ns else str(func.getName())

    def _row(self, func: Any) -> dict:
        row = {"name": str(func.getName()), "address": _hex(func.getEntryPoint().getOffset())}
        ns = self._namespace_of(func)
        if ns:
            row["namespace"] = ns
        return row

    def _name_taken(self, name: str, func: Any) -> Any:
        """Another function called `name` in the same class/namespace as `func`, or None.

        The same method name in two classes is normal (and Ghidra allows it); in one namespace it would make
        names ambiguous."""
        for sym in self._program.getSymbolTable().getSymbols(name, func.getParentNamespace()):
            if sym.getSymbolType() == self._SymbolType.FUNCTION and sym.getAddress() != func.getEntryPoint():
                return sym
        return None

    def _describe_address(self, addr: Any) -> str:
        """What is at an address that is not inside a function, for an error message the model can act on."""
        listing = self._program.getListing()
        data = listing.getDataContaining(addr)
        while data is not None and not data.hasStringValue() and data.getNumComponents() > 0:
            # inside a structure: narrow down to the item itself (a string array stays one string)
            inner = data.getComponentContaining(int(addr.subtract(data.getAddress())))
            if inner is None:
                break
            data = inner
        if data is not None:
            if data.hasStringValue():
                return (f" - it is the string {str(data.getValue())[:60]!r} (data, not code). "
                        "Use get_xrefs on it to see what uses it.")
            return f" - it is {data.getDataType().getName()} data, not code. Use get_xrefs on it to see what uses it."
        if listing.getInstructionContaining(addr) is not None:
            return " - it is code that Ghidra has not made into a function; try get_disassembly there."
        block = self._program.getMemory().getBlock(addr)
        if block is None:
            return " - that address is not mapped in this program."
        return f" - it is in block {block.getName()} but nothing is defined there; try read_bytes."

    def _no_code(self, func: Any) -> None:
        """Imported functions have no code here: say what to do instead of failing obscurely."""
        if func.isExternal():
            lib = str(func.getParentNamespace().getName())
            raise P.BridgeError(
                P.INVALID_PARAMS,
                f"{func.getName()} is imported from {lib} and has no code in this program; use get_callers or get_xrefs "
                "to see where it is used.",
            )

    def _resolve_ref(self, text: str) -> Any:
        """A function given as '0x...' / a bare hex address inside it, or by name."""
        text = text.strip()
        if text.lower().startswith("0x"):
            return self._resolve(text, None)
        func = self._one_function(text)
        if func is not None:
            return func
        if HEX_RE.match(text):
            return self._resolve(text, None)
        if self._label_named(text) is not None:  # e.g. asking for the code of a Dex import
            raise P.BridgeError(
                P.INVALID_PARAMS,
                f"{text} is imported and has no code in this program; use get_callers or get_xrefs to see where it is used.",
            )
        raise P.BridgeError(
            P.NOT_FOUND, f"no function named {text!r}.{self._similar_names(text)} Try list_functions with a filter."
        )

    def _get_function_index(self) -> list[dict]:
        if self._function_index is None:
            fm = self._program.getFunctionManager()
            rows = []
            ns_names: dict = {}  # namespace id -> 'Outer::Class' (most functions share a few)
            for f in fm.getFunctions(True):  # forward iteration, address order
                ns = f.getParentNamespace()
                key = ns.getID() if ns is not None else -1
                if key not in ns_names:
                    ns_names[key] = "" if ns is None or ns.isGlobal() else str(ns.getName(True))
                rows.append(
                    {
                        "name": str(f.getName()),
                        "namespace": ns_names[key],
                        "address": _hex(f.getEntryPoint().getOffset()),
                        "size": int(f.getBody().getNumAddresses()),
                        "external": bool(f.isExternal()),
                        "thunk": bool(f.isThunk()),
                    }
                )
            self._function_index = rows
            log.info("indexed %d functions", len(rows))
        return self._function_index

    def _get_import_index(self) -> list:
        if self._imports is None:
            rows = [(str(s.getParentNamespace().getName()), str(s.getName()), s)
                    for s in self._program.getSymbolTable().getExternalSymbols()]
            rows.sort(key=lambda r: (r[0].lower(), r[1]))
            self._imports = rows
            log.info("indexed %d imports", len(rows))
        return self._imports

    def _resolve(self, address: str | None, name: str | None) -> Any:
        fm = self._program.getFunctionManager()
        if address is not None:
            try:
                addr = self._program.getAddressFactory().getAddress(address)
            except Exception as e:  # AddressFormatException et al.
                raise P.BridgeError(P.INVALID_PARAMS, f"bad address {address!r}: {e}")
            if addr is None:
                raise P.BridgeError(P.INVALID_PARAMS, f"bad address {address!r}")
            func = fm.getFunctionContaining(addr)
            if func is None:
                raise P.BridgeError(P.NOT_FOUND, f"no function contains {address}{self._describe_address(addr)}")
            return func

        func = self._one_function(name)
        if func is not None:
            return func
        raise P.BridgeError(P.NOT_FOUND, f"no function named {name!r}")


def _now() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S")


def _hex(offset: int) -> str:
    return f"0x{int(offset):08x}"
