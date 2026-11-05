"""The tools Jix offers over MCP: definitions, argument handling and text rendering.

Each tool maps onto one bridge method (see ghidra_backend.py / workspace.py). Results are rendered as compact text for
a language model, the same shapes the in-app agent sees (src/agent.c): one line per item, long lists paged with offset,
untrusted strings from the binary flattened to one line.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Callable

from . import triage as T

MAX_TEXT = 40000  # characters in one tool result

READ, NOTES, EDIT_SAFE, EDIT_ALL = "read", "notes", "edit-safe", "edit-all"
EDIT_LEVELS = ("none", "safe", "all")  # what --edits allows
_RANK = {"none": 0, "safe": 1, "all": 2}

UNNAMED_RE = re.compile(r"^(FUN_|SUB_|sub_|thunk_FUN_|thunk_SUB_|LAB_)")


class ToolError(Exception):
    """A problem with the call itself (bad arguments, not allowed); reported to the model as a tool error."""


# ---- arguments ---------------------------------------------------------------------------------------------------


@dataclass
class Param:
    name: str
    type: str  # "string" | "integer" | "boolean"
    description: str
    required: bool = False
    lo: int | None = None  # integers are clamped into [lo, hi]
    hi: int | None = None
    default: Any = None  # sent to the bridge when the caller omits it
    enum: tuple | None = None
    max_len: int = 500

    def schema(self) -> dict:
        s: dict = {"type": self.type, "description": self.description}
        if self.enum:
            s["enum"] = list(self.enum)
        if self.type == "integer":
            if self.lo is not None:
                s["minimum"] = self.lo
            if self.hi is not None:
                s["maximum"] = self.hi
        if self.type == "string":
            s["maxLength"] = self.max_len
        return s

    def coerce(self, value: Any) -> Any:
        """Models send '20' for 20 and 'true' for true; accept that, reject what cannot be understood."""
        if self.type == "integer":
            if isinstance(value, bool):
                raise ToolError(f"'{self.name}' must be an integer")
            try:
                n = int(float(value)) if isinstance(value, (int, float, str)) and str(value).strip() != "" else None
            except ValueError:
                n = None
            if n is None:
                raise ToolError(f"'{self.name}' must be an integer")
            if self.lo is not None:
                n = max(n, self.lo)
            if self.hi is not None:
                n = min(n, self.hi)
            return n
        if self.type == "boolean":
            if isinstance(value, bool):
                return value
            if isinstance(value, (int, float)):
                return value != 0
            if isinstance(value, str) and value.strip().lower() in ("true", "1", "yes"):
                return True
            if isinstance(value, str) and value.strip().lower() in ("false", "0", "no", ""):
                return False
            raise ToolError(f"'{self.name}' must be true or false")
        if isinstance(value, (int, float)) and not isinstance(value, bool):  # an address given as a bare number
            value = str(int(value))
        if not isinstance(value, str):
            raise ToolError(f"'{self.name}' must be a string")
        if len(value) > self.max_len:
            raise ToolError(f"'{self.name}' is longer than {self.max_len} characters")
        if any(ord(c) < 32 and c != "\t" for c in value):
            raise ToolError(f"'{self.name}' contains a control character")
        if self.enum and value not in self.enum:
            raise ToolError(f"'{self.name}' must be one of: {', '.join(self.enum)}")
        return value


@dataclass
class Tool:
    name: str
    description: str
    params: list[Param]
    access: str  # READ | NOTES | EDIT_SAFE | EDIT_ALL
    method: str  # the bridge method it calls
    render: Callable[[Any], str]
    title: str = ""
    fixed: dict = field(default_factory=dict)  # always sent to the bridge (e.g. direction)

    def input_schema(self) -> dict:
        props = {p.name: p.schema() for p in self.params}
        schema: dict = {"type": "object", "properties": props, "additionalProperties": False}
        required = [p.name for p in self.params if p.required]
        if required:
            schema["required"] = required
        return schema

    def annotations(self) -> dict:
        read_only = self.access == READ
        a = {"readOnlyHint": read_only, "openWorldHint": False}
        if not read_only:
            a["destructiveHint"] = False  # every edit is journaled and can be undone
        return a

    def bridge_params(self, args: dict) -> dict:
        if not isinstance(args, dict):
            raise ToolError("arguments must be an object")
        out: dict = dict(self.fixed)
        for p in self.params:
            if p.name in args and args[p.name] is not None and not (p.type == "string" and args[p.name] == ""):
                out[p.name] = p.coerce(args[p.name])
            elif p.required:
                raise ToolError(f"missing required argument '{p.name}'")
            elif p.default is not None:
                out[p.name] = p.default
        return out


# ---- rendering ---------------------------------------------------------------------------------------------------


def clean(value: Any, n: int = 160) -> str:
    """One line, control characters become spaces, at most n characters."""
    s = "" if value is None else str(value)
    s = "".join(" " if (ord(c) < 32 or ord(c) == 127) else c for c in s)
    return s if len(s) <= n else s[: n - 3] + "..."


def qualified(row: dict, n: int = 100) -> str:
    ns = row.get("namespace")
    return f"{clean(ns, 100)}::{clean(row.get('name'), n)}" if ns else clean(row.get("name"), n)


def page_hint(offset: int, shown: int, total: int) -> str:
    if offset + shown < total:
        return f"(showing {offset + 1}-{offset + shown} of {total}; call again with offset={offset + shown} for more)\n"
    return ""


def clip(text: str, limit: int = MAX_TEXT) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n[truncated: {len(text) - limit} more characters; ask for less, or page with offset / start_line]"


def _code(code: str, limit: int) -> str:
    out, last = [], ""
    for ch in code.replace("\r", ""):
        if ch == "\n" and last == "\n":  # Ghidra's blank lines only cost context
            continue
        out.append(ch)
        last = ch
    text = "".join(out)
    if len(text) > limit:
        text = text[:limit] + f"\n[truncated: {len(text) - limit} more characters; ask for fewer lines or a later start_line]"
    return text


def _code_window(r: dict, tool: str) -> str:
    total, end = int(r.get("total_lines") or 0), int(r.get("end_line") or 0)
    if total > 0 and end < total:
        return f"\n[lines {r.get('start_line', 1)}-{end} of {total}; call {tool} again with start_line={end + 1} for the rest]"
    return ""


def r_program_info(r: dict) -> str:
    return (f"Program {clean(r.get('name'), 100)}: {r.get('format')}, {r.get('language')}, compiler {r.get('compiler')}, "
            f"image base {r.get('image_base')}, {r.get('function_count')} functions.")


def r_list_functions(r: dict) -> str:
    rows, total, offset = r.get("functions", []), int(r.get("total", 0)), int(r.get("offset", 0))
    out = [f"{len(rows)} of {total} functions:"]
    for f in rows:
        line = f"{f.get('address')} {clean(f.get('name'), 100)} ({int(f.get('size', 0))} bytes)"
        if f.get("namespace"):
            line += f" in {clean(f['namespace'], 100)}"
        out.append(line)
    return "\n".join(out) + "\n" + page_hint(offset, len(rows), total)


def _fn_list(label: str, total: int, rows: list, names: bool = False) -> str:
    if not total:
        return f"{label} (0): none\n"
    items = [clean(x, 60) if names else f"{qualified(x, 60)} {x.get('address')}" for x in rows]
    more = f", ... {total - len(rows)} more" if len(rows) < total else ""
    return f"{label} ({total}): " + ", ".join(items) + more + "\n"


def r_analyze_function(r: dict) -> str:
    head = {"name": r.get("name"), "namespace": r.get("namespace")}
    out = [f"Function {qualified(head)} at {r.get('address')}, {int(r.get('size', 0))} bytes. Signature: {clean(r.get('signature'), 200)}\n"]
    out.append(_fn_list("Called by", int(r.get("callers_total", 0)), r.get("callers", [])))
    out.append(_fn_list("Calls", int(r.get("callees_total", 0)), r.get("callees", [])))
    out.append(_fn_list("Library calls", int(r.get("imports_total", 0)), r.get("imports", []), names=True))
    if r.get("strings"):
        out.append("Strings used:\n")
        for s in r["strings"]:
            out.append(f'  {s.get("address")} "{clean(s.get("value"), 100)}"\n')
    if r.get("note"):
        out.append(f"Saved summary: {clean(r['note'], 400)}\n")
    if r.get("decompile_error"):
        out.append(f"Code: could not decompile ({clean(r['decompile_error'], 160)}); try get_disassembly.")
    else:
        out.append("Code:\n" + _code(r.get("code", ""), 12000) + _code_window(r, "get_function_code"))
    return "".join(out)


def r_get_function_code(r: dict) -> str:
    head = {"name": r.get("name"), "namespace": r.get("namespace")}
    return f"Function {qualified(head)} at {r.get('address')}\n" + _code(r.get("code", ""), 24000) + _code_window(r, "get_function_code")


def r_function_refs(r: dict) -> str:
    rows, total, offset = r.get("functions", []), int(r.get("total", 0)), int(r.get("offset", 0))
    out = [f"{total} {r.get('direction')} of {clean(r.get('function'), 100)} ({r.get('address')}){':' if total else ''}"]
    out += [f"{x.get('address')} {qualified(x)}" for x in rows]
    return "\n".join(out) + "\n" + page_hint(offset, len(rows), total)


def r_xrefs(r: dict) -> str:
    rows, total, offset = r.get("references", []), int(r.get("total", 0)), int(r.get("offset", 0))
    out = [f"{total} references to {r.get('address')}{':' if total else ''}"]
    for x in rows:
        line = f"from {x.get('from')} ({x.get('type')})"
        if x.get("function"):
            line += f" in {clean(x['function'], 100)} {x.get('function_address')}"
        out.append(line)
    return "\n".join(out) + "\n" + page_hint(offset, len(rows), total)


def r_strings(r: dict) -> str:
    rows, total, offset = r.get("strings", []), int(r.get("total", 0)), int(r.get("offset", 0))
    out = [f"{len(rows)} of {total} strings:"] + [f'{s.get("address")} "{clean(s.get("value"), 160)}"' for s in rows]
    return "\n".join(out) + "\n" + page_hint(offset, len(rows), total)


def r_disassembly(r: dict) -> str:
    return "\n".join(f"{i.get('address')}  {clean(i.get('text'), 100)}" for i in r.get("instructions", [])) + "\n"


def r_imports(r: dict) -> str:
    rows, total, offset = r.get("imports", []), int(r.get("total", 0)), int(r.get("offset", 0))
    out = [f"{len(rows)} of {total} imports:"]
    for i in rows:
        uses = int(i.get("uses", 0))
        out.append(f"{clean(i.get('library'), 60)} {clean(i.get('name'), 100)}" + (f" ({uses} use{'' if uses == 1 else 's'})" if uses else ""))
    text = "\n".join(out) + "\n" + page_hint(offset, len(rows), total)
    if rows:
        text += "(use get_callers with an import's name, exactly as written, to see who calls it)\n"
    return text


def r_exports(r: dict) -> str:
    rows, total, offset = r.get("exports", []), int(r.get("total", 0)), int(r.get("offset", 0))
    out = [f"{len(rows)} of {total} exports:"] + [f"{e.get('address')} {clean(e.get('name'), 100)}" for e in rows]
    return "\n".join(out) + "\n" + page_hint(offset, len(rows), total)


def r_read_bytes(r: dict) -> str:
    out = [f"{r.get('length')} bytes at {r.get('address')} (block {clean(r.get('block'), 40)})"
           f"{', clipped at the end of the block' if r.get('clipped') else ''}:"]
    out += [f"{x.get('address')}  {x.get('hex')}  |{clean(x.get('ascii'), 16)}|" for x in r.get("rows", [])]
    return "\n".join(out) + "\n"


def r_notes(r: dict) -> str:
    rows, total, offset = r.get("notes", []), int(r.get("total", 0)), int(r.get("offset", 0))
    out = [f"{len(rows)} of {total} notes{':' if total else ' (nothing saved yet)'}"]
    for n in rows:
        who = f"{n['address']} {clean(n.get('name'), 100)}: " if n.get("address") else "note: "
        out.append(who + clean(n.get("text"), 400))
    return "\n".join(out) + "\n" + page_hint(offset, len(rows), total)


def r_save_note(r: dict) -> str:
    if r.get("kind") == "summary":
        text = f"Saved the summary of {clean(r.get('name'), 100)} ({r.get('address')})."
    else:
        text = "Saved a note" + (f" at {r['address']}" if r.get("address") else "") + "."
    return text + _unsaved(r)


def r_delete_note(r: dict) -> str:
    return f"Deleted note {r.get('id')}." + _unsaved(r)


def _unsaved(r: dict) -> str:
    return " (warning: not saved to the project file yet)" if r.get("saved") is False else ""


def r_rename_function(r: dict) -> str:
    return (f"Renamed the function at {r.get('address')}: {clean(r.get('old_name'), 100)} -> {clean(r.get('new_name'), 100)}. "
            f"Edit #{r.get('journal_id')}; undo_edit reverts it." + _unsaved(r))


def r_rename_variable(r: dict) -> str:
    return (f"Renamed variable {clean(r.get('old_name'), 100)} -> {clean(r.get('new_name'), 100)} in {clean(r.get('function'), 100)}. "
            f"Edit #{r.get('journal_id')}; call get_function_code again to see it." + _unsaved(r))


def r_set_comment(r: dict) -> str:
    text = f"Added a {r.get('kind')} comment at {r.get('address')}. Edit #{r.get('journal_id')}."
    if r.get("previous"):
        text += f' It replaced the earlier comment "{clean(r["previous"], 120)}" (undo_edit restores it).'
    return text + _unsaved(r)


def r_edits(r: dict) -> str:
    rows, total, offset = r.get("entries", []), int(r.get("total", 0)), int(r.get("offset", 0))
    out = [f"{len(rows)} of {total} edits (newest first){':' if total else ' (none yet)'}"]
    for e in rows:
        old = e.get("old")
        out.append(f"#{e.get('id')} {e.get('time')} [{e.get('source')}] {e.get('kind')} at {e.get('address')}: "
                   f"{clean(old if old is not None else '(nothing)', 80)!r} -> {clean(e.get('new'), 80)!r}"
                   + ("  (undone)" if e.get("undone") else ""))
    return "\n".join(out) + "\n" + page_hint(offset, len(rows), total)


def r_undo(r: dict) -> str:
    where = f" at {r.get('address')}" if r.get("address") else ""  # a created structure has no address
    return f"Undid edit #{r.get('id')} ({r.get('kind')}{where}); restored {clean(r.get('restored'), 100)!r}." + _unsaved(r)


def r_report(r: dict) -> str:
    return clip(r.get("markdown", ""), 80000)


def r_programs(r: dict) -> str:
    rows, total = r.get("files", []), int(r.get("total", 0))
    out = [f"{total} program files under {r.get('root')}{' (list truncated)' if r.get('truncated') else ''}:"]
    out += [f"{f.get('path')}  ({int(f.get('size', 0)) / 1048576:.1f} MB)" for f in rows[:300]]
    if len(rows) > 300:
        out.append(f"... {len(rows) - 300} more files not shown")
    return "\n".join(out) + "\n"


def r_status(r: dict) -> str:
    parts = [f"workspace: {r.get('root') or '(none)'}", f"state: {r.get('state')}",
             f"program: {r.get('program') or '(none open)'}"]
    if r.get("loading"):
        parts.append(f"loading: {r['loading']}")
    if r.get("error"):
        parts.append(f"error: {clean(r['error'], 300)}")
    return "\n".join(parts) + "\n"


# ---- deeper analysis ---------------------------------------------------------------------------------------------------

DIRECT_ONLY = "(only direct calls are followed; calls through function pointers, vtables or callbacks are not visible)"


def _node(n: dict) -> str:
    if n.get("external"):
        lib = n.get("library")
        return f"{clean(n.get('name'), 100)} [import{' from ' + clean(lib, 40) if lib else ''}]"
    return f"{qualified(n)} {n.get('address')}"


def _hop(n: dict) -> str:
    return f"{clean(n.get('name'), 60)} [import]" if n.get("external") else f"{qualified(n, 60)} ({n.get('address')})"


def _why_stopped(r: dict) -> str:
    return f" The search stopped early ({r['reason']}), so more may exist." if r.get("reason") else ""


def r_call_paths(r: dict) -> str:
    paths = r.get("paths", [])
    head = f"Call paths from {_node(r['source'])} to {_node(r['target'])}"
    if not paths:
        tail = (f"No path of up to {r['max_depth']} calls was found (searched {r.get('explored', 0)} functions)."
                f"{_why_stopped(r)} {DIRECT_ONLY}")
        return head + "\n" + tail + "\n"
    out = [head, f"{len(paths)} shortest path{'s' if len(paths) != 1 else ''}, {len(paths[0]) - 1} call{'s' if len(paths[0]) != 2 else ''} each "
                 f"(searched {r.get('explored', 0)} functions):"]
    for i, p in enumerate(paths, 1):
        out.append(f"{i}. " + " -> ".join(_hop(x) for x in p))
    if r.get("truncated"):
        out.append(f"(more paths may exist.{_why_stopped(r)})")
    out.append(DIRECT_ONLY)
    return "\n".join(out) + "\n"


def r_call_tree(r: dict) -> str:
    lines = r.get("lines", [])
    out = [f"{r.get('direction')} of {_node(r['root'])}, {r.get('depth')} level{'s' if r.get('depth') != 1 else ''} deep:"]
    for ln in lines:
        text = "  " * int(ln.get("level", 0)) + _node(ln["node"])
        if ln.get("flag") == "seen":
            text += "  (shown above)"
        elif ln.get("flag") == "cycle":
            text += "  (recursion)"
        elif ln.get("hidden"):
            text += f"  ... {ln['hidden']} more {r.get('direction')} not shown (depth limit)"
        out.append(text)
    if r.get("truncated"):
        out.append(f"[stopped: {r.get('reason')}; ask for a smaller depth or a more specific function]")
    out.append(DIRECT_ONLY)
    return "\n".join(out) + "\n"


def r_reachable_imports(r: dict) -> str:
    rows, total, offset = r.get("imports", []), int(r.get("total", 0)), int(r.get("offset", 0))
    counts = ", ".join(f"{c} {n}" for c, n in sorted(r.get("counts", {}).items(), key=lambda kv: -kv[1]))
    out = [f"{total} library functions reachable from {_node(r['root'])} (searched {r.get('functions_explored', 0)} functions"
           f"{'; stopped early: ' + r['reason'] if r.get('reason') else ''}){': ' + counts if counts else ''}"]
    cat = None
    for x in rows:
        if x["category"] != cat:
            cat = x["category"]
            out.append(f"[{cat}]")
        via = " -> ".join(clean(v.get("name"), 40) for v in x.get("via", [])[-4:])
        out.append(f"  {clean(x['name'], 80)}" + (f" ({clean(x['library'], 30)})" if x.get("library") else "") + f"  depth {x['depth']}  via {via}")
    return "\n".join(out) + "\n" + page_hint(offset, len(rows), total) + DIRECT_ONLY + "\n"


def r_dangerous(r: dict) -> str:
    rows, total, offset = r.get("rows", []), int(r.get("total", 0)), int(r.get("offset", 0))
    apis = ", ".join(f"{clean(a, 24)} {n}" for a, n in sorted(r.get("apis", {}).items(), key=lambda kv: -kv[1])[:12])
    out = [f"{total} risky call group{'s' if total != 1 else ''} (one per API per calling function; highest risk first)"
           f"{': ' + apis if apis else ''}. Risk is 0-3 and a heuristic: it points at code worth reading, it is not a verdict."]
    for g in rows:
        fn = g["function"]
        out.append(f"[risk {g['risk']}] {clean(g['api'], 60)} ({g['category']}) in {qualified(fn)} {fn.get('address')}; "
                   f"{len(g['sites'])} call site{'s' if len(g['sites']) != 1 else ''}: {', '.join(g['sites'][:4])}{', ...' if len(g['sites']) > 4 else ''}")
        for c in g.get("calls", [])[:4]:
            out.append(f"    line {c['line']}: {clean(c['text'], 160)}")
            out.append(f"      -> {clean(c['why'], 160)}")
        if not g.get("assessed"):
            out.append(f"    {clean(g['note'], 120)} (not decompiled: raise max_decompile or use analyze_function)")
        elif not g.get("calls"):
            out.append(f"    {clean(g['note'], 200)}")
    return "\n".join(out) + "\n" + page_hint(offset, len(rows), total)


def r_search_code(r: dict) -> str:
    matches = r.get("matches", [])
    out = [f"{len(matches)} function{'s' if len(matches) != 1 else ''} with code matching {r.get('query')!r} (looked at {r.get('scanned', 0)} of "
           f"{r.get('total_candidates', 0)} candidates from #{r.get('start', 0)}"
           f"{'; ' + str(r['skipped']) + ' could not be decompiled' if r.get('skipped') else ''}):"]
    for m in matches:
        f = m["function"]
        out.append(f"{qualified(f)} {f.get('address')} ({int(f.get('size', 0))} bytes)")
        out += [f"    line {h['line']}: {clean(h['text'], 160)}" for h in m["hits"]]
    if r.get("next_start") is not None:
        out.append(f"[not everything was searched: call again with start={r['next_start']} to continue]")
    else:
        out.append("[all candidate functions were searched]")
    return "\n".join(out) + "\n"


def r_constants(r: dict) -> str:
    rows = r.get("matches", [])
    what = f"preset {r['preset']}" if r.get("preset") else ", ".join(r.get("wanted", []))
    out = [f"{len(rows)} use{'s' if len(rows) != 1 else ''} of {what} as an instruction operand (checked {r.get('scanned', 0)} instructions"
           f"{' of ' + clean(r['scope'], 60) if r.get('scope') else ''}):"]
    for m in rows:
        fn = m.get("function")
        out.append(f"{m['address']} {clean(m['label'], 50)}: {clean(m['text'], 80)}" + (f"   in {qualified(fn)} {fn.get('address')}" if fn else ""))
    if r.get("next_start"):
        out.append(f"[not everything was searched: call again with start={r['next_start']} to continue]")
    return "\n".join(out) + "\n"


def r_bytes(r: dict) -> str:
    rows = r.get("matches", [])
    out = [f"{len(rows)} match{'es' if len(rows) != 1 else ''} for {('preset ' + r['preset']) if r.get('preset') else clean(r.get('pattern'), 80)}:"]
    for m in rows:
        where = f"in {clean(m['function'], 60)}" if m.get("function") else f"in block {clean(m['block'], 30)}"
        sym = f" ({clean(m['symbol'], 60)})" if m.get("symbol") else ""
        refs = f", {m['references']} reference{'s' if m['references'] != 1 else ''}" if m.get("references") else ""
        out.append(f"{m['address']} {clean(m['label'], 40)} {where}{sym}{refs}")
    if not r.get("complete", True):
        out.append("[stopped before searching everything: lower the number of matches wanted or search a more specific pattern]")
    if any(m.get("references") for m in rows):
        out.append("(use get_xrefs on an address to see the code that uses it)")
    return "\n".join(out) + "\n"


def r_memory_map(r: dict) -> str:
    out = [f"{len(r.get('blocks', []))} memory blocks (image base {r.get('image_base')}):"]
    for b in r.get("blocks", []):
        perms = ("r" if b["read"] else "-") + ("w" if b["write"] else "-") + ("x" if b["execute"] else "-")
        extra = []
        if not b["initialized"]:
            extra.append("uninitialised")
        if b["overlay"]:
            extra.append("overlay")
        if "entropy" in b:
            extra.append(f"entropy {b['entropy']}")
        out.append(f"{b['start']}-{b['end']} {perms} {int(b['size']):>9} bytes  {clean(b['name'], 40)}" + (f"  ({', '.join(extra)})" if extra else ""))
    out += [f"warning: {clean(w, 160)}" for w in r.get("warnings", [])]
    return "\n".join(out) + "\n"


def r_pe_info(r: dict) -> str:
    kind = "DLL" if r.get("is_dll") else ("executable" if r.get("is_executable") else "image")
    out = [f"{r.get('format')} {kind} for {r.get('machine')}, subsystem {r.get('subsystem', '?')}"
           + (f", linker {r['linker_version']}" if r.get("linker_version") else "")]
    if r.get("timestamp_utc"):
        out.append(f"Built (header timestamp): {r['timestamp_utc']} UTC (can be faked or zeroed by reproducible builds)")
    if r.get("entry_rva") is not None:
        out.append(f"Image base in Ghidra {r.get('image_base_in_ghidra')}, entry point RVA {r['entry_rva']:#x}, size of image {r.get('image_size', 0):#x}")
    if r.get("export_name"):
        out.append(f"Export name: {clean(r['export_name'], 80)}")
    if r.get("pdb_path"):
        out.append(f"PDB path: {clean(r['pdb_path'], 200)}")
    v = r.get("version_info")
    if v:
        if v.get("file_version"):
            out.append(f"File version: {v['file_version']}")
        for k, val in v.get("strings", {}).items():
            out.append(f"  {k}: {clean(val, 120)}")
    if r.get("dll_characteristics"):
        out.append("Protections/flags: " + ", ".join(r["dll_characteristics"]))
    flags = [n for n, on in (("signed (has a certificate)", r.get("is_signed")), (".NET (CLR header)", r.get("is_dotnet")),
                             ("has a TLS directory (check for TLS callbacks)", r.get("has_tls_callbacks_directory"))) if on]
    if flags:
        out.append("Also: " + ", ".join(flags))
    out.append("Sections:")
    for sec in r.get("sections", []):
        perms = ("r" if sec["read"] else "-") + ("w" if sec["write"] else "-") + ("x" if sec["execute"] else "-")
        out.append(f"  {clean(sec['name'], 12):<10} rva {sec['rva']:#010x}  virtual {sec['virtual_size']:#x}  raw {sec['raw_size']:#x}  {perms}")
    if r.get("directories"):
        out.append("Directories: " + ", ".join(f"{d['name']} ({d['size']:#x})" for d in r["directories"]))
    out += [f"warning: {clean(w, 200)}" for w in r.get("warnings", [])]
    return "\n".join(out) + "\n"


def r_type(r: dict) -> str:
    out = [f"{r.get('kind')} {clean(r.get('name'), 80)} ({clean(r.get('path'), 80)}), {r.get('size')} bytes"]
    if r.get("kind") in ("struct", "union"):
        for f in r.get("fields", []):
            out.append(f"  +{int(f['offset']):#06x} {clean(f['type'], 60)} {clean(f['name'], 60) if f.get('name') else '(undefined)'}  [{f['length']}]")
        if not r.get("fields"):
            out.append("  (no fields defined)")
    elif r.get("kind") == "enum":
        out += [f"  {clean(v['name'], 60)} = {v['value']:#x}" for v in r.get("values", [])]
    elif r.get("kind") == "typedef":
        out.append(f"  is {clean(r.get('target'), 80)}")
    return "\n".join(out) + "\n"


def r_set_signature(r: dict) -> str:
    text = (f"Changed the signature of the function at {r.get('address')}.\n  was: {clean(r.get('old'), 300)}\n  now: {clean(r.get('new'), 300)}\n"
            f"Edit #{r.get('journal_id')}; undo_edit reverts it. Call get_function_code again to see the effect.")
    if r.get("name_ignored"):
        text += f"\n(The name in your prototype was ignored; the function is still called {clean(r.get('name'), 100)}. Use rename_function to rename it.)"
    return text + _unsaved(r)


def r_retype(r: dict) -> str:
    return (f"Retyped variable {clean(r.get('variable'), 100)} in {clean(r.get('function'), 100)}: {clean(r.get('old_type'), 80)} -> "
            f"{clean(r.get('new_type'), 80)}. Edit #{r.get('journal_id')}; call get_function_code again to see it." + _unsaved(r))


def r_create_struct(r: dict) -> str:
    out = [f"Created structure {clean(r.get('name'), 100)} ({r.get('size')} bytes). Edit #{r.get('journal_id')}; undo_edit removes it."]
    out += [f"  +{f['offset']} {clean(f['type'], 60)} {clean(f['name'], 60)}  [{f['length']}]" for f in r.get("fields", [])]
    out.append("Use retype_variable (type 'Name *') to apply it to a variable.")
    return "\n".join(out) + _unsaved(r) + "\n"


# ---- the catalog -------------------------------------------------------------------------------------------------

# ---- the code map ------------------------------------------------------------------------------------------------


def _map_line(row: dict) -> str:
    name = clean(row.get("name"), 80)
    if row.get("kind") == "import":
        head = f"imported {name} (from {clean(row.get('path', '').split('/', 1)[-1], 80)})"
    elif row.get("address"):
        head = f"{row['address']} {clean(row.get('path'), 100)}::{name} ({row.get('size', 0)} bytes)"
    elif row.get("kind") == "dir":
        head = f"folder {clean(row.get('path'), 120)}/ ({row.get('children', 0)} items)"
    else:
        kind = "class" if row.get("kind") == "file" else row.get("kind", "item")   # a map "file" is a class or group
        head = f"{kind} {clean(row.get('path'), 120)} ({row.get('children', 0)} functions)"
    if row.get("role"):
        head += f" [{clean(row['role'], 60)}]"
    if row.get("summary"):
        flags = f" ({' and '.join(row['flags'])})" if row.get("flags") else ""
        head += f": {clean(row['summary'], 200)}{flags}"
    return head


def r_map_status(r: dict) -> str:
    state = r.get("state")
    if state == "building":
        p = r.get("progress", {})
        return f"The code map is being built: {p.get('done', 0)} of about {p.get('total', '?')} functions so far. Ask again in a moment."
    if state == "error":
        return f"The code map could not be built: {clean(r.get('error'), 300)}"
    if state != "ready":
        return "The code map has not been built yet; call build_code_map."
    st = r.get("stats", {})
    out = [f"Code map ready{' (loaded from the saved copy)' if r.get('from_cache') else ''}: {st.get('symbols')} functions in "
           f"{st.get('files')} classes or groups, {st.get('edges', {}).get('calls')} calls, {st.get('imports')} imported functions.",
           f"Summaries: {r.get('summaries', 0)} written, {r.get('to_write', 0)} still to write (of {r.get('targets', 0)} worth writing)."]
    if r.get("stale_names"):
        out.append("Function names were edited after the map was built; build_code_map with force=true refreshes it.")
    return "\n".join(out)


def r_map_overview(r: dict) -> str:
    prog, st, cov = r.get("program", {}), r.get("stats", {}), r.get("coverage", {})
    out = [f"{clean(prog.get('name'), 80)} ({clean(prog.get('format'), 40)}, {clean(prog.get('language'), 40)}): "
           f"{st.get('symbols')} functions in {st.get('files')} classes or groups, {st.get('edges', {}).get('calls')} calls."]
    if r.get("overview"):
        out.append("Overview: " + clean(r["overview"], 700))
    folders = r.get("folders", [])
    if folders:
        out.append("Top-level folders, largest first:")
        for f in folders[:25]:
            line = f"  {clean(f.get('path'), 80)}/ ({f.get('functions', 0)} functions)"
            if f.get("summary"):
                line += ": " + clean(f["summary"], 160)
            out.append(line)
        if r.get("folders_total", 0) > min(len(folders), 25):
            out.append(f"  ... {r['folders_total'] - min(len(folders), 25)} more; use code_map_find kind=folder to search")
    if r.get("imports", {}).get("functions"):
        out.append(f"Imported library functions it uses: {r['imports']['functions']} in {r['imports']['groups']} groups "
                   "(listed under imports/ in the map).")
    busiest = r.get("most_called_into", [])
    if busiest:
        out.append("Called into by the most other classes (the shared building blocks):")
        out += [f"  {clean(b.get('path'), 100)} (from {b.get('called_from_other_files')} classes)"
                + (": " + clean(b["summary"], 140) if b.get("summary") else "") for b in busiest]
    if r.get("behaviour"):
        out.append("What functions do, by the library calls they make: " + ", ".join(f"{k} {v}" for k, v in r["behaviour"].items()))
    out.append(f"Summaries written: {cov.get('summaries', 0)}; still to write: {cov.get('to_write', 0)}.")
    if r.get("stale_names"):
        out.append("Names were edited after the map was built; build_code_map with force=true refreshes it.")
    return "\n".join(out)


def r_map_find(r: dict) -> str:
    rows = r.get("results", [])
    if not rows:
        return f"Nothing in the code map matches {clean(r.get('query'), 80)!r}."
    out = [f"{r.get('total')} match{'es' if r.get('total') != 1 else ''} for {clean(r.get('query'), 80)!r}:"]
    out += [_map_line(row) for row in rows]
    return "\n".join(out) + "\n" + page_hint(r.get("offset", 0), len(rows), r.get("total", 0))


def r_map_explain(r: dict) -> str:
    out = [_map_line(r)]
    if r.get("summary_model"):
        out.append(f"(summary written by {clean(r['summary_model'], 60)})")
    if r.get("kind") == "function":
        for label, key in (("Calls", "callees"), ("Called by", "callers")):
            rows, total = r.get(key, []), r.get(key[:-1] + "_total", 0)
            out.append(f"{label} ({total}):" if rows else f"{label}: nothing in the map")
            out += ["  " + _map_line(row) for row in rows]
            if total > len(rows):
                out.append(f"  ... {total - len(rows)} more")
    else:
        rows, total = r.get("children", []), r.get("children_total", 0)
        out.append(f"Contains {total}:")
        out += ["  " + _map_line(row) for row in rows]
        if total > len(rows):
            out.append(f"  ... {total - len(rows)} more; use code_map_find to search")
        if r.get("called_from_other_files"):
            out.append(f"Called from {r['called_from_other_files']} other classes.")
    return "\n".join(out)


FN = "function address (0x..., or its name: Class::method for a method; if two functions share a name, use the address"


def _limit(default: int = 40, hi: int = 100) -> Param:
    return Param("limit", "integer", f"max results (default {default}, max {hi})", lo=1, hi=hi, default=default)


def _offset() -> Param:
    return Param("offset", "integer", "skip this many results: the next page", lo=0, hi=1_000_000)


# ---- batch annotation ----------------------------------------------------------------------------------------------------


def r_annotate_start(r: dict) -> str:
    mode = "dry run (nothing is changed)" if r.get("dry_run") else "editing the program (every change is journaled; undo_edit reverts it)"
    return (f"Started annotating {clean(r.get('program'), 100)} leaf-first: {mode}. "
            "Call auto_annotate_status to follow it; it can be stopped with auto_annotate_stop.\n")


def _prop_line(p: dict) -> str:
    st = p.get("status")
    if p.get("name"):
        head = f"{p.get('address')} {clean(p.get('old_name'), 40)} -> {clean(p['name'], 60)} [{st}, confidence {p.get('confidence', 0):.2f}]"
    else:
        head = f"{p.get('address')} {clean(p.get('old_name'), 40)} [{st}: {clean(p.get('reason'), 100)}]"
    return head + (f"  {clean(p['summary'], 140)}" if p.get("summary") else "")


def r_annotate_status(r: dict) -> str:
    if r.get("state") == "idle":
        return "No annotation run has been started in this session.\n"
    out = [f"state: {r.get('state')}" + (f" ({r.get('stopped')})" if r.get("stopped") else "")]
    if r.get("error"):
        out.append(f"error: {clean(r['error'], 300)}")
    if r.get("phase"):
        prog = f"{r.get('done', 0)}/{r['total']}" if r.get("total") is not None else ""
        out.append(f"phase: {r['phase']} {prog}".rstrip())
    counts = r.get("counts") or {k: r.get(k, 0) for k in ("renamed", "proposed", "abstained", "failed", "skipped")}
    out.append("so far: " + (", ".join(f"{v} {k}" for k, v in counts.items() if v) or "nothing yet"))
    if r.get("model_usage"):
        u = r["model_usage"]
        out.append(f"model: {u.get('requests', 0)} requests, {u.get('prompt_tokens', 0)} prompt + {u.get('completion_tokens', 0)} reply tokens")
    props = r.get("proposals") or r.get("recent") or []
    if props:
        out.append("recent:" if not r.get("proposals") else "all results:")
        out.extend("  " + _prop_line(p) for p in props)
    return "\n".join(out) + "\n"


def r_annotate_stop(r: dict) -> str:
    return "Stopped the annotation run.\n" + r_annotate_status(r) if r.get("stopped") else "No annotation run is in progress.\n"


def r_queue(r: dict) -> str:
    batch = r.get("batch", [])
    out = [f"{r.get('remaining', 0)} functions still need a summary (of {r.get('total_functions', 0)}); "
           f"{r.get('cycles', 0)} groups of mutually recursive functions. Next {len(batch)}, callees first:"]
    for b in batch:
        out.append(f"{b['address']} {clean(b['name'], 60)} ({b['size']} bytes, depth {b['depth']})")
        for c in b.get("callees_understood", []):
            out.append(f"    calls {clean(c['name'], 60)}: {clean(c['summary'], 140)}")
        if b.get("callees_not_understood"):
            out.append("    also calls (not understood yet): " + ", ".join(clean(x, 40) for x in b["callees_not_understood"]))
        if b.get("imports"):
            out.append("    library functions: " + ", ".join(clean(x, 40) for x in b["imports"]))
    if batch:
        out.append("For each: analyze_function, then save_note (its summary) and rename_function. Call this again for the next batch.")
    return "\n".join(out) + "\n"


# ---- driver tools ----------------------------------------------------------------------------------------------------------


def r_decode_ioctl(r: dict) -> str:
    name = f" = {r['name']}" if r.get("name") else ""
    return (f"{r['hex']}{name}\n  device type {r['device_type']:#x} ({r['device_name']}), function {r['function']:#x}"
            f"{' (vendor-defined range)' if r.get('vendor_function') else ''}, method {r['method']}, access {r['access']}\n")


def r_ioctls(r: dict) -> str:
    rows = r.get("ioctls", [])
    if not rows:
        tail = f" Continue from {r['next_start']}." if r.get("next_start") else ""
        return f"No I/O control codes found ({r.get('scanned', 0)} instructions scanned).{tail}\n"
    out = [f"{len(rows)} I/O control codes ({r.get('scanned', 0)} instructions scanned):"]
    for e in rows:
        label = f" {e['name']}" if e.get("name") else ""
        out.append(f"{e['hex']}{label} [{e['confidence']}] {e['device_name']} func {e['function']:#x} {e['method']} {e['access']}")
        for u in e.get("uses", [])[:4]:
            out.append(f"    at {u['address']} in {clean(u.get('function') or '(no function)', 60)}")
    if r.get("dispatchers"):
        out.append("Functions that use the most distinct codes (likely dispatchers):")
        out.extend(f"  {clean(d['function'], 60)}: {d['distinct_codes']}" for d in r["dispatchers"][:5])
    if r.get("next_start"):
        out.append(f"(time budget reached; continue with start={r['next_start']})")
    return "\n".join(out) + "\n"


def r_function_tables(r: dict) -> str:
    rows = r.get("tables", [])
    if not rows:
        return "No tables of function pointers found.\n"
    out = [f"{len(rows)} of {r.get('total', len(rows))} tables of function pointers ({r.get('pointer_size')}-byte pointers):"]
    for t in rows:
        out.append(f"{t['address']} {t['kind']}: {t['entries']} entries, {t['distinct_targets']} distinct functions")
        for e in t["first_entries"]:
            idx = f"index {e['index']}" if e.get("index") is not None else f"slot {e['slot']}"
            out.append(f"    {idx}: {clean(e['name'], 60)} ({e['target']})")
        if t.get("truncated"):
            out.append("    ...")
        for ref in t.get("referenced_from", []):
            out.append(f"    referenced from {ref['from']} in {clean(ref.get('function') or '(no function)', 60)}")
    return "\n".join(out) + "\n"


def r_overview(r: dict) -> str:
    from .overview import render
    return render(r)


def build_tools() -> list[Tool]:
    t = Tool
    P = Param
    return [
        t("program_status", "State of the workspace and the open program (whether a program is loaded, loading or failed).",
          [], READ, "workspace_status", r_status, "Program status"),
        t("list_programs", "List the program files (exe, dll, so, apk, dex, jar ...) in the workspace folder, to pick one for open_program.",
          [P("all", "boolean", "true: list every file, not only program files")], READ, "workspace_list", r_programs, "List programs"),
        t("get_overview",
          "One-screen summary of the open program: what it is, how much of it is named, what its imports say it can do, memory/packing "
          "warnings, how many risky calls there are, and suggested next steps. The best first call after open_program.",
          [P("budget_s", "integer", "time budget in seconds (default 15)", lo=2, hi=120, default=15)], READ, "overview", r_overview, "Overview"),
        t("get_program_info", "Name, format, architecture and function count of the open program.", [], READ, "program_info",
          r_program_info, "Program info"),
        t("list_functions",
          "Search the open program's functions by name; the filter also matches the class a method belongs to (Java, Dex, C++). "
          "Returns address, name, class and size. Always pass a filter on big programs. only_unnamed lists the functions nobody has "
          "named yet (FUN_...); min_size skips tiny ones.",
          [P("filter", "string", "case-insensitive part of the name (or of Class::name)", max_len=120),
           P("only_unnamed", "boolean", "only functions with a generated name (FUN_...)"),
           P("min_size", "integer", "smallest function size in bytes", lo=0, hi=1 << 24), _limit(), _offset()],
          READ, "list_functions", r_list_functions, "List functions"),
        t("analyze_function",
          "Best first look at a function, in one call: its decompiled code, callers, callees, library functions it calls and the "
          "strings it uses (plus your saved summary, if any). Use it before get_function_code.",
          [P("function", "string", FN, required=True, max_len=128),
           P("max_lines", "integer", "lines of code to include (default 120)", lo=10, hi=300, default=120)],
          READ, "analyze_function", r_analyze_function, "Analyze a function"),
        t("get_function_code", "Decompile one function and return its C-like pseudocode. Long functions come in pages: pass start_line to read on.",
          [P("function", "string", FN, required=True, max_len=128),
           P("start_line", "integer", "first line to return (1-based)", lo=1, hi=1_000_000),
           P("max_lines", "integer", "lines per page (default: as many as fit)", lo=1, hi=400)],
          READ, "decompile", r_get_function_code, "Decompile a function"),
        t("get_callers", "List the functions that call the given function. Also works for an imported library function: pass its name exactly as list_imports shows it.",
          [P("function", "string", FN, required=True, max_len=128), _limit(), _offset()], READ, "function_refs", r_function_refs,
          "Callers", fixed={"direction": "callers"}),
        t("get_callees", "List the functions that the given function calls.",
          [P("function", "string", FN, required=True, max_len=128), _limit(), _offset()], READ, "function_refs", r_function_refs,
          "Callees", fixed={"direction": "callees"}),
        t("get_xrefs", "List the places that reference an address: a function, a string or a data item.",
          [P("address", "string", "address (0x...) or function name", required=True, max_len=128), _limit(), _offset()],
          READ, "xrefs_to", r_xrefs, "Cross-references"),
        t("search_strings", "Search the program's defined strings (case-insensitive substring). Returns address and text.",
          [P("filter", "string", "part of the string", max_len=120), _limit(), _offset()], READ, "list_strings", r_strings, "Search strings"),
        t("list_imports",
          "List the library functions the program imports (library and name, with how many places use each). The best way to see what a "
          "program does: file, network, registry, crypto and process APIs. Then use get_callers with an import's name to find who uses it.",
          [P("filter", "string", "part of the name or the library", max_len=120), _limit(), _offset()], READ, "list_imports", r_imports,
          "List imports"),
        t("list_exports", "List the entry points the program exposes (exported functions; for an .exe, its entry point).",
          [P("filter", "string", "part of the name", max_len=120), _limit(), _offset()], READ, "list_exports", r_exports, "List exports"),
        t("read_bytes", "Read raw bytes of the program's memory (hex and ASCII), e.g. a table, a header or a constant.",
          [P("address", "string", "address (0x...) or function name", required=True, max_len=128),
           P("length", "integer", "bytes (default 64, max 256)", lo=1, hi=256, default=64)], READ, "read_bytes", r_read_bytes, "Read bytes"),
        t("get_disassembly", "Disassemble instructions starting at an address.",
          [P("address", "string", "address (0x...) or function name", required=True, max_len=128),
           P("count", "integer", "instructions (default 20, max 80)", lo=1, hi=80, default=20)], READ, "disassemble", r_disassembly, "Disassemble"),
        # -- call graph: questions that need more than one hop
        t("find_call_paths",
          "Shortest chain(s) of calls from one function to another function or to an imported library function (e.g. from an exported "
          "entry point to CreateFileW or recv). Answers 'can this input handler reach that dangerous call, and through what?'.",
          [P("source", "string", FN, required=True, max_len=128),
           P("target", "string", "function (address or name) or imported function name, e.g. CreateFileW", required=True, max_len=128),
           P("max_depth", "integer", "longest chain to look for, in calls (default 8)", lo=1, hi=30, default=8),
           P("max_paths", "integer", "how many shortest paths to return (default 3)", lo=1, hi=10, default=3)],
          READ, "call_paths", r_call_paths, "Find call paths"),
        t("get_call_tree",
          "The functions a function calls (or that call it), several levels deep, as an indented tree. A quick map of what a function "
          "is built from or who depends on it; repeated functions are shown once.",
          [P("function", "string", FN, required=True, max_len=128),
           P("direction", "string", "callees (default) = what it calls, callers = who calls it", enum=("callees", "callers")),
           P("depth", "integer", "levels to show (default 3)", lo=1, hi=10, default=3),
           P("max_nodes", "integer", "most lines to return (default 80)", lo=5, hi=600, default=80)],
          READ, "call_tree", r_call_tree, "Call tree"),
        t("reachable_imports",
          "Every library function a function can end up calling, however deep, grouped by kind (file, network, registry, crypto, process, "
          "printing ...) with the chain that leads to each. The fastest way to learn what an entry point or handler can do.",
          [P("function", "string", FN, required=True, max_len=128),
           P("category", "string", "only this kind: " + ", ".join(T.CATEGORY_NAMES), enum=T.CATEGORY_NAMES),
           P("filter", "string", "part of the import's name or library", max_len=120),
           P("max_depth", "integer", "how many calls deep to follow (default 6)", lo=1, hi=20, default=6),
           _limit(60), _offset()],
          READ, "reachable_imports", r_reachable_imports, "Reachable imports"),
        # -- deterministic triage
        t("scan_dangerous_calls",
          "Find every call to a risky library function (strcpy, sprintf, memcpy, printf with a variable format, system, LoadLibrary, "
          "malloc with arithmetic ...), with the decompiled call line and a first risk judgement (0-3) from its arguments. Same results "
          "every time, no model needed: a starting list of code to read with analyze_function, not proof of a bug.",
          [P("category", "string", "only this kind (default any): " + ", ".join(T.DANGEROUS_CATEGORIES), enum=("any",) + T.DANGEROUS_CATEGORIES),
           P("filter", "string", "part of the API name, e.g. memcpy", max_len=120),
           P("show_code", "boolean", "decompile callers to show each call and judge its arguments (default true)", default=True),
           P("max_decompile", "integer", "how many calling functions to decompile (default 40)", lo=0, hi=400, default=40),
           _limit(30), _offset()],
          READ, "dangerous_calls", r_dangerous, "Scan for dangerous calls"),
        t("search_code",
          "Search the decompiled code of many functions for some text ('*' matches anything, e.g. 'if (*== 0x5a4d)'). Decompiles as it goes, "
          "so big programs are searched in slices: the answer says which slice was covered and how to continue with start. Use filter or "
          "min_size to narrow it.",
          [P("query", "string", "text to find (case-insensitive; '*' = anything; at most 3 of them)", required=True, max_len=200),
           P("filter", "string", "only functions whose name contains this", max_len=120),
           P("min_size", "integer", "skip functions smaller than this many bytes", lo=0, hi=1 << 24),
           P("start", "integer", "continue from this candidate number (from the previous answer)", lo=0, hi=1 << 31),
           P("max_functions", "integer", "how many functions to decompile in this call (default 300)", lo=1, hi=5000, default=300),
           _limit(40)],
          READ, "search_code", r_search_code, "Search decompiled code"),
        t("find_constants",
          "Find instructions that use a number as an immediate operand: magic numbers, IOCTL codes, sizes, or a whole preset of well-known "
          "algorithm constants (crypto: MD5/SHA/AES/TEA/ChaCha/CRC, hash, prng) to spot hand-written crypto and checksums. Does not look "
          "inside data tables (use find_bytes).",
          [P("value", "string", "number to find, 0x... or decimal", max_len=40),
           P("preset", "string", "or a group of well-known constants: " + ", ".join(T.CONSTANT_PRESETS), enum=tuple(T.CONSTANT_PRESETS)),
           P("function", "string", "only search inside this function", max_len=128),
           P("start", "string", "continue from this address (from the previous answer)", max_len=40),
           _limit(40)],
          READ, "find_constants", r_constants, "Find constants"),
        t("find_bytes",
          "Find a byte pattern in the program's memory (hex bytes, '??' = any byte), e.g. a table, header or key. preset=crypto looks for "
          "the AES S-box, SHA-256/MD5/CRC-32 tables, ChaCha and Blowfish constants and the Base64 alphabet. Shows how many references "
          "each hit has.",
          [P("pattern", "string", "hex bytes such as 'de ad ?? ef' (at least two exact bytes)", max_len=250),
           P("preset", "string", "or a group of well-known tables: " + ", ".join(T.BYTE_PRESETS), enum=tuple(T.BYTE_PRESETS)),
           P("limit", "integer", "most matches to return (default 20)", lo=1, hi=100, default=20)],
          READ, "find_bytes", r_bytes, "Find bytes"),
        # -- program facts
        t("decode_ioctl",
          "Split a Windows I/O control code (IOCTL / FSCTL) into device type, function code, transfer method and access. "
          "Works without a program.",
          [P("value", "string", "the code, 0x... or decimal", required=True, max_len=40)], READ, "decode_ioctl", r_decode_ioctl, "Decode an IOCTL"),
        t("find_ioctls",
          "Find I/O control codes used as constants in the program, grouped by value, with where each is used and which functions use the "
          "most distinct codes (the request dispatchers of a driver or port monitor). By default only codes in the vendor function range "
          "(0x800+) and documented codes are reported; pass device_type (e.g. 0x18 printer, 0x22 unknown) with min_confidence=possible to "
          "also see smaller codes of that device type.",
          [P("function", "string", "only search inside this function", max_len=128),
           P("device_type", "string", "device type for smaller codes, e.g. 0x18", max_len=20),
           P("min_confidence", "string", "known, likely (default) or possible", enum=("known", "likely", "possible")),
           P("start", "string", "continue from this address (from the previous answer)", max_len=40), _limit(60)],
          READ, "find_ioctls", r_ioctls, "Find IOCTL codes"),
        t("find_function_tables",
          "Find tables of function pointers in the program's data: C++ vtables, COM interfaces, driver dispatch tables, callback arrays, "
          "and (index, function) tables such as a display or printer driver's DRVFN array. Shows each table's entries and where it is "
          "referenced from, which names a handler by its slot.",
          [P("kind", "string", "any (default), pointers or indexed", enum=("any", "pointers", "indexed")),
           P("min_length", "integer", "fewest entries in a table (default 3)", lo=2, hi=64, default=3), _limit(25)],
          READ, "function_tables", r_function_tables, "Find function tables"),
        t("get_memory_map",
          "The program's memory blocks (sections): address range, read/write/execute, and entropy (bits per byte; close to 8 means "
          "compressed, encrypted or packed). Warns about writable+executable blocks.",
          [P("entropy", "boolean", "compute entropy from the first 64 KB of each block (default true)", default=True)],
          READ, "memory_map", r_memory_map, "Memory map"),
        t("get_pe_info",
          "Windows PE facts from the headers: DLL or EXE, machine, subsystem, ASLR/DEP/CFG flags, sections, data directories, version "
          "strings (company, product, original file name), PDB path, signed or not, .NET or not, and packer-style warnings.",
          [], READ, "pe_info", r_pe_info, "PE info"),
        t("get_type",
          "Describe a data type by name: a structure's fields, an enum's values, a typedef's target. Check that a type exists (and its layout) "
          "before using it in set_function_signature, retype_variable or create_struct.",
          [P("name", "string", "type name, e.g. MyStruct or uint", required=True, max_len=120)], READ, "get_type", r_type, "Describe a type"),
        t("get_annotation_queue",
          "The next functions to understand, callees before callers, with what is already known about the functions each one calls. "
          "Work through it for whole-program naming: analyze_function each entry, save_note its summary, rename_function it, then ask "
          "again. Functions that have a saved summary drop out of the queue.",
          [P("count", "integer", "how many functions to return (default 5)", lo=1, hi=25, default=5),
           P("min_size", "integer", "skip functions smaller than this many bytes (default 16)", lo=0, hi=1 << 20, default=16),
           P("include_named", "boolean", "also list functions that already have a real name")],
          READ, "annotation_queue", r_queue, "Annotation queue"),
        t("auto_annotate",
          "Start a background run that names and summarises unnamed functions with the server's own local model, leaf-first (callees before "
          "callers, so each prompt includes what the callees do). Edits are journaled (source agent-auto) and undoable. Use dry_run to see "
          "proposals without changing anything. Follow it with auto_annotate_status.",
          [P("max_functions", "integer", "stop after this many functions (default 25; 0 = all)", lo=0, hi=1000000, default=25),
           P("min_size", "integer", "skip functions smaller than this many bytes (default 16)", lo=0, hi=1 << 20, default=16),
           P("dry_run", "boolean", "propose names without changing the program"),
           P("comments", "boolean", "also write each summary as the function's plate comment (default true)", default=True),
           P("resume", "boolean", "continue an earlier run of this program instead of starting over")],
          EDIT_SAFE, "annotate_start", r_annotate_start, "Auto-annotate"),
        t("auto_annotate_status", "Progress of the auto_annotate run: counts, the latest names, and what was left undone.",
          [P("results", "boolean", "list every result, not only the latest"), P("last", "integer", "how many recent results (default 10)", lo=0, hi=200, default=10)],
          READ, "annotate_status", r_annotate_status, "Auto-annotate status"),
        t("auto_annotate_stop", "Stop the auto_annotate run (what it has done so far stays, and can be undone with undo_edit).",
          [], NOTES, "annotate_stop", r_annotate_stop, "Stop auto-annotate"),
        t("get_notes",
          "Search the notes saved for this program: function summaries and free notes, kept in the project between sessions. Check here before reading a function again.",
          [P("filter", "string", "part of a name, address or text", max_len=120), _limit(30), _offset()], READ, "notes_list", r_notes, "Get notes"),
        t("list_edits", "List the renames and comments made through Jix (newest first), with who made each and whether it was undone.",
          [_limit(30), _offset()], READ, "journal_list", r_edits, "List edits"),
        t("get_report", "A Markdown write-up of what is known: program, function summaries, notes, edits made and imports.",
          [], READ, "report", r_report, "Report"),
        t("save_note",
          "Remember something about the program. With an address inside a function, the note becomes that function's summary (saving again "
          "replaces it); without one it is a free note. One or two sentences. Stored in the Ghidra project, not in the binary.",
          [P("address", "string", "address or function name (optional)", max_len=128), P("text", "string", "the note, at most 600 characters", required=True, max_len=600)],
          NOTES, "note_save", r_save_note, "Save a note"),
        t("delete_note", "Delete a saved note by its id (as shown by get_notes).",
          [P("id", "string", "note id, e.g. fn:0x00401000 or n:3", required=True, max_len=80)], NOTES, "note_delete", r_delete_note, "Delete a note"),
        t("set_comment", "Add a comment in Ghidra at an address (or at a function's start). Replaces a comment of the same kind; the old text is kept in the edit history.",
          [P("address", "string", "address or function name", required=True, max_len=128),
           P("text", "string", "the comment", required=True, max_len=500),
           P("kind", "string", "eol = end of line (default), plate = banner above a function, pre = line above", enum=("eol", "plate", "pre"))],
          EDIT_SAFE, "set_comment", r_set_comment, "Set a comment"),
        t("rename_function",
          "Rename a function in Ghidra. Use a descriptive snake_case name, only when you understand the function. Unless the server was started "
          "with --edits all, only functions that still have a generated name (FUN_...) can be renamed.",
          [P("function", "string", FN, required=True, max_len=128),
           P("new_name", "string", "letters, digits and underscores", required=True, max_len=128)],
          EDIT_SAFE, "rename_function", r_rename_function, "Rename a function"),
        t("undo_edit", "Undo an edit made through Jix, by its id from list_edits. Refused if the thing was changed again since.",
          [P("id", "integer", "edit id", required=True, lo=0, hi=1 << 30)], EDIT_SAFE, "journal_undo", r_undo, "Undo an edit"),
        t("set_function_signature",
          "Give a function a proper prototype so the decompiler output becomes readable: return type, parameter types and names, calling "
          "convention, e.g. 'int __stdcall name(void *ctx, char *buf, uint len)'. The name in the prototype is ignored (use rename_function). "
          "Types: C built-ins (int, uint, char, uchar, short, ushort, long, ulong, longlong, ulonglong, void, bool, float, double, wchar_t, "
          "undefined4 ...), Windows names (DWORD, HANDLE, LPCSTR ...) and existing types (see get_type); add '*' for pointers. Unless "
          "the server was started with --edits all, only functions whose signature is still automatic can be changed.",
          [P("function", "string", FN, required=True, max_len=128),
           P("signature", "string", "the prototype", required=True, max_len=400)],
          EDIT_SAFE, "set_signature", r_set_signature, "Set a function signature"),
        t("create_struct",
          "Define a new structure type from a field list so it can be applied with retype_variable. Fields are 'type name' separated by ';' "
          "and are packed one after another with no padding; put '@0x10' before a field to place it at an offset, and [N] after the name "
          "for an array, e.g. 'uint magic; ushort version; @0x10 char name[32]; void *next'. Refuses a name that already exists.",
          [P("name", "string", "new structure name (letters, digits, underscores)", required=True, max_len=128),
           P("fields", "string", "the fields", required=True, max_len=3000),
           P("size", "integer", "make the structure at least this many bytes (optional)", lo=0, hi=1 << 24)],
          EDIT_SAFE, "create_struct", r_create_struct, "Create a structure"),
        t("retype_variable",
          "Change the data type of a local variable or parameter, as named in get_function_code output, e.g. type 'MyStruct *' or 'char *'. "
          "The new type must have the same size as the old one.",
          [P("function", "string", FN, required=True, max_len=128),
           P("variable", "string", "current name of the variable", required=True, max_len=128),
           P("type", "string", "new type, e.g. 'char *' or 'MyStruct *'", required=True, max_len=120)],
          EDIT_ALL, "retype_variable", r_retype, "Retype a variable"),
        t("rename_variable", "Rename a local variable or parameter, as it appears in get_function_code output.",
          [P("function", "string", FN, required=True, max_len=128), P("old_name", "string", "current name", required=True, max_len=128),
           P("new_name", "string", "letters, digits and underscores", required=True, max_len=128)],
          EDIT_ALL, "rename_variable", r_rename_variable, "Rename a variable"),
        t("build_code_map",
          "Build the code map of the open program (or load the saved copy): its classes, functions, who calls whom, and summaries "
          "where they have been written. Big programs take a minute or two; call again to see progress. Needed once before the "
          "other code_map tools.",
          [P("force", "boolean", "true: rebuild even if a saved map exists (after renaming functions)")],
          READ, "map_build", r_map_status, "Build code map"),
        t("code_map_overview",
          "A one-screen picture of the open program from its code map: size, the main folders/packages with what each does, "
          "the classes everything else calls into, and what the functions do (network, crypto, file ...). Start here to get oriented.",
          [], READ, "map_overview", r_map_overview, "Code map overview"),
        t("code_map_find",
          "Search the code map by name (functions, classes, folders); also matches words in written summaries. Returns address, "
          "size, what the function does when a summary exists, and any library behaviour it has.",
          [P("query", "string", "part of a name, path or summary", required=True, max_len=120),
           P("kind", "string", "function, class, folder or any (default)", enum=("any", "function", "class", "folder")),
           _limit(25, 100), _offset()],
          READ, "map_find", r_map_find, "Search the code map"),
        t("code_map_explain",
          "Explain one function, class or folder from the code map: what it does (summary), and for a function who calls it and what "
          "it calls, each with their summaries; for a class or folder what it contains.",
          [P("function", "string", FN + "; or a class or folder path from the map, like com/acme/util/Net", required=True, max_len=200)],
          READ, "map_node", r_map_explain, "Explain a map item"),
    ]


NEEDS_LLM = frozenset({"auto_annotate"})  # offered only when the server was given a model to use


def allowed(tool: Tool, edits: str) -> bool:
    """Is this tool offered at this --edits level?"""
    if tool.access in (READ, NOTES):
        return True
    if tool.access == EDIT_SAFE:
        return _RANK[edits] >= 1
    return _RANK[edits] >= 2
