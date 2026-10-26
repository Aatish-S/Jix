"""The tools Jix offers over MCP: definitions, argument handling and text rendering.

Each tool maps onto one bridge method (see ghidra_backend.py / workspace.py). Results are rendered as compact text for
a language model, the same shapes the in-app agent sees (src/agent.c): one line per item, long lists paged with offset,
untrusted strings from the binary flattened to one line.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Callable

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
    return f"Undid edit #{r.get('id')} ({r.get('kind')} at {r.get('address')}); restored {clean(r.get('restored'), 100)!r}." + _unsaved(r)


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


# ---- the catalog -------------------------------------------------------------------------------------------------

FN = "function address (0x...), or its name: Class::method for a method; if two functions share a name, use the address"


def _limit(default: int = 40, hi: int = 100) -> Param:
    return Param("limit", "integer", f"max results (default {default}, max {hi})", lo=1, hi=hi, default=default)


def _offset() -> Param:
    return Param("offset", "integer", "skip this many results: the next page", lo=0, hi=1_000_000)


def build_tools() -> list[Tool]:
    t = Tool
    P = Param
    return [
        t("program_status", "State of the workspace and the open program (whether a program is loaded, loading or failed).",
          [], READ, "workspace_status", r_status, "Program status"),
        t("list_programs", "List the program files (exe, dll, so, apk, dex, jar ...) in the workspace folder, to pick one for open_program.",
          [P("all", "boolean", "true: list every file, not only program files")], READ, "workspace_list", r_programs, "List programs"),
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
        t("rename_variable", "Rename a local variable or parameter, as it appears in get_function_code output.",
          [P("function", "string", FN, required=True, max_len=128), P("old_name", "string", "current name", required=True, max_len=128),
           P("new_name", "string", "letters, digits and underscores", required=True, max_len=128)],
          EDIT_ALL, "rename_variable", r_rename_variable, "Rename a variable"),
    ]


def allowed(tool: Tool, edits: str) -> bool:
    """Is this tool offered at this --edits level?"""
    if tool.access in (READ, NOTES):
        return True
    if tool.access == EDIT_SAFE:
        return _RANK[edits] >= 1
    return _RANK[edits] >= 2
