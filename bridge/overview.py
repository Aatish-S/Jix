"""A one-screen summary of the open program, built from the bridge's own methods: what it is, how much of it is named, what it
can do (by the kinds of library functions it imports), what looks risky, and what to do next.

Every step is optional: a method that fails or is missing leaves its part out, so the overview works on any program (a
non-PE file has no PE section, a Java program no risky-call scan) and never takes long: the slow part (the risky-call scan)
does not decompile anything.
"""

from __future__ import annotations

import time
from collections import Counter
from typing import Any, Callable

from . import naming as N
from . import protocol as P
from . import triage as T

PAGE = 200
MAX_IMPORT_PAGES = 15  # up to 3000 imports: more than any ordinary program has

# what a kind of import tells you, in the words of someone triaging a program
CAPABILITY = {
    "network": "talks to the network", "crypto": "uses cryptography", "registry": "reads or writes the registry",
    "file": "works with files", "process": "starts or controls processes", "service/driver": "installs or talks to services or drivers",
    "anti-debug": "checks for debuggers (anti-analysis)", "printing": "uses printing APIs", "com/rpc": "uses COM or RPC",
    "memory": "manages memory directly", "library": "loads libraries at run time",
}


def _try(caller: Any, method: str, params: dict) -> dict | None:
    try:
        return caller.call(method, params)
    except P.BridgeError:
        return None


def build(caller: Any, budget_s: float = 15.0, clock: Callable[[], float] = time.monotonic) -> dict:
    t0 = clock()
    ov: dict = {}
    info = _try(caller, "program_info", {}) or {}
    ov["program"] = {k: info.get(k) for k in ("name", "format", "language", "compiler", "image_base", "function_count")}

    total = _try(caller, "list_functions", {"limit": 1})
    unnamed = _try(caller, "list_functions", {"limit": 1, "only_unnamed": True})
    if total is not None:
        n_total, n_unnamed = int(total.get("total", 0)), int((unnamed or {}).get("total", 0))
        ov["functions"] = {"total": n_total, "unnamed": n_unnamed, "named": n_total - n_unnamed,
                           "named_share": round((n_total - n_unnamed) / n_total, 4) if n_total else 0.0}

    cats: Counter = Counter()
    top: list[tuple[int, str]] = []
    offset, seen = 0, 0
    for _ in range(MAX_IMPORT_PAGES):
        if clock() - t0 > budget_s:
            break
        page = _try(caller, "list_imports", {"offset": offset, "limit": PAGE})
        rows = (page or {}).get("imports", [])
        for r in rows:
            c = T.categorize_import(r.get("name", ""))
            cats[c] += 1
            top.append((int(r.get("uses", 0)), f"{r.get('name', '')}"))
        offset += len(rows)
        seen = int((page or {}).get("total", 0))
        if not rows or offset >= seen:
            break
    if seen or cats:
        cats.pop("other", None)
        ov["imports"] = {"total": seen, "by_category": dict(cats.most_common()), "most_used": [n for _, n in sorted(top, reverse=True)[:6]]}

    pe = _try(caller, "pe_info", {})
    if pe:
        flags = pe.get("dll_characteristics", [])
        ov["pe"] = {"kind": "DLL" if pe.get("is_dll") else "executable", "machine": pe.get("machine"), "subsystem": pe.get("subsystem"),
                    "signed": bool(pe.get("is_signed")), "dotnet": bool(pe.get("is_dotnet")), "pdb": pe.get("pdb_path"),
                    "aslr": any("ASLR" in f for f in flags), "dep": any("DEP" in f for f in flags), "warnings": list(pe.get("warnings", []))[:6],
                    "company": ((pe.get("version_info") or {}).get("strings") or {}).get("CompanyName"),
                    "product": ((pe.get("version_info") or {}).get("strings") or {}).get("ProductName")}
    mm = _try(caller, "memory_map", {"entropy": True})
    if mm:
        ov["memory"] = {"blocks": len(mm.get("blocks", [])), "warnings": list(mm.get("warnings", []))[:6]}

    if clock() - t0 < budget_s:
        risky = _try(caller, "dangerous_calls", {"limit": 1, "max_decompile": 0, "show_code": False})
        if risky is not None:
            ov["risky"] = {"groups": int(risky.get("total", 0)), "apis": dict(sorted(risky.get("apis", {}).items(), key=lambda kv: -kv[1])[:6])}

    notes = _try(caller, "notes_list", {"limit": 1})
    edits = _try(caller, "journal_list", {"limit": 1})
    ov["work"] = {"notes": int((notes or {}).get("total", 0)), "edits": int((edits or {}).get("total", 0))}
    ov["findings"] = findings(ov)
    ov["next_steps"] = next_steps(ov)
    ov["elapsed_s"] = round(clock() - t0, 2)
    return ov


def findings(ov: dict) -> list[dict]:
    """Things worth knowing, most important first. Each is {level: warn|info, text}."""
    out: list[dict] = []

    def add(level: str, text: str) -> None:
        out.append({"level": level, "text": text})

    mem, pe = ov.get("memory", {}), ov.get("pe", {})
    for w in mem.get("warnings", []):
        add("warn", w)
    for w in pe.get("warnings", []):
        if w not in mem.get("warnings", []):
            add("warn", w)
    if pe and not pe.get("aslr"):
        add("info", "No ASLR (address-space randomisation) flag: loaded at a fixed address.")
    if pe and not pe.get("dep"):
        add("info", "No DEP/NX flag.")
    cats = ov.get("imports", {}).get("by_category", {})
    caps = [CAPABILITY[c] for c in cats if c in CAPABILITY and c not in ("memory", "library")][:4]
    if caps:
        add("info", "By its imports it " + ", ".join(caps) + ".")
    if "anti-debug" in cats:
        add("warn", "It imports debugger-detection APIs: expect anti-analysis tricks.")
    risky = ov.get("risky", {})
    if risky.get("groups"):
        top = ", ".join(f"{a} ({n})" for a, n in list(risky["apis"].items())[:3])
        add("warn", f"{risky['groups']} risky call groups: {top}. A reading list, not a verdict.")
    f = ov.get("functions", {})
    if f.get("total"):
        add("info", f"{f['named']} of {f['total']} functions have names ({100 * f['named_share']:.0f}%).")
    if pe.get("company") or pe.get("product"):
        add("info", "Version info: " + " / ".join(x for x in (pe.get("company"), pe.get("product")) if x))
    return out


def next_steps(ov: dict) -> list[str]:
    steps: list[str] = []
    f = ov.get("functions", {})
    if f.get("unnamed", 0) >= 10:
        steps.append(f"Auto-annotate the {f['unnamed']} unnamed functions (Analyze > Auto-annotate), callees first.")
    cats = ov.get("imports", {}).get("by_category", {})
    if ov.get("risky", {}).get("groups"):
        steps.append("Review the risky calls (Analyze > Scan for risky calls).")
    if any(c in cats for c in ("service/driver", "printing")):
        steps.append("Looks driver-like: find the request handlers (Analyze > Find I/O control codes, Find function-pointer tables).")
    if "crypto" in cats:
        steps.append("It uses crypto: check for hand-written algorithms (Analyze > Scan for crypto constants).")
    if ov.get("memory", {}).get("warnings"):
        steps.append("Memory warnings (packing, writable code): check the memory map before trusting the decompiler output.")
    if not steps and f.get("total"):
        steps.append("Pick a function from the list, or ask the AI what the entry point does.")
    return steps


def render(ov: dict) -> str:
    p = ov.get("program", {})
    out = [f"{p.get('name')}: {p.get('format')}, {p.get('language')}"]
    f = ov.get("functions")
    if f:
        out.append(f"Functions: {f['total']} ({f['named']} named, {f['unnamed']} not yet)")
    imp = ov.get("imports")
    if imp:
        out.append(f"Imports: {imp['total']}; " + ", ".join(f"{c} {n}" for c, n in list(imp["by_category"].items())[:8]))
    if ov.get("findings"):
        out.append("Findings:")
        out += [f"  [{x['level']}] {x['text']}" for x in ov["findings"]]
    if ov.get("next_steps"):
        out.append("Suggested next steps:")
        out += [f"  - {s}" for s in ov["next_steps"]]
    return "\n".join(out) + "\n"
