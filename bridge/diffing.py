"""Carry what you know from one build of a program to the next.

Drivers and DLLs ship in many versions. Names, summaries and structure work done on version 1 should not be lost when
version 2 arrives. This module matches functions between two builds from position-independent *fingerprints* and then
transfers names and summaries to the functions it is sure about.

Workflow (the fingerprint of a program is read through the bridge, so each build is opened on its own):

    python -m bridge.diffing export --attach 127.0.0.1:9876 -o v1.json      # with v1 open
    python -m bridge.diffing export --attach 127.0.0.1:9876 -o v2.json      # with v2 open
    python -m bridge.diffing match v1.json v2.json -o matches.json
    python -m bridge.diffing apply matches.json --old v1.json --attach 127.0.0.1:9876 [--dry-run]   # with v2 open

Matching is conservative: exact code, then unique strings/imports, then a fuzzy score that must clearly beat the runner-up,
then propagation along the call graph from matches already made. Every match carries a confidence and the reason for it.
Pure Python, no Ghidra.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import naming as N
from . import protocol as P

SKETCH = 32  # bottom-k sketch size of the instruction 3-gram set
FORMAT = 1


# ---- fingerprints (computed from a function's mnemonic sequence) ------------------------------------------------------


def sketch(mnemonics: list[str], k: int = SKETCH) -> list[int]:
    """The k smallest hashes of the 3-grams of the instruction sequence: a compact summary two similar functions share."""
    if len(mnemonics) < 3:
        grams = [" ".join(mnemonics)] if mnemonics else []
    else:
        grams = {" ".join(mnemonics[i : i + 3]) for i in range(len(mnemonics) - 2)}
    hashes = sorted({int.from_bytes(hashlib.blake2b(g.encode(), digest_size=6).digest(), "big") for g in grams})
    return hashes[:k]


def mnemonic_hash(mnemonics: list[str]) -> str:
    return hashlib.blake2b("\n".join(mnemonics).encode(), digest_size=10).hexdigest()


def fingerprint(address: int, name: str, size: int, mnemonics: list[str], imports: list[str], strings: list[str],
                callees: list[int], thunk: bool = False) -> dict:
    return {
        "address": f"0x{address:08x}", "name": name, "size": size, "thunk": thunk, "ninstr": len(mnemonics),
        "hash": mnemonic_hash(mnemonics), "sketch": sketch(mnemonics),
        "imports": sorted(set(imports)), "strings": sorted(set(s[:80] for s in strings))[:40],
        "callees": [f"0x{c:08x}" for c in callees],
    }


def make_export(program: dict, rows: list[dict], notes: list[dict]) -> dict:
    return {"format": FORMAT, "program": program, "functions": rows,
            "notes": {n["address"]: n["text"] for n in notes if n.get("kind") == "summary" and n.get("address")}}


# ---- matching --------------------------------------------------------------------------------------------------------


@dataclass
class Match:
    old: str
    new: str
    confidence: float
    method: str

    def to_dict(self) -> dict:
        return {"old": self.old, "new": self.new, "confidence": round(self.confidence, 3), "method": self.method}


def _jaccard(a: set, b: set) -> float:
    if not a and not b:
        return 0.0
    return len(a & b) / len(a | b)


def _size_ratio(a: int, b: int) -> float:
    return min(a, b) / max(a, b) if a and b else 0.0


def match_functions(old: dict, new: dict, min_score: float = 0.62, margin: float = 0.08, min_instr: int = 6) -> list[Match]:
    """Match functions of two exports one-to-one. ``old`` and ``new`` are exports as made by make_export."""
    O = {f["address"]: f for f in old["functions"] if not f.get("thunk")}
    Nw = {f["address"]: f for f in new["functions"] if not f.get("thunk")}
    matches: dict[str, Match] = {}
    used_new: set[str] = set()

    def add(o: str, n: str, conf: float, method: str) -> bool:
        if o in matches or n in used_new or o not in O or n not in Nw:
            return False
        matches[o] = Match(o, n, conf, method)
        used_new.add(n)
        return True

    # 1. identical code (same instruction sequence and size), unique on both sides
    by_hash_o, by_hash_n = defaultdict(list), defaultdict(list)
    for a, f in O.items():
        if f["ninstr"] >= min_instr:
            by_hash_o[(f["hash"], f["size"])].append(a)
    for a, f in Nw.items():
        if f["ninstr"] >= min_instr:
            by_hash_n[(f["hash"], f["size"])].append(a)
    for key, olds in by_hash_o.items():
        news = by_hash_n.get(key, [])
        if len(olds) == 1 and len(news) == 1:
            add(olds[0], news[0], 1.0, "identical code")

    # 2. the same distinctive strings and imports, unique on both sides
    def signature(f: dict) -> tuple | None:
        strings, imports = tuple(f["strings"]), tuple(f["imports"])
        if len(strings) >= 2 or (strings and imports):
            return (strings, imports)
        return None
    sig_o, sig_n = defaultdict(list), defaultdict(list)
    for a, f in O.items():
        if a not in matches and signature(f):
            sig_o[signature(f)].append(a)
    for a, f in Nw.items():
        if a not in used_new and signature(f):
            sig_n[signature(f)].append(a)
    for key, olds in sig_o.items():
        news = sig_n.get(key, [])
        if len(olds) == 1 and len(news) == 1 and _size_ratio(O[olds[0]]["size"], Nw[news[0]]["size"]) > 0.5:
            add(olds[0], news[0], 0.9, "same strings and imports")

    # 3. fuzzy: instruction sketch, imports, strings and size; the best candidate must clearly beat the second
    inv: dict[int, list[str]] = defaultdict(list)
    for a, f in Nw.items():
        if a not in used_new:
            for h in f["sketch"]:
                inv[h].append(a)

    def score(fo: dict, fn: dict) -> float:
        so, sn = set(fo["sketch"]), set(fn["sketch"])
        return (0.5 * _jaccard(so, sn) + 0.2 * _jaccard(set(fo["imports"]), set(fn["imports"]))
                + 0.2 * _jaccard(set(fo["strings"]), set(fn["strings"])) + 0.1 * _size_ratio(fo["size"], fn["size"]))

    cands: list[tuple[float, float, str, str]] = []
    for a, f in O.items():
        if a in matches or f["ninstr"] < min_instr:
            continue
        votes = Counter(n for h in f["sketch"] for n in inv.get(h, ()))
        scored = sorted(((score(f, Nw[n]), n) for n, _ in votes.most_common(8)), reverse=True)
        if scored and scored[0][0] >= min_score:
            second = scored[1][0] if len(scored) > 1 else 0.0
            if scored[0][0] - second >= margin:
                cands.append((scored[0][0], scored[0][0] - second, a, scored[0][1]))
    for s, _, a, n in sorted(cands, reverse=True):
        add(a, n, min(0.89, s), "similar code")

    # 4. propagate along calls: the callees (and callers) of matched functions, paired when there is only one sensible choice
    callers_o, callers_n = defaultdict(list), defaultdict(list)
    for a, f in O.items():
        for c in f["callees"]:
            callers_o[c].append(a)
    for a, f in Nw.items():
        for c in f["callees"]:
            callers_n[c].append(a)
    changed = True
    rounds = 0
    while changed and rounds < 8:
        changed, rounds = False, rounds + 1
        for o, m in list(matches.items()):
            conf = m.confidence * 0.85
            if conf < 0.5:
                continue
            for lo, ln in ((O[o]["callees"], Nw[m.new]["callees"]), (callers_o.get(o, []), callers_n.get(m.new, []))):
                ro = [x for x in lo if x in O and x not in matches]
                rn = [x for x in ln if x in Nw and x not in used_new]
                if len(ro) == 1 and len(rn) == 1 and _size_ratio(O[ro[0]]["size"], Nw[rn[0]]["size"]) > 0.4:
                    changed |= add(ro[0], rn[0], conf, "neighbour of a matched function")
                elif ro and len(ro) == len(rn) and len(lo) == len(ln):
                    # equally many callees in the same order: pair by position when the sizes agree
                    pairs = [(a, b) for a, b in zip(lo, ln) if a in O and b in Nw and a not in matches and b not in used_new]
                    if all(_size_ratio(O[a]["size"], Nw[b]["size"]) > 0.6 for a, b in pairs) and len(pairs) == len(ro):
                        for a, b in pairs:
                            changed |= add(a, b, conf * 0.9, "callee at the same position")
    return sorted(matches.values(), key=lambda m: m.old)


# ---- carrying names over ---------------------------------------------------------------------------------------------


def plan_transfer(old: dict, new: dict, matches: list[Match], min_confidence: float = 0.8) -> list[dict]:
    """Which names and summaries to carry to the new build: only real names, only onto still-unnamed functions."""
    O = {f["address"]: f for f in old["functions"]}
    Nw = {f["address"]: f for f in new["functions"]}
    out = []
    for m in matches:
        if m.confidence < min_confidence:
            continue
        fo, fn = O.get(m.old), Nw.get(m.new)
        if fo is None or fn is None or N.is_auto_name(fo["name"]) or not N.is_auto_name(fn["name"]):
            continue
        out.append({"address": m.new, "name": fo["name"], "summary": old.get("notes", {}).get(m.old), "confidence": m.confidence,
                    "method": m.method, "from": m.old})
    return out


def apply_transfer(caller: Any, plan: list[dict], dry_run: bool = False, source: str = "agent-auto") -> dict:
    done, failed, taken = 0, [], set()
    for item in plan:
        if dry_run:
            done += 1
            continue
        try:
            caller.call("rename_function", {"function": item["address"], "new_name": item["name"], "source": source, "only_if_unnamed": True})
            if item.get("summary"):
                caller.call("note_save", {"text": item["summary"], "address": item["address"], "kind": "summary"})
            caller.call("set_comment", {"address": item["address"], "kind": "plate", "source": source,
                                        "text": f"Carried over from the previous build ({item['from']}; {item['method']}, confidence {item['confidence']:.2f})."})
            done += 1
        except P.BridgeError as e:
            failed.append({"address": item["address"], "name": item["name"], "reason": e.message})
    return {"applied": done, "failed": failed, "dry_run": dry_run}


# ---- command line ----------------------------------------------------------------------------------------------------


def export_program(caller: Any, page: int = 400) -> dict:
    info = caller.call("program_info", {})
    rows: list[dict] = []
    offset = 0
    while True:
        res = caller.call("function_fingerprints", {"offset": offset, "limit": page})
        rows.extend(res["functions"])
        offset += res["count"]
        if not res["count"] or offset >= res["total"]:
            break
    notes: list[dict] = []
    off = 0
    while True:
        res = caller.call("notes_list", {"offset": off, "limit": 200})
        notes.extend(res.get("notes", []))
        off += len(res.get("notes", []))
        if not res.get("notes") or off >= res.get("total", 0):
            break
    return make_export({"name": info.get("name"), "format": info.get("format"), "image_base": info.get("image_base")}, rows, notes)


def _caller(args: argparse.Namespace):
    from .mcp_server import TcpCaller

    host, _, port = args.attach.rpartition(":")
    return TcpCaller(host or "127.0.0.1", int(port))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="bridge.diffing", description="Match functions between two builds and carry names over")
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("export", help="write the open program's function fingerprints")
    e.add_argument("--attach", required=True, metavar="HOST:PORT")
    e.add_argument("-o", "--output", required=True)
    m = sub.add_parser("match", help="match the functions of two exports")
    m.add_argument("old")
    m.add_argument("new")
    m.add_argument("-o", "--output", required=True)
    m.add_argument("--min-score", type=float, default=0.62)
    a = sub.add_parser("apply", help="rename unnamed functions of the open program from the matches")
    a.add_argument("matches")
    a.add_argument("--old", required=True, help="the old build's export")
    a.add_argument("--new", help="the new build's export (default: taken from the open program)")
    a.add_argument("--attach", required=True, metavar="HOST:PORT")
    a.add_argument("--min-confidence", type=float, default=0.8)
    a.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)
    try:
        if args.cmd == "export":
            exp = export_program(_caller(args))
            Path(args.output).write_text(json.dumps(exp), encoding="utf-8")
            print(f"wrote {len(exp['functions'])} fingerprints to {args.output}")
        elif args.cmd == "match":
            old, new = (json.loads(Path(p).read_text(encoding="utf-8")) for p in (args.old, args.new))
            ms = match_functions(old, new, args.min_score)
            Path(args.output).write_text(json.dumps([x.to_dict() for x in ms], indent=1), encoding="utf-8")
            by = Counter(x.method for x in ms)
            print(f"matched {len(ms)} of {len(old['functions'])} old functions " + "(" + ", ".join(f"{v} {k}" for k, v in by.items()) + ")")
        else:
            old = json.loads(Path(args.old).read_text(encoding="utf-8"))
            caller = _caller(args)
            new = json.loads(Path(args.new).read_text(encoding="utf-8")) if args.new else export_program(caller)
            ms = [Match(x["old"], x["new"], x["confidence"], x["method"]) for x in json.loads(Path(args.matches).read_text(encoding="utf-8"))]
            plan = plan_transfer(old, new, ms, args.min_confidence)
            res = apply_transfer(caller, plan, args.dry_run)
            print(f"{'would rename' if args.dry_run else 'renamed'} {res['applied']} functions; {len(res['failed'])} failed")
            for f in res["failed"][:10]:
                print(f"  {f['address']} {f['name']}: {f['reason']}")
    except (OSError, ValueError, KeyError, P.BridgeError) as ex:
        print(f"error: {ex.message if isinstance(ex, P.BridgeError) else ex}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
