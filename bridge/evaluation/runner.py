"""Run the annotator on a stripped program and score what it proposes against the answer key."""

from __future__ import annotations

import random
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Callable

from .. import naming as N
from .. import triage as T
from ..autoannotate import AnnotateConfig, Annotator, CallGraph, plan_order
from . import metrics as M

CATEGORY_NAME = {
    "file": "file_operation", "registry": "registry_access", "network": "network_operation", "process": "process_control",
    "memory": "memory_management", "crypto": "crypto_operation", "library": "load_library", "service/driver": "service_control",
    "anti-debug": "debugger_check", "printing": "print_operation", "com/rpc": "com_call", "string": "string_operation",
}


class EvalError(Exception):
    pass


@dataclass
class EvalConfig:
    sample: int = 0  # score this many functions (0 = every function in the answer key); chosen evenly across call depths
    seed: int = 1
    min_size: int = 24  # smaller functions are not scored (stubs and tiny wrappers carry no signal)
    context_depth: int = 2  # also annotate callees this many levels down, so the sampled functions get callee summaries
    baseline: bool = True  # also score the no-model heuristic
    exclude: str | None = None  # regex of truth names to leave out (e.g. CRT helpers)
    truth_offset: int = 0  # added to every truth address (image base differences)
    auto_offset: bool = True  # find the offset by itself when almost nothing lines up
    annotate: dict = field(default_factory=dict)  # extra AnnotateConfig fields (min_confidence, max_code_lines, ...)
    time_limit_s: float = 0.0


def heuristic_name(ctx: dict) -> str | None:
    """What a no-model tool could say from imports and strings alone: the floor an LLM must beat."""
    cats = Counter(T.categorize_import(x) for x in ctx.get("imports", []))
    cats.pop("other", None)
    if cats:
        return CATEGORY_NAME.get(cats.most_common(1)[0][0])
    for s in ctx.get("strings", []):
        words = [w for w in N.split_tokens(str(s.get("value", ""))[:60]) if w.isalpha() and len(w) > 2][:3]
        if len(words) >= 2:
            return "_".join(words)
    return None


def guess_offset(truth: dict[int, str], graph: CallGraph) -> int:
    """The shift that lines up the most truth addresses with functions in the program (0 when nothing helps)."""
    t = sorted(truth)[:40]
    g = sorted(graph.nodes)[:80]
    votes = Counter(ga - ta for ta in t for ga in g)
    best = 0
    best_hits = sum(1 for a in truth if a in graph.nodes)
    for delta, _ in votes.most_common(5):
        hits = sum(1 for a in truth if a + delta in graph.nodes)
        if hits > best_hits:
            best, best_hits = delta, hits
    return best


def choose_targets(graph: CallGraph, depth: dict[int, int], truth: dict[int, str], cfg: EvalConfig) -> list[int]:
    cands = [a for a, n in graph.nodes.items() if a in truth and N.is_auto_name(n.name) and n.size >= cfg.min_size and not n.thunk]
    cands.sort()
    if not cfg.sample or cfg.sample >= len(cands):
        return cands
    rng = random.Random(cfg.seed)
    by_bucket: dict[str, list[int]] = {}
    for a in cands:
        label = next(b[0] for b in M.DEPTH_BUCKETS if b[1] <= depth.get(a, 0) <= b[2])
        by_bucket.setdefault(label, []).append(a)
    for v in by_bucket.values():
        rng.shuffle(v)
    picked: list[int] = []
    while len(picked) < cfg.sample and any(by_bucket.values()):  # round-robin so deep functions are represented too
        for v in by_bucket.values():
            if v and len(picked) < cfg.sample:
                picked.append(v.pop())
    return sorted(picked)


def closure(graph: CallGraph, roots: list[int], levels: int) -> set[int]:
    seen = set(roots)
    frontier = list(roots)
    for _ in range(levels):
        nxt = []
        for a in frontier:
            for c in graph.nodes[a].callees:
                if c not in seen:
                    seen.add(c)
                    nxt.append(c)
        frontier = nxt
    return seen


def run_eval(caller: Any, llm: Any, truth: dict[int, str], cfg: EvalConfig | None = None,
             on_progress: Callable[[dict], None] | None = None, cancel: Any = None) -> dict:
    cfg = cfg or EvalConfig()
    started = time.monotonic()
    truth = {a + cfg.truth_offset: n for a, n in truth.items()}
    graph = CallGraph.load(caller)
    if not graph.nodes:
        raise EvalError("the program has no functions")
    plan = plan_order(graph)
    offset_used = cfg.truth_offset
    hits = sum(1 for a in truth if a in graph.nodes)
    if cfg.auto_offset and truth and hits < 0.2 * len(truth):
        d = guess_offset(truth, graph)
        if d:
            truth = {a + d: n for a, n in truth.items()}
            offset_used += d
            hits = sum(1 for a in truth if a in graph.nodes)
    if hits == 0:
        raise EvalError("none of the answer key's addresses are functions in this program. Is it the same build, and is the image "
                        "base the same? Try --truth-offset.")
    contaminated = [a for a in truth if a in graph.nodes and not N.is_auto_name(graph.nodes[a].name)]
    targets = choose_targets(graph, plan.depth, truth, cfg)
    if not targets:
        raise EvalError("no scorable functions: the program's functions already have real names (is this the stripped build?), or "
                        f"none is at least {cfg.min_size} bytes")
    only = closure(graph, targets, cfg.context_depth)

    opts = dict(cfg.annotate)
    opts.update(apply=False, comments=False, notes=False, variables=False, include_named=False,
                only=tuple(f"0x{a:08x}" for a in sorted(only)), min_size=min(cfg.min_size, opts.get("min_size", cfg.min_size)),
                time_limit_s=cfg.time_limit_s)
    ann = Annotator(caller, llm, AnnotateConfig.from_params(opts), on_progress=on_progress, cancel=cancel)
    result = ann.run()
    by_addr = {int(p["address"], 16): p for p in result["proposals"]}

    def item(a: int, pred_from: Callable[[int], tuple[str | None, float, str]]) -> M.Item:
        pred, conf, status = pred_from(a)
        return M.Item(a, truth[a], pred, conf, plan.depth.get(a, 0), graph.nodes[a].size, status)

    def from_annotator(a: int) -> tuple[str | None, float, str]:
        p = by_addr.get(a)
        if not p:
            return None, 0.0, "not reached"
        return (p.get("name") if p.get("status") == "proposed" else None), float(p.get("confidence", 0.0)), p.get("status", "")

    report = M.evaluate([item(a, from_annotator) for a in targets])
    out: dict = {
        "config": {k: v for k, v in cfg.__dict__.items()},
        "truth_offset_used": offset_used,
        "program": {"functions": len(graph.nodes), "truth_entries": len(truth), "matched": hits, "contaminated": len(contaminated),
                    "scored": len(targets), "annotated_for_context": len(only)},
        "annotator": {**report, "run": {k: v for k, v in result.items() if k != "proposals"}},
        "stopped": result["stopped"],
    }
    out["annotator"]["threshold_curve"] = M.threshold_curve([M.Item(int(r["address"], 16), r["truth"], r["pred"], r["confidence"], r["depth"], r["size"]) for r in report["items"]])
    if cfg.baseline:
        preds: dict[int, str | None] = {}
        for a in targets:
            try:
                preds[a] = heuristic_name(caller.call("analyze_function", {"function": f"0x{a:08x}", "max_lines": 10}))
            except Exception:  # a function the decompiler cannot handle is simply unanswered
                preds[a] = None
        base = M.evaluate([item(a, lambda x: (preds[x], 0.5, "heuristic")) for a in targets])
        out["baseline"] = base
        out["comparison"] = M.compare(base, report)
    out["elapsed_s"] = round(time.monotonic() - started, 1)
    return out
