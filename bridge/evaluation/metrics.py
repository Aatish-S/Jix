"""Scoring: per-function grades, aggregates, calibration, and a paired comparison of two runs."""

from __future__ import annotations

import random
from dataclasses import dataclass
from typing import Any

from .. import naming as N

GRADES = ("exact", "equivalent", "partial", "related", "wrong")
RANK = {"abstained": -1, "wrong": 0, "related": 1, "partial": 2, "equivalent": 3, "exact": 4}
CORRECT = ("exact", "equivalent")
DEPTH_BUCKETS = (("leaf (0)", 0, 0), ("1", 1, 1), ("2-3", 2, 3), ("4+", 4, 10**9))
SIZE_BUCKETS = (("<64 B", 0, 63), ("64-255 B", 64, 255), ("256-1023 B", 256, 1023), ("1 KB+", 1024, 10**12))
CONF_BINS = ((0.0, 0.5), (0.5, 0.7), (0.7, 0.85), (0.85, 1.0001))
BOOTSTRAP = 1000


@dataclass
class Item:
    address: int
    truth: str
    pred: str | None  # None = no answer (abstained, failed or skipped)
    confidence: float = 0.0
    depth: int = 0
    size: int = 0
    status: str = ""  # the annotator's status for it, for the report

    def grade(self) -> str:
        return "abstained" if not self.pred else N.score_name(self.pred, self.truth).grade


def _mean(xs: list[float]) -> float:
    return sum(xs) / len(xs) if xs else 0.0


def _rate(k: int, n: int) -> float:
    return k / n if n else 0.0


def credit(item: Item) -> float:
    g = item.grade()
    return 0.0 if g == "abstained" else N.GRADE_CREDIT[g]


def _bucket_stats(items: list[Item], key, buckets) -> dict:
    out = {}
    for label, lo, hi in buckets:
        sel = [i for i in items if lo <= key(i) <= hi]
        if sel:
            grades = [i.grade() for i in sel]
            out[label] = {"n": len(sel), "accuracy": round(_rate(sum(g in CORRECT for g in grades), len(sel)), 4),
                          "mean_credit": round(_mean([credit(i) for i in sel]), 4),
                          "answered": round(_rate(sum(g != "abstained" for g in grades), len(sel)), 4)}
    return out


def bootstrap_ci(values: list[float], seed: int = 1, n: int = BOOTSTRAP) -> tuple[float, float]:
    if not values:
        return (0.0, 0.0)
    rng = random.Random(seed)
    k = len(values)
    means = sorted(_mean([values[rng.randrange(k)] for _ in range(k)]) for _ in range(n))
    return (round(means[int(0.025 * n)], 4), round(means[int(0.975 * n) - 1], 4))


def evaluate(items: list[Item], examples: int = 10) -> dict:
    n = len(items)
    graded = [(i, i.grade()) for i in items]
    counts = {g: 0 for g in (*GRADES, "abstained")}
    for _, g in graded:
        counts[g] += 1
    answered = n - counts["abstained"]
    correct = counts["exact"] + counts["equivalent"]
    credits = [credit(i) for i in items]
    f1s = [N.score_name(i.pred, i.truth).f1 if i.pred else 0.0 for i in items]
    cal = []
    ece = 0.0
    for lo, hi in CONF_BINS:
        sel = [(i, g) for i, g in graded if i.pred and lo <= i.confidence < hi]
        if sel:
            acc = _rate(sum(g in CORRECT for _, g in sel), len(sel))
            mean_conf = _mean([i.confidence for i, _ in sel])
            cal.append({"range": f"{lo:.2f}-{min(hi, 1.0):.2f}", "n": len(sel), "accuracy": round(acc, 4), "mean_confidence": round(mean_conf, 4)})
            ece += len(sel) / max(1, answered) * abs(acc - mean_conf)
    wrong_confident = sorted(((i, g) for i, g in graded if g in ("wrong", "related") and i.confidence >= 0.7),
                             key=lambda t: -t[0].confidence)[:examples]
    best = [(i, g) for i, g in graded if g == "exact"][:examples]
    return {
        "n": n,
        "answered": answered,
        "coverage": round(_rate(answered, n), 4),
        "grades": counts,
        "accuracy": round(_rate(correct, n), 4),  # exact or equivalent, abstentions count as misses
        "accuracy_answered": round(_rate(correct, answered), 4),  # of the names it dared to give
        "lenient_accuracy": round(_rate(correct + counts["partial"], n), 4),
        "mean_credit": round(_mean(credits), 4),
        "mean_credit_ci95": bootstrap_ci(credits),
        "mean_f1": round(_mean(f1s), 4),
        "by_depth": _bucket_stats(items, lambda i: i.depth, DEPTH_BUCKETS),
        "by_size": _bucket_stats(items, lambda i: i.size, SIZE_BUCKETS),
        "calibration": cal,
        "ece": round(ece, 4),
        "confident_mistakes": [_row(i, g) for i, g in wrong_confident],
        "exact_matches": [_row(i, g) for i, g in best],
        "items": [_row(i, g) for i, g in graded],
    }


def _row(i: Item, grade: str) -> dict:
    return {"address": f"0x{i.address:08x}", "truth": i.truth, "pred": i.pred, "confidence": round(i.confidence, 3),
            "grade": grade, "depth": i.depth, "size": i.size, "status": i.status}


def compare(a: dict, b: dict, seed: int = 1) -> dict:
    """Paired comparison of two reports over the functions they share (``a`` is the baseline, ``b`` the candidate)."""
    ia = {r["address"]: r for r in a["items"]}
    ib = {r["address"]: r for r in b["items"]}
    shared = sorted(set(ia) & set(ib))
    improved = [x for x in shared if RANK[ib[x]["grade"]] > RANK[ia[x]["grade"]]]
    regressed = [x for x in shared if RANK[ib[x]["grade"]] < RANK[ia[x]["grade"]]]

    def cr(r: dict) -> float:
        return 0.0 if r["grade"] == "abstained" else N.GRADE_CREDIT[r["grade"]]
    diffs = [cr(ib[x]) - cr(ia[x]) for x in shared]
    mean_diff = _mean(diffs)
    lo, hi = bootstrap_ci(diffs, seed)
    verdict = "no clear difference"
    if shared and lo > 0:
        verdict = "candidate is better"
    elif shared and hi < 0:
        verdict = "candidate is worse"
    keys = ("coverage", "accuracy", "accuracy_answered", "lenient_accuracy", "mean_credit", "mean_f1", "ece")
    return {
        "shared_functions": len(shared),
        "only_in_baseline": len(set(ia) - set(ib)),
        "only_in_candidate": len(set(ib) - set(ia)),
        "metrics": {k: {"baseline": a.get(k), "candidate": b.get(k), "delta": round((b.get(k) or 0) - (a.get(k) or 0), 4)} for k in keys},
        "mean_credit_diff": round(mean_diff, 4),
        "mean_credit_diff_ci95": [lo, hi],
        "verdict": verdict,
        "improved": len(improved),
        "regressed": len(regressed),
        "regressions": [{"address": x, "truth": ia[x]["truth"], "before": ia[x]["pred"], "after": ib[x]["pred"],
                         "from": ia[x]["grade"], "to": ib[x]["grade"]} for x in regressed[:25]],
        "improvements": [{"address": x, "truth": ia[x]["truth"], "before": ia[x]["pred"], "after": ib[x]["pred"],
                          "from": ia[x]["grade"], "to": ib[x]["grade"]} for x in improved[:25]],
    }


def items_from_report(report: dict) -> list[Item]:
    return [Item(int(r["address"], 16), r["truth"], r["pred"], r.get("confidence", 0.0), r.get("depth", 0), r.get("size", 0), r.get("status", ""))
            for r in report["items"]]


def strip_for_ci(report: dict, keys: tuple = ("items",)) -> dict:
    return {k: v for k, v in report.items() if k not in keys}


def threshold_curve(items: list[Item], steps: int = 10) -> list[dict[str, Any]]:
    """What if only names above a confidence cut-off were used? (coverage vs accuracy-of-answered trade-off)"""
    out = []
    for k in range(steps):
        t = k / steps
        sel = [i for i in items if i.pred and i.confidence >= t]
        ok = sum(i.grade() in CORRECT for i in sel)
        out.append({"min_confidence": round(t, 2), "coverage": round(_rate(len(sel), len(items)), 4), "precision": round(_rate(ok, len(sel)), 4)})
    return out
