"""Reports: a JSON file for machines and diffs, a Markdown summary for people."""

from __future__ import annotations

import json
from pathlib import Path


def pct(x: float | None) -> str:
    return "-" if x is None else f"{100 * x:.1f}%"


def _table(rows: list[list[str]], header: list[str]) -> list[str]:
    out = ["| " + " | ".join(header) + " |", "|" + "|".join("---" for _ in header) + "|"]
    out += ["| " + " | ".join(r) + " |" for r in rows]
    return out


def _esc(x: object) -> str:
    return str(x if x is not None else "").replace("|", "\\|").replace("\n", " ")[:80]


def summary_block(title: str, m: dict) -> list[str]:
    g = m["grades"]
    lo, hi = m["mean_credit_ci95"]
    out = [f"### {title}", "",
           f"- functions scored: **{m['n']}**, answered: {m['answered']} (coverage {pct(m['coverage'])})",
           f"- **accuracy** (exact or equivalent name): **{pct(m['accuracy'])}**; of the names given: {pct(m['accuracy_answered'])}",
           f"- lenient accuracy (also half-right names): {pct(m['lenient_accuracy'])}",
           f"- mean credit: **{m['mean_credit']:.3f}** (95% CI {lo:.3f} to {hi:.3f}); mean token F1: {m['mean_f1']:.3f}",
           f"- calibration error (ECE): {m['ece']:.3f} (0 = confidence matches accuracy)", "",
           *_table([[k, str(g[k]), pct(g[k] / m["n"] if m["n"] else 0)] for k in ("exact", "equivalent", "partial", "related", "wrong", "abstained")],
                   ["grade", "count", "share"]), ""]
    return out


def markdown(res: dict) -> str:
    a = res["annotator"]
    p = res["program"]
    out = ["# Jix evaluation", "",
           f"Scored {p['scored']} functions of {p['functions']} (answer key: {p['truth_entries']} names, {p['matched']} matched a function; "
           f"{p['annotated_for_context']} annotated for context; {p['contaminated']} already had a real name and were left out). "
           f"Run ended: {res['stopped']}; {res['elapsed_s']} s.", ""]
    if res.get("truth_offset_used"):
        out += [f"Answer-key addresses were shifted by {res['truth_offset_used']:#x} to line up with the program.", ""]
    out += summary_block("Annotator", a)
    run = a.get("run", {})
    if run:
        u = run.get("model_usage", {})
        out += [f"Model: {u.get('requests', 0)} requests, {u.get('prompt_tokens', 0)} prompt tokens, {u.get('completion_tokens', 0)} reply tokens.", ""]
    if "baseline" in res:
        out += summary_block("No-model baseline (imports and strings only)", res["baseline"])
        c = res["comparison"]
        lo, hi = c["mean_credit_diff_ci95"]
        out += [f"### Annotator vs baseline", "",
                f"Mean credit difference **{c['mean_credit_diff']:+.3f}** (95% CI {lo:+.3f} to {hi:+.3f}): *{c['verdict']}*. "
                f"{c['improved']} functions improved, {c['regressed']} got worse.", ""]
    for title, key in (("By call depth (0 = leaf)", "by_depth"), ("By size", "by_size")):
        if a.get(key):
            out += [f"### {title}", "", *_table([[k, str(v["n"]), pct(v["accuracy"]), f"{v['mean_credit']:.3f}", pct(v["answered"])] for k, v in a[key].items()],
                                                  ["bucket", "n", "accuracy", "mean credit", "answered"]), ""]
    if a.get("calibration"):
        out += ["### Confidence calibration", "", *_table([[c["range"], str(c["n"]), pct(c["accuracy"]), f"{c['mean_confidence']:.2f}"] for c in a["calibration"]],
                                                         ["confidence", "n", "actually correct", "mean claimed"]), ""]
    if a.get("threshold_curve"):
        out += ["### Using only confident names", "", *_table([[f"{t['min_confidence']:.1f}", pct(t["coverage"]), pct(t["precision"])] for t in a["threshold_curve"]],
                                                              ["min confidence", "coverage", "precision of names used"]), ""]
    if a.get("confident_mistakes"):
        out += ["### Confident mistakes (worth reading)", "", *_table([[r["address"], _esc(r["truth"]), _esc(r["pred"]), f"{r['confidence']:.2f}"] for r in a["confident_mistakes"]],
                                                                     ["address", "real name", "proposed", "confidence"]), ""]
    if a.get("exact_matches"):
        out += ["### Exact matches", "", *_table([[r["address"], _esc(r["truth"]), f"{r['confidence']:.2f}"] for r in a["exact_matches"][:10]], ["address", "name", "confidence"]), ""]
    return "\n".join(out)


def comparison_markdown(c: dict, a_name: str = "baseline", b_name: str = "candidate") -> str:
    lo, hi = c["mean_credit_diff_ci95"]
    out = [f"# {b_name} vs {a_name}", "",
           f"Shared functions: {c['shared_functions']} (only in {a_name}: {c['only_in_baseline']}, only in {b_name}: {c['only_in_candidate']}).", "",
           f"**Verdict: {c['verdict']}.** Mean credit {c['mean_credit_diff']:+.3f} (95% CI {lo:+.3f} to {hi:+.3f}); "
           f"{c['improved']} improved, {c['regressed']} regressed.", "",
           *_table([[k, str(v["baseline"]), str(v["candidate"]), f"{v['delta']:+.4f}"] for k, v in c["metrics"].items()], ["metric", a_name, b_name, "delta"]), ""]
    if c["regressions"]:
        out += ["## Regressions", "", *_table([[r["address"], _esc(r["truth"]), _esc(r["before"]), _esc(r["after"]), f"{r['from']} → {r['to']}"] for r in c["regressions"]],
                                               ["address", "real", "before", "after", "change"]), ""]
    if c["improvements"]:
        out += ["## Improvements", "", *_table([[r["address"], _esc(r["truth"]), _esc(r["before"]), _esc(r["after"]), f"{r['from']} → {r['to']}"] for r in c["improvements"]],
                                                ["address", "real", "before", "after", "change"]), ""]
    return "\n".join(out)


def write(res: dict, out_dir: str | Path, stem: str = "eval") -> tuple[Path, Path]:
    d = Path(out_dir)
    d.mkdir(parents=True, exist_ok=True)
    j, m = d / f"{stem}.json", d / f"{stem}.md"
    j.write_text(json.dumps(res, indent=1), encoding="utf-8")
    m.write_text(markdown(res), encoding="utf-8")
    return j, m
