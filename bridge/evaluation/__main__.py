"""python -m bridge.evaluation  {truth | run | score | compare}   (see --help of each)

Typical use:
    # 1. the answer key, from the unstripped build
    python -m bridge.evaluation truth --file build\\driver.map -o truth.json
    # 2. run the annotator on the stripped build and score it
    python -m bridge.evaluation run --workspace D:\\bins --program driver_stripped.dll --truth truth.json ^
           --llm-model qwen2.5-coder-14b --sample 60 -o out
    # 3. after changing a prompt or switching model, compare two runs
    python -m bridge.evaluation compare out\\eval.json out2\\eval.json
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path

from .. import protocol as P
from . import metrics as M
from . import report as R
from . import runner as RN
from . import truth as T

log = logging.getLogger("bridge.evaluation")


def _caller(args: argparse.Namespace):
    from ..mcp_server import TcpCaller, build_local

    if args.attach:
        host, _, port = args.attach.rpartition(":")
        return TcpCaller(host or "127.0.0.1", int(port)), None
    ns = argparse.Namespace(ghidra_dir=args.ghidra_dir, project_dir=args.project_dir, no_analyze=False, program=args.program,
                            workspace=args.workspace)
    caller, manager = build_local(ns)
    return caller, manager


def _add_target(ap: argparse.ArgumentParser) -> None:
    ap.add_argument("--workspace", type=Path, help="folder holding the program")
    ap.add_argument("--program", type=Path, help="the program to open (inside the workspace)")
    ap.add_argument("--attach", metavar="HOST:PORT", help="use the bridge of a running Jix window (its open program)")
    ap.add_argument("--ghidra-dir")
    ap.add_argument("--project-dir", type=Path)


def cmd_truth(args: argparse.Namespace) -> int:
    if args.file:
        truth = T.load(args.file, args.format)
    else:
        caller, manager = _caller(args)
        try:
            truth = T.export_truth(caller)
        finally:
            if manager is not None:
                manager.close()
    truth = T.clean_truth(truth, args.exclude)
    Path(args.output).write_text(T.to_json(truth), encoding="utf-8")
    print(f"wrote {len(truth)} function names to {args.output}")
    return 0 if truth else 1


def cmd_run(args: argparse.Namespace) -> int:
    from ..annotate_service import llm_from_params

    llm = llm_from_params({"model": args.llm_model, "dialect": args.llm_dialect, "host": args.llm_host, "port": args.llm_port,
                           "num_ctx": args.llm_ctx, "timeout_s": args.llm_timeout})
    truth = T.clean_truth(T.load(args.truth, args.truth_format), args.exclude)
    cfg = RN.EvalConfig(sample=args.sample, seed=args.seed, min_size=args.min_size, context_depth=args.context_depth,
                        baseline=not args.no_baseline, truth_offset=int(args.truth_offset, 0),
                        annotate={"min_confidence": args.min_confidence, "max_code_lines": args.max_code_lines},
                        time_limit_s=args.time_limit)
    caller, manager = _caller(args)
    try:
        def prog(p: dict) -> None:
            if p.get("done") and p["done"] % 10 == 0:
                print(f"  {p['done']}/{p.get('total')} annotated ...", file=sys.stderr)
        res = RN.run_eval(caller, llm, truth, cfg, on_progress=prog)
    except RN.EvalError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    finally:
        if manager is not None:
            manager.close()
    j, m = R.write(res, args.output, args.name)
    a = res["annotator"]
    print(f"scored {a['n']} functions: accuracy {R.pct(a['accuracy'])} (of answered {R.pct(a['accuracy_answered'])}), coverage {R.pct(a['coverage'])}, "
          f"mean credit {a['mean_credit']:.3f}")
    if "comparison" in res:
        print(f"vs no-model baseline: {res['comparison']['verdict']} ({res['comparison']['mean_credit_diff']:+.3f})")
    print(f"report: {m}\ndata:   {j}")
    return 0


def cmd_score(args: argparse.Namespace) -> int:
    """Score predictions that were made elsewhere: {address: name | {name, confidence}}."""
    truth = T.clean_truth(T.load(args.truth, args.truth_format), args.exclude)
    raw = json.loads(Path(args.predictions).read_text(encoding="utf-8"))
    items = []
    for a, n in sorted(truth.items()):
        v = raw.get(f"0x{a:08x}", raw.get(hex(a)))
        name, conf = (v.get("name"), float(v.get("confidence", 0.5))) if isinstance(v, dict) else (v, 0.5)
        items.append(M.Item(a, n, name or None, conf))
    rep = M.evaluate(items)
    out = {"program": {"functions": 0, "truth_entries": len(truth), "matched": len(truth), "contaminated": 0, "scored": len(items), "annotated_for_context": 0},
           "annotator": rep, "stopped": "scored", "elapsed_s": 0, "truth_offset_used": 0}
    j, m = R.write(out, args.output, args.name)
    print(f"accuracy {R.pct(rep['accuracy'])}, coverage {R.pct(rep['coverage'])}, mean credit {rep['mean_credit']:.3f}\nreport: {m}")
    return 0


def cmd_compare(args: argparse.Namespace) -> int:
    a = json.loads(Path(args.baseline).read_text(encoding="utf-8"))["annotator"]
    b = json.loads(Path(args.candidate).read_text(encoding="utf-8"))["annotator"]
    c = M.compare(a, b)
    text = R.comparison_markdown(c, Path(args.baseline).stem, Path(args.candidate).stem)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
    print(text)
    return 1 if (args.fail_on_regression and c["verdict"] == "candidate is worse") else 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="bridge.evaluation", description="Measure the quality of Jix's function naming")
    sub = ap.add_subparsers(dest="cmd", required=True)

    t = sub.add_parser("truth", help="build the answer key (names by address)")
    t.add_argument("--file", help="a .json / nm output / unstripped ELF / MSVC .map (default: read an unstripped program through Ghidra)")
    t.add_argument("--format", default="auto", choices=("auto", "json", "nm", "elf", "map"))
    t.add_argument("--exclude", help="regex of names to leave out (CRT helpers ...)")
    t.add_argument("-o", "--output", default="truth.json")
    _add_target(t)
    t.set_defaults(fn=cmd_truth)

    r = sub.add_parser("run", help="annotate a stripped program in dry-run mode and score the proposals")
    _add_target(r)
    r.add_argument("--truth", required=True)
    r.add_argument("--truth-format", default="auto", choices=("auto", "json", "nm", "elf", "map"))
    r.add_argument("--truth-offset", default="0", help="added to every answer-key address (image base difference), e.g. 0x400000")
    r.add_argument("--exclude")
    r.add_argument("--sample", type=int, default=0, help="score this many functions (default: all)")
    r.add_argument("--seed", type=int, default=1)
    r.add_argument("--min-size", type=int, default=24)
    r.add_argument("--context-depth", type=int, default=2, help="also annotate this many levels of callees for context")
    r.add_argument("--min-confidence", type=float, default=0.35)
    r.add_argument("--max-code-lines", type=int, default=120)
    r.add_argument("--time-limit", type=float, default=0.0, help="seconds (0 = none)")
    r.add_argument("--no-baseline", action="store_true")
    r.add_argument("--llm-model", required=True)
    r.add_argument("--llm-dialect", choices=("ollama", "openai"), default="openai")
    r.add_argument("--llm-host", default="127.0.0.1")
    r.add_argument("--llm-port", type=int, default=0)
    r.add_argument("--llm-ctx", type=int, default=0)
    r.add_argument("--llm-timeout", type=float, default=300.0)
    r.add_argument("-o", "--output", default="eval-out")
    r.add_argument("--name", default="eval")
    r.set_defaults(fn=cmd_run)

    s = sub.add_parser("score", help="score predictions made elsewhere (JSON {address: name})")
    s.add_argument("--predictions", required=True)
    s.add_argument("--truth", required=True)
    s.add_argument("--truth-format", default="auto", choices=("auto", "json", "nm", "elf", "map"))
    s.add_argument("--exclude")
    s.add_argument("-o", "--output", default="eval-out")
    s.add_argument("--name", default="score")
    s.set_defaults(fn=cmd_score)

    c = sub.add_parser("compare", help="compare two eval.json files (baseline first)")
    c.add_argument("baseline")
    c.add_argument("candidate")
    c.add_argument("-o", "--output")
    c.add_argument("--fail-on-regression", action="store_true", help="exit 1 when the candidate is significantly worse (for CI)")
    c.set_defaults(fn=cmd_compare)

    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.WARNING, stream=sys.stderr)
    try:
        return args.fn(args)
    except (T.TruthError, P.BridgeError, ValueError, OSError) as e:
        print(f"error: {e.message if isinstance(e, P.BridgeError) else e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
