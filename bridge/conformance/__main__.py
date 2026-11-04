"""python -m bridge.conformance {run | list | compare}"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .. import protocol as P
from ..annotate_service import llm_from_params
from ..llm_client import DIALECT_OLLAMA
from . import score as S
from .agent import Runner
from .scenarios import BY_ID, SCENARIOS


def _llm(args: argparse.Namespace, prefix: str):
    g = lambda k, d=None: getattr(args, f"{prefix}_{k}", d)  # noqa: E731
    return llm_from_params({"model": g("model"), "dialect": g("dialect", "openai"), "host": g("host", "127.0.0.1"), "port": g("port", 0),
                            "timeout_s": 600, "max_tokens": args.max_tokens, "think": None if g("think", "default") == "default" else g("think") == "on"})


def run(args: argparse.Namespace) -> int:
    llm = _llm(args, "llm")
    tool_llm = _llm(args, "tool") if args.tool_model else None
    runner = Runner(llm, llm.cfg.dialect, args.edits, max_tokens=args.max_tokens, temperature=args.temperature, tool_llm=tool_llm,
                    tool_dialect=tool_llm.cfg.dialect if tool_llm else "openai")
    chosen = [BY_ID[i] for i in args.scenario] if args.scenario else SCENARIOS
    results = []
    for rep in range(args.repeats):
        for sc in chosen:
            tr = runner.run(sc, args.driver)
            r = S.run_result(tr)
            results.append(r)
            print(f"  [{rep + 1}/{args.repeats}] {sc.id:<15} {'pass' if r['passed'] else 'FAIL'}  {'; '.join(r['reasons'])[:110]}", file=sys.stderr)
    report = {"config": {"model": args.llm_model, "tool_model": args.tool_model, "driver": args.driver, "repeats": args.repeats, "edits": args.edits,
                         "temperature": args.temperature, "dialect": args.llm_dialect},
              "aggregate": S.aggregate(results), "results": results}
    j, m = S.write(report, args.output, args.name)
    a = report["aggregate"]
    print(f"passed {S.pct(a['pass_rate'])} of {a['runs']} runs; valid arguments {S.pct(a['schema_ok_rate'])}; {S.verdict(a)}\nreport: {m}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="bridge.conformance", description="Can a model drive Jix's tools?")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="run the scenarios against a model server")
    r.add_argument("--llm-model", required=True)
    r.add_argument("--llm-dialect", choices=("ollama", "openai"), default="openai")
    r.add_argument("--llm-host", default="127.0.0.1")
    r.add_argument("--llm-port", type=int, default=8088)
    r.add_argument("--llm-think", choices=("default", "on", "off"), default="default", help="Qwen3-style thinking switch (llama-server)")
    r.add_argument("--driver", choices=("single", "split"), default="single", help="split: a planner without tools plus a tool-call model")
    r.add_argument("--tool-model", help="the tool-call model for --driver split")
    r.add_argument("--tool-dialect", choices=("ollama", "openai"), default="openai")
    r.add_argument("--tool-host", default="127.0.0.1")
    r.add_argument("--tool-port", type=int, default=8089)
    r.add_argument("--tool-think", choices=("default", "on", "off"), default="off")
    r.add_argument("--repeats", type=int, default=3)
    r.add_argument("--scenario", action="append", choices=sorted(BY_ID), help="only this scenario (repeatable)")
    r.add_argument("--edits", choices=("none", "safe", "all"), default="safe")
    r.add_argument("--temperature", type=float, default=0.3)
    r.add_argument("--max-tokens", type=int, default=1024, help="reply limit per model turn (thinking models need more, or --llm-think off)")
    r.add_argument("-o", "--output", default="conformance-out")
    r.add_argument("--name", default="conformance")
    r.set_defaults(fn=run)
    ls = sub.add_parser("list", help="list the scenarios")
    ls.set_defaults(fn=lambda a: [print(f"{s.id:<15} [{', '.join(s.tags)}] {s.title}") for s in SCENARIOS] and 0)
    c = sub.add_parser("compare", help="compare two conformance.json files")
    c.add_argument("a")
    c.add_argument("b")
    c.add_argument("--fail-on-regression", action="store_true")
    c.set_defaults(fn=lambda a: _compare(a))
    args = ap.parse_args(argv)
    try:
        return args.fn(args) or 0
    except (ValueError, OSError, P.BridgeError) as e:
        print(f"error: {e.message if isinstance(e, P.BridgeError) else e}", file=sys.stderr)
        return 2


def _compare(a: argparse.Namespace) -> int:
    ra, rb = (json.loads(Path(p).read_text(encoding="utf-8")) for p in (a.a, a.b))
    c = S.compare(ra, rb)
    print(S.compare_markdown(c, Path(a.a).stem, Path(a.b).stem))
    return 1 if a.fail_on_regression and c["regressions"] else 0


if __name__ == "__main__":
    sys.exit(main())
