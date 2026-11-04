"""Analyze a whole folder of programs unattended: for each one, an overview, optionally a batch of AI annotations, and a report.

    python -m bridge.batch --workspace D:\\drivers --out batch-out
    python -m bridge.batch --workspace D:\\drivers --out batch-out --annotate 100 --llm-model qwen3-8b --llm-port 8088

Writes <out>\\<program>.overview.txt, <program>.report.md (with --annotate, after the annotation) and an index.md that ranks the
programs by what deserves a look first. One program failing (a file Ghidra cannot read) never stops the rest. A resume file per
program means a stopped run continues where it left off.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from pathlib import Path
from typing import Any, Callable

from . import overview as OV
from . import protocol as P
from .autoannotate import AnnotateConfig, Annotator
from .workspace import scan


def safe_stem(rel: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", rel).strip("_")[:120] or "program"


def attention_score(ov: dict) -> int:
    """A rough 'look here first' ranking: warnings, risky calls, and how much is still unnamed."""
    score = 3 * sum(1 for f in ov.get("findings", []) if f["level"] == "warn")
    score += min(10, ov.get("risky", {}).get("groups", 0))
    score += min(5, ov.get("functions", {}).get("unnamed", 0) // 200)
    return score


def run_batch(manager: Any, caller_factory: Callable[[Any], Any], root: Path, files: list[str], out: Path, llm: Any = None,
              annotate: int = 0, say: Callable[[str], None] = print, min_size: int = 16) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    rows: list[dict] = []
    for n, rel in enumerate(files, 1):
        stem = safe_stem(rel)
        row: dict = {"file": rel, "status": "ok", "error": ""}
        t0 = time.monotonic()
        say(f"[{n}/{len(files)}] {rel}")
        try:
            manager.open_blocking(root / rel)
            caller = caller_factory(manager)
            ov = OV.build(caller, budget_s=30)
            (out / f"{stem}.overview.txt").write_text(OV.render(ov), encoding="utf-8")
            row.update(functions=ov.get("functions", {}).get("total", 0), unnamed=ov.get("functions", {}).get("unnamed", 0),
                       warnings=sum(1 for f in ov.get("findings", []) if f["level"] == "warn"), risky=ov.get("risky", {}).get("groups", 0),
                       attention=attention_score(ov), annotated=0)
            if annotate and llm is not None:
                cfg = AnnotateConfig(max_functions=annotate, min_size=min_size, state_path=str(out / f"{stem}.annotate-state.json"))
                info = caller.call("program_info", {})
                res = Annotator(caller, llm, cfg, program_name=str(info.get("name", ""))).run()
                row["annotated"] = res["counts"]["renamed"]
                (out / f"{stem}.annotations.json").write_text(json.dumps(res, indent=1), encoding="utf-8")
            try:
                (out / f"{stem}.report.md").write_text(caller.call("report", {}).get("markdown", ""), encoding="utf-8")
            except P.BridgeError:
                pass
        except Exception as e:  # one bad file must not end the run
            row["status"], row["error"] = "failed", f"{type(e).__name__}: {e}"[:300]
            say(f"    failed: {row['error']}")
        row["seconds"] = round(time.monotonic() - t0, 1)
        rows.append(row)
    (out / "index.md").write_text(index_markdown(rows), encoding="utf-8")
    return {"programs": len(rows), "failed": sum(r["status"] == "failed" for r in rows), "rows": rows}


def index_markdown(rows: list[dict]) -> str:
    ok = sorted((r for r in rows if r["status"] == "ok"), key=lambda r: -r.get("attention", 0))
    lines = ["# Batch analysis", "", f"{len(rows)} programs, {len(rows) - len(ok)} failed. Ranked by what deserves a look first.", "",
             "| program | functions | unnamed | warnings | risky calls | annotated | seconds |", "|---|---|---|---|---|---|---|"]
    stem = safe_stem
    for r in ok:
        lines.append(f"| [{r['file']}]({stem(r['file'])}.overview.txt) | {r['functions']} | {r['unnamed']} | {r['warnings']} | {r['risky']} | "
                     f"{r['annotated']} | {r['seconds']} |")
    failed = [r for r in rows if r["status"] == "failed"]
    if failed:
        lines += ["", "## Failed", ""] + [f"- {r['file']}: {r['error']}" for r in failed]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="bridge.batch", description=__doc__.split("\n\n")[0])
    ap.add_argument("--workspace", type=Path, required=True)
    ap.add_argument("--out", type=Path, default=Path("batch-out"))
    ap.add_argument("--filter", help="only programs whose path contains this text")
    ap.add_argument("--annotate", type=int, default=0, help="also annotate up to this many functions per program (needs --llm-model)")
    ap.add_argument("--min-size", type=int, default=16)
    ap.add_argument("--llm-model")
    ap.add_argument("--llm-dialect", choices=("ollama", "openai"), default="openai")
    ap.add_argument("--llm-host", default="127.0.0.1")
    ap.add_argument("--llm-port", type=int, default=8088)
    ap.add_argument("--ghidra-dir")
    ap.add_argument("--project-dir", type=Path)
    args = ap.parse_args(argv)
    if args.annotate and not args.llm_model:
        print("error: --annotate needs --llm-model", file=sys.stderr)
        return 2
    try:
        llm = None
        if args.llm_model:
            from .annotate_service import llm_from_params

            llm = llm_from_params({"model": args.llm_model, "dialect": args.llm_dialect, "host": args.llm_host, "port": args.llm_port})
        root = args.workspace.resolve()
        rows, _ = scan(root)
        files = [r["path"] for r in rows if not args.filter or args.filter.lower() in r["path"].lower()]
        if not files:
            print("error: no program files found", file=sys.stderr)
            return 2
        from .mcp_server import build_local

        ns = argparse.Namespace(ghidra_dir=args.ghidra_dir, project_dir=args.project_dir, no_analyze=False, program=None, workspace=root)
        _, manager = build_local(ns)
        try:
            res = run_batch(manager, lambda m: _LocalCaller(m), root, files, args.out, llm, args.annotate, min_size=args.min_size)
        finally:
            manager.close()
    except (ValueError, P.BridgeError, OSError) as e:
        print(f"error: {e.message if isinstance(e, P.BridgeError) else e}", file=sys.stderr)
        return 2
    print(f"{res['programs']} programs, {res['failed']} failed. See {args.out / 'index.md'}")
    return 0 if res["failed"] < res["programs"] else 1


class _LocalCaller:
    def __init__(self, manager: Any):
        self.methods = manager.methods()

    def call(self, method: str, params: dict) -> Any:
        return self.methods[method](params)


if __name__ == "__main__":
    sys.exit(main())
