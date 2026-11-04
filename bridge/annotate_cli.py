"""Run batch annotation from the command line (no window): name and summarise the unnamed functions of a program.

    python -m bridge.annotate_cli --attach 127.0.0.1:9876 --llm-model qwen2.5-coder-14b --max-functions 200
    python -m bridge.annotate_cli --workspace D:\\bins --program driver.dll --llm-model qwen3:8b --llm-dialect ollama --dry-run -o proposals.json

With --attach it works on the program open in a running Jix window (or bridge); otherwise it starts Ghidra itself. --dry-run
proposes names without changing anything. A resume file (--state) lets a stopped run continue where it left off.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
import threading
from pathlib import Path

from . import protocol as P
from .annotate_service import llm_from_params
from .autoannotate import AnnotateConfig, Annotator


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="bridge.annotate_cli", description=__doc__.split("\n\n")[0])
    ap.add_argument("--attach", metavar="HOST:PORT")
    ap.add_argument("--workspace", type=Path)
    ap.add_argument("--program", type=Path)
    ap.add_argument("--ghidra-dir")
    ap.add_argument("--project-dir", type=Path)
    ap.add_argument("--llm-model", required=True)
    ap.add_argument("--llm-dialect", choices=("ollama", "openai"), default="openai")
    ap.add_argument("--llm-host", default="127.0.0.1")
    ap.add_argument("--llm-port", type=int, default=0)
    ap.add_argument("--llm-ctx", type=int, default=0)
    ap.add_argument("--max-functions", type=int, default=0, help="0 = all")
    ap.add_argument("--min-size", type=int, default=16)
    ap.add_argument("--min-confidence", type=float, default=0.35)
    ap.add_argument("--time-limit", type=float, default=0.0, help="seconds, 0 = none")
    ap.add_argument("--name-mode", choices=("auto", "unnamed", "obfuscated", "all"), default="auto",
                    help="which names count as unnamed: FUN_xxxx only, minified ones too (Android/DEX), or everything; auto picks")
    ap.add_argument("--include-named", action="store_true", help="also rename functions that already have a real name")
    ap.add_argument("--variables", action="store_true", help="also rename parameters and locals")
    ap.add_argument("--no-comments", action="store_true")
    ap.add_argument("--dry-run", action="store_true", help="propose only, change nothing")
    ap.add_argument("--state", type=Path, help="resume file: continue a stopped run")
    ap.add_argument("-o", "--output", type=Path, help="write the full result (every proposal) as JSON")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, stream=sys.stderr, format="%(asctime)s %(levelname)-7s %(name)s: %(message)s")
    try:
        llm = llm_from_params({"model": args.llm_model, "dialect": args.llm_dialect, "host": args.llm_host, "port": args.llm_port,
                               "num_ctx": args.llm_ctx})
        cfg = AnnotateConfig(max_functions=args.max_functions, min_size=args.min_size, min_confidence=args.min_confidence,
                             time_limit_s=args.time_limit, include_named=args.include_named, name_mode=args.name_mode, variables=args.variables,
                             comments=not args.no_comments, apply=not args.dry_run,
                             state_path=str(args.state) if args.state else None)
        manager = None
        if args.attach:
            from .mcp_server import TcpCaller

            host, _, port = args.attach.rpartition(":")
            caller = TcpCaller(host or "127.0.0.1", int(port))
        else:
            from .mcp_server import build_local

            ns = argparse.Namespace(ghidra_dir=args.ghidra_dir, project_dir=args.project_dir, no_analyze=False, program=args.program,
                                    workspace=args.workspace)
            caller, manager = build_local(ns)
        cancel = threading.Event()

        def progress(p: dict) -> None:
            if p.get("done") and p["done"] % 5 == 0:
                print(f"  {p['done']}/{p.get('total')}  renamed {p.get('renamed', 0)}, proposed {p.get('proposed', 0)}, "
                      f"abstained {p.get('abstained', 0)}, failed {p.get('failed', 0)}", file=sys.stderr)
        try:
            info = caller.call("program_info", {})
            res = Annotator(caller, llm, cfg, on_progress=progress, cancel=cancel, program_name=str(info.get("name", ""))).run()
        except KeyboardInterrupt:
            cancel.set()
            print("interrupted: what was done so far is kept (and can be undone)", file=sys.stderr)
            return 130
        finally:
            if manager is not None:
                manager.close()
    except (ValueError, P.BridgeError, OSError) as e:
        print(f"error: {e.message if isinstance(e, P.BridgeError) else e}", file=sys.stderr)
        return 2
    c = res["counts"]
    print(f"{res['stopped']}: {c['renamed']} renamed, {c['proposed']} proposed, {c['abstained']} abstained, {c['failed']} failed, "
          f"{c['skipped']} skipped in {res['elapsed_s']} s; {res['model_usage']['requests']} model requests")
    if args.output:
        args.output.write_text(json.dumps(res, indent=1), encoding="utf-8")
        print(f"full result: {args.output}")
    return 0 if c["failed"] == 0 or c["renamed"] + c["proposed"] > 0 else 1


if __name__ == "__main__":
    sys.exit(main())
