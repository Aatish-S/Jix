"""python -m reasoner --model <hf-id> [--compression 4bit] [--port 8808]
python -m reasoner --backend mock --mock-delay 2     (no GPU; for pipeline testing)
python -m reasoner --model <hf-id> --prepare          (download + shard once, then exit)"""

from __future__ import annotations

import argparse
import ipaddress
import logging
import sys

from .app import create_app
from .backends import AirLLMBackend, MockBackend


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="reasoner")
    ap.add_argument("--backend", choices=["airllm", "mock"], default="airllm")
    ap.add_argument("--model", default="Qwen/Qwen2.5-32B-Instruct",
                    help="HF model id. 70B works but costs minutes PER TOKEN on an 8 GB card; measure first (see README)")
    ap.add_argument("--compression", choices=["4bit", "8bit", "none"], default="4bit")
    ap.add_argument("--shards-path", help="where AirLLM stores per-layer shards (needs ~model-size of fast SSD)")
    ap.add_argument("--max-input-tokens", type=int, default=3072)
    ap.add_argument("--max-new-tokens", type=int, default=700)
    ap.add_argument("--mock-delay", type=float, default=0.0)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8808)
    ap.add_argument("--allow-remote", action="store_true")
    ap.add_argument("--prepare", action="store_true")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)-7s %(name)s: %(message)s")

    try:
        loopback = ipaddress.ip_address(args.host).is_loopback
    except ValueError:
        loopback = args.host == "localhost"
    if not loopback and not args.allow_remote:
        print(f"refusing to bind {args.host}: decompiled code must stay local (use --allow-remote to override)",
              file=sys.stderr)
        return 2

    if args.backend == "mock":
        backend = MockBackend(args.mock_delay)
    else:
        backend = AirLLMBackend(args.model, None if args.compression == "none" else args.compression,
                                args.shards_path, args.max_input_tokens)
    if args.prepare:
        backend.prepare()
        print("model prepared")
        return 0

    import uvicorn

    uvicorn.run(create_app(backend, args.max_new_tokens), host=args.host, port=args.port, log_level="info")
    return 0


if __name__ == "__main__":
    sys.exit(main())
