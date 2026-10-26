"""Tiny smoke-test client:  python tools_client.py [--port 9876] decompile main
                         python tools_client.py list --filter Print
"""

import argparse
import json
import socket
import sys


def call(host, port, method, params):
    with socket.create_connection((host, port), timeout=120) as s:
        s.sendall(json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode() + b"\n")
        return json.loads(s.makefile("rb").readline())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=9876)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("info")
    ls = sub.add_parser("list")
    ls.add_argument("--filter")
    ls.add_argument("--limit", type=int, default=50)
    d = sub.add_parser("decompile")
    d.add_argument("target", help="hex address (0x...) or function name")
    a = ap.parse_args()

    if a.cmd == "info":
        r = call(a.host, a.port, "program_info", {})
    elif a.cmd == "list":
        p = {"limit": a.limit}
        if a.filter:
            p["filter"] = a.filter
        r = call(a.host, a.port, "list_functions", p)
    else:
        key = "address" if a.target.lower().startswith("0x") else "name"
        r = call(a.host, a.port, "decompile", {key: a.target})

    if "error" in r:
        print("ERROR:", r["error"], file=sys.stderr)
        return 1
    res = r["result"]
    print(res["code"] if a.cmd == "decompile" else json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
