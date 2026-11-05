"""py -m codemap build REPO [--out DIR]   map a repository
   py -m codemap render GRAPH.json      redraw map.html and MAP.md from a saved graph
   py -m codemap find GRAPH.json NAME   what a symbol or file is, and what touches it
   py -m codemap summarize GRAPH.json   model-written summaries from a local OpenAI-compatible server
   py -m codemap panel                  a control panel in your browser (build maps, write summaries)"""
import argparse
import json
import os
import sys

from . import summarize as summaries
from .graph import build_graph
from .output import HERE, read_graph, write_outputs


def find(graph, name):
    nodes = graph["nodes"]
    hits = [n for n in nodes.values() if n["kind"] != "dir" and (n["name"] == name or n["path"] == name
                                                                   or n["path"].endswith("/" + name))]
    if not hits:
        hits = [n for n in nodes.values() if n["kind"] != "dir" and name.lower() in n["name"].lower()][:10]
    for n in hits[:10]:
        where = f"{n['path']}:{n['line']}" if n.get("line") else n["path"]
        print(f"{n['kind']} {n['name']}{n.get('sig', '')}  [{where}]")
        if n.get("doc"):
            print(f"  {n['doc']}")
        for edge in graph["edges"]:
            if edge["s"] == n["id"]:
                print(f"  {edge['k']:8} -> {nodes[edge['d']]['path']}" +
                      (f" :: {nodes[edge['d']]['name']}" if nodes[edge['d']]["kind"] not in ("file", "dir") else "") +
                      (f"  ({edge['c']})" if edge["k"] != "imports" else ""))
            elif edge["d"] == n["id"]:
                print(f"  {edge['k']:8} <- {nodes[edge['s']]['path']}" +
                      (f" :: {nodes[edge['s']]['name']}" if nodes[edge['s']]["kind"] not in ("file", "dir") else "") +
                      (f"  ({edge['c']})" if edge["k"] != "imports" else ""))
    if not hits:
        print("nothing found")
    return 0 if hits else 1


def main(argv=None):
    parser = argparse.ArgumentParser(prog="codemap", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    build = commands.add_parser("build")
    build.add_argument("repo")
    build.add_argument("--out", help="default: maps/<repo name> beside this tool")
    build.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="skip matching files or folders")
    build.add_argument("--no-ctags", action="store_true", help="use the pattern readers even if ctags is installed")
    render = commands.add_parser("render")
    render.add_argument("graph")
    summarise = commands.add_parser("summarize")
    summarise.add_argument("graph")
    summarise.add_argument("--repo", help="the repository folder (default: the one recorded in the graph)")
    summarise.add_argument("--base-url", default="http://127.0.0.1:1234/v1", help="an OpenAI-compatible server on this machine")
    summarise.add_argument("--model", default="auto", help="model id; auto takes the first one the server lists")
    summarise.add_argument("--limit", type=int, help="stop after N summaries (a pilot run measures the speed)")
    summarise.add_argument("--only", metavar="PATH", help="only this folder or file, e.g. apps/backend")
    summarise.add_argument("--kinds", default="symbols,files,dirs,project", help="which levels to write")
    summarise.add_argument("--min-lines", type=int, default=6, help="skip undocumented symbols shorter than this")
    summarise.add_argument("--timeout", type=int, default=300)
    summarise.add_argument("--thinking", action="store_true", help="do not add /no_think for Qwen3-style models")
    summarise.add_argument("--prompt-format", choices=("auto", "chatml", "chat"), default="auto",
                           help="chatml sends raw ChatML with the thinking block closed (auto for Qwen names); "
                                "chat uses the normal chat endpoint")
    summarise.add_argument("--force", action="store_true", help="rewrite summaries that are already up to date")
    summarise.add_argument("--dry-run", action="store_true", help="say what would be written, ask nothing")
    panel = commands.add_parser("panel")
    panel.add_argument("--port", type=int, default=8780)
    panel.add_argument("--maps", help="folder holding the maps (default: maps beside this tool)")
    panel.add_argument("--no-browser", action="store_true", help="print the address instead of opening it")
    lookup = commands.add_parser("find")
    lookup.add_argument("graph")
    lookup.add_argument("name")
    args = parser.parse_args(argv)
    if args.command == "build":
        if not os.path.isdir(args.repo):
            print(f"not a folder: {args.repo}", file=sys.stderr)
            return 2
        graph = build_graph(args.repo, args.exclude, not args.no_ctags, log=lambda m: print(m, flush=True))
        out = args.out or os.path.join(HERE, "maps", graph["repo"])
        write_outputs(graph, out)
        s = graph["stats"]
        print(f"{s['files']} files, {s['symbols']} symbols, {s['edges']} in {graph['seconds']}s -> {out}")
        return 0
    if args.command == "panel":
        from . import panel as panel_module
        return panel_module.main(args.maps, args.port, not args.no_browser)
    if args.command == "summarize":
        status = 0
        try:
            status = summaries.run_cli(args, log=lambda m: print(m, flush=True))
        except (summaries.ModelError, ValueError) as error:
            print(error, file=sys.stderr)
            return 2
        except KeyboardInterrupt:
            print("stopped; what was written is saved, rerun to continue", file=sys.stderr)
            status = 130
        if not args.dry_run:
            graph = read_graph(args.graph)
            if graph is None:
                return 2
            write_outputs(graph, os.path.dirname(os.path.abspath(args.graph)))
            print("MAP.md and map.html redrawn with the summaries", flush=True)
        return status
    graph = read_graph(args.graph)
    if graph is None:
        return 2
    if args.command == "render":
        write_outputs(graph, os.path.dirname(os.path.abspath(args.graph)))
        return 0
    return find(graph, args.name)


if __name__ == "__main__":
    sys.exit(main())
