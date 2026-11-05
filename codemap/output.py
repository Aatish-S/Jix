"""Reading a saved graph and writing the three map files; shared by the command line and the panel."""
import json
import os
import sys

from . import summarize as summaries
from .render_html import render_html
from .render_md import render_markdown

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# Where maps are kept: CODEMAP_MAPS, else %APPDATA%\\Jix\\maps when the package lives inside Jix, else beside the tool.
MAPS = os.environ.get("CODEMAP_MAPS") or (
    os.path.join(os.environ.get("APPDATA") or os.path.expanduser("~"), "Jix", "maps")
    if os.path.isdir(os.path.join(HERE, "bridge")) else os.path.join(HERE, "maps"))


def read_graph(path):
    """The saved graph, or None after saying why it could not be read."""
    try:
        with open(path, encoding="utf-8") as handle:
            graph = json.load(handle)
        if not isinstance(graph, dict) or "nodes" not in graph or "edges" not in graph:
            raise ValueError("not a codemap graph (no nodes and edges)")
        return graph
    except (OSError, ValueError) as error:
        print(f"cannot read {path}: {error}", file=sys.stderr)
        return None


def write_outputs(graph, out):
    os.makedirs(out, exist_ok=True)
    store = summaries.load_store(os.path.join(out, "summaries.json"))
    if store["items"]:
        summaries.merge_summaries(graph, store)
    structure = json.loads(json.dumps(graph))          # graph.json stays structure only
    for node in structure["nodes"].values():
        for key in ("summary", "summary_model", "summary_flags"):
            node.pop(key, None)
    with open(os.path.join(out, "graph.json"), "w", encoding="utf-8") as handle:
        json.dump(structure, handle, ensure_ascii=False, separators=(",", ":"))
    with open(os.path.join(out, "MAP.md"), "w", encoding="utf-8") as handle:
        handle.write(render_markdown(graph))
    with open(os.path.join(out, "map.html"), "w", encoding="utf-8") as handle:
        handle.write(render_html(graph))
