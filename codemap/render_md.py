"""MAP.md: the map as text, for people and for AI assistants to load as context."""
import os
from collections import Counter, defaultdict

SKIP_ROLES = ("test", "doc", "config")


def _children(nodes):
    kids = defaultdict(list)
    for node in nodes.values():
        if node.get("parent"):
            kids[node["parent"]].append(node["id"])
    return kids


def _dir_stats(nodes):
    stats = defaultdict(lambda: [0, 0])
    for node in nodes.values():
        if node["kind"] != "file":
            continue
        parent = node["parent"]
        while parent:
            stats[parent][0] += 1
            stats[parent][1] += node["loc"]
            parent = nodes[parent]["parent"]
    return stats


def _note(node):
    """The model's summary of a node, with who wrote it and any doubt about it; '' when there is none."""
    if not node.get("summary"):
        return ""
    flags = "".join(f", {f}" for f in node.get("summary_flags", []))
    return f"{node['summary']} _[{node.get('summary_model') or 'model'}{flags}]_"


def _describe(node, nodes, kids):
    """One line about a file: its docstring or heading, else its main symbols."""
    if node.get("doc"):
        return node["doc"]
    names = [nodes[c]["name"] for c in kids.get(node["id"], []) if nodes[c]["kind"] in ("class", "component", "function")]
    return ("defines " + ", ".join(names[:5]) + (", ..." if len(names) > 5 else "")) if names else ""


def render_markdown(graph, max_lines=700):
    nodes = graph["nodes"]
    kids = _children(nodes)
    dstats = _dir_stats(nodes)
    stats = graph["stats"]
    lines = []
    summarised = sum(1 for n in nodes.values() if n.get("summary"))

    lines += [f"# {graph['repo']}: code map", "",
              f"Generated {graph['generated']} by codemap. The structure below was read from the code "
              f"(Python through `ast`, other languages through "
              f"{'Universal Ctags' if graph['tooling'].get('ctags') else 'pattern matching, which is coarser'}). "
              f"{'Summaries were written by a model and are marked.' if summarised else 'No model summaries yet.'}", ""]
    overview = _note(nodes["d:."])
    if overview:
        lines += ["## Overview", "", overview, ""]
    lines += ["## Size", "", "| Language | Files | Lines |", "|---|---:|---:|"]
    for lang, count in sorted(stats["files_by_lang"].items(), key=lambda kv: -graph["stats"]["loc_by_lang"].get(kv[0], 0)):
        lines.append(f"| {lang} | {count} | {stats['loc_by_lang'].get(lang, 0)} |")
    edges = stats["edges"]
    conf = stats.get("call_confidence", {})
    lines += ["", f"{stats['symbols']} symbols; {edges.get('imports', 0)} import edges, {edges.get('calls', 0)} call edges "
              f"({conf.get('exact', 0)} exact, {conf.get('likely', 0)} likely, {conf.get('guess', 0)} guessed), "
              f"{edges.get('inherits', 0)} inheritance edges. Call edges exist for Python only.", ""]

    # Stack
    ext = Counter()
    for pkgs in graph["externals"].values():
        ext.update(set(pkgs))
    if graph["manifests"] or ext:
        lines += ["## Stack", ""]
        for path, manifest in sorted(graph["manifests"].items()):
            deps = manifest["deps"]
            label = manifest.get("name") or path
            lines.append(f"- `{path}` ({manifest['kind']}{', ' + label if label != path else ''}): "
                         + (", ".join(deps[:18]) + (f", ... (+{len(deps) - 18})" if len(deps) > 18 else "") if deps else "no dependencies listed"))
        if ext:
            lines.append("- Most imported third-party packages: " + ", ".join(f"{n} ({c})" for n, c in ext.most_common(15)))
        lines.append("")

    # Layout
    lines += ["## Layout", ""]
    shallow = 3 if stats["files"] > 60 else 4

    def walk_dirs(dir_id, depth):
        for child in sorted(kids.get(dir_id, []), key=lambda c: nodes[c]["name"]):
            node = nodes[child]
            if node["kind"] != "dir":
                continue
            count, loc = dstats[child]
            lines.append(f"{'  ' * depth}- `{node['name']}/`: {count} files, {loc} lines"
                         + (f". {_note(node)}" if node.get("summary") else ""))
            if depth + 1 < shallow:
                walk_dirs(child, depth + 1)

    root_files = [c for c in kids.get("d:.", []) if nodes[c]["kind"] == "file"]
    lines.append(f"- `{graph['repo']}/`: {dstats['d:.'][0]} files, {dstats['d:.'][1]} lines"
                 + (f" ({len(root_files)} at the top level)" if root_files else ""))
    walk_dirs("d:.", 1)
    lines.append("")

    # Entry points and routes
    entries = [n for n in nodes.values() if n["kind"] == "file" and n["role"].split(" ")[0] in ("entry", "page", "api", "layout")]
    routes = [n for n in nodes.values() if n["kind"] not in ("dir", "file") and n.get("role")]
    if entries or routes:
        lines += ["## Entry points and routes", ""]
        for n in sorted(entries, key=lambda n: n["path"])[:40]:
            lines.append(f"- `{n['path']}`: {n['role']}")
        if routes:
            lines.append("Route paths are relative to the router's prefix.")
        for n in sorted(routes, key=lambda n: (n["path"], n["line"]))[:40]:
            lines.append(f"- `{n['path']}:{n['line']}` `{n['name']}`: {n['role']}")
        lines.append("")

    # Key files
    central = sorted((n for n in nodes.values() if n["kind"] == "file" and n.get("imported_by")),
                     key=lambda n: -n["imported_by"])[:15]
    if central:
        lines += ["## Most depended-on files", "", "Imported by the most other files; changing these affects the most code.", ""]
        for n in central:
            lines.append(f"- `{n['path']}`: imported by {n['imported_by']}. {_describe(n, nodes, kids)}".rstrip())
        lines.append("")

    # Directory-level dependencies
    def dir_at(path, depth):
        parts = path.split("/")
        return "/".join(parts[:depth]) if len(parts) > depth else "/".join(parts[:-1])

    cross = Counter()
    for e in graph["edges"]:
        if e["k"] != "imports":
            continue
        a, b = nodes[e["s"]]["path"], nodes[e["d"]]["path"]
        da, db = dir_at(a, 2), dir_at(b, 2)
        if da != db:
            cross[(da or ".", db or ".")] += 1
    if cross:
        lines += ["## How the parts connect", "", "Import edges between directories (two levels deep), most frequent first.", ""]
        for (a, b), count in cross.most_common(15):
            lines.append(f"- `{a}` -> `{b}`: {count}")
        lines.append("")

    # Files and symbols
    lines += ["## Files and their symbols", "",
              "Source files by directory, most depended-on first; tests, docs and configs are listed at the end of each directory.", ""]
    def file_lines(n):
        out = [f"- `{n['path']}` ({n['lang']}, {n['loc']} lines"
               + (f", imported by {n['imported_by']}" if n.get("imported_by") else "")
               + (f", {n['role']}" if n["role"] else "") + ")"
               + (f": {n['doc']}" if n.get("doc") else "")]
        if n.get("summary"):
            out[0] += f". {_note(n)}"
        symbols = [nodes[c] for c in kids.get(n["id"], [])]
        for s in symbols[:8]:
            extra = f" {s['sig']}" if s.get("sig") else ""
            doc = f": {s['doc']}" if s.get("doc") else ""
            if s.get("summary"):
                doc += f" {_note(s)}" if doc else f": {_note(s)}"
            where = f"at {s['addr']}, {s.get('size', '?')} bytes" if s.get("addr") else f"line {s['line']}"
            out.append(f"  - {s['kind']} `{s['name']}{extra}` ({where}){doc}")
        if len(symbols) > 8:
            out.append(f"  - ... {len(symbols) - 8} more")
        return out

    by_dir = defaultdict(list)
    for n in nodes.values():
        if n["kind"] == "file":
            by_dir[n["parent"]].append(n)
    truncated = False
    for dir_id in sorted(by_dir, key=lambda d: nodes[d]["path"]):
        group = sorted(by_dir[dir_id], key=lambda n: (n["role"] in SKIP_ROLES or n["lang"] in ("markdown", "config"),
                                                      -n.get("imported_by", 0), n["path"]))
        header = f"### `{nodes[dir_id]['path']}/`" if dir_id != "d:." else "### top level"
        block = [header, ""]
        for n in group:
            block += file_lines(n)
        block.append("")
        if len(lines) + len(block) > max_lines and len(lines) > 40:
            truncated = True
            break
        lines += block
    if truncated:
        lines.append(f"_(listing cut at about {max_lines} lines; `graph.json` and `map.html` have everything)_")
    return "\n".join(lines).rstrip() + "\n"
