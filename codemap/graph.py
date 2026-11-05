"""Builds the map's graph: nodes (directories, files, symbols) and edges (imports, calls, inherits).

Every edge carries a confidence: "exact" (resolved through imports or local scope), "likely" (resolved
through a receiver such as self or an imported class) or "guess" (the called name is unique in the repo).
Nothing is added that the parsers did not find.
"""
import builtins
import json
import os
import re
import sys
import time
from collections import Counter, defaultdict

from . import cparse, jsparse, pyparse, walk
from .ctags_util import find_ctags, run_ctags

VERSION = 1
RANK = {"exact": 3, "likely": 2, "guess": 1}
COMMON = frozenset("""get set add append extend update items keys values pop remove clear copy format join split strip
read write close open run start stop send put delete post patch find index count sort reverse insert load save dump
dumps loads encode decode lower upper replace startswith endswith render execute call apply init setup main test
info debug warning error exception log print next iter len str int float bool list dict""".split())
BUILTIN_NAMES = frozenset(dir(builtins))


def _dir_of(path):
    return os.path.dirname(path).replace(os.sep, "/")


class PythonResolver:
    """Resolves Python imports and calls to files and symbols of the repo."""

    def __init__(self, py_paths):
        self.files = set(py_paths)
        self.index = defaultdict(list)          # dotted suffix -> [(path, prefix)]
        for path in py_paths:
            parts = path[:-3].split("/") if path.endswith(".py") else path[:-4].split("/")
            if parts[-1] == "__init__":
                parts = parts[:-1]
            for start in range(len(parts)):
                self.index[".".join(parts[start:])].append((path, "/".join(parts[:start])))

    def absolute(self, name, from_path):
        """(path, confidence) for an absolute module name imported from `from_path`, or None."""
        if name.split(".")[0] in sys.stdlib_module_names:
            return None          # a repo file named like a standard module is not what `import json` means
        candidates = self.index.get(name, [])
        base = _dir_of(from_path)
        near = [(len(prefix), path) for path, prefix in candidates
                if prefix == "" or base == prefix or base.startswith(prefix + "/")]
        if near:
            return max(near)[1], "exact"
        if "." in name and len(candidates) == 1:
            return candidates[0][0], "likely"
        return None

    def relative(self, level, module, from_path):
        base = _dir_of(from_path)
        for _ in range(level - 1):
            base = _dir_of(base) if base else ""
        parts = [p for p in module.split(".") if p]
        joined = "/".join(([base] if base else []) + parts)
        for candidate in (joined + ".py", (joined + "/__init__.py") if joined else "__init__.py"):
            if candidate in self.files:
                return candidate
        return None


def build_graph(root, excludes=(), use_ctags=True, log=lambda message: None):
    root = os.path.abspath(root)
    started = time.time()
    paths = walk.walk_repo(root, excludes)
    files = set(paths)
    texts = {}
    for path in paths:
        texts[path] = walk.read_text(os.path.join(root, path))
    log(f"{len(paths)} files found")

    ctags = find_ctags() if use_ctags else None
    tags = {}
    if ctags:
        groups = (("typescript", (".ts", ".mts", ".cts"), None), ("typescript", (".tsx",), "TypeScript"),
                  ("javascript", (".js", ".mjs", ".cjs"), None), ("javascript", (".jsx",), "JavaScript"),
                  ("c", (".c", ".h"), None))
        for lang, exts, force in groups:
            group = [p for p in paths if walk.language_of(p) == lang and p.lower().endswith(exts)
                     and texts[p] is not None]
            if group:
                tags.update(run_ctags(ctags, root, group, force))
        log(f"ctags: symbols for {len(tags)} files")

    nodes, edges = {}, {}
    nodes["d:."] = {"id": "d:.", "kind": "dir", "name": os.path.basename(root) or root, "path": ".", "parent": None}

    def add_dir_chain(path):
        parent = "d:."
        nodes.setdefault("d:.", {"id": "d:.", "kind": "dir", "name": os.path.basename(root) or root,
                                 "path": ".", "parent": None})
        current = ""
        for part in _dir_of(path).split("/") if _dir_of(path) else []:
            current = f"{current}/{part}" if current else part
            node_id = f"d:{current}"
            nodes.setdefault(node_id, {"id": node_id, "kind": "dir", "name": part, "path": current,
                                       "parent": parent})
            parent = node_id
        return parent

    def add_edge(source, target, kind, confidence="exact", count=1):
        if source == target and kind != "calls":
            return
        key = (source, target, kind)
        old = edges.get(key)
        if old is None:
            edges[key] = {"s": source, "d": target, "k": kind, "c": confidence, "n": count}
        else:
            old["n"] += count
            if RANK[confidence] > RANK[old["c"]]:
                old["c"] = confidence

    parsed = {}
    externals = {}
    by_name = defaultdict(list)
    for path in paths:
        if walk.language_of(path) == "c":
            by_name[os.path.basename(path)].append(path)
    aliases = jsparse.AliasResolver(root)

    for path in paths:
        lang = walk.language_of(path)
        text = texts[path]
        parent = add_dir_chain(path)
        node = {"id": f"f:{path}", "kind": "file", "name": os.path.basename(path), "path": path, "parent": parent,
                "lang": lang, "loc": 0, "hash": None, "role": walk.role_of(path, lang), "doc": "", "error": None}
        nodes[node["id"]] = node
        if text is None:
            node["error"] = "unreadable (binary or over the size limit)"
            continue
        node["loc"] = walk.line_count(text)
        node["hash"] = walk.file_hash(text)
        result = None
        if lang == "python":
            result = pyparse.parse_python(text)
            node["doc"] = _module_doc(text)
        elif lang in ("typescript", "javascript"):
            result = jsparse.parse_js(text, path, files, aliases, tags.get(path, []) if ctags else None)
        elif lang == "c":
            result = cparse.parse_c(text, path, files, by_name, tags.get(path, []) if ctags else None)
        elif lang == "markdown":
            node["doc"] = _markdown_summary(text)
        if result is None:
            continue
        node["error"] = result.get("error")
        parsed[path] = result
        if result.get("externals"):
            externals[path] = result["externals"]
        for symbol in sorted(result["symbols"], key=lambda s: s["line"]):
            symbol_id = f"s:{path}::{symbol['qual']}"
            parent_id = f"s:{path}::{symbol['parent']}" if symbol.get("parent") else node["id"]
            if parent_id not in nodes and parent_id != node["id"]:
                parent_id = node["id"]
            nodes[symbol_id] = {"id": symbol_id, "kind": symbol["kind"], "name": symbol["name"], "path": path,
                                "parent": parent_id, "line": symbol["line"], "end": symbol["end"],
                                "sig": symbol["sig"], "doc": symbol["doc"], "role": symbol.get("route", ""),
                                "lang": lang}
        for target in result.get("imports", []):
            if isinstance(target, str):
                add_edge(node["id"], f"f:{target}", "imports")

    _link_python(paths, parsed, nodes, add_edge, externals)

    # Where a symbol ends: the line before the next sibling starts, when the parser did not say.
    by_file = defaultdict(list)
    for n in nodes.values():
        if n["kind"] not in ("dir", "file"):
            by_file[n["path"]].append(n)
    for items in by_file.values():
        items.sort(key=lambda n: n["line"])
        for current, following in zip(items, items[1:]):
            if current["end"] <= current["line"] and following["line"] > current["line"]:
                current["end"] = following["line"] - 1

    incoming = Counter(e["d"] for e in edges.values() if e["k"] == "imports")
    for node_id, count in incoming.items():
        if node_id in nodes:
            nodes[node_id]["imported_by"] = count

    manifests = _manifests(root, paths, texts)
    langs = Counter(n["lang"] for n in nodes.values() if n["kind"] == "file")
    loc = Counter()
    for n in nodes.values():
        if n["kind"] == "file":
            loc[n["lang"]] += n["loc"]
    edge_list = sorted(edges.values(), key=lambda e: (e["k"], e["s"], e["d"]))
    return {
        "version": VERSION, "repo": os.path.basename(root) or root, "root": root,
        "generated": time.strftime("%Y-%m-%dT%H:%M:%S"), "seconds": round(time.time() - started, 1),
        "tooling": {"ctags": ctags or None, "python": "ast"},
        "stats": {"files": sum(langs.values()), "dirs": sum(1 for n in nodes.values() if n["kind"] == "dir"),
                  "symbols": sum(1 for n in nodes.values() if n["kind"] not in ("dir", "file")),
                  "files_by_lang": dict(langs), "loc_by_lang": dict(loc),
                  "edges": dict(Counter(e["k"] for e in edge_list)),
                  "call_confidence": dict(Counter(e["c"] for e in edge_list if e["k"] == "calls")),
                  "parse_errors": sum(1 for n in nodes.values() if n["kind"] == "file" and n.get("error"))},
        "nodes": nodes, "edges": edge_list, "externals": externals, "manifests": manifests,
    }


# ---- Python linking -----------------------------------------------------------------------------------------


def _link_python(paths, parsed, nodes, add_edge, externals):
    py_paths = [p for p in paths if p in parsed and walk.language_of(p) == "python"]
    resolver = PythonResolver(py_paths)
    top_level, methods, by_name = {}, {}, defaultdict(list)
    for path in py_paths:
        for symbol in parsed[path]["symbols"]:
            sid = f"s:{path}::{symbol['qual']}"
            if symbol["parent"] is None:
                top_level.setdefault(path, {})[symbol["name"]] = sid
            elif symbol["kind"] == "method":
                methods.setdefault((path, symbol["parent"]), {})[symbol["name"]] = sid
            by_name[symbol["name"]].append(sid)

    bindings = {}
    for path in py_paths:
        table = {}
        for record in parsed[path]["imports"]:
            if record["kind"] == "import":
                hit = resolver.absolute(record["module"], path)
                if not hit:
                    _note_external(externals, path, record["module"])
                if hit:
                    add_edge(f"f:{path}", f"f:{hit[0]}", "imports", hit[1])
                    table[record["asname"] or record["module"]] = {"type": "module", "path": hit[0]}
                continue
            if record["level"]:
                module_path = resolver.relative(record["level"], record["module"], path)
                module_conf = "exact"
            else:
                hit = resolver.absolute(record["module"], path) if record["module"] else None
                module_path, module_conf = hit if hit else (None, "exact")
                if not hit and record["module"]:
                    _note_external(externals, path, record["module"])
            if module_path:
                add_edge(f"f:{path}", f"f:{module_path}", "imports", module_conf)
            for name, asname in record["names"]:
                if name == "*":
                    continue
                sub = None
                if record["level"]:
                    sub = resolver.relative(record["level"], ".".join(x for x in (record["module"], name) if x), path)
                elif record["module"]:
                    found = resolver.absolute(f"{record['module']}.{name}", path)
                    sub = found[0] if found else None
                if sub:
                    add_edge(f"f:{path}", f"f:{sub}", "imports", module_conf)
                    table[asname or name] = {"type": "module", "path": sub}
                elif module_path:
                    table[asname or name] = {"type": "name", "path": module_path, "name": name}
        bindings[path] = table

    def find_top(path, name, depth=0):
        """The top-level symbol `name` of a module, following re-exports like `from .x import name`."""
        if name in top_level.get(path, {}):
            return top_level[path][name]
        binding = bindings.get(path, {}).get(name)
        if binding and binding["type"] == "name" and depth < 3:
            return find_top(binding["path"], binding["name"], depth + 1)
        return None

    def find_class_and_path(path, name, depth=0):
        if f"s:{path}::{name}" in nodes and nodes[f"s:{path}::{name}"]["kind"] == "class":
            return path, name
        binding = bindings.get(path, {}).get(name)
        if binding and binding["type"] == "name" and depth < 3:
            return find_class_and_path(binding["path"], binding["name"], depth + 1)
        return None

    def method_of(path, class_name, method, seen=None):
        """A method on a class, looking through its resolvable base classes."""
        found = methods.get((path, class_name), {}).get(method)
        if found:
            return found
        seen = seen or set()
        if (path, class_name) in seen:
            return None
        seen.add((path, class_name))
        for base in parsed[path]["bases"].get(class_name, []):
            target = find_class_and_path(path, base.split(".")[-1]) if "." not in base else None
            if target:
                hit = method_of(target[0], target[1], method, seen)
                if hit:
                    return hit
        return None

    def resolve(path, scope, kind, base, name):
        table = bindings[path]
        if kind == "name":
            if name in top_level.get(path, {}):
                return top_level[path][name], "exact"
            binding = table.get(name)
            if binding and binding["type"] == "name":
                hit = find_top(binding["path"], binding["name"])
                if hit:
                    return hit, "exact"
            return None
        class_name = scope.rsplit(".", 1)[0] if scope and "." in scope else None
        if base in ("self", "cls") and class_name:
            hit = method_of(path, class_name, name)
            if hit:
                return hit, "likely"
        if base:
            binding = table.get(base)
            if binding and binding["type"] == "module":
                hit = find_top(binding["path"], name)
                if hit:
                    return hit, "exact"
            elif binding and binding["type"] == "name":
                target = find_class_and_path(binding["path"], binding["name"])
                if target:
                    hit = method_of(target[0], target[1], name)
                    if hit:
                        return hit, "likely"
            elif base in top_level.get(path, {}):
                hit = method_of(path, base, name)
                if hit:
                    return hit, "likely"
        if name not in COMMON and name not in BUILTIN_NAMES and len(by_name.get(name, [])) == 1:
            return by_name[name][0], "guess"
        return None

    for path in py_paths:
        file_id = f"f:{path}"
        for (scope, kind, base, name), count in parsed[path]["calls"].items():
            source = f"s:{path}::{scope}" if scope else file_id
            if source not in nodes:
                source = file_id
            hit = resolve(path, scope, kind, base, name)
            if hit:
                add_edge(source, hit[0], "calls", hit[1], count)
        for class_name, bases in parsed[path]["bases"].items():
            for base in bases:
                short = base.split(".")[-1]
                hit = None
                if "." not in base:
                    hit = find_top(path, base)
                    hit = (hit, "exact") if hit else None
                else:
                    head = base.rsplit(".", 1)[0]
                    binding = bindings[path].get(head)
                    if binding and binding["type"] == "module":
                        found = find_top(binding["path"], short)
                        hit = (found, "exact") if found else None
                if hit and hit[0] in nodes:
                    add_edge(f"s:{path}::{class_name}", hit[0], "inherits", hit[1])


def _note_external(externals, path, module):
    top = module.split(".")[0]
    if top and top not in sys.stdlib_module_names and top != "__future__":
        found = externals.setdefault(path, [])
        if top not in found:
            found.append(top)


# ---- small readers ------------------------------------------------------------------------------------------


def _module_doc(text):
    import ast
    try:
        doc = ast.get_docstring(ast.parse(text))
    except (SyntaxError, ValueError, RecursionError):
        return ""
    return pyparse._first_line(doc)


def _markdown_summary(text):
    heading = ""
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("#"):
            heading = stripped.lstrip("# ").strip()
            break
    return heading[:160]


def _manifests(root, paths, texts):
    out = {}
    for path in paths:
        name = os.path.basename(path).lower()
        text = texts.get(path)
        if not text:
            continue
        if name == "package.json":
            try:
                data = json.loads(text)
            except ValueError:
                continue
            if isinstance(data, dict):
                deps = sorted(set(data.get("dependencies") or {}) | set(data.get("devDependencies") or {}))
                out[path] = {"kind": "npm", "name": data.get("name", ""), "description": data.get("description", ""),
                             "scripts": sorted(data.get("scripts") or {}), "deps": deps}
        elif name == "requirements.txt":
            deps = []
            for line in text.splitlines():
                line = line.split("#")[0].strip()
                if line and not line.startswith("-"):
                    deps.append(re.split(r"[<>=!~\[;\s]", line, maxsplit=1)[0].lower())
            out[path] = {"kind": "pip", "deps": sorted(set(d for d in deps if d))}
        elif name == "pyproject.toml":
            try:
                import tomllib
                data = tomllib.loads(text)
            except Exception:
                continue
            deps = [re.split(r"[<>=!~\[;\s]", d, maxsplit=1)[0].lower() for d in (data.get("project", {}).get("dependencies") or [])]
            deps += [k.lower() for k in (data.get("tool", {}).get("poetry", {}).get("dependencies") or {}) if k != "python"]
            out[path] = {"kind": "pip", "name": data.get("project", {}).get("name", ""), "deps": sorted(set(deps))}
    return out
