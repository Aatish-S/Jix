"""A map of a program (a disassembled binary) in the same graph format as a map of source code.

The input is a *program source*: anything with

    info()       -> {"name", "format", "language", "key", "function_count"}
    functions()  -> rows {"offset", "name", "namespace", "size", "thunk", "hash", "block",
                          "callees": [("f", entry offset) | ("x", imported name)]}
    import_library(name) -> the library an imported name comes from, or None

so the graph builder never touches Ghidra and is tested with a fake program. bridge/map_methods.py supplies the
real one.

Layout: a function's class or namespace (Java/Dex packages, C++ classes) becomes folders and a "file"; functions
without one are grouped by memory block and 64 KB address range. Imported library functions live under an
"imports" folder, one "file" per library. Edges are the program's own call graph, so they are all "exact".
"""
import re
import time
from collections import Counter, defaultdict

from .summarize import sha

VERSION = 4          # bump when the layout changes: saved maps of an older version are rebuilt

# Packages that are almost always somebody else's code in an Android or Java program. A heuristic, not a promise: it
# lets "summarise only the app's own code" be one click. Obfuscated names (y2, f5 ...) are not here and stay "app".
LIBRARY_PACKAGES = (
    "android", "androidx", "java", "javax", "dalvik", "kotlin", "kotlinx", "okhttp3", "okio", "retrofit2", "coil",
    "com/google", "com/android", "com/facebook", "com/applovin", "com/unity3d", "com/ironsource", "com/safedk",
    "com/squareup", "com/bumptech", "com/fasterxml", "com/adjust", "com/appsflyer", "com/vungle", "com/chartboost",
    "com/mbridge", "com/inmobi", "com/bytedance", "com/amazon", "com/airbnb", "com/jakewharton", "com/yandex",
    "io/grpc", "io/reactivex", "io/netty", "io/sentry", "io/michaelrocks", "org/apache", "org/jetbrains", "org/json",
    "org/intellij", "org/slf4j", "org/threeten", "org/chromium", "net/bytebuddy", "yads",
    # advertising, mediation and analytics SDKs (they are most of the named code in an ad-supported app)
    "io/bidmachine", "com/moloco", "net/pubnative", "com/adcolony", "com/explorestack", "sg/bigo", "io/appmetrica",
    "com/smaato", "com/iab", "gatewayprotocol", "com/pubmatic", "com/umeng", "com/bykv", "com/apm", "com/tapjoy",
    "com/fyber", "com/mopub", "com/startapp", "com/my/target", "com/my/tracker", "com/criteo", "com/verizon",
    "com/openx", "com/mintegral", "com/pangle", "com/tencent", "com/baidu", "com/kwad", "com/ss", "com/flurry",
    "io/bidon", "io/appodeal", "com/appodeal",
)
# Machine-written code says nothing worth a summary: protocol buffer classes and their *OrBuilder interfaces.
GENERATED_SEGMENTS = ("protobuf",)
UNNAMED = re.compile(r"^(FUN_|SUB_|sub_|thunk_FUN_|thunk_SUB_|LAB_)")
BYTES_PER_LINE = 7           # about how many bytes of code make one line of decompiled C
BUCKET_BITS = 16


class BuildCancelled(Exception):
    pass


def is_generated(path):
    """True for a class path that is protocol buffer output: a `protobuf` folder or a `...OrBuilder` interface."""
    parts = path.lower().split("/")
    return any(part.startswith(GENERATED_SEGMENTS) for part in parts[:-1]) or parts[-1].endswith("orbuilder")


def _split_namespace(namespace):
    return [part for part in re.split(r"::|\.", namespace) if part]


def _safe(part):
    return part.replace("/", "_").replace("\\", "_") or "_"


def _import_group(source, name):
    """Where an imported function is filed: its library, or for Dex programs (where the 'library' is only an
    EXTERNAL.dex-N placeholder) its Java package and class, e.g. java::lang::Object::<init> -> java/lang/Object."""
    library = source.import_library(name) or ""
    if library and not library.startswith("EXTERNAL"):
        return _safe(library)
    if "::" in name:
        return "/".join(_safe(p) for p in name.rsplit("::", 1)[0].split("::") if p) or "(unknown library)"
    return _safe(library) if library else "(unknown library)"


def build_binary_graph(source, progress=None, cancelled=None, categorize=None):
    """The map of `source`. `progress(done, total)` every few hundred functions; `cancelled()` is polled;
    `categorize(import name) -> 'network' | 'crypto' | ...` labels what a function does (optional)."""
    started = time.time()
    info = source.info()
    total = max(1, int(info.get("function_count") or 1))
    rows = []
    for row in source.functions():
        rows.append(row)
        if len(rows) % 500 == 0:
            if cancelled and cancelled():
                raise BuildCancelled()
            if progress:
                progress(len(rows), total)
    if progress:
        progress(len(rows), len(rows))

    program = info.get("name") or "program"
    nodes = {"d:.": {"id": "d:.", "kind": "dir", "name": program, "path": ".", "parent": None}}
    edges = {}

    def add_dir(path):
        """The directory node for a '/'-separated path, creating the chain."""
        parent = "d:."
        current = ""
        for part in path.split("/") if path and path != "." else []:
            current = f"{current}/{part}" if current else part
            node_id = f"d:{current}"
            if node_id not in nodes:
                nodes[node_id] = {"id": node_id, "kind": "dir", "name": part, "path": current, "parent": parent}
            parent = node_id
        return parent

    def add_file(path, **extra):
        file_id = f"f:{path}"
        if file_id not in nodes:
            directory, _, name = path.rpartition("/")
            nodes[file_id] = {"id": file_id, "kind": "file", "name": name, "path": path, "parent": add_dir(directory),
                              "lang": "binary", "loc": 0, "hash": None, "role": "", "doc": "", "error": None, **extra}
        return nodes[file_id]

    placed = {}                       # entry offset -> symbol id
    for row in rows:
        if row.get("external"):
            continue
        offset = row["offset"]
        namespace = row.get("namespace") or ""
        if namespace:
            parts = [_safe(p) for p in _split_namespace(namespace)]
            path = "/".join(parts)
        else:
            bucket = (offset >> BUCKET_BITS) << BUCKET_BITS
            path = f"{_safe(row.get('block') or 'code')}/0x{bucket:x}"
        file_node = add_file(path)
        address = f"0x{offset:x}"
        size = int(row.get("size") or 0)
        lines = max(1, size // BYTES_PER_LINE)
        name = row["name"]
        symbol_id = f"s:{path}::{name}@{address}"
        auto = bool(UNNAMED.match(name))
        nodes[symbol_id] = {"id": symbol_id, "kind": "function", "name": name, "path": path, "parent": file_node["id"],
                            "line": 1, "end": lines, "sig": "", "doc": "", "role": "thunk" if row.get("thunk") else "",
                            "lang": "binary", "addr": address, "size": size, "hash": row.get("hash") or "",
                            "auto_name": auto, "skip_summary": bool(row.get("thunk"))}
        file_node["loc"] += lines
        placed[offset] = symbol_id

    imports_dir = "imports"
    import_paths = set()              # the "files" of imported functions; they and their folders are not program code
    imported = {}
    categories = {}                   # symbol id -> set of categories of what it calls

    def import_symbol(name):
        if name not in imported:
            path = f"{imports_dir}/{_import_group(source, name)}"
            file_node = add_file(path, external=True)
            import_paths.add(path)
            symbol_id = f"s:{path}::{name}"
            nodes[symbol_id] = {"id": symbol_id, "kind": "import", "name": name, "path": path, "parent": file_node["id"],
                                "line": 1, "end": 1, "sig": "", "doc": "", "role": "", "lang": "binary", "size": 0,
                                "external": True}
            imported[name] = symbol_id
        return imported[name]

    for row in rows:
        source_id = placed.get(row["offset"])
        if source_id is None:
            continue
        for kind, ref in row.get("callees") or ():
            if kind == "f":
                target = placed.get(ref)
                if target is None:
                    continue
            else:
                target = import_symbol(ref)
                if categorize:
                    category = categorize(ref)
                    if category and category not in ("other", "unknown", "none"):
                        categories.setdefault(source_id, set()).add(category)
            if target != source_id:
                edges.setdefault((source_id, target), {"s": source_id, "d": target, "k": "calls", "c": "exact", "n": 1})

    for path in import_paths:
        parts = path.split("/")
        for depth in range(1, len(parts) + 1):
            prefix = "/".join(parts[:depth])
            for node_id in (f"d:{prefix}", f"f:{prefix}"):
                if node_id in nodes:
                    nodes[node_id]["external"] = True

    for symbol_id, found in categories.items():
        nodes[symbol_id]["role"] = ("uses " + ", ".join(sorted(found)))[:80]

    # what a file or folder is worth knowing by: functions in other files that call into it
    callers_from = defaultdict(set)
    for edge in edges.values():
        a, b = nodes[edge["s"]], nodes[edge["d"]]
        if a["path"] != b["path"]:
            callers_from[f"f:{b['path']}"].add(a["path"])
    for file_id, who in callers_from.items():
        if file_id in nodes:
            nodes[file_id]["imported_by"] = len(who)

    # a file's hash is its functions' hashes, so a changed function makes its file's summary stale
    members = defaultdict(list)
    for node in nodes.values():
        if node["kind"] == "function":
            members[node["parent"]].append(node["hash"])
    for file_id, hashes in members.items():
        nodes[file_id]["hash"] = sha(*sorted(hashes))

    libraries = []                    # the top-most library folders that exist in this program
    for prefix in LIBRARY_PACKAGES:
        if f"d:{prefix}" in nodes:
            libraries.append(prefix)
    for node in nodes.values():
        if node["kind"] in ("dir", "file", "function") and not node.get("external") and node["id"] != "d:.":
            path = node["path"]
            if any(path == p or path.startswith(p + "/") for p in libraries):
                node["library"] = True
    library_functions = sum(1 for n in nodes.values() if n["kind"] == "function" and n.get("library"))

    for node in nodes.values():
        if node["kind"] in ("file", "function") and not node.get("external") and is_generated(node["path"]):
            node["generated"] = True
            if node["kind"] == "function":
                node["skip_summary"] = True
    generated_functions = sum(1 for n in nodes.values() if n["kind"] == "function" and n.get("generated"))

    files = [n for n in nodes.values() if n["kind"] == "file" and not n.get("external")]
    edge_list = sorted(edges.values(), key=lambda e: (e["s"], e["d"]))
    return {
        "version": VERSION, "kind": "binary", "repo": program, "root": program,
        "generated": time.strftime("%Y-%m-%dT%H:%M:%S"), "seconds": round(time.time() - started, 1),
        "program": info, "tooling": {"ctags": None, "python": "ghidra"}, "libraries": libraries,
        "stats": {"files": len(files), "dirs": sum(1 for n in nodes.values() if n["kind"] == "dir"),
                  "symbols": sum(1 for n in nodes.values() if n["kind"] == "function"),
                  "imports": len(imported), "import_groups": len(import_paths),
                  "files_by_lang": {"binary": len(files)}, "loc_by_lang": {"binary": sum(n["loc"] for n in files)},
                  "edges": {"calls": len(edge_list)}, "call_confidence": {"exact": len(edge_list)}, "parse_errors": 0,
                  "thunks": sum(1 for n in nodes.values() if n.get("role") == "thunk"),
                  "library_functions": library_functions, "generated_functions": generated_functions},
        "nodes": nodes, "edges": edge_list, "externals": {}, "manifests": {},
    }
