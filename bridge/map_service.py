"""The code map of the open program: built in the background, then browsed, searched and summarised.

``MapService`` knows nothing about Ghidra: it is given a *program source* (see codemap/binary.py), a ``decompile``
function and a ``save_note`` function, so it is tested with fakes. map_methods.py wires it to the real backend.

Long work (building the map, writing summaries) runs on background threads and only takes the backend's lock in small
pieces, so the bridge keeps answering other requests meanwhile. The map of a program is cached in
<maps folder>/<program>-<md5>/ (graph.json, summaries.json, and map.html + MAP.md after an export).
"""

from __future__ import annotations

import json
import os
import re
import sys
import threading
import time
import urllib.parse
from collections import defaultdict
from typing import Any, Callable

# `codemap` sits beside this package. The bridge is started as `python -m bridge`, which finds it through the current
# directory, but PyGhidra starts a JVM before the backend is imported and the relative '' entry may no longer point
# here, so the folder is added by absolute path.
_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from codemap import summarize as S  # noqa: E402
from codemap.binary import VERSION, BuildCancelled, build_binary_graph  # noqa: E402
from codemap.output import MAPS, write_outputs  # noqa: E402

from . import protocol as P  # noqa: E402

NOT_READY = -32004
BUSY = -32005
KINDS = ("symbols", "files", "dirs", "project")
# Seconds per summary on a 9B Q4 model (RTX 4070 laptop), plus about half a second to decompile each function.
SECONDS_EACH = {"symbol": 2.2, "class": 2.0, "file": 3.0, "dir": 4.0, "project": 7.0}
MAX_ROWS = 1000
GROUPS_SHOWN = 5
TOP_LEVEL_DOMAINS = ("com", "org", "net", "io", "sg", "de", "ru", "cn", "me", "co", "uk", "fr", "jp", "kr", "in")


def _group(path: str) -> str:
    """The vendor-level folder a path belongs to, for "what is this scope made of": com/acme, or y2 for obfuscated code."""
    parts = [p for p in path.split("/") if p]
    if not parts:
        return "."
    return "/".join(parts[:2]) if parts[0] in TOP_LEVEL_DOMAINS and len(parts) > 1 else parts[0]


def _clip(text: str | None, n: int = 160) -> str:
    text = " ".join((text or "").split())
    return text if len(text) <= n else text[: n - 1] + "…"


class MapService:
    def __init__(self, source, maps_dir: str | None = None, decompile: Callable[[str], str] | None = None,
                 save_note: Callable[[dict], Any] | None = None, categorize: Callable[[str], str] | None = None):
        self.source = source
        self.maps_dir = os.path.abspath(maps_dir or os.environ.get("JIX_MAPS_DIR") or MAPS)
        self.decompile = decompile
        self.save_note = save_note
        self.categorize = categorize
        self.lock = threading.RLock()
        self.state = "idle"                       # idle | building | ready | error
        self.error: str | None = None
        self.graph: dict | None = None
        self.built_at: str | None = None
        self.from_cache = False
        self.progress = (0, 0)
        self.stale_names = False
        self._cancel = threading.Event()
        self._thread: threading.Thread | None = None
        self.stop_flag = threading.Event()
        self.job: dict | None = None
        self.dir: str | None = None
        self._kids: dict = {}
        self._by_addr: dict = {}
        self._sources: dict = {}
        self._store: dict = {"items": {}}
        self._coverage_cache: tuple | None = None
        self._info: dict | None = None

    # ---- lifecycle -------------------------------------------------------------------------------------------
    def info(self) -> dict:
        if self._info is None:
            self._info = self.source.info()
        return self._info

    def _ensure_dir(self) -> str:
        if self.dir is None:
            info = self.info()
            name = re.sub(r"[^A-Za-z0-9._-]+", "_", str(info.get("name") or "program")).strip("_") or "program"
            self.dir = os.path.join(self.maps_dir, f"{name}-{str(info.get('key') or 'x')[:8]}")
            os.makedirs(self.dir, exist_ok=True)
        return self.dir

    @property
    def graph_path(self) -> str:
        return os.path.join(self._ensure_dir(), "graph.json")

    @property
    def store_path(self) -> str:
        return os.path.join(self._ensure_dir(), "summaries.json")

    def close(self) -> None:
        self._cancel.set()
        self.stop_flag.set()
        for thread in (self._thread, self.job and self.job.get("_thread")):
            if thread and thread.is_alive():
                thread.join(timeout=3)

    def invalidate_names(self) -> None:
        """Called after an edit: function names in the cached map may be out of date."""
        self.stale_names = True

    # ---- building --------------------------------------------------------------------------------------------
    def build(self, force: bool = False) -> dict:
        with self.lock:
            if self.state == "building":
                return self.status()
            if self.state == "ready" and not force:
                return self.status()
            if not force and self._load_cache():
                return self.status()
            self._cancel.clear()
            self.state, self.error, self.progress = "building", None, (0, 0)
            self._thread = threading.Thread(target=self._build, daemon=True, name="map-build")
            self._thread.start()
            return self.status()

    def _load_cache(self) -> bool:
        path = self.graph_path
        if not os.path.isfile(path):
            return False
        try:
            with open(path, encoding="utf-8") as handle:
                graph = json.load(handle)
        except (OSError, ValueError):
            return False
        info = self.info()
        program = graph.get("program") or {}
        if (graph.get("version") != VERSION or graph.get("kind") != "binary" or program.get("key") != info.get("key")
                or program.get("function_count") != info.get("function_count")):
            return False
        self._adopt(graph, from_cache=True)
        return True

    def _adopt(self, graph: dict, from_cache: bool) -> None:
        kids: dict = defaultdict(list)
        by_addr: dict = {}
        for node in graph["nodes"].values():
            if node.get("parent"):
                kids[node["parent"]].append(node["id"])
            if node.get("addr"):
                by_addr[int(node["addr"], 16)] = node["id"]
        order = {"dir": 0, "file": 1}
        nodes = graph["nodes"]
        for ids in kids.values():
            ids.sort(key=lambda i: (order.get(nodes[i]["kind"], 2), int(nodes[i]["addr"], 16) if nodes[i].get("addr") else 0,
                                    nodes[i]["name"].lower()))
        with self.lock:
            for cached in ("_adj_out", "_adj_in"):       # caller/callee lookups belong to the graph they were built from
                self.__dict__.pop(cached, None)
            self.graph, self._kids, self._by_addr = graph, kids, by_addr
            self._sources = S.Summarizer.sources(graph)
            self._store = S.load_store(self.store_path)
            self._coverage_cache = None
            self.built_at = graph.get("generated")
            self.from_cache = from_cache
            self.stale_names = False
            self.state, self.error = "ready", None

    def _on_progress(self, done: int, total: int) -> None:
        self.progress = (done, total)

    def _build(self) -> None:
        try:
            graph = build_binary_graph(self.source, self._on_progress, self._cancel.is_set, self.categorize)
            tmp = self.graph_path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as handle:
                json.dump(graph, handle, ensure_ascii=False, separators=(",", ":"))
            os.replace(tmp, self.graph_path)
            self._adopt(graph, from_cache=False)
        except BuildCancelled:
            with self.lock:
                self.state = "idle"
        except Exception as error:      # noqa: BLE001 - shown to the user
            with self.lock:
                self.state, self.error = "error", f"{type(error).__name__}: {error}"

    def _need_graph(self) -> dict:
        with self.lock:
            if self.state == "ready" and self.graph:
                return self.graph
            if self.state == "building":
                done, total = self.progress
                raise P.BridgeError(NOT_READY, f"the code map is still being built ({done} of about {total} functions); "
                                               "try again in a moment")
            if self.state == "error":
                raise P.BridgeError(NOT_READY, f"the code map could not be built: {self.error}")
        raise P.BridgeError(NOT_READY, "the code map has not been built yet; call build_code_map first")

    # ---- status ----------------------------------------------------------------------------------------------
    def coverage(self) -> dict:
        graph = self._need_graph()
        key = (len(self._store["items"]), id(graph))
        if self._coverage_cache and self._coverage_cache[0] == key:
            return self._coverage_cache[1]
        planner = S.Summarizer(graph, "", None, self._store, "", log=lambda m: None)
        todo = planner.plan()
        out = {"summaries": len(self._store["items"]), "targets": len(todo) + planner.stats["skipped"], "to_write": len(todo)}
        self._coverage_cache = (key, out)
        return out

    def status(self, params: dict | None = None) -> dict:
        with self.lock:
            out: dict = {"state": self.state, "error": self.error, "built_at": self.built_at, "from_cache": self.from_cache,
                         "stale_names": self.stale_names, "progress": {"done": self.progress[0], "total": self.progress[1]},
                         "program": self.info(), "dir": self.dir or self._ensure_dir()}
            graph = self.graph if self.state == "ready" else None
        if graph:
            out["stats"] = graph["stats"]
            out.update(self.coverage())
        out["job"] = self.job_snapshot() if self.job else None
        out["saved"] = os.path.isfile(self.graph_path)       # a map built earlier is on disk: loading it is instant
        return out

    # ---- browsing --------------------------------------------------------------------------------------------
    def _flags(self, node_id: str) -> list:
        item = self._store["items"].get(node_id)
        if not item:
            return []
        flags = []
        if self._sources.get(node_id) and self._sources[node_id] != item.get("src"):
            flags.append("stale")
        if item.get("grounded") is False:
            flags.append("unverified")
        return flags

    def _row(self, node: dict, summary_chars: int = 140) -> dict:
        item = self._store["items"].get(node["id"])
        row = {"id": node["id"], "kind": node["kind"], "name": node["name"], "path": node["path"]}
        if node.get("addr"):
            row.update(address=node["addr"], size=node.get("size", 0))
        if node.get("role"):
            row["role"] = node["role"]
        if node.get("library"):
            row["library"] = True
        if node["kind"] in ("dir", "file"):
            row["children"] = len(self._kids.get(node["id"], ()))
        if item:
            row["summary"] = _clip(item["text"], summary_chars)
            flags = self._flags(node["id"])
            if flags:
                row["flags"] = flags
        return row

    def children(self, params: dict) -> dict:
        graph = self._need_graph()
        node_id = P.str_param(params, "id") or "d:."
        offset = P.int_param(params, "offset", 0, 0, 1 << 31)
        limit = P.int_param(params, "limit", 200, 1, MAX_ROWS)
        node = graph["nodes"].get(node_id)
        if node is None:
            raise P.BridgeError(P.NOT_FOUND, f"no such item in the map: {node_id!r}")
        ids = self._kids.get(node_id, [])
        return {"id": node_id, "kind": node["kind"], "name": node["name"], "total": len(ids), "offset": offset,
                "children": [self._row(graph["nodes"][i]) for i in ids[offset:offset + limit]]}

    def _resolve(self, params: dict) -> dict:
        graph = self._need_graph()
        nodes = graph["nodes"]
        node_id = P.str_param(params, "id")
        if node_id:
            if node_id not in nodes:
                raise P.BridgeError(P.NOT_FOUND, f"no such item in the map: {node_id!r}")
            return nodes[node_id]
        ref = (P.str_param(params, "function") or "").strip()
        if not ref:
            raise P.BridgeError(P.INVALID_PARAMS, "give an 'id' from the map, or a 'function' (address or name)")
        is_hex = re.fullmatch(r"(0x)?[0-9a-fA-F]+", ref) is not None
        if is_hex and ref.lower().startswith("0x"):          # "0x401000" is an address, whatever else it could be
            hit = self._by_addr.get(int(ref, 16))
            if hit:
                return nodes[hit]
        exact = [n for n in nodes.values() if n["kind"] == "function" and n["name"] == ref]
        if len(exact) == 1:
            return exact[0]
        if len(exact) > 1:
            raise P.BridgeError(P.INVALID_PARAMS, f"{len(exact)} functions are called {ref!r}; use an address: " +
                                ", ".join(f"{n['addr']} ({n['path']})" for n in exact[:6]))
        if is_hex:                                          # a bare hex word that is not a function's name
            hit = self._by_addr.get(int(ref, 16))
            if hit:
                return nodes[hit]
        if ref in nodes:                                    # an id such as f:com/acme/Main or d:com/acme
            return nodes[ref]
        wanted = {ref.strip("/"), ref.replace("::", "/").replace(".", "/").strip("/")}
        for kind in ("file", "dir"):                        # a class or folder given by its path
            for n in nodes.values():
                if n["kind"] == kind and n["path"] in wanted:
                    return n
        raise P.BridgeError(P.NOT_FOUND, f"no function {ref!r} in the map; try find with part of the name")

    def node(self, params: dict) -> dict:
        graph = self._need_graph()
        node = self._resolve(params)
        out = self._row(node, 600)
        out["parent"] = node.get("parent")
        item = self._store["items"].get(node["id"])
        if item:
            out["summary_model"] = item.get("model", "")
        if node["kind"] == "function":
            out["callees"] = [self._row(graph["nodes"][i], 100) for i in self._neighbours(node["id"], True)[:30]]
            out["callers"] = [self._row(graph["nodes"][i], 100) for i in self._neighbours(node["id"], False)[:30]]
            out["callee_total"] = len(self._neighbours(node["id"], True))
            out["caller_total"] = len(self._neighbours(node["id"], False))
        else:
            ids = self._kids.get(node["id"], [])
            out["children_total"] = len(ids)
            out["children"] = [self._row(graph["nodes"][i], 100) for i in ids[:40]]
            if node["kind"] == "file" and node.get("imported_by"):
                out["called_from_other_files"] = node["imported_by"]
        return out

    def _neighbours(self, node_id: str, outgoing: bool) -> list:
        if not hasattr(self, "_adj_out"):
            out_map, in_map = defaultdict(list), defaultdict(list)
            for edge in self.graph["edges"]:
                out_map[edge["s"]].append(edge["d"])
                in_map[edge["d"]].append(edge["s"])
            self._adj_out, self._adj_in = out_map, in_map
        return (self._adj_out if outgoing else self._adj_in).get(node_id, [])

    def find(self, params: dict) -> dict:
        graph = self._need_graph()
        query = (P.str_param(params, "query", required=True) or "").strip().lower()
        kind = P.str_param(params, "kind") or "any"
        if kind not in ("any", "function", "class", "folder"):
            raise P.BridgeError(P.INVALID_PARAMS, "'kind' must be any, function, class or folder")
        limit = P.int_param(params, "limit", 25, 1, 200)
        offset = P.int_param(params, "offset", 0, 0, 1 << 31)
        wanted = {"any": ("function", "file", "dir"), "function": ("function",), "class": ("file",), "folder": ("dir",)}[kind]
        hits = []
        for node in graph["nodes"].values():
            if node["kind"] not in wanted or node["id"] == "d:.":
                continue
            hay = (node["path"] + "::" + node["name"]).lower() if node["kind"] == "function" else node["path"].lower()
            summary = self._store["items"].get(node["id"], {}).get("text", "").lower()
            if query in hay or (query in summary and len(query) > 3):
                name = node["name"].lower()
                rank = 0 if name == query else 1 if name.startswith(query) else 2 if query in name else 3
                hits.append((rank, -int(node.get("size") or node.get("loc") or 0), node["id"]))
        hits.sort()
        return {"query": query, "total": len(hits), "offset": offset,
                "results": [self._row(graph["nodes"][h[2]]) for h in hits[offset:offset + limit]]}

    def overview(self, params: dict | None = None) -> dict:
        graph = self._need_graph()
        nodes = graph["nodes"]
        root_kids = [nodes[i] for i in self._kids.get("d:.", [])]
        folders = []
        for n in root_kids:
            if n["kind"] == "dir" and not n.get("external"):
                row = self._row(n)
                row["functions"] = sum(1 for m in nodes.values() if m["kind"] == "function" and (m["path"] + "/").startswith(n["path"] + "/"))
                folders.append(row)
        busiest = sorted((n for n in nodes.values() if n["kind"] == "file" and n.get("imported_by") and not n.get("external")),
                         key=lambda n: -n["imported_by"])[:10]
        categories: dict = defaultdict(int)
        for n in nodes.values():
            if n.get("role", "").startswith("uses "):
                for c in n["role"][5:].split(", "):
                    categories[c] += 1
        root = self._row(nodes["d:."], 600)
        return {"program": graph["program"], "stats": graph["stats"], "coverage": self.coverage(), "overview": root.get("summary"),
                "folders": sorted(folders, key=lambda r: -r["functions"])[:40], "folders_total": len(folders),
                "most_called_into": [self._row(n, 100) | {"called_from_other_files": n["imported_by"]} for n in busiest],
                "behaviour": dict(sorted(categories.items(), key=lambda kv: -kv[1])), "stale_names": self.stale_names,
                "imports": {"functions": graph["stats"].get("imports", 0), "groups": graph["stats"].get("import_groups", 0)}}

    def scopes(self, params: dict | None = None) -> dict:
        """How much of the program is probably library code: what 'app code only' leaves out and keeps."""
        graph = self._need_graph()
        stats = graph["stats"]
        library = stats.get("library_functions", 0)
        return {"libraries": graph.get("libraries", []), "library_functions": library,
                "app_functions": stats["symbols"] - library, "functions": stats["symbols"]}

    def path(self, params: dict) -> dict:
        """The way from the root down to an item, with each step's position among its parent's children, so a tree
        can open to it (and fetch the right page of a big folder)."""
        graph = self._need_graph()
        node = self._resolve(params)
        nodes = graph["nodes"]
        chain, current = [], node
        while current is not None and current.get("parent"):
            siblings = self._kids.get(current["parent"], [])
            chain.append({"id": current["id"], "kind": current["kind"], "name": current["name"],
                          "index": siblings.index(current["id"]) if current["id"] in siblings else 0})
            current = nodes.get(current["parent"])
        chain.append({"id": "d:.", "kind": "dir", "name": nodes["d:."]["name"], "index": 0})
        chain.reverse()
        return {"id": node["id"], "path": chain}

    # ---- summaries -------------------------------------------------------------------------------------------
    @staticmethod
    def _options(params: dict) -> dict:
        kinds = params.get("kinds")
        if kinds is None:
            kinds = list(KINDS)
        if isinstance(kinds, str):
            kinds = [k.strip() for k in kinds.split(",") if k.strip()]
        if not isinstance(kinds, list) or not kinds or not set(kinds) <= set(KINDS):
            raise P.BridgeError(P.INVALID_PARAMS, "kinds must be a list of: " + ", ".join(KINDS))
        only = params.get("scope") or params.get("only") or None
        if only is not None and (not isinstance(only, str) or len(only) > 300 or ".." in only.split("/")):
            raise P.BridgeError(P.INVALID_PARAMS, "scope must be a folder or class path from the map, like com/acme")
        try:
            min_lines = int(params.get("min_lines", 6))
            limit = int(params["limit"]) if params.get("limit") not in (None, "", 0) else None
        except (TypeError, ValueError):
            raise P.BridgeError(P.INVALID_PARAMS, "min_lines and limit must be numbers")
        if not 0 <= min_lines <= 200 or (limit is not None and not 1 <= limit <= 100000):
            raise P.BridgeError(P.INVALID_PARAMS, "min_lines must be 0 to 200 and limit 1 to 100000")
        exclude = params.get("exclude") or []
        if (not isinstance(exclude, list) or len(exclude) > 300
                or any(not isinstance(p, str) or len(p) > 300 or ".." in p.split("/") for p in exclude)):
            raise P.BridgeError(P.INVALID_PARAMS, "exclude must be a list of folder paths from the map")
        return {"kinds": kinds, "only": only.strip("/") if only else None, "min_lines": min_lines, "limit": limit,
                "force": bool(params.get("force")), "exclude": exclude,
                "exclude_libraries": bool(params.get("exclude_libraries"))}

    @staticmethod
    def _exclusions(graph: dict, opts: dict) -> list:
        return list(opts["exclude"]) + (list(graph.get("libraries", [])) if opts["exclude_libraries"] else [])

    def plan(self, params: dict) -> dict:
        graph = self._need_graph()
        opts = self._options(params)
        planner = S.Summarizer(graph, "", None, self._store, "", log=lambda m: None, min_lines=opts["min_lines"],
                               force=opts["force"])
        todo = planner.plan(opts["only"], tuple(opts["kinds"]), self._exclusions(graph, opts))
        if opts["limit"]:
            todo = todo[:opts["limit"]]
        counts: dict = {}
        groups: dict = {}
        for kind, node_id in todo:
            counts[kind] = counts.get(kind, 0) + 1
            if kind in ("symbol", "class", "file"):
                name = _group(planner.nodes[node_id]["path"])
                groups[name] = groups.get(name, 0) + 1
        top = sorted(groups.items(), key=lambda kv: (-kv[1], kv[0]))[:GROUPS_SHOWN]
        return {"to_write": len(todo), "counts": counts, "up_to_date": planner.stats["skipped"],
                "estimate_seconds": round(sum(SECONDS_EACH[k] * n for k, n in counts.items())),
                "groups": [{"name": name, "count": n} for name, n in top], "group_count": len(groups),
                "generated_skipped": planner.stats.get("generated", 0), "retries": planner.stats.get("retries", 0)}

    def _code(self, node: dict) -> str:
        if self.decompile is None:
            return ""
        return self.decompile(node["addr"]) or ""

    def summarize(self, params: dict) -> dict:
        graph = self._need_graph()
        opts = self._options(params)
        base = params.get("base_url") or f"http://{params.get('host') or '127.0.0.1'}:{int(params.get('port') or 1234)}/v1"
        parsed = urllib.parse.urlparse(base)
        if parsed.scheme not in ("http", "https") or parsed.hostname not in S.LOOPBACK:
            raise P.BridgeError(P.INVALID_PARAMS, "the model server must be on this machine (127.0.0.1 or localhost)")
        model = params.get("model") or "auto"
        fmt = params.get("prompt_format", "auto")
        if not isinstance(model, str) or len(model) > 200 or fmt not in ("auto", "chatml", "chat"):
            raise P.BridgeError(P.INVALID_PARAMS, "bad model or prompt_format")
        with self.lock:
            if self.job and self.job["state"] == "running":
                raise P.BridgeError(BUSY, "summaries are already being written; stop them first")
            self.stop_flag.clear()
            job = {"state": "running", "started": time.time(), "finished": None, "total": 0, "done": 0, "failed": 0,
                   "skipped": 0, "unverified": 0, "eta": None, "current": "", "recent": [], "log": [], "message": ""}
            self.job = job
            thread = threading.Thread(target=self._summarize, args=(job, graph, opts, base.rstrip("/"), model, fmt),
                                      daemon=True, name="map-summaries")
            job["_thread"] = thread
            thread.start()
        return self.job_snapshot()

    def _summarize(self, job: dict, graph: dict, opts: dict, base: str, model: str, fmt: str) -> None:
        def log(message):
            with self.lock:
                job["log"].append(message)

        try:
            client = S.Client(base, model, 900, None, fmt)
            store = S.load_store(self.store_path)
            summarizer = S.Summarizer(graph, "", client, store, self.store_path, log=log, min_lines=opts["min_lines"],
                                      force=opts["force"], code_provider=self._code)
            todo = summarizer.plan(opts["only"], tuple(opts["kinds"]), self._exclusions(graph, opts))
            total = min(len(todo), opts["limit"] or len(todo))
            with self.lock:
                job.update(total=total, message=f"{client.model}: {total} to write, {summarizer.stats['skipped']} up to date")

            def progress(event):
                with self.lock:
                    if event.get("skipped"):
                        job["skipped"] += 1
                    elif event["ok"]:
                        job["done"] += 1
                        job["unverified"] += 1 if event.get("grounded") is False else 0
                    else:
                        job["failed"] += 1
                    job["eta"] = event["eta"]
                    job["current"] = f"{event['kind']} {event['label']}"
                    job["recent"].append({"kind": event["kind"], "label": event["label"], "ok": event["ok"],
                                          "text": _clip(event["text"], 300), "seconds": round(event["seconds"], 1),
                                          "grounded": event.get("grounded", True)})
                    del job["recent"][:-12]

            summarizer.run(todo, opts["limit"], progress=progress, stop=self.stop_flag.is_set)
            with self.lock:
                self._store = S.load_store(self.store_path)
                self._coverage_cache = None
                job.update(state="stopped" if self.stop_flag.is_set() else "done", finished=time.time(), eta=None,
                           message=summarizer.report())
        except Exception as error:      # noqa: BLE001
            with self.lock:
                job.update(state="error", finished=time.time(), message=f"{type(error).__name__}: {error}")

    def job_snapshot(self, params: dict | None = None) -> dict:
        with self.lock:
            if not self.job:
                return {"state": "idle"}
            snap = {k: v for k, v in self.job.items() if not k.startswith("_")}
            snap["recent"] = list(snap["recent"])
            snap["log"] = list(snap["log"][-10:])
            snap["elapsed"] = round((snap["finished"] or time.time()) - snap["started"])
            return snap

    def stop(self, params: dict | None = None) -> dict:
        self.stop_flag.set()
        if self.state == "building":
            self._cancel.set()
        return {"stopping": True}

    # ---- notes and files -------------------------------------------------------------------------------------
    def pin(self, params: dict) -> dict:
        """Copy a function's summary into the program's Jix notes (they are capped, so this is a choice)."""
        node = self._resolve(params)
        item = self._store["items"].get(node["id"])
        if node["kind"] != "function" or not item:
            raise P.BridgeError(P.INVALID_PARAMS, "only a function that has a summary can be saved as a note")
        if self.save_note is None:
            raise P.BridgeError(P.INVALID_PARAMS, "notes are not available")
        return self.save_note({"address": node["addr"], "text": item["text"][:600], "kind": "summary"})

    def export(self, params: dict | None = None) -> dict:
        graph = self._need_graph()
        directory = self._ensure_dir()
        write_outputs(json.loads(json.dumps(graph)), directory)
        files = {}
        for name in ("map.html", "MAP.md", "graph.json", "summaries.json"):
            path = os.path.join(directory, name)
            if os.path.isfile(path):
                files[name] = {"path": path, "bytes": os.path.getsize(path)}
        return {"dir": directory, "files": files}
