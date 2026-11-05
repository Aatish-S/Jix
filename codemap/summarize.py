"""Model-written summaries for the map, bottom-up: symbols, then files, folders, and the project.

The structure never depends on a model: summaries live in `summaries.json` beside graph.json, each tagged
with the model that wrote it and a hash of what it described, so a summary whose code changed is shown as
stale and rewritten, and nothing is redone twice. A model is only asked to say what code does; it is told
to answer "unclear" otherwise, and a summary that names an identifier absent from what the model was shown
is flagged "unverified".

Talks to any OpenAI-compatible server on this machine (LM Studio's is http://127.0.0.1:1234/v1).
"""
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict

STORE_VERSION = 1
LOOPBACK = ("127.0.0.1", "localhost", "::1")
SYMBOL_KINDS = ("function", "method", "component", "interface", "enum", "type", "struct")
MAX_CODE_LINES = 120
MAX_CODE_CHARS = 6000

SYSTEM = ("You write short descriptions of code for a code map. Say what the code does, in plain words, in at most "
          "35 words. Describe only what is visible in what you are shown; do not guess about other files. "
          "If you cannot tell, answer exactly: unclear. No markdown, no lists, no preamble.")
SYSTEM_RETRY = ("You write short descriptions of code for a code map. Say what the code probably does, in plain words, "
                "in at most 35 words. A first attempt found too little to go on, so work from the names, the calls and "
                "the structure you are shown, and start with 'Probably'. Do not invent details. No markdown, no lists, "
                "no preamble.")
SYSTEM_PROJECT = ("You write the overview of a software project for a code map, in 3 to 4 plain sentences (at most 90 "
                  "words): what it is for, how it is organised, and what it is built with. Use only the material "
                  "you are given. No markdown, no lists, no preamble.")


def sha(*parts):
    h = hashlib.sha1()
    for part in parts:
        h.update(str(part).encode("utf-8", "replace"))
        h.update(b"\0")
    return h.hexdigest()[:12]


# ---- store ---------------------------------------------------------------------------------------------


def load_store(path):
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
        if isinstance(data, dict) and isinstance(data.get("items"), dict):
            data["items"] = {k: v for k, v in data["items"].items()
                             if isinstance(v, dict) and isinstance(v.get("text"), str) and v["text"].strip()}
            return data
    except (OSError, ValueError):
        pass
    return {"version": STORE_VERSION, "items": {}}


def save_store(path, store):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(store, handle, ensure_ascii=False, indent=1)
    os.replace(tmp, path)


def merge_summaries(graph, store):
    """Puts stored summaries on the graph's nodes. A summary whose source changed is kept but marked stale."""
    nodes = graph["nodes"]
    sources = Summarizer.sources(graph)
    for node_id, item in (store.get("items") or {}).items():
        node = nodes.get(node_id)
        if not node:
            continue
        node["summary"] = item["text"]
        node["summary_model"] = item.get("model", "")
        flags = []
        if sources.get(node_id) and sources[node_id] != item.get("src"):
            flags.append("stale")
        if item.get("grounded") is False:
            flags.append("unverified")
        node["summary_flags"] = flags
    return graph


# ---- the model server ----------------------------------------------------------------------------------


class ModelError(RuntimeError):
    pass


class Client:
    RETRY_DELAYS = (1, 3, 5)          # seconds before the 2nd and 3rd try, and after the last

    def __init__(self, base_url="http://127.0.0.1:1234/v1", model=None, timeout=300, no_think=None,
                 prompt_format="auto"):
        host = urllib.parse.urlparse(base_url).hostname
        if host not in LOOPBACK:
            raise ValueError(f"the model server must be on this machine (loopback), not {host!r}")
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.model = model if model and model != "auto" else self._first_model()
        self.no_think = no_think if no_think is not None else bool(re.search(r"qwen3", self.model, re.I))
        # "chatml": the prompt goes to /completions as ChatML with the thinking block already closed, which is the
        # one way to stop Qwen-style models that think whatever the chat endpoint is told. "chat": the normal endpoint.
        self.style = prompt_format if prompt_format != "auto" else (
            "chatml" if re.search(r"qwen", self.model, re.I) else "chat")

    def _first_model(self):
        try:
            with urllib.request.urlopen(self.base_url + "/models", timeout=20) as response:
                data = json.loads(response.read())
        except (OSError, ValueError) as error:
            raise ModelError(f"cannot reach the model server at {self.base_url}: {error}")
        ids = [m.get("id") for m in data.get("data", []) if m.get("id") and "embed" not in m["id"].lower()]
        if not ids:
            raise ModelError("the model server lists no models; load one first")
        return ids[0]

    def complete(self, system, user, max_tokens=120):
        """(text, completion_tokens, seconds). Raises ModelError."""
        if self.style == "chatml":
            prompt = (f"<|im_start|>system\n{system}<|im_end|>\n<|im_start|>user\n{user}<|im_end|>\n"
                      "<|im_start|>assistant\n<think>\n\n</think>\n\n")
            body = {"model": self.model, "temperature": 0, "max_tokens": max_tokens, "prompt": prompt,
                    "stop": ["<|im_end|>"]}
            path = "/completions"
        else:
            if self.no_think:
                user = "/no_think\n" + user
            body = {"model": self.model, "temperature": 0, "max_tokens": max_tokens, "stream": False,
                    "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}
            path = "/chat/completions"
        request = urllib.request.Request(self.base_url + path, data=json.dumps(body).encode(),
                                         headers={"Content-Type": "application/json"})
        started = time.monotonic()
        last = None
        for attempt in range(3):
            try:
                with urllib.request.urlopen(request, timeout=self.timeout) as response:
                    data = json.loads(response.read())
                break
            except (OSError, ValueError, urllib.error.URLError) as error:
                last = error
                time.sleep(self.RETRY_DELAYS[attempt])
        else:
            raise ModelError(f"the model server did not answer: {last}")
        try:
            choice = data["choices"][0]
            text = (choice.get("text") if self.style == "chatml" else choice["message"].get("content")) or ""
        except (KeyError, IndexError, TypeError, AttributeError):
            raise ModelError(f"unexpected reply: {str(data)[:200]}")
        text = re.sub(r"<think>.*?</think>", "", text, flags=re.S).strip()
        text = re.sub(r"^<think>.*", "", text, flags=re.S).strip()        # a thought cut off by max_tokens
        tokens = (data.get("usage") or {}).get("completion_tokens") or max(1, len(text) // 4)
        return " ".join(text.split()), tokens, time.monotonic() - started


# ---- what to summarise ---------------------------------------------------------------------------------

_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
# Names in backticks are always checked. Bare words only when they look like code: snake_case or camelCase.
# Bare PascalCase is skipped: it is mostly product names (TypeScript, SQLite, FastAPI) the code never spells out.
_MENTION = re.compile(r"`([^`\n]+)`|\b([A-Za-z]+_[A-Za-z0-9_]+|[a-z]+[A-Z][A-Za-z0-9]+)\b")


def is_unclear(text):
    return text.strip().lower().rstrip(".") == "unclear"


def grounded(text, shown):
    """False when the summary names an identifier that appears nowhere in what the model was shown."""
    known = set(_IDENT.findall(shown))
    for quoted, bare in _MENTION.findall(text):
        for name in _IDENT.findall(quoted or bare):
            if name not in known and len(name) > 2:
                return False
    return True


class Summarizer:
    def __init__(self, graph, repo_root, client, store, store_path, log=print, min_lines=6, force=False,
                 code_provider=None):
        # code_provider(node) -> text: for programs without source files (a binary's decompiled code)
        self.code_provider = code_provider
        self._code_cache = {}
        self.graph, self.nodes = graph, graph["nodes"]
        self.root = repo_root
        self.client, self.store, self.store_path = client, store, store_path
        self.log, self.min_lines, self.force = log, min_lines, force
        self.kids = defaultdict(list)
        for node in self.nodes.values():
            if node.get("parent"):
                self.kids[node["parent"]].append(node["id"])
        for ids in self.kids.values():
            ids.sort(key=lambda i: (self.nodes[i].get("line", 0), self.nodes[i]["name"]))
        self.by_file = defaultdict(list)
        for node in self.nodes.values():
            if node["kind"] not in ("dir", "file"):
                self.by_file[node["path"]].append(node)
        for items in self.by_file.values():
            items.sort(key=lambda n: (n["line"], n["name"]))
        self.calls, self.called_by = defaultdict(list), defaultdict(list)
        for edge in graph["edges"]:
            if edge["k"] == "calls" and edge["c"] != "guess":
                self.calls[edge["s"]].append(edge["d"])
                self.called_by[edge["d"]].append(edge["s"])
        self._lines = {}
        self.stats = {"done": 0, "skipped": 0, "failed": 0, "tokens": 0, "seconds": 0.0, "unverified": 0}
        self.consecutive_failures = 0

    # -- source text
    def lines_of(self, path):
        if path not in self._lines:
            try:
                with open(os.path.join(self.root, path), encoding="utf-8", errors="replace") as handle:
                    self._lines[path] = handle.read().splitlines()
            except OSError:
                self._lines[path] = []
        return self._lines[path]

    def code_of(self, node):
        if self.code_provider:
            if node["id"] not in self._code_cache:
                try:
                    text = self.code_provider(node) or ""
                except Exception as error:      # noqa: BLE001 - a function that cannot be decompiled is skipped
                    self.log(f"no code for {node['name']}: {error}")
                    text = ""
                self._code_cache[node["id"]] = "\n".join(text.splitlines()[:MAX_CODE_LINES])[:MAX_CODE_CHARS]
            return self._code_cache[node["id"]]
        end = max(node.get("end") or node["line"], node["line"])
        body = "\n".join(self.lines_of(node["path"])[node["line"] - 1:min(end, node["line"] - 1 + MAX_CODE_LINES)])
        return body[:MAX_CODE_CHARS]

    def summary_of(self, node_id):
        item = self.store["items"].get(node_id)
        return item["text"] if item and item["text"].lower().rstrip(".") != "unclear" else ""

    # -- change detection
    @staticmethod
    def sources(graph):
        """node id -> hash of what its summary describes. Symbols and files can be hashed from the graph
        alone (file hash; symbol: file hash plus its own lines), folders from their children's hashes."""
        nodes = graph["nodes"]
        out = {}
        for node in nodes.values():
            if node["kind"] == "file":
                out[node["id"]] = node.get("hash") or ""
        for node in nodes.values():
            if node["kind"] not in ("dir", "file"):
                if node.get("hash"):         # a binary's function: its own bytes, not its neighbours'
                    out[node["id"]] = sha(node["hash"], node.get("sig"))
                else:
                    out[node["id"]] = sha(out.get(f"f:{node['path']}", ""), node["line"], node.get("end"), node.get("sig"))
        children = defaultdict(list)
        for node in nodes.values():
            if node.get("parent"):
                children[node["parent"]].append(node["id"])

        def folder(node_id):
            if node_id in out:
                return out[node_id]
            parts = sorted(f"{c}:{folder(c) if nodes[c]['kind'] == 'dir' else out.get(c, '')}"
                           for c in children[node_id] if nodes[c]["kind"] in ("dir", "file"))
            out[node_id] = sha(*parts)
            return out[node_id]

        for node in nodes.values():
            if node["kind"] == "dir":
                folder(node["id"])
        return out

    # -- plan
    def plan(self, only=None, kinds=("symbols", "files", "dirs", "project"), exclude=()):
        """What to write. `only` keeps one folder or file; `exclude` drops folders and their contents."""
        src = self.sources(self.graph)
        self.src = src
        order = []
        excluded = tuple(p.strip("/") for p in exclude if p and p.strip("/"))
        in_scope = lambda n: ((only is None or n["path"] == "." or n["path"].startswith(only) or only.startswith(n["path"] + "/")) and
                              not (excluded and n["path"] != "." and any(n["path"] == p or n["path"].startswith(p + "/") for p in excluded)))

        def skip_file(node):
            return (node["role"] == "test" or node["lang"] in ("markdown", "config") or node["loc"] == 0
                    or node.get("external") or node.get("generated"))

        self.stats["generated"] = sum(len(self.by_file[n["path"]]) for n in self.nodes.values()
                                      if n["kind"] == "file" and n.get("generated") and in_scope(n))

        files = sorted((n for n in self.nodes.values() if n["kind"] == "file" and in_scope(n) and not skip_file(n)),
                       key=lambda n: (-n.get("imported_by", 0), n["path"]))
        if "symbols" in kinds:
            for file in files:
                for node in self.by_file[file["path"]]:
                    span = (node.get("end") or node["line"]) - node["line"] + 1
                    if (node["kind"] in SYMBOL_KINDS and not node.get("skip_summary")
                            and (span >= self.min_lines or node.get("doc"))):
                        order.append(("symbol", node["id"]))
            for file in files:       # classes after their methods, which they are described from
                for node in self.by_file[file["path"]]:
                    if node["kind"] == "class":
                        order.append(("class", node["id"]))
        if "files" in kinds:
            order += [("file", f["id"]) for f in files]
        if "dirs" in kinds:
            dirs = [n for n in self.nodes.values() if n["kind"] == "dir" and n["path"] != "." and in_scope(n)
                    and not n.get("external")]
            order += [("dir", d["id"]) for d in sorted(dirs, key=lambda d: (-d["path"].count("/"), d["path"]))]
        if "project" in kinds:
            order.append(("project", "d:."))
        todo = []
        for kind, node_id in order:
            item = self.store["items"].get(node_id)
            if item and item.get("src") == src.get(node_id) and not self.force:
                if is_unclear(item["text"]) and item.get("tries", 1) < 2:
                    todo.append((kind, node_id))          # "unclear" gets one more go, with a looser prompt
                    self.stats["retries"] = self.stats.get("retries", 0) + 1
                else:
                    self.stats["skipped"] += 1
            else:
                todo.append((kind, node_id))
        return todo

    # -- prompts
    def prompt(self, kind, node_id):
        node = self.nodes[node_id]
        if kind == "symbol":
            callees = [self.nodes[d]["name"] for d in dict.fromkeys(self.calls[node_id])][:8]
            callers = [self.nodes[s]["name"] for s in dict.fromkeys(self.called_by[node_id])][:5]
            if node.get("addr"):
                text = [f"Program: {self.graph.get('repo', '')} (machine code decompiled to C by Ghidra)",
                        f"Class or group: {node['path']}", f"function {node['name']}{node.get('sig', '')}",
                        f"Address: {node['addr']}, {node.get('size', '?')} bytes"]
                if node.get("auto_name"):
                    text.append("The name was generated by the disassembler, so it says nothing about what the "
                                "function does: describe it from the code.")
            else:
                text = [f"File: {node['path']} ({node['lang']})", f"{node['kind']} {node['name']}{node.get('sig', '')}"]
            if node.get("doc"):
                text.append(f"Docstring: {node['doc']}")
            if callees:
                text.append("It calls: " + ", ".join(callees))
            if callers:
                text.append("It is called by: " + ", ".join(callers))
            text += ["Code:", self.code_of(node)]
            return SYSTEM, "\n".join(text)
        if kind == "class":
            members = []
            for child in self.kids[node_id]:
                c = self.nodes[child]
                members.append(f"- {c['name']}{c.get('sig', '')}: {self.summary_of(child) or c.get('doc') or '(no description)'}")
            head = "\n".join(self.lines_of(node["path"])[node["line"] - 1:node["line"] + 3])
            text = [f"File: {node['path']}", f"class {node['name']}", f"First lines:\n{head}"]
            if node.get("doc"):
                text.append(f"Docstring: {node['doc']}")
            text.append("Members:\n" + ("\n".join(members[:25]) if members else "(none)"))
            return SYSTEM, "\n".join(text)
        if kind == "file":
            parts = [f"File: {node['path']} ({node['lang']}, {node['loc']} lines)"]
            if node.get("doc"):
                parts.append(f"Module docstring: {node['doc']}")
            if node.get("role"):
                parts.append(f"Role: {node['role']}")
            imports = [self.nodes[e["d"]]["name"] for e in self.graph["edges"] if e["s"] == node_id and e["k"] == "imports"]
            if imports:
                parts.append("It imports from: " + ", ".join(imports[:10]))
            if node.get("imported_by"):
                parts.append(f"It is imported by {node['imported_by']} other files.")
            rows = []
            for child in self.kids[node_id]:
                c = self.nodes[child]
                rows.append(f"- {c['kind']} {c['name']}: {self.summary_of(child) or c.get('doc') or '(no description)'}")
            parts.append("What it defines:\n" + ("\n".join(rows[:30]) if rows else "(nothing recognised)"))
            return SYSTEM, "\n".join(parts) + "\nDescribe what this file is for."
        rows = []
        for child in self.kids[node_id]:
            c = self.nodes[child]
            if c["kind"] in ("dir", "file") and not (c["kind"] == "file" and c["lang"] in ("markdown",) and not c.get("doc")):
                rows.append(f"- {c['name']}{'/' if c['kind'] == 'dir' else ''}: {self.summary_of(child) or c.get('doc') or '(no description)'}")
        if kind == "dir":
            return SYSTEM, f"Folder: {node['path']}/\nIts contents:\n" + "\n".join(rows[:40]) + "\nDescribe what this folder is responsible for."
        readme = ""
        for child in self.kids["d:."]:
            if self.nodes[child]["name"].lower().startswith("readme") and self.nodes[child]["kind"] == "file":
                readme = "\n".join(self.lines_of(self.nodes[child]["path"])[:30])[:1500]
                break
        stack = []
        for path, manifest in sorted(self.graph["manifests"].items()):
            stack.append(f"{path}: " + ", ".join(manifest["deps"][:12]))
        text = [f"Project: {self.graph['repo']}", f"README (start):\n{readme}" if readme else "",
                "Top-level contents:\n" + "\n".join(rows[:30]), "Dependencies:\n" + "\n".join(stack[:6])]
        return SYSTEM_PROJECT, "\n".join(t for t in text if t)

    # -- run
    def run(self, todo, limit=None, max_failures=5, progress=None, stop=None):
        """Writes the summaries in `todo`. `progress(event)` is called after every item, with number, total,
        kind, node_id, label, ok, text, seconds and eta; `stop()` is checked before every item."""
        total = len(todo) if limit is None else min(limit, len(todo))
        started = time.monotonic()
        dirty = 0
        try:
            for number, (kind, node_id) in enumerate(todo[:total], 1):
                if stop is not None and stop():
                    self.log("stopped on request")
                    break
                if kind == "symbol" and self.code_provider and not self.code_of(self.nodes[node_id]).strip():
                    self.stats["unavailable"] = self.stats.get("unavailable", 0) + 1
                    self.log(f"[{number}/{total}] {self._label(kind, node_id)}: no code available, skipped")
                    if progress:
                        progress({"number": number, "total": total, "kind": kind, "node_id": node_id,
                                  "label": self._label(kind, node_id), "ok": False, "skipped": True,
                                  "text": "no code available", "seconds": 0, "eta": None})
                    continue
                system, user = self.prompt(kind, node_id)
                before = self.store["items"].get(node_id)
                retry = bool(before and is_unclear(before["text"]) and system == SYSTEM)
                if retry:
                    system = SYSTEM_RETRY
                try:
                    text, tokens, seconds = self.client.complete(system, user, 220 if kind == "project" else 120)
                except ModelError as error:
                    self.stats["failed"] += 1
                    self.consecutive_failures += 1
                    self.log(f"[{number}/{total}] {node_id}: {error}")
                    if progress:
                        progress({"number": number, "total": total, "kind": kind, "node_id": node_id,
                                  "label": self._label(kind, node_id), "ok": False, "text": str(error), "seconds": 0,
                                  "eta": None})
                    if self.consecutive_failures >= max_failures:
                        self.log("stopping: the model server keeps failing")
                        break
                    continue
                if not text:
                    self.stats["failed"] += 1
                    self.consecutive_failures += 1
                    self.log(f"[{number}/{total}] {node_id}: empty answer (is the model thinking? try --prompt-format "
                             "chatml for a Qwen-style model, or use a model without a thinking mode)")
                    if self.consecutive_failures >= max_failures:
                        self.log("stopping: the model keeps giving empty answers")
                        break
                    continue
                self.consecutive_failures = 0
                ok = grounded(text, user)
                self.store["items"][node_id] = {"text": text, "model": self.client.model, "src": self.src.get(node_id),
                                                "grounded": ok, "ts": time.strftime("%Y-%m-%dT%H:%M:%S")}
                if retry or is_unclear(text):
                    self.store["items"][node_id]["tries"] = 2 if retry else 1
                self.stats["done"] += 1
                self.stats["tokens"] += tokens
                self.stats["seconds"] += seconds
                self.stats["unverified"] += 0 if ok else 1
                dirty += 1
                if dirty >= 10:
                    save_store(self.store_path, self.store)
                    dirty = 0
                elapsed = time.monotonic() - started
                eta = elapsed / number * (total - number)
                label = self._label(kind, node_id)
                if progress:
                    progress({"number": number, "total": total, "kind": kind, "node_id": node_id, "label": label,
                              "ok": True, "grounded": ok, "text": text, "seconds": seconds, "eta": eta})
                self.log(f"[{number}/{total}] {kind:7} {label[:40]:40} {seconds:4.1f}s {'' if ok else '(unverified) '}"
                         f"{text[:90]}   eta {int(eta // 60)}m")
        finally:
            save_store(self.store_path, self.store)
        return self.stats

    def _label(self, kind, node_id):
        node = self.nodes[node_id]
        return node["name"] if kind in ("symbol", "class") else node["path"]

    def report(self):
        s = self.stats
        rate = s["tokens"] / s["seconds"] if s["seconds"] else 0
        avg = s["seconds"] / s["done"] if s["done"] else 0
        extra = f", {s['unavailable']} without code" if s.get("unavailable") else ""
        return (f"{s['done']} summaries written ({s['skipped']} already up to date, {s['failed']} failed, "
                f"{s['unverified']} unverified{extra}); {avg:.1f}s each, {rate:.0f} tokens/s of output")


def run_cli(args, log=print):
    out_dir = os.path.dirname(os.path.abspath(args.graph))
    with open(args.graph, encoding="utf-8") as handle:
        graph = json.load(handle)
    repo = args.repo or graph["root"]
    store_path = os.path.join(out_dir, "summaries.json")
    store = load_store(store_path)
    client = None if args.dry_run else Client(args.base_url, args.model, args.timeout,
                                              False if args.thinking else None, args.prompt_format)
    summarizer = Summarizer(graph, repo, client, store, store_path, log, args.min_lines, args.force)
    todo = summarizer.plan(args.only, tuple(args.kinds.split(",")))
    counts = {}
    for kind, _ in todo:
        counts[kind] = counts.get(kind, 0) + 1
    log(f"model {client.model if client else '(dry run)'}; {len(todo)} to write {counts}, "
        f"{summarizer.stats['skipped']} already up to date")
    if args.dry_run:
        return 0
    summarizer.run(todo, args.limit)
    log(summarizer.report())
    return 0
