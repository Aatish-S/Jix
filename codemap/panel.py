"""A control panel for codemap, in your browser.

    py -m codemap panel

Starts a small web server on 127.0.0.1 only and opens it. From the page you can map a repository, pick a model
from the local LM Studio server and write the summaries with a progress bar, a Stop button and an estimate first.

Safety: it listens on loopback only; every request needs a random token printed at startup (so a web page you
happen to have open cannot drive it); the Host header must be the loopback name (DNS rebinding); only maps in the
maps folder can be touched; only four files of each map are served; the model server must be on this machine.
"""
import json
import os
import re
import secrets
import shutil
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import summarize as S
from .graph import build_graph
from .output import MAPS, read_graph, write_outputs
from .panel_html import render_panel

LOOPBACK = ("127.0.0.1", "localhost")
SERVED = {"map.html": "text/html; charset=utf-8", "MAP.md": "text/plain; charset=utf-8",
          "graph.json": "application/json", "summaries.json": "application/json"}
KINDS = ("symbols", "files", "dirs", "project")
# Seconds per summary, measured with a 9B Q4 model on an RTX 4070 laptop; a rough guide for other models.
SECONDS_EACH = {"symbol": 1.7, "class": 2.0, "file": 3.0, "dir": 4.0, "project": 7.0}
MAX_BODY = 64 * 1024


class BadRequest(ValueError):
    pass


def find_lms():
    for candidate in (shutil.which("lms"), os.path.join(os.path.expanduser("~"), ".lmstudio", "bin", "lms.exe")):
        if candidate and os.path.isfile(candidate):
            return candidate
    return None


class Panel:
    def __init__(self, maps_dir=None, token=None):
        self.maps_dir = os.path.abspath(maps_dir or MAPS)
        self.token = token or secrets.token_urlsafe(16)
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.job = None
        self._info_cache = {}

    # ---- projects -------------------------------------------------------------------------------------------
    def project_names(self):
        try:
            return sorted(n for n in os.listdir(self.maps_dir)
                          if os.path.isfile(os.path.join(self.maps_dir, n, "graph.json")))
        except OSError:
            return []

    def project_dir(self, name):
        if name not in self.project_names():           # only names that really are maps: no path tricks
            raise BadRequest(f"no such project: {name!r}")
        return os.path.join(self.maps_dir, name)

    def info(self, name):
        directory = self.project_dir(name)
        graph_path = os.path.join(directory, "graph.json")
        store_path = os.path.join(directory, "summaries.json")
        key = tuple((os.path.getmtime(p), os.path.getsize(p)) if os.path.exists(p) else None
                    for p in (graph_path, store_path))
        cached = self._info_cache.get(name)
        if cached and cached[0] == key:
            return cached[1]
        graph = read_graph(graph_path)
        if graph is None:
            return {"name": name, "error": "graph.json cannot be read"}
        store = S.load_store(store_path)
        planner = S.Summarizer(graph, graph.get("root", ""), None, store, store_path, log=lambda m: None)
        todo = planner.plan()
        total = len(todo) + planner.stats["skipped"]
        info = {"name": name, "repo": graph.get("root", ""), "generated": graph.get("generated", ""),
                "repo_exists": os.path.isdir(graph.get("root", "")), "files": graph["stats"]["files"],
                "symbols": graph["stats"]["symbols"], "edges": graph["stats"]["edges"],
                "summaries": len(store["items"]), "targets": total, "to_write": len(todo),
                "models": sorted({i.get("model", "") for i in store["items"].values() if i.get("model")}),
                "has_map": os.path.isfile(os.path.join(directory, "map.html"))}
        self._info_cache[name] = (key, info)
        return info

    def projects(self):
        return [self.info(n) for n in self.project_names()]

    # ---- the model server -----------------------------------------------------------------------------------
    @staticmethod
    def check_base(base):
        parsed = urllib.parse.urlparse(base or "")
        if parsed.scheme not in ("http", "https") or parsed.hostname not in S.LOOPBACK:
            raise BadRequest("the model server must be an http address on this machine (127.0.0.1 or localhost)")
        return base.rstrip("/")

    def models(self, base):
        base = self.check_base(base)
        try:
            with urllib.request.urlopen(base + "/models", timeout=5) as response:
                data = json.loads(response.read())
        except (OSError, ValueError) as error:
            return {"models": [], "error": f"cannot reach {base}: {error}"}
        loaded = set()
        lms = find_lms()
        if lms:
            try:
                out = subprocess.run([lms, "ps"], capture_output=True, text=True, timeout=8).stdout
                loaded = {line.split()[0] for line in out.splitlines()[1:] if line.strip() and not line.startswith(" ")}
            except (OSError, subprocess.SubprocessError):
                pass
        ids = [m["id"] for m in data.get("data", []) if m.get("id") and "embed" not in m["id"].lower()]
        return {"models": [{"id": i, "loaded": i in loaded} for i in sorted(ids, key=lambda i: (i not in loaded, i))],
                "error": None}

    # ---- requests -------------------------------------------------------------------------------------------
    @staticmethod
    def options(body):
        kinds = body.get("kinds", list(KINDS))
        if not isinstance(kinds, list) or not kinds or not set(kinds) <= set(KINDS):
            raise BadRequest("kinds must be a list of: " + ", ".join(KINDS))
        only = body.get("only") or None
        if only is not None and (not isinstance(only, str) or len(only) > 300 or ".." in only.split("/")):
            raise BadRequest("scope must be a folder or file path inside the project, like apps/backend")
        try:
            min_lines = int(body.get("min_lines", 6))
            limit = int(body["limit"]) if body.get("limit") not in (None, "", 0) else None
        except (TypeError, ValueError):
            raise BadRequest("min lines and limit must be numbers")
        if not 0 <= min_lines <= 200 or (limit is not None and not 1 <= limit <= 100000):
            raise BadRequest("min lines must be 0 to 200 and limit 1 to 100000")
        return {"kinds": kinds, "only": only.strip("/") if only else None, "min_lines": min_lines, "limit": limit,
                "force": bool(body.get("force"))}

    def plan(self, body):
        name = body.get("project")
        directory = self.project_dir(name)
        opts = self.options(body)
        graph = read_graph(os.path.join(directory, "graph.json"))
        store = S.load_store(os.path.join(directory, "summaries.json"))
        planner = S.Summarizer(graph, graph.get("root", ""), None, store, "", log=lambda m: None,
                               min_lines=opts["min_lines"], force=opts["force"])
        todo = planner.plan(opts["only"], tuple(k for k in opts["kinds"]))
        if opts["limit"]:
            todo = todo[:opts["limit"]]
        counts = {}
        for kind, _ in todo:
            counts[kind] = counts.get(kind, 0) + 1
        seconds = sum(SECONDS_EACH[k] * n for k, n in counts.items())
        return {"to_write": len(todo), "counts": counts, "up_to_date": planner.stats["skipped"],
                "estimate_seconds": round(seconds), "repo_exists": os.path.isdir(graph.get("root", ""))}

    def start(self, kind, target, label):
        with self.lock:
            if self.job and self.job["state"] == "running":
                raise BusyError("another job is running; wait for it or press Stop")
            self.stop.clear()
            self.job = {"id": secrets.token_hex(4), "type": kind, "state": "running", "label": label,
                        "started": time.time(), "finished": None, "project": None, "total": 0, "done": 0, "failed": 0,
                        "unverified": 0, "eta": None, "current": "", "recent": [], "log": [], "message": ""}
            threading.Thread(target=target, args=(self.job,), daemon=True).start()
            return self.job["id"]

    def snapshot(self):
        with self.lock:
            if not self.job:
                return {"state": "idle"}
            snap = dict(self.job)
            snap["recent"] = list(snap["recent"])
            snap["log"] = list(snap["log"][-12:])
            snap["elapsed"] = round((snap["finished"] or time.time()) - snap["started"])
            return snap

    def _update(self, job, **fields):
        with self.lock:
            job.update(fields)

    def _log(self, job, message):
        with self.lock:
            job["log"].append(message)

    def start_build(self, body):
        repo = body.get("repo")
        if not isinstance(repo, str) or not os.path.isdir(repo):
            raise BadRequest("that folder does not exist")
        repo = os.path.abspath(repo)
        excludes = [e.strip() for e in (body.get("exclude") or "").replace("\n", ",").split(",") if e.strip()]
        use_ctags = body.get("ctags", True)

        def work(job):
            try:
                graph = build_graph(repo, excludes, use_ctags, log=lambda m: self._log(job, m))
                out = os.path.join(self.maps_dir, re.sub(r'[<>:"/\\|?*]', "_", graph["repo"]) or "project")
                write_outputs(graph, out)
                self._update(job, state="done", finished=time.time(), project=os.path.basename(out),
                             message=f"{graph['stats']['files']} files, {graph['stats']['symbols']} symbols "
                                     f"in {graph['seconds']}s")
            except Exception as error:      # noqa: BLE001 - shown to the user, not swallowed
                self._update(job, state="error", finished=time.time(), message=f"{type(error).__name__}: {error}")

        return self.start("build", work, f"Mapping {repo}")

    def start_summarize(self, body):
        name = body.get("project")
        directory = self.project_dir(name)
        opts = self.options(body)
        base = self.check_base(body.get("base_url") or "http://127.0.0.1:1234/v1")
        model = body.get("model") or "auto"
        fmt = body.get("prompt_format", "auto")
        if not isinstance(model, str) or len(model) > 200 or fmt not in ("auto", "chatml", "chat"):
            raise BadRequest("bad model or prompt format")
        graph_path = os.path.join(directory, "graph.json")
        store_path = os.path.join(directory, "summaries.json")

        def work(job):
            try:
                graph = read_graph(graph_path)
                repo = graph.get("root", "")
                if not os.path.isdir(repo):
                    raise RuntimeError(f"the repository folder no longer exists: {repo}")
                client = S.Client(base, model, 900, None, fmt)
                store = S.load_store(store_path)
                summarizer = S.Summarizer(graph, repo, client, store, store_path, log=lambda m: self._log(job, m),
                                          min_lines=opts["min_lines"], force=opts["force"])
                todo = summarizer.plan(opts["only"], tuple(opts["kinds"]))
                total = min(len(todo), opts["limit"] or len(todo))
                self._update(job, total=total, project=name,
                             message=f"{client.model}: {total} to write, {summarizer.stats['skipped']} up to date")

                def progress(event):
                    with self.lock:
                        job["done"] = event["number"] if event["ok"] else job["done"]
                        job["failed"] += 0 if event["ok"] or event.get("skipped") else 1   # no code is not a failure
                        job["unverified"] += 1 if event["ok"] and event.get("grounded") is False else 0
                        job["eta"] = event["eta"]
                        job["current"] = f"{event['kind']} {event['label']}"
                        job["recent"].append({"kind": event["kind"], "label": event["label"], "ok": event["ok"],
                                              "grounded": event.get("grounded", True), "text": event["text"],
                                              "seconds": round(event["seconds"], 1)})
                        del job["recent"][:-12]

                summarizer.run(todo, opts["limit"], progress=progress, stop=self.stop.is_set)
                write_outputs(read_graph(graph_path), directory)
                self._info_cache.pop(name, None)
                state = "stopped" if self.stop.is_set() else "done"
                self._update(job, state=state, finished=time.time(), eta=None,
                             message=f"{summarizer.report()}; map.html and MAP.md redrawn")
            except Exception as error:      # noqa: BLE001
                self._update(job, state="error", finished=time.time(), message=f"{type(error).__name__}: {error}")

        return self.start("summarize", work, f"Summaries for {name}")


class BusyError(RuntimeError):
    pass


def make_handler(panel):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            pass

        def _send(self, status, body, content_type="application/json"):
            data = body if isinstance(body, bytes) else (json.dumps(body) if not isinstance(body, str) else body).encode()
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            if self.close_connection:
                self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(data)

        def _allowed(self, query):
            host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]")
            if host not in LOOPBACK:
                self._send(403, {"error": "this panel answers only on 127.0.0.1"})
                return False
            given = self.headers.get("X-Panel-Token") or (query.get("t") or [""])[0]
            if not secrets.compare_digest(given, panel.token):
                self._send(401, {"error": "missing or wrong token; use the address printed when the panel started"})
                return False
            return True

        def do_GET(self):
            url = urllib.parse.urlparse(self.path)
            query = urllib.parse.parse_qs(url.query)
            if not self._allowed(query):
                return
            try:
                if url.path == "/":
                    return self._send(200, render_panel(panel.token), "text/html; charset=utf-8")
                if url.path == "/api/projects":
                    return self._send(200, {"projects": panel.projects()})
                if url.path == "/api/models":
                    return self._send(200, panel.models((query.get("base") or ["http://127.0.0.1:1234/v1"])[0]))
                if url.path == "/api/job":
                    return self._send(200, panel.snapshot())
                match = re.fullmatch(r"/maps/([^/]+)/([^/]+)", urllib.parse.unquote(url.path))
                if match and match.group(2) in SERVED:
                    path = os.path.join(panel.project_dir(match.group(1)), match.group(2))
                    if os.path.isfile(path):
                        with open(path, "rb") as handle:
                            return self._send(200, handle.read(), SERVED[match.group(2)])
                return self._send(404, {"error": "not found"})
            except BadRequest as error:
                return self._send(400, {"error": str(error)})

        def do_POST(self):
            url = urllib.parse.urlparse(self.path)
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                self.close_connection = True
                return self._send(400, {"error": "bad Content-Length"})
            if length < 0 or length > MAX_BODY:
                self.close_connection = True           # the body is not read, so the connection cannot be reused
                return self._send(413, {"error": "request too large"})
            raw = self.rfile.read(length)               # always consume the body, even when the request is refused
            if not self._allowed(urllib.parse.parse_qs(url.query)):
                return
            try:
                body = json.loads(raw or b"{}")
                if not isinstance(body, dict):
                    raise BadRequest("the request must be a JSON object")
                if url.path == "/api/plan":
                    return self._send(200, panel.plan(body))
                if url.path == "/api/build":
                    return self._send(202, {"job": panel.start_build(body)})
                if url.path == "/api/summarize":
                    return self._send(202, {"job": panel.start_summarize(body)})
                if url.path == "/api/stop":
                    panel.stop.set()
                    return self._send(200, {"stopping": True})
                return self._send(404, {"error": "not found"})
            except json.JSONDecodeError:
                return self._send(400, {"error": "the request is not valid JSON"})
            except BadRequest as error:
                return self._send(400, {"error": str(error)})
            except BusyError as error:
                return self._send(409, {"error": str(error)})

    return Handler


def make_server(panel, port=8780):
    server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(panel))
    server.daemon_threads = True
    return server


def main(maps_dir=None, port=8780, open_browser=True):
    panel = Panel(maps_dir)
    try:
        server = make_server(panel, port)
    except OSError as error:
        print(f"cannot listen on 127.0.0.1:{port}: {error}")
        return 2
    url = f"http://127.0.0.1:{server.server_address[1]}/?t={panel.token}"
    print(f"codemap panel: {url}\nmaps folder: {panel.maps_dir}\nCtrl-C to stop (a running job is asked to stop first)", flush=True)
    if open_browser:
        try:
            webbrowser.open(url)
        except Exception:      # noqa: BLE001
            pass
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        panel.stop.set()
    return 0
