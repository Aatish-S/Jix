"""Summaries: bottom-up order, caching, staleness, the grounding check and failure handling, against a fake
OpenAI-compatible server (no real model)."""
import io
import json
import os
import sys
import tempfile
import threading
import unittest
import unittest.mock
from contextlib import redirect_stdout, redirect_stderr
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from codemap import __main__ as cli  # noqa: E402
from codemap import summarize as S  # noqa: E402
from codemap.graph import build_graph  # noqa: E402
from test_codemap import make_repo  # noqa: E402


class FakeLLM:
    def __init__(self, responder, model="fake-9b"):
        self.responder, self.model, self.prompts = responder, model, []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def _send(self, obj):
                body = json.dumps(obj).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                self._send({"data": [{"id": "text-embedding-nomic"}, {"id": outer.model}]})

            def do_POST(self):
                request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                raw = self.path.endswith("/completions") and "chat" not in self.path
                if raw:
                    text = request["prompt"]
                    system = text.split("<|im_start|>system\n")[1].split("<|im_end|>")[0]
                    user = text.split("<|im_start|>user\n")[1].split("<|im_end|>")[0]
                else:
                    user = request["messages"][-1]["content"]
                    system = request["messages"][0]["content"]
                outer.prompts.append({"system": system, "user": user, "model": request["model"],
                                      "temperature": request["temperature"], "raw": raw, "path": self.path,
                                      "stop": request.get("stop"), "prompt": request.get("prompt")})
                answer = outer.responder(user)
                if answer is None:
                    self.send_response(500)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                choice = {"text": answer} if raw else {"message": {"content": answer}}
                self._send({"choices": [choice], "usage": {"completion_tokens": 12}})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/v1"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def quiet(function, *args, **kwargs):
    with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
        return function(*args, **kwargs)


class SummarizeTest(unittest.TestCase):
    def setUp(self):
        patch = unittest.mock.patch.object(S.Client, "RETRY_DELAYS", (0, 0, 0))
        patch.start()
        self.addCleanup(patch.stop)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = os.path.join(self.tmp.name, "repo")
        self.out = os.path.join(self.tmp.name, "map")
        make_repo(self.repo)
        quiet(cli.main, ["build", self.repo, "--out", self.out, "--no-ctags"])
        self.graph_path = os.path.join(self.out, "graph.json")

    def llm(self, responder=lambda user: "Does something useful."):
        server = FakeLLM(responder)
        self.addCleanup(server.close)
        return server

    def summarize(self, server, *extra):
        buffer = io.StringIO()
        with redirect_stdout(buffer), redirect_stderr(buffer):
            code = cli.main(["summarize", self.graph_path, "--base-url", server.url, "--min-lines", "1", *extra])
        return code, buffer.getvalue()

    def store(self):
        return S.load_store(os.path.join(self.out, "summaries.json"))["items"]

    def test_everything_is_summarised_bottom_up_and_the_map_shows_it(self):
        server = self.llm(lambda user: "Handles the request in `get_user`." if "get_user" in user else "Does something useful.")
        code, output = self.summarize(server)
        self.assertEqual(code, 0, output)
        items = self.store()
        self.assertIn("s:backend/app/main.py::get_user", items)
        self.assertIn("f:backend/app/main.py", items)
        self.assertIn("d:backend/app", items)
        self.assertIn("d:.", items)                                       # the project overview
        self.assertEqual({i["model"] for i in items.values()}, {"fake-9b"})     # `auto` skipped the embedding model
        self.assertEqual(server.prompts[0]["temperature"], 0)
        kinds = []
        for p in server.prompts:
            kinds.append("project" if "software project" in p["system"] else
                         "folder" if p["user"].startswith("Folder:") else
                         "file" if "Describe what this file is for." in p["user"] else
                         "class" if "\nMembers:" in p["user"] else "symbol")
        self.assertEqual(kinds, sorted(kinds, key=["symbol", "class", "file", "folder", "project"].index))
        md = Path(self.out, "MAP.md").read_text(encoding="utf-8")
        self.assertIn("## Overview", md)
        self.assertIn("Does something useful. _[fake-9b]_", md)
        structure = json.loads(Path(self.graph_path).read_text(encoding="utf-8"))
        self.assertFalse(any("summary" in n for n in structure["nodes"].values()))   # graph.json stays structure only
        html = Path(self.out, "map.html").read_text(encoding="utf-8")
        self.assertIn('"summary_model":"fake-9b"', html)

    def test_prompts_carry_what_the_model_needs(self):
        server = self.llm()
        self.summarize(server)
        by_name = {p["user"].splitlines()[1]: p["user"] for p in server.prompts if p["user"].startswith("File:")}
        get_user = next(u for u in server.prompts if "function get_user" in u["user"])["user"]
        for name in ("run_job", "connect", "load"):                                # User.load is a real callee
            self.assertIn(name, get_user.split("It calls: ")[1].splitlines()[0])
        self.assertIn("It is called by: test_it", get_user)
        self.assertIn("def get_user(id):", get_user)
        klass = next(p["user"] for p in server.prompts if "class Child" in p["user"] and "Members:" in p["user"])
        self.assertIn("- go(self): Does something useful.", klass)               # members arrive already summarised
        self.assertTrue(by_name)

    def test_a_second_run_writes_nothing_and_a_changed_file_is_rewritten(self):
        server = self.llm()
        self.summarize(server)
        written = len(server.prompts)
        self.assertGreater(written, 10)
        code, output = self.summarize(server)
        self.assertEqual(len(server.prompts), written, "nothing should be asked twice")
        self.assertIn("0 to write", output)
        # change one function, rebuild the map: its summary is stale, only the affected levels are rewritten
        path = Path(self.repo, "backend", "app", "services", "util.py")
        path.write_text("def helper():\n    x = 1\n    y = 2\n    return x + y\n", encoding="utf-8")
        quiet(cli.main, ["build", self.repo, "--out", self.out, "--no-ctags"])
        graph = json.loads(Path(self.graph_path).read_text(encoding="utf-8"))
        S.merge_summaries(graph, S.load_store(os.path.join(self.out, "summaries.json")))
        self.assertIn("stale", graph["nodes"]["s:backend/app/services/util.py::helper"]["summary_flags"])
        self.assertEqual(graph["nodes"]["s:backend/app/models.py::User"].get("summary_flags"), [])
        md = Path(self.out, "MAP.md").read_text(encoding="utf-8")
        self.assertIn(", stale]", md)
        before = len(server.prompts)
        self.summarize(server)
        rewritten = server.prompts[before:]
        self.assertTrue(rewritten)
        self.assertLess(len(rewritten), written / 2)
        self.assertTrue(any("helper" in p["user"] for p in rewritten))
        self.assertFalse(any("class User" in p["user"] for p in rewritten))

    def test_a_summary_naming_something_that_was_not_shown_is_flagged(self):
        server = self.llm(lambda user: "Calls the `frobnicate_widget` helper." if "get_user" in user else "Fine.")
        self.summarize(server)
        item = self.store()["s:backend/app/main.py::get_user"]
        self.assertFalse(item["grounded"])
        graph = json.loads(Path(self.graph_path).read_text(encoding="utf-8"))
        S.merge_summaries(graph, S.load_store(os.path.join(self.out, "summaries.json")))
        self.assertIn("unverified", graph["nodes"]["s:backend/app/main.py::get_user"]["summary_flags"])
        self.assertTrue(S.grounded("Calls `run_job` and User.", "run_job(user) User"))
        self.assertFalse(S.grounded("Uses make_widget_now.", "run_job(user)"))
        self.assertFalse(S.grounded("Calls `MakeWidget` first.", "run_job(user)"))      # backticked: always checked
        self.assertTrue(S.grounded("Defines a TypeScript interface for SQLite rows.", "interface Row {}"))

    def test_qwen_models_get_raw_chatml_with_a_closed_thinking_block(self):
        server = FakeLLM(lambda user: "It adds numbers.", model="qwen3.5-9b")
        self.addCleanup(server.close)
        self.summarize(server, "--limit", "1")
        sent = server.prompts[0]
        self.assertTrue(sent["raw"])                                   # /v1/completions, not /v1/chat/completions
        self.assertTrue(sent["path"].endswith("/v1/completions"))
        self.assertTrue(sent["prompt"].endswith("<|im_start|>assistant\n<think>\n\n</think>\n\n"))
        self.assertEqual(sent["stop"], ["<|im_end|>"])
        self.assertEqual(next(iter(self.store().values()))["text"], "It adds numbers.")

    def test_chat_format_strips_thinking_and_adds_no_think_for_qwen3(self):
        server = FakeLLM(lambda user: "<think>hmm, let me see</think>It adds numbers.", model="qwen3.5-9b")
        self.addCleanup(server.close)
        self.summarize(server, "--limit", "1", "--prompt-format", "chat")
        self.assertEqual(next(iter(self.store().values()))["text"], "It adds numbers.")
        self.assertFalse(server.prompts[0]["raw"])
        self.assertTrue(server.prompts[0]["user"].startswith("/no_think\n"))

    def test_other_models_use_the_normal_chat_endpoint(self):
        other = self.llm()
        self.summarize(other, "--limit", "1")
        self.assertFalse(other.prompts[0]["raw"])
        self.assertFalse(other.prompts[0]["user"].startswith("/no_think"))

    def test_server_failures_stop_the_run_but_keep_what_was_written(self):
        calls = []

        def flaky(user):
            calls.append(user)
            return "Fine." if len(calls) <= 3 else None

        server = self.llm(flaky)
        code, output = self.summarize(server)
        self.assertEqual(len(self.store()), 3)
        self.assertIn("stopping: the model server keeps failing", output)

    def test_empty_answers_are_not_stored(self):
        server = self.llm(lambda user: "<think>still thinking")
        code, output = self.summarize(server)
        self.assertEqual(self.store(), {})
        self.assertIn("empty answer", output)
        self.assertIn("stopping", output)

    def test_only_and_dry_run(self):
        server = self.llm()
        code, output = self.summarize(server, "--dry-run")
        self.assertEqual(server.prompts, [])
        self.assertEqual(self.store(), {})
        self.summarize(server, "--only", "native", "--kinds", "symbols")
        self.assertTrue(self.store())
        self.assertTrue(all(k.startswith("s:native/") for k in self.store()))

    def test_only_a_machine_local_server_is_accepted(self):
        with self.assertRaises(ValueError):
            S.Client("http://example.com/v1", "m")


if __name__ == "__main__":
    unittest.main()
