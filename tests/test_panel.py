"""The control panel: its safety checks, and building and summarising through its API (fake model server)."""
import http.client
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from codemap import panel as P  # noqa: E402
from codemap import summarize as S  # noqa: E402
from test_codemap import make_repo  # noqa: E402
from test_summarize import FakeLLM  # noqa: E402


class PanelTest(unittest.TestCase):
    def setUp(self):
        patch = unittest.mock.patch.object(S.Client, "RETRY_DELAYS", (0, 0, 0))
        patch.start()
        self.addCleanup(patch.stop)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.maps = os.path.join(self.tmp.name, "maps")
        os.makedirs(self.maps)
        self.repo = os.path.join(self.tmp.name, "fixture")
        make_repo(self.repo)
        self.panel = P.Panel(self.maps, token="secret-token")
        self.server = P.make_server(self.panel, 0)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.addCleanup(self.panel.stop.set)

    # ---- helpers
    def call(self, method, path, body=None, token="secret-token", host=None, raw=False):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        headers = {"Host": host or f"127.0.0.1:{self.port}"}
        if token:
            headers["X-Panel-Token"] = token
        data = None
        if body is not None:
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        connection.request(method, path, data, headers)
        response = connection.getresponse()
        payload = response.read()
        connection.close()
        if raw:
            return response.status, payload
        try:
            return response.status, json.loads(payload)
        except ValueError:
            return response.status, payload.decode("utf-8", "replace")

    def wait_job(self, timeout=60):
        deadline = time.time() + timeout
        while time.time() < deadline:
            status, job = self.call("GET", "/api/job")
            if job.get("state") != "running":
                return job
            time.sleep(0.05)
        self.fail("the job did not finish")

    def build_fixture(self, **extra):
        status, reply = self.call("POST", "/api/build", {"repo": self.repo, "ctags": False, **extra})
        self.assertEqual(status, 202, reply)
        job = self.wait_job()
        self.assertEqual(job["state"], "done", job)
        return job["project"]

    def llm(self, responder=lambda user: "Does something useful."):
        server = FakeLLM(responder)
        self.addCleanup(server.close)
        return server

    def summarize(self, server, project, **extra):
        body = {"project": project, "base_url": server.url, "model": "auto", "min_lines": 1, **extra}
        return self.call("POST", "/api/summarize", body)

    # ---- safety
    def test_every_request_needs_the_token(self):
        for method, path in (("GET", "/"), ("GET", "/api/projects"), ("GET", "/api/job"), ("POST", "/api/stop")):
            self.assertEqual(self.call(method, path, {} if method == "POST" else None, token=None)[0], 401, path)
            self.assertEqual(self.call(method, path, {} if method == "POST" else None, token="wrong")[0], 401, path)
        self.assertEqual(self.call("GET", "/api/projects")[0], 200)
        status, page = self.call("GET", "/?t=secret-token", token=None)
        self.assertEqual(status, 200)
        self.assertIn("Code map panel", page)
        self.assertIn('const TOKEN = "secret-token"', page)

    def test_only_the_loopback_host_name_is_answered(self):
        for host in ("evil.example.com", "evil.example.com:80", "192.168.1.5:8780"):
            self.assertEqual(self.call("GET", "/api/projects", host=host)[0], 403, host)
        self.assertEqual(self.call("GET", "/api/projects", host=f"localhost:{self.port}")[0], 200)

    def test_only_four_files_of_a_real_map_are_served(self):
        project = self.build_fixture()
        for name, kind in (("map.html", "text/html"), ("MAP.md", "text/plain"), ("graph.json", "application/json")):
            status, body = self.call("GET", f"/maps/{project}/{name}", raw=True)
            self.assertEqual(status, 200, name)
        Path(self.maps, project, "secret.txt").write_text("nope", encoding="utf-8")
        self.assertEqual(self.call("GET", f"/maps/{project}/secret.txt")[0], 404)
        for path in ("/maps/../test_panel.py/map.html", "/maps/%2e%2e/graph.json", "/maps/nosuch/map.html",
                     f"/maps/{project}/..%2fgraph.json", "/maps/..%5c..%5cgraph.json/map.html"):
            self.assertIn(self.call("GET", path)[0], (400, 404), path)

    def test_the_model_server_must_be_on_this_machine(self):
        project = self.build_fixture()
        status, reply = self.call("POST", "/api/summarize", {"project": project, "base_url": "http://example.com/v1"})
        self.assertEqual(status, 400)
        self.assertIn("this machine", reply["error"])
        self.assertEqual(self.call("GET", "/api/models?base=http%3A%2F%2F10.0.0.5%3A1234%2Fv1")[0], 400)
        self.assertEqual(self.call("GET", "/api/models?base=file%3A%2F%2F%2Fetc")[0], 400)

    def test_bad_input_is_a_clear_400_never_a_crash(self):
        project = self.build_fixture()
        cases = [("/api/plan", {"project": "nosuch"}), ("/api/plan", {"project": "../x"}),
                 ("/api/plan", {"project": project, "kinds": ["symbols", "shell"]}),
                 ("/api/plan", {"project": project, "kinds": []}),
                 ("/api/plan", {"project": project, "only": "../../etc"}),
                 ("/api/plan", {"project": project, "limit": "abc"}),
                 ("/api/plan", {"project": project, "limit": 10 ** 9}),
                 ("/api/plan", {"project": project, "min_lines": -3}),
                 ("/api/build", {"repo": os.path.join(self.tmp.name, "nowhere")}), ("/api/build", {"repo": 5}),
                 ("/api/summarize", {"project": project, "prompt_format": "weird"})]
        for path, body in cases:
            status, reply = self.call("POST", path, body)
            self.assertEqual(status, 400, (path, body, reply))
            self.assertIn("error", reply)
        self.assertEqual(self.call("POST", "/api/plan", b"{not json")[0], 400)
        self.assertEqual(self.call("POST", "/api/plan", b"[1, 2]")[0], 400)
        self.assertEqual(self.call("POST", "/api/nothing", {})[0], 404)
        self.assertEqual(self.call("POST", "/api/plan", b"x" * (P.MAX_BODY + 1))[0], 413)

    # ---- building
    def test_building_a_map_through_the_panel(self):
        project = self.build_fixture(exclude="native/*, README.md")
        status, data = self.call("GET", "/api/projects")
        info = next(p for p in data["projects"] if p["name"] == project)
        self.assertGreater(info["symbols"], 5)
        self.assertTrue(info["has_map"])
        self.assertTrue(info["repo_exists"])
        self.assertEqual(info["summaries"], 0)
        self.assertGreater(info["to_write"], 0)
        graph = json.loads(Path(self.maps, project, "graph.json").read_text(encoding="utf-8"))
        self.assertFalse(any(n["path"].startswith("native/") for n in graph["nodes"].values() if n["kind"] == "file"))

    # ---- summarising
    def test_plan_then_summarise_end_to_end_and_the_map_is_redrawn(self):
        project = self.build_fixture()
        status, plan = self.call("POST", "/api/plan", {"project": project, "min_lines": 1})
        self.assertEqual(status, 200)
        self.assertGreater(plan["to_write"], 10)
        self.assertEqual(sum(plan["counts"].values()), plan["to_write"])
        self.assertGreater(plan["estimate_seconds"], 0)
        server = self.llm()
        status, reply = self.summarize(server, project)
        self.assertEqual(status, 202, reply)
        job = self.wait_job()
        self.assertEqual(job["state"], "done", job)
        self.assertEqual(job["total"], plan["to_write"])
        self.assertEqual(job["done"], plan["to_write"])
        self.assertEqual(job["failed"], 0)
        self.assertTrue(job["recent"])
        self.assertIn("redrawn", job["message"])
        self.assertEqual(len(server.prompts), plan["to_write"])
        items = S.load_store(os.path.join(self.maps, project, "summaries.json"))["items"]
        self.assertEqual(len(items), plan["to_write"])
        self.assertIn("Does something useful.", Path(self.maps, project, "map.html").read_text(encoding="utf-8"))
        info = next(p for p in self.call("GET", "/api/projects")[1]["projects"] if p["name"] == project)
        self.assertEqual((info["to_write"], info["summaries"]), (0, plan["to_write"]))
        self.assertEqual(info["models"], ["fake-9b"])
        self.assertEqual(self.call("POST", "/api/plan", {"project": project, "min_lines": 1})[1]["to_write"], 0)

    def test_scope_limit_and_kinds_are_honoured(self):
        project = self.build_fixture()
        server = self.llm()
        self.summarize(server, project, only="native", kinds=["symbols"], limit=1)
        job = self.wait_job()
        self.assertEqual((job["state"], job["done"], job["total"]), ("done", 1, 1))
        items = S.load_store(os.path.join(self.maps, project, "summaries.json"))["items"]
        self.assertEqual(len(items), 1)
        self.assertTrue(next(iter(items)).startswith("s:native/"))

    def test_models_are_listed_without_embedding_models(self):
        server = self.llm()
        status, reply = self.call("GET", "/api/models?base=" + server.url.replace(":", "%3A").replace("/", "%2F"))
        self.assertEqual(status, 200)
        self.assertEqual([m["id"] for m in reply["models"]], ["fake-9b"])
        self.assertIsNone(reply["error"])
        status, reply = self.call("GET", "/api/models?base=http%3A%2F%2F127.0.0.1%3A9%2Fv1")
        self.assertEqual(status, 200)
        self.assertEqual(reply["models"], [])
        self.assertIn("cannot reach", reply["error"])

    def test_stop_keeps_what_was_written_and_a_second_job_is_refused_while_one_runs(self):
        project = self.build_fixture()
        gate = threading.Event()

        def slow(user):
            gate.wait(5)
            time.sleep(0.05)
            return "Slowly done."

        server = self.llm(slow)
        status, reply = self.summarize(server, project)
        self.assertEqual(status, 202)
        status, busy = self.summarize(server, project)
        self.assertEqual(status, 409, busy)
        self.assertEqual(self.call("POST", "/api/build", {"repo": self.repo})[0], 409)
        self.call("POST", "/api/stop", {})
        gate.set()
        job = self.wait_job()
        self.assertEqual(job["state"], "stopped", job)
        written = len(S.load_store(os.path.join(self.maps, project, "summaries.json"))["items"])
        self.assertLess(written, job["total"])
        self.assertIn("redrawn", job["message"])
        status, _ = self.summarize(self.llm(), project)             # and a new job can start afterwards
        self.assertEqual(status, 202)
        self.wait_job()

    def test_errors_become_a_message_not_a_hang(self):
        project = self.build_fixture()
        status, reply = self.call("POST", "/api/summarize", {"project": project, "base_url": "http://127.0.0.1:9/v1"})
        self.assertEqual(status, 202)
        job = self.wait_job()
        self.assertEqual(job["state"], "error")
        self.assertIn("cannot reach", job["message"])
        # the repository folder is gone
        import shutil
        shutil.rmtree(self.repo)
        server = self.llm()
        self.summarize(server, project)
        job = self.wait_job()
        self.assertEqual(job["state"], "error")
        self.assertIn("no longer exists", job["message"])
        info = next(p for p in self.call("GET", "/api/projects")[1]["projects"] if p["name"] == project)
        self.assertFalse(info["repo_exists"])


if __name__ == "__main__":
    import unittest.mock  # noqa: F401
    unittest.main()
