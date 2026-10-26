"""Orchestrator integration tests: the C test binary talks to the REAL Reasoner FastAPI service
(mock backend, real uvicorn/HTTP) and a fake LM Studio. Usage: python tests/run_orch_tests.py"""

import json
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUILD = ROOT / "build" / "test"
SRC = ROOT / "src"
SOURCES = ["orchestrator.c", "netio.c", "mcp.c", "jsonrpc.c", "analysis.c"]

GOOD = {"refactored_code": "int copy_name_to_object(OBJ *obj, const char *name, unsigned n)\n{\n    return 0;\n}",
        "summary": "Copies a name.", "renamed_symbols": [{"old": "param_1", "new": "obj"}, {"old": "local_48", "new": "name_buf"}]}


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def build():
    BUILD.mkdir(parents=True, exist_ok=True)
    cmd = ["gcc", "-std=c99", "-D_DEFAULT_SOURCE", "-Wall", "-Wextra", "-g", "-fsanitize=address,undefined",
           f"-I{SRC}", f"-I{ROOT / 'third_party'}", str(ROOT / "tests/c/test_orch.c"),
           *[str(SRC / s) for s in SOURCES], str(ROOT / "third_party/cJSON.c"), "-lcurl", "-lpthread",
           "-o", str(BUILD / "test_orch")]
    subprocess.run(cmd, check=True)


class FakeLMStudio(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, mode):
        self.mode, self.requests = mode, []
        super().__init__(("127.0.0.1", 0), self.Handler)
        threading.Thread(target=self.serve_forever, daemon=True).start()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def reply(self, code, obj):
            b = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def do_POST(self):
            try:
                self._post()
            except (BrokenPipeError, ConnectionResetError):
                pass  # client gave up (timeout test)

        def _post(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            srv, mode = self.server, self.server.mode
            srv.requests.append(body)

            def completion(content, finish="stop"):
                return {"choices": [{"message": {"role": "assistant", "content": content}, "finish_reason": finish}]}

            if mode == "error":
                return self.reply(404, {"error": {"message": "model 'qwen2.5-coder-7b-instruct' not found"}})
            if mode == "slow":
                time.sleep(3)
            if mode == "garbage":
                return self.reply(200, {"unexpected": True})
            if mode == "schema_rejected" and "response_format" in body:
                return self.reply(400, {"error": "'response_format.type' must be 'json_schema' or 'text'"})
            if mode == "schema_rejected":
                return self.reply(200, completion("Here:\n```c\n" + GOOD["refactored_code"] + "\n```\n"))
            if mode == "think":
                return self.reply(200, completion("<think>The user wants... {not json}</think>\n" + json.dumps(GOOD)))
            if mode == "length":
                return self.reply(200, completion(json.dumps(GOOD), "length"))
            return self.reply(200, completion(json.dumps(GOOD)))


def start_reasoner(delay):
    port = free_port()
    p = subprocess.Popen([sys.executable, "-m", "reasoner", "--backend", "mock", "--mock-delay", str(delay),
                          "--port", str(port)], cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(100):
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=1)
            return p, port
        except OSError:
            time.sleep(0.1)
    p.kill()
    raise RuntimeError("reasoner did not start")


def status(port):
    return json.load(urllib.request.urlopen(f"http://127.0.0.1:{port}/status", timeout=2))["state"]


def wait_idle(port, within=4.0):
    end = time.time() + within
    while time.time() < end:
        if status(port) == "idle":
            return True
        time.sleep(0.1)
    return False


def last_user_msg(srv):
    return srv.requests[-1]["messages"][1]["content"] if srv.requests else ""


def main():
    build()
    ok = True

    def run(scenario, delay=0.5, coder_mode="ok", reasoner=True, coder=True, check=None, pre=None):
        nonlocal ok
        rp, rport = start_reasoner(delay) if reasoner else (None, free_port())
        srv = FakeLMStudio(coder_mode) if coder else None
        cport = srv.server_address[1] if srv else free_port()
        try:
            side = pre(rport) if pre else None
            r = subprocess.run([str(BUILD / "test_orch"), scenario, str(rport), str(cport)], capture_output=True,
                               text=True, timeout=60)
            print(r.stdout.rstrip() or r.stderr.rstrip())
            good = r.returncode == 0
            if good and check:
                try:
                    check(rport, srv, side)
                except AssertionError as e:
                    print("FAIL (harness):", e, getattr(e, "args", ""))
                    good = False
            ok &= good
        finally:
            if rp:
                rp.kill()
                rp.wait()
            if srv:
                srv.shutdown()

    def has_map(rport, srv, _):
        u = last_user_msg(srv)
        assert "Analysis from a separate reasoning model" in u and "name_buf" in u, "mapping missing from coder prompt"
        assert "bad name" not in u, "invalid identifier leaked to the coder"
        assert "response_format" in srv.requests[-1] and srv.requests[-1]["response_format"]["type"] == "json_schema"
        assert srv.requests[-1]["stream"] is False and srv.requests[-1]["model"] == "qwen2.5-coder-7b-instruct"

    def no_map(rport, srv, _):
        assert "Analysis from a separate" not in last_user_msg(srv), "coder-only prompt must not contain a map"

    def freed_gpu(rport, srv, _):
        assert wait_idle(rport), "reasoner kept generating after the client gave up"

    run("ok", check=has_map)
    run("think", coder_mode="think")
    run("length", coder_mode="length")
    run("schema_rejected", coder_mode="schema_rejected", check=lambda r, s, _: len(s.requests) == 2 or (_ for _ in ()).throw(AssertionError("expected one retry")))
    run("no_reasoner", reasoner=False, check=no_map)
    run("reasoner_down", reasoner=False, check=no_map)
    run("reasoner_timeout", delay=6, check=lambda r, s, x: (no_map(r, s, x), freed_gpu(r, s, x)))
    run("strict_timeout", delay=6, check=freed_gpu)
    run("cancel", delay=30, check=freed_gpu)
    run("coder_error", coder_mode="error")
    run("coder_timeout", coder_mode="slow")
    run("coder_down", coder=False)
    run("coder_garbage", coder_mode="garbage")
    for sc in ("remote_url", "evil_host", "https_url"):
        run(sc)

    # Reasoner busy: hold the GPU with a slow request issued by someone else, then run the C pipeline.
    def hold(rport):
        def slow_call():
            try:
                urllib.request.urlopen(urllib.request.Request(
                    f"http://127.0.0.1:{rport}/analyze", data=json.dumps({"pseudocode": "int x;"}).encode(),
                    headers={"Content-Type": "application/json"}), timeout=30).read()
            except OSError:
                pass  # service is killed at the end of the scenario

        t = threading.Thread(target=slow_call, daemon=True)
        t.start()
        for _ in range(50):
            if status(rport) == "generating":
                break
            time.sleep(0.1)
        return t

    run("busy", delay=8, pre=hold, check=no_map)

    print("ALL ORCHESTRATOR TESTS PASSED" if ok else "ORCHESTRATOR TESTS FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
