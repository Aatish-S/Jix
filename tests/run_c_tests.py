"""Builds the C test binaries natively and runs them against live fake servers:
the real Python bridge server (with a fake Ghidra backend) and a scripted fake
Ollama. Usage:  python tests/run_c_tests.py
"""

import json
import os
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from bridge import protocol as P  # noqa: E402
from bridge.server import BridgeServer  # noqa: E402
from bridge.workspace import ProgramManager  # noqa: E402

BUILD = ROOT / "build" / "test"
SRC = ROOT / "src"
SOURCES = ["activity.c", "netio.c", "jsonrpc.c", "mcp.c", "analysis.c", "bridge_client.c", "llm.c", "textview.c", "workspace.c", "settings.c", "probe.c", "highlight.c", "find.c", "bridge_proc.c", "agent.c", "annotate_ui.c", "bookmarks.c", "llm_proc.c", "palette.c", "mapview.c"]

REFACTORED = {
    "refactored_code": "```c\nuint32_t compute_checksum(const uint8_t *buf, size_t len)\n{\n    return 0;\n}\n```",
    "summary": "Computes a checksum.",
    "renamed_symbols": [{"old": "param_1", "new": "buf", "reason": "pointer"}],
}


def build():
    BUILD.mkdir(parents=True, exist_ok=True)
    common = ["gcc", "-std=c99", "-D_DEFAULT_SOURCE", "-Wall", "-Wextra", "-g", "-fsanitize=address,undefined",
              f"-I{SRC}", f"-I{ROOT / 'third_party'}"]
    srcs = [str(SRC / s) for s in SOURCES] + [str(ROOT / "third_party" / "cJSON.c")]
    for name in ("test_unit", "test_net", "test_agent"):
        subprocess.run(common + [str(ROOT / "tests" / "c" / f"{name}.c")] + srcs + ["-o", str(BUILD / name)] + (["-lws2_32", "-lcrypt32"] if os.name == "nt" else ["-lm"]), check=True)
    if os.name == "nt":  # bridge_proc launches real child processes through Win32
        subprocess.run(common + [str(ROOT / "tests" / "c" / "test_proc.c"), str(SRC / "bridge_proc.c"), str(SRC / "netio.c"),
                                 "-o", str(BUILD / "test_proc"), "-lws2_32"], check=True)


# --------------------------------------------------------------------------
# fake Ghidra backend (served by the real BridgeServer)

BIG_CODE = "int f(void)\n{\n" + "    x = x + 1;\n" * 12000 + "    return x;\n}\n"  # ~170 KB


def fake_backend():
    def list_functions(params):
        return {"total": 3, "offset": 0, "functions": [
            {"name": "FUN_10001000", "address": "0x10001000", "size": 10, "external": False, "thunk": False},
            {"name": "DllMain", "address": "0x10002000", "size": 10, "external": False, "thunk": False},
            {"name": "DrvEnablePDEV", "address": "0x10003000", "size": 10, "external": False, "thunk": False}]}

    def decompile(params):
        if params.get("address") == "0x10001000":
            return {"name": "FUN_10001000", "address": "0x10001000", "signature": "int f(void)", "code": BIG_CODE,
                    "cached": False}
        raise P.BridgeError(P.NOT_FOUND, "no function contains 0xdead")

    return {"program_info": lambda p: {"name": "fake.dll", "function_count": 3},
            "list_functions": list_functions, "decompile": decompile}


# --------------------------------------------------------------------------
# fake Ollama


def ndjson(obj):
    return (json.dumps(obj) + "\n").encode()


class OllamaHandler(socketserver.StreamRequestHandler):
    requests = []  # parsed request bodies, for assertions

    def handle(self):
        headers = {}
        request_line = self.rfile.readline().decode()
        while True:
            line = self.rfile.readline().decode().strip()
            if not line:
                break
            k, _, v = line.partition(":")
            headers[k.lower()] = v.strip()
        body = json.loads(self.rfile.read(int(headers["content-length"])))
        OllamaHandler.requests.append((request_line.strip(), body))
        mode = self.server.mode
        w = self.wfile

        def send(data, split=False):
            if split:  # exercise partial NDJSON lines across TCP segments
                w.write(data[: len(data) // 2]); w.flush(); time.sleep(0.02); w.write(data[len(data) // 2:])
            else:
                w.write(data)
            w.flush()

        if mode == "error":
            payload = json.dumps({"error": "model 'qwen3:8b' not found"}).encode()
            w.write(b"HTTP/1.0 404 Not Found\r\nContent-Type: application/json\r\n\r\n" + payload)
            return

        chunked = mode == "chunked"
        if chunked:
            w.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/x-ndjson\r\n\r\n")
        else:
            w.write(b"HTTP/1.0 200 OK\r\nContent-Type: application/x-ndjson\r\n\r\n")
        w.flush()

        def emit(obj, split=False):
            data = ndjson(obj)
            if chunked:
                # chunk boundaries deliberately do not align with line boundaries
                for part in (data[:7], data[7:]):
                    send(b"%x\r\n" % len(part) + part + b"\r\n")
            else:
                send(data, split)

        def msg(**kw):
            return {"model": "qwen3:8b", "message": {"role": "assistant", **kw}, "done": False}

        if mode == "text":
            text = "Here you go:\n```json\n" + json.dumps(REFACTORED) + "\n```"
            for i in range(0, len(text), 40):
                emit(msg(content=text[i:i + 40]))
        else:
            emit(msg(content="", thinking="hmm"))
            emit(msg(content="Analysing "), split=True)
            emit(msg(content="function..."))
            args = REFACTORED
            if mode == "refactor-str":
                args = json.dumps(REFACTORED)  # arguments as JSON text instead of an object
                args = args
            emit(msg(content="", tool_calls=[{"function": {"name": "refactor_binary_logic", "arguments": args}}]))
        emit({"model": "qwen3:8b", "message": {"role": "assistant", "content": ""}, "done": True})
        if chunked:
            send(b"0\r\n\r\n")


class LmStudioHandler(socketserver.StreamRequestHandler):
    """Fake LM Studio: OpenAI-compatible /v1/chat/completions streamed as server-sent events."""

    requests = []  # (request_line, headers, body)

    def handle(self):
        headers = {}
        request_line = self.rfile.readline().decode()
        while True:
            line = self.rfile.readline().decode().strip()
            if not line:
                break
            k, _, v = line.partition(":")
            headers[k.lower()] = v.strip()
        body = json.loads(self.rfile.read(int(headers["content-length"])))
        LmStudioHandler.requests.append((request_line.strip(), headers, body))
        mode = self.server.mode
        w = self.wfile
        if mode == "error":
            payload = json.dumps({"error": {"message": "model not loaded", "type": "invalid_request_error"}}).encode()
            w.write(b"HTTP/1.0 404 Not Found\r\nContent-Type: application/json\r\n\r\n" + payload)
            return
        chunked = mode == "chunked"
        if chunked:
            w.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/event-stream\r\n\r\n")
        else:
            w.write(b"HTTP/1.0 200 OK\r\nContent-Type: text/event-stream\r\n\r\n")
        w.flush()

        def send(raw):
            if chunked:  # chunk boundaries deliberately split events in the middle
                for part in (raw[:9], raw[9:]):
                    w.write(b"%x\r\n" % len(part) + part + b"\r\n")
            else:
                w.write(raw)
            w.flush()

        def event(delta, finish=None):
            obj = {"id": "c1", "object": "chat.completion.chunk", "model": "qwen",
                   "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}
            send(b"data: " + json.dumps(obj).encode() + b"\n\n")

        if mode == "text":
            text = "Here you go:\n```json\n" + json.dumps(REFACTORED) + "\n```"
            event({"role": "assistant", "content": ""})
            for i in range(0, len(text), 40):
                event({"content": text[i:i + 40]})
            event({}, "stop")
        else:
            args = json.dumps(REFACTORED)
            event({"role": "assistant", "content": "", "reasoning_content": "hmm"})
            event({"content": "Analysing "})
            event({"content": "function..."})
            third = len(args) // 3
            event({"tool_calls": [{"index": 0, "id": "call_1", "type": "function",
                                   "function": {"name": "refactor_binary_logic", "arguments": ""}}]})
            for i in range(0, len(args), third + 1):  # arguments arrive in fragments
                event({"tool_calls": [{"index": 0, "function": {"arguments": args[i:i + third + 1]}}]})
            event({}, "tool_calls")
        send(b"data: [DONE]\n\n")
        if chunked:
            w.write(b"0\r\n\r\n")
            w.flush()


class ProbeHandler(socketserver.StreamRequestHandler):
    """Fake model-list endpoints for the settings page's connection test."""

    requests = []

    def handle(self):
        headers = {}
        request_line = self.rfile.readline().decode().strip()
        while True:
            line = self.rfile.readline().decode().strip()
            if not line:
                break
            k, _, v = line.partition(":")
            headers[k.lower()] = v.strip()
        ProbeHandler.requests.append((request_line, headers))
        mode, w = self.server.mode, self.wfile

        def reply(status, obj, chunked=False):
            payload = json.dumps(obj).encode()
            head = b"HTTP/1.1 %d X\r\nContent-Type: application/json\r\n" % status
            if chunked:
                half = len(payload) // 2
                parts = (payload[:half], payload[half:])
                body = b"".join(b"%x\r\n" % len(c) + c + b"\r\n" for c in parts) + b"0\r\n\r\n"
                w.write(head + b"Transfer-Encoding: chunked\r\n\r\n" + body)
            else:
                w.write(head + b"Connection: close\r\n\r\n" + payload)

        if mode == "ollama":
            reply(200, {"models": [{"name": "qwen3:8b"}, {"name": "llama3"}]})
        elif mode == "lms":
            reply(200, {"object": "list", "data": [{"id": "qwen2.5-coder-7b"}, {"id": "text-embedding-x"}]}, chunked=True)
        elif mode == "lms-401":
            reply(401, {"error": {"message": "bad key"}})
        else:
            reply(200, {"hello": 1})


# --------------------------------------------------------------------------
# scripted model for the agent loop: speaks both the Ollama and the OpenAI/LM Studio dialect and checks
# that the conversation the client sends back is well-formed for each of them

def call(_tool, **args):  # the tool name is positional-only in spirit: a tool may have an argument called name
    return (_tool, args)


AGENT_SCRIPTS = {
    # each entry answers one model turn; the turn is the number of assistant messages already in the history
    "flow": [("Let me look. ", [call("list_functions", filter="crypt"), call("get_function_code", function="0x1000")]),
             ("", [call("rename_function", function="0x1000", new_name="parse_header")]),
             ("Done: renamed.", [])],
    "deny": [("", [call("rename_function", function="0x1000", new_name="parse_header"),
                   call("get_function_code", function="0x1000")]),
             ("Understood, leaving it.", [])],
    "invalid": [("", [call("rename_function", function="0x1000", new_name="bad name!")]), ("Fixed.", [])],
    "unknown": [("", [call("delete_everything")]), ("ok", [])],
    "loop": [("", [call("list_functions", filter=c)]) for c in "abcdefgh"],  # distinct calls: only the step limit stops it
    "repeat": [("", [call("get_program_info")])],  # the same call forever: loop detection stops it
    "textcall": [('<tool_call>{"name": "get_program_info", "arguments": {}}</tool_call>', None), ("It is a PE file.", [])],
    "multi": [("", [call("get_callers", function="a"), call("get_callees", function="a"), call("get_xrefs", address="0x1000")]),
              ("All three done.", [])],
    "autosafe": [("", [call("set_comment", address="0x1000", text="parses the MZ header", kind="plate"),
                       call("rename_function", function="0x1000", new_name="parse_header"),
                       call("save_note", address="0x1000", text="Checks the MZ magic."), call("get_notes", filter="MZ")]),
                 ("Applied.", [])],
    "autosafe-named": [("", [call("rename_function", function="entry", new_name="parse_header")]), ("Done.", [])],
    "newtools": [("", [call("list_imports", filter="file", offset="0"), call("read_bytes", address="0x1000", length=32),
                       call("analyze_function", function="entry"), call("list_exports"),
                       call("list_functions", only_unnamed="true", min_size=16, offset=0)]),
                 ("", [call("get_function_code", function="entry", start_line=3, max_lines=2)]),
                 ("Triage done.", [])],
    "analysis": [("", [call("reachable_imports", function="entry", category="network"), call("get_pe_info"),
                       call("find_call_paths", source="entry", target="CreateFileW"),
                       call("set_function_signature", function="0x1000", signature="int f(void *ctx)"),
                       call("create_struct", name="Hdr", fields="uint magic; ushort version")]),
                 ("Analysis finished.", [])],
    "cancel": [("", [call("list_functions"), call("get_program_info")]), ("Recovered.", [])],
}
AGENT_SCRIPTS["auto"] = AGENT_SCRIPTS["flow"]
AGENT_SCRIPTS["continue"] = AGENT_SCRIPTS["loop"]
AGENT_SCRIPTS["think"] = [("", [call("get_program_info")]), ("Result: <think>inline thoughts</think>\n\nDone thinking.", [])]
AGENT_SCRIPTS["compact"] = [("", [call("get_program_info")]), ("", [call("get_function_code", function="0x1000")]),
                            ("", [call("list_functions", filter="a")]), ("", [call("get_function_code", function="0x2000")]),
                            ("", [call("list_functions", filter="b")]), ("All done.", [])]
AGENT_SCRIPTS["reasoner"] = [("", [call("get_function_code", function="0x1000")]),
                             ("", [call("consult_reasoner", question="What does 0x1000 do and what should it be named?")]),
                             ("", [call("rename_function", function="0x1000", new_name="parse_header")]),
                             ("Renamed after consulting.", [])]
AGENT_SCRIPTS["reasoner-down"] = AGENT_SCRIPTS["reasoner"]
# a model stuck repeating a paragraph (content, or its reasoning); after the nudge it behaves
for _name in ("runaway", "runaway-think", "runaway-forever"):
    AGENT_SCRIPTS[_name] = [("", [call("get_program_info")]), ("Final answer after a nudge.", [])]
RUNAWAY_SCENARIOS = {"runaway", "runaway-think", "runaway-forever"}
# replies that stop at the length limit: all spent thinking (then it recovers), or a partly written answer
AGENT_SCRIPTS["truncated"] = [("", [call("get_program_info")]), ("Final answer after a nudge.", [])]
AGENT_SCRIPTS["truncated-text"] = [("This answer was cut o", [])]
TRUNC_NUDGE = "[Jix] Your last reply used up"
RUNAWAY_LOOP = "Actually, let me search for the reward code once more. I will call list_functions with a filter on RewardedAd. "
NUDGE = "[Jix] Your last reply was cut off"
AGENT_SCRIPTS["reasoner-model"] = [("It parses the MZ header; name it parse_header.", [])]
# reasoning streamed in the provider's own field (Ollama "thinking", OpenAI-style "reasoning_content")
AGENT_THINK = {("think", 0): "Plan: check the program info first.", ("reasoner-model", 0): "Reasoning about the MZ magic 0x5a4d.",
               "summary": "Compressing the history."}
COUNTER_SCENARIOS = {"compact"}  # the history is rewritten mid-run, so turns are counted per request
SUMMARY_TEXT = "- Goal: find the header parser.\n- Looked at program info and function 0x1000 (returns 0x5a4d).\n- Nothing renamed yet."


AGENT_TOOLS = 37  # the 33 analysis and edit tools plus the 4 code map tools (build_code_map, code_map_overview/find/explain)


def check_agent_history(problems, body, openai, tools=AGENT_TOOLS):
    if "tools" in body:  # an agent turn is capped so that one runaway reply cannot run for half an hour
        cap = body.get("max_tokens") if openai else (body.get("options") or {}).get("num_predict")
        if cap != 3072:
            problems.append(f"the agent request has no reply cap (max_tokens / num_predict = {cap!r})")
    msgs = body["messages"]
    if not msgs or msgs[0].get("role") != "system":
        problems.append("the system prompt is not the first message")
    if "tools" in body and len(body["tools"]) != tools:  # no tools: a summary or reasoner request
        problems.append(f"the request does not offer the {tools} tools")
    i = 0
    while i < len(msgs):
        m = msgs[i]
        if m.get("role") == "assistant" and m.get("tool_calls"):
            calls = m["tool_calls"]
            results = msgs[i + 1:i + 1 + len(calls)]
            if len(results) != len(calls) or any(r.get("role") != "tool" for r in results):
                problems.append(f"assistant tool_calls at {i} are not followed by {len(calls)} tool results")
            else:
                for c, r in zip(calls, results):
                    args = c["function"]["arguments"]
                    if openai:
                        if r.get("tool_call_id") != c.get("id") or not c.get("id"):
                            problems.append(f"tool_call_id mismatch: {c.get('id')!r} vs {r.get('tool_call_id')!r}")
                        if c.get("type") != "function":
                            problems.append("openai tool_call without type=function")
                        if not isinstance(args, str):
                            problems.append("openai arguments must be a JSON string")
                        else:
                            json.loads(args)
                    else:
                        if not isinstance(args, dict):
                            problems.append("ollama arguments must be an object")
                        if r.get("tool_name") != c["function"]["name"]:
                            problems.append("ollama tool message lacks tool_name")
            i += 1 + len(calls)
        else:
            if m.get("role") == "tool":
                problems.append(f"orphan tool message at {i}")
            i += 1


class AgentModelHandler(socketserver.StreamRequestHandler):
    def handle(self):
        try:
            self._handle()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            pass  # the client hung up on a runaway reply, as it should

    def _handle(self):
        headers = {}
        request_line = self.rfile.readline().decode()
        while True:
            line = self.rfile.readline().decode().strip()
            if not line:
                break
            k, _, v = line.partition(":")
            headers[k.lower()] = v.strip()
        body = json.loads(self.rfile.read(int(headers["content-length"])))
        openai = "/api/chat" not in request_line
        srv = self.server
        srv.requests.append(body)
        check_agent_history(srv.problems, body, openai, getattr(srv, "expected_tools", AGENT_TOOLS))
        srv.last_tools = [m["content"] for m in body["messages"] if m.get("role") == "tool"]
        script = AGENT_SCRIPTS[srv.scenario]
        if body["messages"][0]["content"].startswith("You compress the history"):
            text, calls, think = SUMMARY_TEXT, [], AGENT_THINK["summary"]
            srv.summary_requests = getattr(srv, "summary_requests", 0) + 1
        else:
            if srv.scenario in COUNTER_SCENARIOS:
                turn = getattr(srv, "counter", 0)
                srv.counter = turn + 1
            else:
                turn = sum(1 for m in body["messages"] if m.get("role") == "assistant")
            text, calls = script[min(turn, len(script) - 1)]
            think = AGENT_THINK.get((srv.scenario, turn))
            if srv.scenario in RUNAWAY_SCENARIOS:
                nudged = any(m.get("role") == "user" and m.get("content", "").startswith(NUDGE) for m in body["messages"])
                if srv.scenario == "runaway-forever" or not nudged:
                    if srv.scenario == "runaway-think":
                        text, calls, think = "", [], RUNAWAY_LOOP * 80
                    else:
                        text, calls, think = "Hmm. " + RUNAWAY_LOOP * 80, [], None
        truncated = srv.scenario == "truncated-text"
        if srv.scenario == "truncated" and not any(m.get("role") == "user" and m.get("content", "").startswith(TRUNC_NUDGE)
                                                   for m in body["messages"]):
            text, calls, think, truncated = "", [], "Let me think about this for a very long time. " * 6, True
        w = self.wfile
        w.write(b"HTTP/1.0 200 OK\r\nContent-Type: text/event-stream\r\n\r\n")

        def out(obj, sse):
            data = json.dumps(obj).encode()
            w.write((b"data: " + data + b"\n\n") if sse else (data + b"\n"))
            w.flush()

        def pieces(t, n=14):
            return [t[i:i + n] for i in range(0, len(t), n)]

        if not openai:
            for piece in pieces(think or "", 9):
                out({"message": {"role": "assistant", "content": "", "thinking": piece}, "done": False}, False)
            for piece in pieces(text):
                out({"message": {"role": "assistant", "content": piece}, "done": False}, False)
            if calls:
                out({"message": {"role": "assistant", "content": "", "tool_calls": [
                    {"function": {"name": n, "arguments": a}} for n, a in calls]}, "done": False}, False)
            out({"message": {"role": "assistant", "content": ""}, "done": True, **({"done_reason": "length"} if truncated else {})}, False)
        else:
            def delta(d, finish=None):
                out({"choices": [{"index": 0, "delta": d, "finish_reason": finish}]}, True)

            delta({"role": "assistant", "content": ""})
            for piece in pieces(think or "", 9):
                delta({"reasoning_content": piece})
            for piece in pieces(text):
                delta({"content": piece})
            if calls:
                for k, (n, _) in enumerate(calls):
                    delta({"tool_calls": [{"index": k, "id": f"call_{k + 1}", "type": "function",
                                           "function": {"name": n, "arguments": ""}}]})
                frags = [pieces(json.dumps(a), 9) for _, a in calls]  # interleave the fragments of different calls
                for r in range(max(len(f) for f in frags)):
                    for k, f in enumerate(frags):
                        if r < len(f):
                            delta({"tool_calls": [{"index": k, "function": {"arguments": f[r]}}]})
            delta({}, "length" if truncated else "tool_calls" if calls else "stop")
            w.write(b"data: [DONE]\n\n")


class Tcp(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def serve(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server.server_address[1]


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def run_map_test():
    """The code map panel against the real bridge server and map service (a fake program) and a fake model server."""
    sys.path.insert(0, str(ROOT / "tests"))
    from bridge import map_methods as MM
    from bridge.map_service import MapService
    from test_map_binary import CATEGORY, FakeSource
    from test_summarize import FakeLLM

    with tempfile.TemporaryDirectory() as maps:
        svc = MapService(FakeSource(), maps, decompile=lambda address: "int f(void)\n{\n    return 1;\n}\n" * 3,
                         save_note=lambda params: {"saved": True, **params}, categorize=lambda name: CATEGORY.get(name, "other"))
        holder = MM.MapMixin()
        holder._map = svc
        server = BridgeServer(("127.0.0.1", 0), holder.map_methods())
        llm = FakeLLM(lambda user: "Does something useful.")
        try:
            return run(["map", serve(server), llm.server.server_address[1]])
        finally:
            svc.close()
            llm.close()
            server.shutdown()


def run(args):
    exe = "test_agent" if args[0] == "agent" else "test_net"
    args = args[1:] if args[0] == "agent" else args
    r = subprocess.run([str(BUILD / exe), *map(str, args)], capture_output=True, text=True, timeout=60)
    print(r.stdout.strip() or r.stderr.strip())
    if r.returncode != 0 and r.stderr.strip():
        print(r.stderr.strip())
    return r.returncode == 0


def main():
    build()
    ok = True

    r = subprocess.run([str(BUILD / "test_unit")], capture_output=True, text=True, cwd=ROOT)
    print(r.stdout.strip(), r.stderr.strip())
    ok &= r.returncode == 0

    if os.name == "nt":
        r = subprocess.run([str(BUILD / "test_proc")], capture_output=True, text=True, cwd=BUILD)
        print(r.stdout.strip(), r.stderr.strip())
        ok &= r.returncode == 0

    bridge = BridgeServer(("127.0.0.1", 0), fake_backend())
    ok &= run(["bridge", serve(bridge)])
    ok &= run(["dead", free_port()])
    ok &= run_map_test()
    for mode in ("on", "off"):  # the bridge's idle timeout, with and without keepalive pings
        idle = BridgeServer(("127.0.0.1", 0), ProgramManager(lambda path: None).methods(), idle_timeout=1.2)
        ok &= run(["keepalive", serve(idle), mode])
        idle.shutdown()

    for mode, scenario in (("native", "tool"), ("native", "refactor-str"), ("chunked", "chunked"),
                           ("text", "text"), ("error", "error")):
        srv = Tcp(("127.0.0.1", 0), OllamaHandler)
        srv.mode = mode
        before = len(OllamaHandler.requests)
        ok &= run(["llm", serve(srv), scenario])
        req_line, body = OllamaHandler.requests[before]
        assert req_line.startswith("POST /api/chat HTTP/1.0"), req_line
        assert body["stream"] is True and body["tools"][0]["function"]["name"] == "refactor_binary_logic"
        assert body["messages"][0]["role"] == "system" and "UNTRUSTED" in body["messages"][0]["content"]
        assert body["options"]["num_ctx"] == 8192
        assert body["options"]["num_predict"] == 9216, body["options"]  # whole-function runs get 3x the agent cap
        srv.shutdown()
    ok &= run(["llm", free_port(), "dead"])

    for mode in ("tool", "chunked", "text", "error"):
        srv = Tcp(("127.0.0.1", 0), LmStudioHandler)
        srv.mode = mode
        before = len(LmStudioHandler.requests)
        ok &= run(["llm", serve(srv), "lms-" + mode])
        req_line, headers, body = LmStudioHandler.requests[before]
        assert req_line.startswith("POST /v1/chat/completions HTTP/1.0"), req_line
        assert headers.get("authorization") == "Bearer lm-studio", headers
        assert body["stream"] is True and body["tools"][0]["function"]["name"] == "refactor_binary_logic"
        assert "options" not in body and "think" not in body, "Ollama-only fields leaked into an OpenAI request"
        assert body["max_tokens"] == 9216, body.get("max_tokens")
        assert body["messages"][0]["role"] == "system" and "UNTRUSTED" in body["messages"][0]["content"]
        srv.shutdown()
    ok &= run(["llm", free_port(), "lms-dead"])

    for mode, kind in (("ollama", "ollama"), ("lms", "lms"), ("lms-401", "lms-401"), ("other", "notmodels")):
        srv = Tcp(("127.0.0.1", 0), ProbeHandler)
        srv.mode = mode
        before = len(ProbeHandler.requests)
        ok &= run(["probe", serve(srv), kind])
        req_line, headers = ProbeHandler.requests[before]
        want = "GET /api/tags HTTP/1.0" if kind in ("ollama", "notmodels") else "GET /v1/models HTTP/1.0"
        assert req_line == want, req_line
        if kind.startswith("lms"):
            assert headers.get("authorization") == "Bearer lm-studio", headers
        srv.shutdown()
    for provider in ("ollama", "lmstudio"):
        for scenario in ("flow", "auto", "deny", "invalid", "unknown", "loop", "textcall", "multi", "cancel", "continue",
                         "think", "compact", "reasoner", "reasoner-down", "repeat", "newtools", "analysis", "autosafe", "autosafe-named",
                         "runaway", "runaway-think", "runaway-forever", "truncated", "truncated-text"):
            srv = Tcp(("127.0.0.1", 0), AgentModelHandler)
            srv.scenario, srv.requests, srv.problems, srv.last_tools = scenario, [], [], []
            rport, rsrv = 0, None
            if scenario.startswith("reasoner"):
                srv.expected_tools = AGENT_TOOLS + 1  # plus consult_reasoner
                if scenario == "reasoner":
                    rsrv = Tcp(("127.0.0.1", 0), AgentModelHandler)
                    rsrv.scenario, rsrv.requests, rsrv.problems, rsrv.last_tools = "reasoner-model", [], [], []
                    rport = serve(rsrv)
                else:
                    rport = free_port()  # nothing listens: the reasoner is down
            ok &= run(["agent", serve(srv), provider, scenario, rport])
            if rsrv is not None:
                req = rsrv.requests[0] if rsrv.requests else {}
                msgs = req.get("messages", [])
                if (not msgs or "tools" in req or "reasoning half" not in msgs[0]["content"] or "0x5a4d" not in msgs[1]["content"]
                        or "Question: What does 0x1000 do" not in msgs[1]["content"] or req.get("model") != "reasoner-model"):
                    print("  the reasoner was not asked the right way:", json.dumps(req)[:300])
                    ok = False
                if rsrv.problems:
                    print("  reasoner request problems:", rsrv.problems)
                    ok = False
                rsrv.shutdown()
            if scenario.startswith("reasoner") and "consult_reasoner" not in srv.requests[0]["messages"][0]["content"]:
                print("  the system prompt does not mention consult_reasoner")
                ok = False
            if scenario in RUNAWAY_SCENARIOS:
                junk = [m for r in srv.requests for m in r["messages"] if m.get("role") == "assistant" and "Actually, let me" in (m.get("content") or "")]
                nudges = max((sum(1 for m in r["messages"] if m.get("role") == "user" and m.get("content", "").startswith(NUDGE))
                              for r in srv.requests), default=0)
                if junk:
                    print("  the runaway reply was kept in the conversation")
                    ok = False
                if nudges < (2 if scenario == "runaway-forever" else 1):
                    print(f"  the model was not told it was repeating (nudges seen: {nudges})")
                    ok = False
            if scenario == "compact":
                later = [r for r in srv.requests if any(m.get("role") == "user" and m["content"].startswith("[Summary of the earlier conversation") for m in r["messages"])]
                if not getattr(srv, "summary_requests", 0) or not later:
                    print("  the history was never summarised")
                    ok = False
                elif not any("[The user's request you are working on, verbatim]" in m["content"] for m in later[0]["messages"] if m.get("role") == "user"):
                    print("  the summary lost the user's request")
                    ok = False
            if srv.problems:
                print("  fake model saw a malformed conversation:", srv.problems)
                ok = False
            joined = "\n".join(srv.last_tools)
            expect = {"invalid": "identifier", "unknown": "no tool named", "deny": "denied", "cancel": "Cancelled by the user",
                      "flow": "Renamed the function", "multi": "references to",
                      "reasoner": "It parses the MZ header", "reasoner-down": "the reasoner failed",
                      "newtools": "Library calls (2)", "analysis": "reachable from entry", "autosafe": "Saved the summary",
                      "autosafe-named": "Renamed the function"}.get(scenario)
            if expect and expect not in joined:
                print(f"  expected {expect!r} in the tool results the model saw, got: {joined[:200]!r}")
                ok = False
            srv.shutdown()
    ok &= run(["probe", free_port(), "dead"])
    ws_bridge = BridgeServer(("127.0.0.1", 0), ProgramManager(lambda path: None).methods())
    ok &= run(["probe", serve(ws_bridge), "bridge"])
    ok &= run(["probe", serve(bridge), "bridge-old"])  # a bridge without workspace_status answers with an error

    print("ALL C TESTS PASSED" if ok else "C TESTS FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
