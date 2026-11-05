"""Learning loop tests: the logging proxy against a fake model server (no Jix, Ghidra or GPU needed),
session outcomes, the experience store and the DPO pairing."""

import asyncio
import http.client
import json
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from learning import dataset_prep, logging_proxy, session_log  # noqa: E402
from learning.experience_store import ExperienceStore  # noqa: E402
from learning.sessions import SessionTracker, StreamAssembler, is_error_result  # noqa: E402


def sse(*events):
    return b"".join(b"data: " + (e if isinstance(e, bytes) else json.dumps(e).encode()) + b"\n\n" for e in events)


def delta(**fields):
    return {"model": "fake-model", "choices": [{"index": 0, "delta": fields, "finish_reason": None}]}


def finish(reason):
    return {"model": "fake-model", "choices": [{"index": 0, "delta": {}, "finish_reason": reason}]}


class FakeModelServer:
    """Answers /v1/chat/completions from a queue of canned SSE bodies and records what it was sent."""

    def __init__(self, replies):
        self.replies = list(replies)
        self.received = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def do_GET(self):
                body = json.dumps({"data": [{"id": "fake-model"}]}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                outer.received.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                body = outer.replies.pop(0)
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                for i in range(0, len(body), 40):           # small chunks: events split across reads
                    piece = body[i:i + 40]
                    self.wfile.write(b"%x\r\n" % len(piece) + piece + b"\r\n")
                    self.wfile.flush()
                self.wfile.write(b"0\r\n\r\n")

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def chat(port, messages, tools=None):
    body = {"model": "fake-model", "stream": True, "messages": messages}
    if tools:
        body["tools"] = tools
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    connection.request("POST", "/v1/chat/completions", json.dumps(body), {"Content-Type": "application/json"})
    response = connection.getresponse()
    data = response.read()
    connection.close()
    return response.status, data


TOOL_CALL = sse(
    delta(role="assistant", content=""),
    delta(tool_calls=[{"index": 0, "id": "c1", "function": {"name": "get_function", "arguments": '{"addr":'}}]),
    delta(tool_calls=[{"index": 0, "function": {"arguments": ' "0x401000"}'}}]),
    finish("tool_calls"), b"[DONE]")


class ProxyTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.logs = str(Path(self.tmp.name, "sessions"))

    def logged(self, count):
        """The proxy logs just after the client has the whole reply: wait for the lines."""
        for _ in range(100):
            turns = session_log.load_turns(self.logs)
            if len(turns) >= count:
                return turns
            time.sleep(0.05)
        self.fail(f"expected {count} logged turns, found {len(session_log.load_turns(self.logs))}")

    def start(self, replies, **config):
        upstream = FakeModelServer(replies)
        self.addCleanup(upstream.close)
        cfg = logging_proxy.ProxyConfig("127.0.0.1", upstream.port, log_dir=self.logs, **config)
        proxy = logging_proxy.serve(cfg, 0)
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        self.addCleanup(proxy.server_close)
        self.addCleanup(proxy.shutdown)
        return upstream, proxy.server_address[1]

    def raw(self, port, method, path, body=b"", headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            response = conn.getresponse()
            return response.status, response.read()
        finally:
            conn.close()

    def test_only_local_json_requests_are_forwarded(self):
        upstream, port = self.start([TOOL_CALL])
        post = "/v1/chat/completions"
        ok = {"Content-Type": "application/json"}
        # a web page can post text/plain without the browser asking first: refused
        self.assertEqual(self.raw(port, "POST", post, b"{}", {"Content-Type": "text/plain"})[0], 415)
        # DNS rebinding: the Host header is not the loopback name
        self.assertEqual(self.raw(port, "POST", post, b"{}", {**ok, "Host": "evil.example"})[0], 403)
        self.assertEqual(self.raw(port, "GET", "/v1/models", b"", {"Host": "evil.example"})[0], 403)
        # a malformed, negative or absurd Content-Length is refused unread (read(-1) would hang until the client closed)
        for length in ("abc", "-5", str(10 ** 12)):
            self.assertEqual(self.raw(port, "POST", post, b"{}", {**ok, "Content-Length": length})[0], 413, length)
        self.assertEqual(len(upstream.received), 0)  # none of it reached the model server

    def test_stream_passes_through_unchanged_and_each_turn_is_logged(self):
        answer = sse(delta(content="The function "), delta(content="returns 7."), finish("stop"), b"[DONE]")
        upstream, port = self.start([TOOL_CALL, answer])
        tools = [{"type": "function", "function": {"name": "get_function"}}]
        user = {"role": "user", "content": "What does 0x401000 do?"}
        status, data = chat(port, [{"role": "system", "content": "You are Jix."}, user], tools)
        self.assertEqual((status, data), (200, TOOL_CALL))
        assistant = {"role": "assistant", "tool_calls": [{"id": "c1", "type": "function",
                     "function": {"name": "get_function", "arguments": '{"addr": "0x401000"}'}}]}
        status, data = chat(port, [{"role": "system", "content": "You are Jix."}, user, assistant,
                                   {"role": "tool", "tool_call_id": "c1", "content": "int f() { return 7; }"}], tools)
        self.assertEqual(data, answer)
        self.assertEqual(len(upstream.received), 2)

        sessions = session_log.build_sessions(self.logged(2))
        self.assertEqual(len(sessions), 1)
        session = next(iter(sessions.values()))
        self.assertEqual(session.intent, "What does 0x401000 do?")
        self.assertEqual(session.turns, 2)
        self.assertEqual(session.attempts[0]["name"], "get_function")
        self.assertEqual(session.attempts[0]["arguments"], {"addr": "0x401000"})
        self.assertTrue(session.attempts[0]["ok"])
        self.assertEqual(session.final_answer, "The function returns 7.")
        self.assertTrue(session.clean_end)
        self.assertEqual(session_log.auto_status(session), "success")

    def test_second_turn_logs_only_new_messages(self):
        answer = sse(delta(content="ok"), finish("stop"), b"[DONE]")
        _, port = self.start([TOOL_CALL, answer])
        user = {"role": "user", "content": "hi"}
        chat(port, [user])
        assistant = {"role": "assistant", "content": "", "tool_calls": []}
        chat(port, [user, assistant, {"role": "tool", "tool_call_id": "c1", "content": "result"}])
        turns = sorted(self.logged(2), key=lambda t: t["turn"])
        self.assertEqual([m["role"] for m in turns[0]["new_messages"]], ["user"])
        self.assertEqual([m["role"] for m in turns[1]["new_messages"]], ["tool"])

    def test_unreachable_model_server_is_a_502_and_is_logged(self):
        cfg = logging_proxy.ProxyConfig("127.0.0.1", 9, log_dir=self.logs)
        proxy = logging_proxy.serve(cfg, 0)
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        self.addCleanup(proxy.server_close)
        self.addCleanup(proxy.shutdown)
        status, _ = chat(proxy.server_address[1], [{"role": "user", "content": "x"}])
        self.assertEqual(status, 502)
        self.assertEqual(self.logged(1)[0]["status"], 502)

    def test_model_list_request_passes_through(self):
        _, port = self.start([])
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        connection.request("GET", "/v1/models")
        response = connection.getresponse()
        self.assertEqual(json.loads(response.read())["data"][0]["id"], "fake-model")

    def test_non_loopback_upstream_is_refused(self):
        with self.assertRaises(ValueError):
            logging_proxy.ProxyConfig("example.com", 80)

    def test_inject_adds_notes_to_the_first_request_only(self):
        store = ExperienceStore(str(Path(self.tmp.name, "experience.jsonl")))
        store.add("Extract the vtable from address 0x1234", "find_vtable(addr=0x1234)")
        answer = sse(delta(content="ok"), finish("stop"), b"[DONE]")
        upstream, port = self.start([answer, answer], store=store, inject=2)
        chat(port, [{"role": "system", "content": "You are Jix."},
                    {"role": "user", "content": "Extract the vtable from address 0x5678"}])
        system = upstream.received[0]["messages"][0]["content"]
        self.assertTrue(system.startswith("You are Jix."))
        self.assertIn("find_vtable(addr=0x1234)", system)
        chat(port, [{"role": "user", "content": "Extract the vtable from address 0x5678"},
                    {"role": "assistant", "content": "x"}, {"role": "user", "content": "again"}])
        self.assertEqual(upstream.received[1]["messages"][0]["role"], "user")
        logged = sorted(self.logged(2), key=lambda t: t["turn"])
        self.assertEqual([m["content"] for m in logged[0]["new_messages"] if m["role"] == "system"],
                         ["You are Jix."])          # the log keeps the original, not the injected text
        self.assertEqual(len(logged[0]["injected"]), 1)


class SessionTest(unittest.TestCase):
    def turns(self, results, end="stop"):
        out = [{"session_id": "s1", "turn": 0, "ts": "2026-10-30T10:00:00", "model": "m",
                "new_messages": [{"role": "user", "content": "decompile main"}],
                "response": {"content": "", "finish_reason": "tool_calls",
                             "tool_calls": [{"id": f"c{i}", "name": "decompile", "arguments": '{"n": %d}' % i}
                                            for i in range(len(results))]}}]
        out.append({"session_id": "s1", "turn": 1, "ts": "2026-10-30T10:00:05",
                    "new_messages": [{"role": "tool", "tool_call_id": f"c{i}", "content": r}
                                     for i, r in enumerate(results)],
                    "response": {"content": "done", "tool_calls": [], "finish_reason": end}})
        return out

    def test_error_results_are_recognised(self):
        self.assertTrue(is_error_result("Error: no such function"))
        self.assertTrue(is_error_result('{"error": "timeout"}'))
        self.assertTrue(is_error_result('{"isError": true, "content": []}'))
        self.assertFalse(is_error_result("int main() { return 0; }"))
        self.assertFalse(is_error_result('{"result": "fine"}'))

    def test_outcomes(self):
        for results, end, expected in ((["code"], "stop", "success"), (["Error: x"], "stop", "failure"),
                                       (["Error: x", "code"], "stop", "success"), (["code"], "length", "unknown")):
            session = next(iter(session_log.build_sessions(self.turns(results, end)).values()))
            self.assertEqual(session_log.auto_status(session), expected, results)

    def test_rating_overrides_and_gates_what_is_learned(self):
        sessions = session_log.build_sessions(self.turns(["code"]))
        self.assertEqual(session_log.status_of(next(iter(sessions.values())), {"s1": "bad"}), "failure")
        with tempfile.TemporaryDirectory() as tmp:
            store = ExperienceStore(str(Path(tmp, "e.jsonl")))
            self.assertEqual(session_log.ingest(store, sessions, {}), 0)           # unrated: nothing
            self.assertEqual(session_log.ingest(store, sessions, {}, include_auto=True), 1)
            self.assertEqual(session_log.ingest(store, sessions, {"s1": "good"}), 0)   # already stored
            store_bad = ExperienceStore(str(Path(tmp, "bad.jsonl")))
            self.assertEqual(session_log.ingest(store_bad, sessions, {"s1": "bad"}, include_auto=True), 0)

    def test_fail_then_fix_gives_one_dpo_pair_and_a_failure_alone_gives_none(self):
        sessions = session_log.build_sessions(self.turns(["Error: bad address", "int main() {}"]))
        entries = session_log.dataset_entries(sessions, {"s1": "good"})
        self.assertEqual([e["status"] for e in entries], ["failure", "success"])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "log.jsonl")
            path.write_text("\n".join(json.dumps(e) for e in entries), encoding="utf-8")
            result = asyncio.run(dataset_prep.DatasetPrep().create_dpo_dataset(str(path)))
            self.assertEqual(result["total_pairs"], 1)
            pair = result["dpo_pairs"][0]
            self.assertEqual(pair["prompt"], "decompile main")
            self.assertIn('"n": 1', pair["chosen"])
            self.assertIn('"n": 0', pair["rejected"])
            only_failed = [dict(e, status="failure") for e in entries]
            path.write_text("\n".join(json.dumps(e) for e in only_failed), encoding="utf-8")
            result = asyncio.run(dataset_prep.DatasetPrep().create_dpo_dataset(str(path)))
            self.assertEqual(result["total_pairs"], 0)

    def test_tracker_starts_a_new_session_when_the_history_shrinks(self):
        tracker = SessionTracker()
        msgs = [{"role": "user", "content": "q"}, {"role": "assistant", "content": "a"},
                {"role": "user", "content": "q"}]
        first, _, _ = tracker.track(msgs)
        again, turn, _ = tracker.track(msgs[:1])
        self.assertNotEqual(first, again)
        self.assertEqual(turn, 0)

    def test_stream_assembler_joins_fragments(self):
        assembler = StreamAssembler()
        for event in (delta(content="a"), delta(reasoning_content="think"),
                      delta(tool_calls=[{"index": 0, "id": "x", "function": {"name": "t", "arguments": "{"}}]),
                      delta(tool_calls=[{"index": 0, "function": {"arguments": "}"}}]), finish("tool_calls")):
            assembler.feed("data: " + json.dumps(event))
        result = assembler.result()
        self.assertEqual((result["content"], result["reasoning"]), ("a", "think"))
        self.assertEqual(result["tool_calls"], [{"id": "x", "name": "t", "arguments": "{}"}])


class ExperienceStoreTest(unittest.TestCase):
    def test_similar_requests_match_and_unrelated_ones_do_not(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp, "e.jsonl"))
            store = ExperienceStore(path)
            store.add("Extract the vtable from address 0x1234", "find_vtable", session_id="a")
            store.add("Rename every function that calls strcpy", "rename_callers", session_id="b")
            self.assertIsNone(store.add("again", "x", session_id="a"))              # same session twice
            hit = store.search("extract vtable at address 0x5678")
            self.assertEqual([h["solution"] for h in hit], ["find_vtable"])
            self.assertEqual(store.search("what is the weather in Paris"), [])
            self.assertEqual(len(ExperienceStore(path)), 2)                          # persisted


if __name__ == "__main__":
    unittest.main()
