"""Tests for the headless model client (bridge/llm_client.py) against a fake server."""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from bridge import llm_client as L  # noqa: E402
from fake_llm import FakeLlm  # noqa: E402


def client(srv, **kw):
    return L.LlmClient(L.LlmConfig(model="m", dialect=srv.dialect, port=srv.port, retries=kw.pop("retries", 0), **kw))


class ChatTest(unittest.TestCase):
    def test_openai_dialect_and_json_mode(self):
        with FakeLlm(lambda m, b: '{"a": 1}') as srv:
            r = client(srv, api_key="k").chat([{"role": "user", "content": "hi"}], json_mode=True)
        self.assertEqual(r.text, '{"a": 1}')
        rq = srv.requests[0]
        self.assertEqual(rq["path"], "/v1/chat/completions")
        self.assertEqual(rq["body"]["response_format"], {"type": "json_object"})
        self.assertEqual(rq["auth"], "Bearer k")
        self.assertEqual((r.prompt_tokens, r.completion_tokens), (10, 5))

    def test_ollama_dialect(self):
        with FakeLlm(lambda m, b: "ok", dialect="ollama") as srv:
            c = client(srv, num_ctx=8192, think=False)
            r = c.chat([{"role": "user", "content": "hi"}], json_mode=True, max_tokens=50)
        b = srv.requests[0]["body"]
        self.assertEqual(srv.requests[0]["path"], "/api/chat")
        self.assertEqual((b["format"], b["think"], b["options"]["num_ctx"], b["options"]["num_predict"]), ("json", False, 8192, 50))
        self.assertEqual(r.text, "ok")

    def test_openai_dialect_can_switch_thinking_off_for_llama_server(self):
        with FakeLlm(lambda m, b: "ok") as srv:
            client(srv, think=False).chat([])
            client(srv).chat([])
        self.assertEqual(srv.requests[0]["body"]["chat_template_kwargs"], {"enable_thinking": False})
        self.assertNotIn("chat_template_kwargs", srv.requests[1]["body"])  # untouched unless asked

    def test_thinking_is_separated_from_the_answer(self):
        with FakeLlm(lambda m, b: "<think>hmm</think>\nanswer") as srv:
            r = client(srv).chat([])
        self.assertEqual((r.text, r.reasoning), ("answer", "hmm"))
        self.assertEqual(L.strip_thinking("a<think>cut off"), ("a", "cut off"))

    def test_server_errors_are_retried_but_client_errors_are_not(self):
        n = {"i": 0}

        def flaky(m, b):
            n["i"] += 1
            return {"status": 503, "body": {"error": "loading"}} if n["i"] < 3 else "fine"
        with FakeLlm(flaky) as srv:
            import bridge.llm_client as mod
            real = mod.time.sleep
            mod.time.sleep = lambda s: None
            try:
                self.assertEqual(client(srv, retries=3).chat([]).text, "fine")
            finally:
                mod.time.sleep = real
        with FakeLlm(lambda m, b: {"status": 400, "body": {"error": {"message": "bad model"}}}) as srv:
            with self.assertRaises(L.LlmError) as c:
                client(srv, retries=3).chat([])
            self.assertIn("bad model", str(c.exception))
            self.assertEqual(len(srv.requests), 1)
            self.assertFalse(c.exception.retryable)

    def test_unreachable_server_is_a_retryable_error(self):
        c = L.LlmClient(L.LlmConfig(model="m", port=1, retries=0))
        with self.assertRaises(L.LlmError) as e:
            c.chat([])
        self.assertTrue(e.exception.retryable)

    def test_only_loopback_servers_are_accepted(self):
        for host in ("example.com", "10.0.0.5", "0.0.0.0"):
            with self.assertRaises(ValueError):
                L.LlmClient(L.LlmConfig(model="m", host=host))
        L.LlmClient(L.LlmConfig(model="m", host="localhost"))
        L.LlmClient(L.LlmConfig(model="m", host="::1"))
        with self.assertRaises(ValueError):
            L.LlmClient(L.LlmConfig(model=""))

    def test_model_listing(self):
        for d in ("openai", "ollama"):
            with FakeLlm(lambda m, b: "", dialect=d, models=("a", "b")) as srv:
                self.assertEqual(client(srv).models(), ["a", "b"])


TOOLS = [{"name": "list_imports", "description": "x", "parameters": {"type": "object", "properties": {"filter": {"type": "string"}}}}]


class ToolCallTest(unittest.TestCase):
    def test_native_calls_are_parsed_in_both_dialects(self):
        reply = {"content": "", "tool_calls": [("list_imports", {"filter": "Crypt"})]}
        for dialect in ("openai", "ollama"):
            with FakeLlm(lambda m, b: reply, dialect=dialect) as srv:
                r = client(srv).chat([{"role": "user", "content": "x"}], tools=TOOLS)
            body = srv.requests[0]["body"]
            self.assertEqual(body["tools"], [{"type": "function", "function": TOOLS[0]}])
            self.assertEqual([(c["name"], c["arguments"]) for c in r.tool_calls], [("list_imports", {"filter": "Crypt"})], dialect)

    def test_arguments_that_are_not_json_are_kept_as_text(self):
        raw = {"choices": [{"message": {"tool_calls": [{"id": "a", "function": {"name": "f", "arguments": "{not json"}}]}}]}
        c = L.LlmClient(L.LlmConfig(model="m", port=1))
        self.assertEqual(c._parse(raw).tool_calls, [{"id": "a", "name": "f", "arguments": "{not json"}])
        self.assertEqual(c._parse({"choices": [{"message": {"tool_calls": [{"function": {"name": "f", "arguments": ""}}]}}]}).tool_calls[0]["arguments"], {})

    def test_history_messages_per_dialect(self):
        r = L.Reply(text="", tool_calls=[{"id": "c1", "name": "list_imports", "arguments": {"filter": "a"}}])
        o = L.assistant_message("openai", r)
        self.assertEqual(o["tool_calls"][0]["function"]["arguments"], '{"filter": "a"}')  # a JSON string, as OpenAI wants
        self.assertEqual(L.tool_message("openai", r.tool_calls[0], "ok"), {"role": "tool", "tool_call_id": "c1", "name": "list_imports", "content": "ok"})
        ol = L.assistant_message("ollama", r)
        self.assertEqual(ol["tool_calls"][0]["function"]["arguments"], {"filter": "a"})  # an object, as Ollama wants
        self.assertEqual(L.tool_message("ollama", r.tool_calls[0], "ok")["role"], "tool")
        self.assertNotIn("tool_calls", L.assistant_message("openai", L.Reply(text="hi")))


SCHEMA = {"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"]}


class StructuredOutputTest(unittest.TestCase):
    def test_servers_that_take_json_object_plus_schema(self):
        with FakeLlm(lambda m, b: '{"name": "x"}') as srv:
            c = client(srv)
            self.assertEqual(c.chat([], schema=SCHEMA).text, '{"name": "x"}')
            c.chat([], schema=SCHEMA)
        rf = srv.requests[0]["body"]["response_format"]
        self.assertEqual(rf, {"type": "json_object", "schema": SCHEMA})
        self.assertEqual(len(srv.requests), 2)  # nothing was retried

    def test_falls_back_to_the_openai_form_and_remembers_it(self):
        def respond(messages, body):
            rf = body.get("response_format", {})
            if rf.get("type") == "json_object" and "schema" in rf:
                return {"status": 400, "body": {"error": "response_format.type must be json_schema"}}
            return '{"name": "ok"}'
        with FakeLlm(respond) as srv:
            c = client(srv)
            self.assertEqual(c.chat([], schema=SCHEMA).text, '{"name": "ok"}')
            self.assertEqual(len(srv.requests), 2)
            c.chat([], schema=SCHEMA)
        self.assertEqual(len(srv.requests), 3)  # the second call went straight to the form that works
        self.assertEqual(srv.requests[1]["body"]["response_format"]["type"], "json_schema")
        self.assertEqual(srv.requests[1]["body"]["response_format"]["json_schema"]["schema"], SCHEMA)

    def test_falls_back_to_plain_json_mode_and_gives_up_cleanly(self):
        with FakeLlm(lambda m, b: '{"name": "p"}' if b.get("response_format") == {"type": "json_object"} else {"status": 500, "body": {"error": "no"}}) as srv:
            self.assertEqual(client(srv).chat([], schema=SCHEMA).text, '{"name": "p"}')
        with FakeLlm(lambda m, b: {"status": 400, "body": {"error": "no"}}) as srv:
            with self.assertRaises(L.LlmError):
                client(srv).chat([], schema=SCHEMA)
            self.assertEqual(len(srv.requests), 3)  # every form was tried once

    def test_a_server_that_is_down_is_not_retried_with_other_forms(self):
        c = L.LlmClient(L.LlmConfig(model="m", port=1, retries=0))
        with self.assertRaises(L.LlmError) as e:
            c.chat([], schema=SCHEMA)
        self.assertIn("cannot reach", str(e.exception))

    def test_ollama_uses_its_own_format_field(self):
        with FakeLlm(lambda m, b: "{}", dialect="ollama") as srv:
            client(srv).chat([], schema=SCHEMA)
        self.assertEqual(srv.requests[0]["body"]["format"], "json")
        self.assertEqual(len(srv.requests), 1)


class ExtractJsonTest(unittest.TestCase):
    def test_variants(self):
        self.assertEqual(L.extract_json('{"a": 1}'), {"a": 1})
        self.assertEqual(L.extract_json('```json\n{"a": 1}\n```'), {"a": 1})
        self.assertEqual(L.extract_json('Sure! Here it is: {"a": {"b": "}"}} hope that helps'), {"a": {"b": "}"}})
        self.assertEqual(L.extract_json('{oops} {"a": 2}'), {"a": 2})
        for bad in ("", "no json", "{unterminated"):
            with self.assertRaises(ValueError):
                L.extract_json(bad)


if __name__ == "__main__":
    unittest.main()
