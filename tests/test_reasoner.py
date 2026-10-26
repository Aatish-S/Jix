"""Reasoner service tests (MockBackend; no GPU, no airllm install needed)."""

import threading
import time
import unittest

from fastapi.testclient import TestClient

from reasoner.app import create_app
from reasoner.backends import MockBackend, _JsonDone
from reasoner.schema import extract_json_object, parse_model_output
from reasoner.__main__ import main

BODY = {"pseudocode": "int f(int *param_1){ return *param_1; }", "function_name": "FUN_1", "address": "0x1"}


class SchemaTest(unittest.TestCase):
    def test_extract_from_fenced_chatter(self):
        self.assertEqual(extract_json_object('Sure!\n```json\n{"a": {"b": 1}}\n```\nbye'), {"a": {"b": 1}})
        self.assertIsNone(extract_json_object("no json here {oops"))

    def test_sanitize_drops_bad_items(self):
        m, err = parse_model_output(
            '{"function_purpose":"p","suggested_names":['
            '{"original":"param_1","suggested":"ctx"},{"original":"param_1","suggested":"dup"},'
            '{"original":"a b","suggested":"x"},{"original":"x","suggested":"1bad"},'
            '{"original":"y","suggested":"y"},"junk"],"structural_notes":"[\\"n1\\"]"}')
        self.assertIsNone(err)
        self.assertEqual([(n.original, n.suggested) for n in m.suggested_names], [("param_1", "ctx")])
        self.assertEqual(m.structural_notes, ["n1"])  # stringified array tolerated

    def test_empty_object_is_a_failure(self):
        self.assertIsNone(parse_model_output("{}")[0])

    def test_json_done_tracker(self):
        t = _JsonDone()  # starts inside the prefilled '{'
        self.assertFalse(t.feed('"a": "}{\\"", "b": {'))
        self.assertFalse(t.feed('}'))
        self.assertTrue(t.feed('}'))


class AppTest(unittest.TestCase):
    def client(self, **kw):
        return TestClient(create_app(MockBackend(**kw)))

    def test_ok(self):
        c = self.client()
        r = c.post("/analyze", json=BODY)
        self.assertEqual(r.status_code, 200)
        j = r.json()
        self.assertEqual(j["status"], "ok")
        self.assertEqual([n["suggested"] for n in j["map"]["suggested_names"]], ["obj", "name_buf"])  # bad one dropped
        self.assertIsNone(j["raw_text"])
        self.assertEqual(j["model"], "mock-reasoner")

    def test_unparseable_is_partial_not_error(self):
        j = self.client(reply="I refuse to answer in JSON").post("/analyze", json=BODY).json()
        self.assertEqual(j["status"], "partial")
        self.assertIn("refuse", j["raw_text"])

    def test_validation(self):
        c = self.client()
        self.assertEqual(c.post("/analyze", json={"pseudocode": ""}).status_code, 422)
        self.assertEqual(c.post("/analyze", json={"pseudocode": "x" * 60_001}).status_code, 422)
        self.assertEqual(c.post("/analyze", json={"pseudocode": "x", "max_new_tokens": 5}).status_code, 422)
        self.assertEqual(c.get("/health").json()["ok"], True)

    def test_busy_then_cancel(self):
        c = self.client(delay_s=30)
        first = {}
        t = threading.Thread(target=lambda: first.update(r=c.post("/analyze", json=BODY)))
        t.start()
        for _ in range(100):  # wait until generation is actually running
            if c.get("/status").json()["state"] == "generating":
                break
            time.sleep(0.05)
        self.assertEqual(c.post("/analyze", json=BODY).status_code, 409)
        self.assertTrue(c.post("/cancel").json()["cancelled"])
        t.join(10)
        self.assertEqual(first["r"].json()["status"], "cancelled")
        self.assertEqual(c.get("/status").json()["state"], "idle")
        self.assertEqual(c.post("/cancel").json()["cancelled"], False)  # nothing running now

    def test_refuses_remote_bind(self):
        self.assertEqual(main(["--backend", "mock", "--host", "0.0.0.0"]), 2)


if __name__ == "__main__":
    unittest.main()
