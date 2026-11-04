"""A scriptable fake model server (Ollama and OpenAI dialects) for tests. Loopback only, one thread per request."""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class FakeLlm:
    """respond(messages, body) -> str | dict(status=..., body=...) ; records every request in `.requests`."""

    def __init__(self, respond, dialect="openai", models=("fake-model",)):
        self.respond, self.dialect, self.models = respond, dialect, list(models)
        self.requests = []
        outer = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"

            def log_message(self, *a):
                pass

            def _send(self, status, obj):
                data = json.dumps(obj).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                if self.path == "/api/tags":
                    return self._send(200, {"models": [{"name": m} for m in outer.models]})
                if self.path == "/v1/models":
                    return self._send(200, {"data": [{"id": m} for m in outer.models]})
                self._send(404, {"error": "not found"})

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(n) or b"{}")
                outer.requests.append({"path": self.path, "body": body, "auth": self.headers.get("Authorization")})
                out = outer.respond(body.get("messages", []), body)
                if isinstance(out, dict) and "status" in out:
                    return self._send(out["status"], out.get("body", {"error": "boom"}))
                if isinstance(out, dict) and "tool_calls" in out:  # a scripted reply that calls tools: {"content": str, "tool_calls": [(name, args)]}
                    calls = [{"id": f"call_{i}", "type": "function", "function": {"name": n, "arguments": json.dumps(a) if outer.dialect != "ollama" else a}}
                             for i, (n, a) in enumerate(out["tool_calls"])]
                    if outer.dialect == "ollama":
                        return self._send(200, {"message": {"role": "assistant", "content": out.get("content", ""), "tool_calls": [{"function": c["function"]} for c in calls]},
                                                "done": True, "done_reason": "stop"})
                    return self._send(200, {"choices": [{"message": {"role": "assistant", "content": out.get("content", ""), "tool_calls": calls},
                                                         "finish_reason": "tool_calls"}], "usage": {"prompt_tokens": 10, "completion_tokens": 5}})
                if outer.dialect == "ollama":
                    return self._send(200, {"message": {"role": "assistant", "content": out}, "done": True,
                                            "done_reason": "stop", "prompt_eval_count": 10, "eval_count": 5})
                self._send(200, {"choices": [{"message": {"role": "assistant", "content": out}, "finish_reason": "stop"}],
                                 "usage": {"prompt_tokens": 10, "completion_tokens": 5}})

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *a):
        self.httpd.shutdown()
        self.httpd.server_close()
