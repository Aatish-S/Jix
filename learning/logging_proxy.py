"""A loopback logging proxy between Jix and its model server.

    jix.exe  ->  127.0.0.1:1235 (this proxy)  ->  LM Studio / Ollama /v1 / Colibri

Everything passes through unchanged, streaming included. For each
/chat/completions request it appends one JSON line to
<learn dir>/sessions/YYYY-MM-DD.jsonl: the new messages (user prompt, tool
results), the model's reply (text, reasoning, tool calls) and the timing. That is
what the experience store and the fine-tuning data are built from.

With --inject N, the first request of a conversation also gets the N best matches
from the experience store appended to its system message.

Run:   py -m learning.logging_proxy --upstream-port 1234
Then:  Jix > File > Settings > Connections > custom OpenAI-compatible server,
       host 127.0.0.1, port 1235, path /v1/chat/completions.
"""
import argparse
import copy
import http.client
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .experience_store import ExperienceStore
from .sessions import (LOOPBACK_HOSTS, SessionTracker, StreamAssembler, last_user_text, learn_dir,
                       parse_plain_response, sessions_dir)

HOP_BY_HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers",
              "transfer-encoding", "upgrade"}
MAX_PLAIN_BODY = 8 << 20


class JsonlWriter:
    def __init__(self, directory):
        self.directory = directory
        self._lock = threading.Lock()

    def append(self, record):
        os.makedirs(self.directory, exist_ok=True)
        path = os.path.join(self.directory, time.strftime("%Y-%m-%d") + ".jsonl")
        line = json.dumps(record, ensure_ascii=False) + "\n"
        with self._lock, open(path, "a", encoding="utf-8") as handle:
            handle.write(line)


class ProxyConfig:
    def __init__(self, upstream_host="127.0.0.1", upstream_port=1234, log_dir=None, store=None,
                 inject=0, min_score=0.25, timeout=1800, verbose=False):
        if upstream_host not in LOOPBACK_HOSTS:
            raise ValueError(f"the upstream must be a loopback address, not {upstream_host!r}")
        self.upstream_host = upstream_host
        self.upstream_port = upstream_port
        self.writer = JsonlWriter(log_dir or sessions_dir())
        self.store = store
        self.inject = inject
        self.min_score = min_score
        self.timeout = timeout
        self.verbose = verbose
        self.tracker = SessionTracker()


def inject_experience(payload, config):
    """Adds notes from similar solved sessions to the first request of a conversation.
    Returns the ids used (the payload is changed in place)."""
    messages = payload.get("messages")
    if not config.store or config.inject <= 0 or not isinstance(messages, list):
        return []
    if any(isinstance(m, dict) and m.get("role") in ("assistant", "tool") for m in messages):
        return []
    results = config.store.search(last_user_text(messages), config.inject, config.min_score)
    if not results:
        return []
    note = config.store.format(results)
    for message in messages:
        if isinstance(message, dict) and message.get("role") == "system" and isinstance(message.get("content"), str):
            message["content"] += "\n\n" + note
            break
    else:
        messages.insert(0, {"role": "system", "content": note})
    return [r["id"] for r in results]


MAX_BODY = 64 * 1024 * 1024  # a chat request with a long history; anything bigger is refused unread
LOCAL_HOSTS = ("127.0.0.1", "localhost", "::1")


def make_handler(config):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            if config.verbose:
                sys.stderr.write("[proxy] " + (fmt % args) + "\n")

        def _guard(self):
            """Only programs on this machine may use the proxy. A Host name that is not the loopback one is a DNS-rebinding
            attempt; a POST that is not JSON is what a web page can send without asking the browser's permission first."""
            host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]").lower()
            if host not in LOCAL_HOSTS:
                self.close_connection = True
                self._fail(403, "this proxy answers only on 127.0.0.1")
                return False
            if self.command == "POST" and "json" not in (self.headers.get("Content-Type") or "").lower():
                self.close_connection = True
                self._fail(415, "send the request as application/json")
                return False
            return True

        def do_GET(self):
            if self._guard():
                self._forward(b"")

        def do_POST(self):
            if not self._guard():
                return
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = -1
            if length < 0 or length > MAX_BODY:  # rfile.read(-1) would wait for the client to close the connection
                self.close_connection = True
                self._fail(413, "request too large, or a bad Content-Length")
                return
            self._forward(self.rfile.read(length))

        def _fail(self, status, text):
            body = json.dumps({"error": {"message": text}}).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _forward(self, body):
            started = time.monotonic()
            is_chat = self.command == "POST" and self.path.split("?")[0].endswith("/chat/completions")
            payload = None
            session = None
            injected = []
            if is_chat:
                try:
                    payload = json.loads(body)
                except ValueError:
                    payload = None
                if isinstance(payload, dict) and isinstance(payload.get("messages"), list):
                    session = config.tracker.track(payload["messages"])
                    session = (session[0], session[1], copy.deepcopy(session[2]))   # the log keeps the originals
                    injected = inject_experience(payload, config)
                    if injected:
                        body = json.dumps(payload).encode("utf-8")
            record = None
            if session:
                record = {"v": 1, "ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "session_id": session[0],
                          "turn": session[1], "path": self.path, "new_messages": session[2],
                          "n_messages": len(payload["messages"]),
                          "tools": [t.get("function", {}).get("name") for t in payload.get("tools") or []
                                    if isinstance(t, dict)] if session[1] == 0 else None,
                          "injected": injected}
            headers = {k: v for k, v in self.headers.items()
                       if k.lower() not in HOP_BY_HOP and k.lower() not in ("host", "content-length")}
            if self.command == "POST":
                headers["Content-Length"] = str(len(body))
            connection = http.client.HTTPConnection(config.upstream_host, config.upstream_port,
                                                    timeout=config.timeout)
            try:
                connection.request(self.command, self.path, body=body if self.command == "POST" else None,
                                   headers=headers)
                upstream = connection.getresponse()
            except (OSError, http.client.HTTPException) as error:
                if record:
                    record.update(status=502, duration_s=round(time.monotonic() - started, 2),
                                  response=None, error=str(error))
                    config.writer.append(record)
                self._fail(502, f"cannot reach the model server: {error}")
                connection.close()
                return
            content_type = upstream.getheader("Content-Type", "")
            length = upstream.getheader("Content-Length")
            streaming = "text/event-stream" in content_type
            assembler = StreamAssembler() if record and streaming else None
            plain = bytearray() if record and not streaming else None
            self.send_response(upstream.status)
            for key, value in upstream.getheaders():
                if key.lower() not in HOP_BY_HOP and key.lower() != "content-length":
                    self.send_header(key, value)
            if length is not None:
                self.send_header("Content-Length", length)
            else:
                self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            aborted = False
            pending = b""
            try:
                while True:
                    chunk = upstream.read1(65536)
                    if not chunk:
                        break
                    if length is not None:
                        self.wfile.write(chunk)
                    else:
                        self.wfile.write(b"%x\r\n" % len(chunk) + chunk + b"\r\n")
                    self.wfile.flush()
                    if assembler is not None:
                        pending += chunk
                        *lines, pending = pending.split(b"\n")
                        for line in lines:
                            assembler.feed(line.decode("utf-8", "replace"))
                    elif plain is not None and len(plain) < MAX_PLAIN_BODY:
                        plain += chunk
                if length is None:
                    self.wfile.write(b"0\r\n\r\n")
                    self.wfile.flush()
            except (BrokenPipeError, ConnectionError, OSError):
                aborted = True
                self.close_connection = True
            finally:
                connection.close()
            if record:
                if assembler is not None:
                    if pending:
                        assembler.feed(pending.decode("utf-8", "replace"))
                    response = assembler.result()
                elif plain is not None:
                    response = parse_plain_response(bytes(plain))
                else:
                    response = None
                record.update(status=upstream.status, duration_s=round(time.monotonic() - started, 2),
                              response=response, error=("client closed the connection" if aborted else
                                                        (response or {}).get("error")),
                              model=(response or {}).get("model") or payload.get("model"))
                config.writer.append(record)

    return Handler


def serve(config, port):
    server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(config))
    server.daemon_threads = True
    return server


def main(argv=None):
    parser = argparse.ArgumentParser(prog="learning.logging_proxy", description=__doc__.split("\n\n")[0])
    parser.add_argument("--listen-port", type=int, default=1235)
    parser.add_argument("--upstream-host", default="127.0.0.1")
    parser.add_argument("--upstream-port", type=int, default=1234, help="LM Studio's default is 1234")
    parser.add_argument("--dir", help=f"where logs go (default {learn_dir()})")
    parser.add_argument("--inject", type=int, default=0, metavar="N",
                        help="add the N best matching past solutions to the first request of a conversation")
    parser.add_argument("--min-score", type=float, default=0.25)
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args(argv)
    if args.dir:
        os.environ["JIX_LEARN_DIR"] = args.dir
    store = ExperienceStore() if args.inject > 0 else None
    try:
        config = ProxyConfig(args.upstream_host, args.upstream_port, store=store, inject=args.inject,
                             min_score=args.min_score, verbose=args.verbose)
    except ValueError as error:
        print(error, file=sys.stderr)
        return 2
    server = serve(config, args.listen_port)
    print(f"logging proxy on 127.0.0.1:{args.listen_port} -> {args.upstream_host}:{args.upstream_port}", flush=True)
    print(f"logs: {config.writer.directory}" + (f"   experience notes: {len(store)} stored" if store else ""),
          flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
