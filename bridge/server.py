"""Threaded TCP server that dispatches JSON-RPC requests to a backend.

The server knows nothing about Ghidra: a backend is just a mapping of method
name -> callable(params: dict) -> JSON-serialisable result. That keeps the
networking testable without a Ghidra install.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import socket
import socketserver
import traceback
from typing import Any, Callable, Mapping

from . import protocol as P

log = logging.getLogger("bridge.server")

Handler = Callable[[dict], Any]


def is_loopback(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host == "localhost"


class BridgeServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    # On Windows SO_REUSEADDR lets a second process bind the same port and
    # hijack traffic; use SO_EXCLUSIVEADDRUSE there instead.
    allow_reuse_address = os.name != "nt"
    request_queue_size = 8

    def __init__(
        self,
        address: tuple[str, int],
        methods: Mapping[str, Handler],
        idle_timeout: float = 300.0,
        allow_remote: bool = False,
    ):
        if not allow_remote and not is_loopback(address[0]):
            raise ValueError(
                f"refusing to bind {address[0]!r}: decompiled code must stay local "
                "(pass allow_remote=True to override)"
            )
        self.methods = dict(methods)
        self.idle_timeout = idle_timeout
        super().__init__(address, _RequestHandler)

    def server_bind(self) -> None:
        if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def handle_error(self, request, client_address) -> None:  # noqa: D401
        log.error("unhandled error from %s:\n%s", client_address, traceback.format_exc())

    def dispatch(self, line: bytes) -> bytes:
        """Turn one request line into one response line. Never raises."""
        req_id: Any = None
        try:
            try:
                req = json.loads(line)
            except (ValueError, UnicodeDecodeError) as e:
                return P.err(None, P.PARSE_ERROR, f"invalid JSON: {e}")
            if not isinstance(req, dict) or not isinstance(req.get("method"), str):
                return P.err(None, P.INVALID_REQUEST, "request must be an object with a 'method'")
            req_id = req.get("id")
            params = req.get("params", {})
            if params is None:
                params = {}
            if not isinstance(params, dict):
                return P.err(req_id, P.INVALID_PARAMS, "'params' must be an object")
            handler = self.methods.get(req["method"])
            if handler is None:
                return P.err(req_id, P.METHOD_NOT_FOUND, f"unknown method {req['method']!r}")
            return P.ok(req_id, handler(params))
        except P.BridgeError as e:
            return P.err(req_id, e.code, e.message, e.data)
        except Exception:  # a backend bug must not kill the connection
            log.error("handler crashed:\n%s", traceback.format_exc())
            return P.err(req_id, P.INTERNAL_ERROR, "internal error (see bridge log)")


class _RequestHandler(socketserver.StreamRequestHandler):
    server: BridgeServer

    def handle(self) -> None:
        peer = "%s:%s" % self.client_address[:2]
        log.info("client connected: %s", peer)
        self.request.settimeout(self.server.idle_timeout)
        self.request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        try:
            while True:
                try:
                    line = self.rfile.readline(P.MAX_LINE_BYTES + 1)
                except socket.timeout:
                    log.info("client %s idle too long, closing", peer)
                    return
                if not line:
                    return  # clean EOF
                if len(line) > P.MAX_LINE_BYTES and not line.endswith(b"\n"):
                    self._send(P.err(None, P.INVALID_REQUEST, "request line too long"))
                    return  # framing is lost; drop the connection
                if not line.strip():
                    continue
                self._send(self.server.dispatch(line))
        except (ConnectionError, OSError) as e:
            log.info("client %s dropped: %s", peer, e)
        finally:
            log.info("client disconnected: %s", peer)

    def _send(self, data: bytes) -> None:
        self.wfile.write(data)
        self.wfile.flush()
