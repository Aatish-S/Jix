"""Protocol/server tests using a fake backend (no Ghidra needed)."""

import json
import socket
import threading
import time
import unittest

from bridge import protocol as P
from bridge.server import BridgeServer


def _echo(params):
    return {"echo": params}


def _boom(params):
    raise RuntimeError("bug")


def _bad(params):
    raise P.BridgeError(P.NOT_FOUND, "nope")


class ServerTest(unittest.TestCase):
    def setUp(self):
        self.srv = BridgeServer(
            ("127.0.0.1", 0), {"echo": _echo, "boom": _boom, "bad": _bad}, idle_timeout=0.5
        )
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def conn(self):
        s = socket.create_connection(("127.0.0.1", self.port), timeout=2)
        self.addCleanup(s.close)
        return s, s.makefile("rb")

    def rpc(self, s, f, obj):
        raw = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
        s.sendall(raw + b"\n")
        return json.loads(f.readline())

    def test_roundtrip_and_unicode(self):
        s, f = self.conn()
        r = self.rpc(s, f, {"jsonrpc": "2.0", "id": 7, "method": "echo", "params": {"x": "é\n"}})
        self.assertEqual(r["id"], 7)
        self.assertEqual(r["result"]["echo"]["x"], "é\n")

    def test_errors_keep_connection_alive(self):
        s, f = self.conn()
        self.assertEqual(self.rpc(s, f, b"{not json")["error"]["code"], P.PARSE_ERROR)
        self.assertEqual(self.rpc(s, f, {"id": 1})["error"]["code"], P.INVALID_REQUEST)
        self.assertEqual(self.rpc(s, f, {"id": 2, "method": "zzz"})["error"]["code"], P.METHOD_NOT_FOUND)
        self.assertEqual(self.rpc(s, f, {"id": 3, "method": "echo", "params": [1]})["error"]["code"], P.INVALID_PARAMS)
        self.assertEqual(self.rpc(s, f, {"id": 4, "method": "bad"})["error"]["code"], P.NOT_FOUND)
        r = self.rpc(s, f, {"id": 5, "method": "boom"})
        self.assertEqual((r["id"], r["error"]["code"]), (5, P.INTERNAL_ERROR))
        self.assertIn("result", self.rpc(s, f, {"id": 6, "method": "echo"}))

    def test_pipelined_requests(self):
        s, f = self.conn()
        s.sendall(b"".join(json.dumps({"id": i, "method": "echo"}).encode() + b"\n" for i in range(5)))
        self.assertEqual([json.loads(f.readline())["id"] for _ in range(5)], list(range(5)))

    def test_oversized_line_closes(self):
        s, f = self.conn()
        s.sendall(b"a" * (P.MAX_LINE_BYTES + 10))
        self.assertEqual(json.loads(f.readline())["error"]["code"], P.INVALID_REQUEST)
        self.assertEqual(f.readline(), b"")

    def test_idle_timeout_closes(self):
        s, f = self.conn()
        time.sleep(0.8)
        self.assertEqual(f.readline(), b"")

    def test_abrupt_disconnect_does_not_kill_server(self):
        s, _ = self.conn()
        s.sendall(b'{"id":1,"method":"echo"')  # no newline, then vanish
        s.close()
        s2, f2 = self.conn()
        self.assertIn("result", self.rpc(s2, f2, {"id": 1, "method": "echo"}))

    def test_refuses_non_loopback(self):
        with self.assertRaises(ValueError):
            BridgeServer(("0.0.0.0", 0), {})


if __name__ == "__main__":
    unittest.main()
