"""The MCP server against a real Ghidra, over real stdio. Skipped unless PyGhidra and a Ghidra install are present.

    .venv\\Scripts\\python -m unittest tests.test_mcp_live -v
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from tests.test_ghidra_live import GHIDRA, HAVE_PYGHIDRA, SAMPLE  # noqa: E402

NEEDS = unittest.skipUnless(HAVE_PYGHIDRA and GHIDRA and SAMPLE.is_file(), "needs PyGhidra, a Ghidra install and hostname.exe")


class McpClient:
    """A minimal MCP client over a child process's stdin/stdout."""

    def __init__(self, args, env=None):
        self.proc = subprocess.Popen([sys.executable, "-m", "bridge.mcp_server", *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, cwd=ROOT, env=env)
        self.next_id = 1
        self.stdout_lines = []
        self.stderr = []
        threading.Thread(target=lambda: [self.stderr.append(x) for x in iter(self.proc.stderr.readline, b"")], daemon=True).start()

    def request(self, method, params=None):
        rid = self.next_id
        self.next_id += 1
        self.proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}}).encode() + b"\n")
        self.proc.stdin.flush()
        while True:
            line = self.proc.stdout.readline()
            if not line:
                raise AssertionError("server closed stdout; stderr:\n" + b"".join(self.stderr[-30:]).decode(errors="replace"))
            self.stdout_lines.append(line)
            msg = json.loads(line)  # every stdout line must be a JSON-RPC message
            if msg.get("id") == rid:
                return msg

    def notify(self, method, params=None):
        self.proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": method, "params": params or {}}).encode() + b"\n")
        self.proc.stdin.flush()

    def tool(self, name, **args):
        r = self.request("tools/call", {"name": name, "arguments": args})
        assert "result" in r, r
        res = r["result"]
        return res["isError"], res["content"][0]["text"]

    def close(self):
        try:
            self.proc.stdin.close()
            self.proc.wait(timeout=60)
        except Exception:
            self.proc.kill()
        for f in (self.proc.stdout, self.proc.stderr):
            f.close()
        return self.proc.returncode


def exercise(test, c, expect_open_first):
    """The same tour of the tools in both modes."""
    r = c.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "live-test", "version": "0"}})
    test.assertEqual(r["result"]["serverInfo"]["name"], "jix")
    c.notify("notifications/initialized")
    names = {t["name"] for t in c.request("tools/list")["result"]["tools"]}
    test.assertTrue({"open_program", "analyze_function", "set_comment", "rename_function", "undo_edit"} <= names)

    if expect_open_first:  # standalone: nothing is open until the harness opens something
        err, text = c.tool("program_status")
        test.assertFalse(err)
        test.assertIn("(none open)", text)
        err, text = c.tool("list_programs")
        test.assertIn("hostname.exe", text)
        err, text = c.tool("get_function_code", function="entry")
        test.assertTrue(err)
        test.assertIn("No program is open", text)
        err, text = c.tool("open_program", path="hostname.exe", wait_seconds=300)
        test.assertFalse(err, text)
        test.assertIn("Opened hostname.exe", text)
        test.assertIn("functions", text)

    err, text = c.tool("program_status")
    test.assertIn("program: hostname.exe", text)
    err, text = c.tool("list_functions", filter="entry")
    test.assertFalse(err, text)
    test.assertIn(" entry (", text)
    err, text = c.tool("analyze_function", function="entry")
    test.assertFalse(err, text)
    for want in ("Function entry at", "Calls (", "Code:", "{"):
        test.assertIn(want, text)
    err, text = c.tool("get_function_code", function="entry", start_line=1, max_lines=4)
    test.assertFalse(err)
    test.assertIn("[lines 1-4 of", text)
    err, text = c.tool("get_disassembly", address="entry", count=3)
    test.assertEqual(len(text.strip().splitlines()), 3)
    err, text = c.tool("list_imports", limit=5)
    test.assertFalse(err)
    test.assertIn("imports:", text)
    first_import = text.splitlines()[1].split(" ", 1)[1].split(" (")[0]
    err, text = c.tool("get_callers", function=first_import)  # an import by the name list_imports printed
    test.assertFalse(err, text)
    test.assertIn("callers of", text)
    err, text = c.tool("read_bytes", address="0x140000000", length=16)
    test.assertFalse(err)
    test.assertIn("4d 5a", text)
    err, text = c.tool("get_function_code", function="no_such_function_xyz")
    test.assertTrue(err)  # a failed lookup is a tool error with a hint, not a protocol error
    test.assertIn("no function named", text)

    # notes
    err, text = c.tool("save_note", address="entry", text="MCP live test: program entry point")
    test.assertFalse(err, text)
    test.assertIn("Saved the summary of entry", text)
    err, text = c.tool("get_notes", filter="MCP live test")
    test.assertIn("program entry point", text)
    err, text = c.tool("analyze_function", function="entry")
    test.assertIn("Saved summary: MCP live test", text)
    err, text = c.tool("get_report")
    test.assertIn("MCP live test", text)

    # edits (safe mode): a FUN_ function can be commented and named; a named one cannot be renamed; everything is undoable
    err, text = c.tool("list_functions", only_unnamed=True, min_size=40, limit=3)
    test.assertFalse(err, text)
    fun = text.splitlines()[1].split(" ")[0]
    err, text = c.tool("set_comment", address=fun, text="commented through MCP", kind="plate")
    test.assertFalse(err, text)
    comment_edit = int(text.split("Edit #")[1].split(".")[0])
    err, text = c.tool("rename_function", function=fun, new_name="mcp_renamed_fn")
    test.assertFalse(err, text)
    rename_edit = int(text.split("Edit #")[1].split(";")[0])
    err, text = c.tool("rename_function", function="entry", new_name="program_entry")
    test.assertTrue(err)
    test.assertIn("Refused", text)
    err, text = c.tool("list_functions", filter="entry")
    test.assertIn(" entry (", text)  # untouched
    err, text = c.tool("list_edits")
    test.assertIn("[agent-auto] rename_function", text)
    test.assertIn("[agent-auto] set_comment", text)
    err, text = c.tool("undo_edit", id=rename_edit)
    test.assertFalse(err, text)
    err, text = c.tool("undo_edit", id=comment_edit)
    test.assertFalse(err, text)
    err, text = c.tool("undo_edit", id=comment_edit)  # not twice
    test.assertTrue(err)
    err, text = c.tool("list_functions", filter="mcp_renamed_fn")
    test.assertIn("0 of 0 functions", text)
    err, text = c.tool("search_strings", limit=3)
    test.assertFalse(err)

    # clean up what the test saved
    err, text = c.tool("get_notes", filter="MCP live test")
    note_id = "fn:" + text.split("\n")[1].split(" ")[0]
    err, text = c.tool("delete_note", id=note_id)
    test.assertFalse(err, text)


@NEEDS
class McpLiveStandaloneTest(unittest.TestCase):
    def test_a_harness_session_against_real_ghidra(self):
        tmp = tempfile.mkdtemp(prefix="jix_mcp_")
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        ws = Path(tmp, "ws")
        ws.mkdir()
        shutil.copy(SAMPLE, ws / "hostname.exe")
        env = dict(os.environ, GHIDRA_INSTALL_DIR=GHIDRA)
        c = McpClient(["--workspace", str(ws), "--project-dir", str(Path(tmp, "proj")), "--edits", "safe"], env=env)
        try:
            exercise(self, c, expect_open_first=True)
        finally:
            code = c.close()
        self.assertEqual(code, 0)
        self.assertTrue(c.stdout_lines)
        self.assertTrue(any(b"ready" in x for x in c.stderr))  # logs and the JVM's chatter went to stderr, not into the protocol


@NEEDS
class McpLiveAttachTest(unittest.TestCase):
    """--attach: the harness shares the program a running Jix window has open."""

    def test_sharing_a_running_bridge(self):
        import pyghidra
        from bridge.__main__ import make_opener
        from bridge.server import BridgeServer
        from bridge.workspace import ProgramManager

        os.environ["GHIDRA_INSTALL_DIR"] = GHIDRA
        pyghidra.start()
        tmp = tempfile.mkdtemp(prefix="jix_mcp_attach_")
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        ws = Path(tmp, "ws")
        ws.mkdir()
        shutil.copy(SAMPLE, ws / "hostname.exe")
        mgr = ProgramManager(make_opener(pyghidra, Path(tmp, "proj"), True))
        self.addCleanup(mgr.close)
        m = mgr.methods()
        m["workspace_open"]({"path": str(ws)})
        m["workspace_open_program"]({"path": "hostname.exe"})
        for _ in range(240):
            if m["workspace_status"]({})["state"] != "loading":
                break
            time.sleep(0.5)
        srv = BridgeServer(("127.0.0.1", 0), m)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        c = McpClient(["--attach", f"127.0.0.1:{srv.server_address[1]}", "--edits", "safe"])
        try:
            exercise(self, c, expect_open_first=False)
            # an edit made through MCP is visible to the "window" (the shared bridge) and journaled as automatic
            err, text = c.tool("save_note", address="entry", text="seen from the window")
            self.assertFalse(err, text)
            notes = m["notes_list"]({"filter": "seen from the window"})["notes"]
            self.assertEqual([n["name"] for n in notes], ["entry"])
        finally:
            self.assertEqual(c.close(), 0)


if __name__ == "__main__":
    unittest.main()
