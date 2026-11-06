"""Agent activity: the bridge's log of what an outside agent does through the MCP server, and the server reporting into it."""

import json
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from bridge import activity as A  # noqa: E402
from bridge import protocol as P  # noqa: E402
from bridge.mcp_server import McpServer, TcpCaller  # noqa: E402
from bridge.server import BridgeServer  # noqa: E402


def report(log, call, phase, **extra):
    return log.report({"call": call, "phase": phase, **extra})


class ActivityLogTest(unittest.TestCase):
    def setUp(self):
        self.log = A.ActivityLog()

    def test_a_call_is_running_until_its_end_arrives(self):
        report(self.log, "c1", "start", tool="list_functions", client="hermes", args="filter=crypt", kind="read")
        r = self.log.list_events({})
        self.assertEqual((r["running"], len(r["events"])), (1, 1))
        e = r["events"][0]
        self.assertEqual((e["tool"], e["client"], e["args"], e["kind"], e["state"]), ("list_functions", "hermes", "filter=crypt", "read", "running"))
        report(self.log, "c1", "end", ok=True, ms=42, preview="3 functions", size=11)
        r = self.log.list_events({})
        e = r["events"][0]
        self.assertEqual((r["running"], e["state"], e["ms"], e["preview"], e["size"]), (0, "ok", 42, "3 functions", 11))
        report(self.log, "c2", "start", tool="x")
        report(self.log, "c2", "end", ok=False, ms=1, preview="boom")
        self.assertEqual(self.log.list_events({})["events"][1]["state"], "error")

    def test_a_poller_only_gets_what_changed_since_its_last_look(self):
        report(self.log, "a", "start", tool="one")
        report(self.log, "b", "start", tool="two")
        first = self.log.list_events({"epoch": self.log.list_events({})["epoch"]})
        report(self.log, "a", "end", ok=True)
        again = self.log.list_events({"since": first["rev"], "epoch": first["epoch"]})
        self.assertEqual([e["call"] for e in again["events"]], ["a"])  # b did not change
        self.assertFalse(again["reset"])
        self.assertEqual(self.log.list_events({"since": again["rev"], "epoch": first["epoch"]})["events"], [])

    def test_another_epoch_means_start_over(self):
        report(self.log, "a", "start", tool="one")
        r = self.log.list_events({"since": 99, "epoch": "from-an-older-bridge"})
        self.assertTrue(r["reset"])
        self.assertEqual(len(r["events"]), 1)  # a stale cursor does not hide anything
        self.log.clear({})
        self.assertEqual(self.log.list_events({"epoch": r["epoch"]})["reset"], True)  # every window notices a clear

    def test_text_is_plain_ascii_and_bounded(self):
        report(self.log, "a", "start", tool="tést", args="x" * 5000)
        report(self.log, "a", "end", ok=True, preview="café ✓\nline two\t\x00" + "y" * 9000)
        e = self.log.list_events({})["events"][0]
        self.assertEqual(e["tool"], "t?st")
        self.assertEqual(len(e["args"]), A.MAX_ARGS)
        self.assertTrue(e["preview"].startswith("caf? ?\nline two"))
        self.assertLessEqual(len(e["preview"]), A.MAX_PREVIEW)
        self.assertTrue(all(c == "\n" or " " <= c <= "~" for c in e["preview"]))

    def test_the_log_keeps_only_the_latest_calls(self):
        for i in range(A.MAX_RECORDS + 25):
            report(self.log, f"c{i}", "start", tool="t")
        events = self.log.list_events({})["events"]
        self.assertEqual(len(events), A.MAX_RECORDS)
        self.assertEqual(events[0]["call"], "c25")

    def test_a_call_whose_client_vanished_stops_looking_busy(self):
        report(self.log, "a", "start", tool="open_program")
        self.log._records["a"]["t"] -= A.STALE_AFTER_S + 5
        r = self.log.list_events({})
        self.assertEqual((r["running"], r["events"][0]["state"]), (0, "error"))

    def test_bad_reports_are_refused(self):
        for params in ({}, {"call": "a"}, {"call": "a", "phase": "middle"}, {"call": "", "phase": "start"}, {"call": 5, "phase": "start"}):
            with self.assertRaises(P.BridgeError, msg=str(params)):
                self.log.report(params)
        with self.assertRaises(P.BridgeError):
            self.log.list_events({"since": -1})
        report(self.log, "a", "start", tool="t", kind="surprise")
        self.assertEqual(self.log.list_events({})["events"][0]["kind"], "read")  # an unknown kind reads as the harmless one


class BridgeSide:
    """What McpServer talks to: the activity methods of a real log plus a few analysis methods."""

    def __init__(self, handlers=None):
        self.log = A.ActivityLog()
        self.methods = {**self.log.methods(), **(handlers or {})}

    def call(self, method, params):
        fn = self.methods.get(method)
        if fn is None:
            raise P.BridgeError(P.METHOD_NOT_FOUND, f"unknown method {method!r}")
        return fn(params) if callable(fn) else fn

    def close(self):
        pass


def tools_call(server, name, args=None):
    return server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args or {}}})["result"]


FUNCS = {"total": 1, "offset": 0, "functions": [{"name": "entry", "address": "0x10", "size": 8}]}


class McpReportingTest(unittest.TestCase):
    def server(self, handlers=None, edits="safe", **kw):
        bridge = BridgeSide({"list_functions": FUNCS, **(handlers or {})})
        sink = A.ActivitySink(bridge, "")
        return McpServer(bridge, edits, activity=sink, **kw), bridge, sink

    def test_each_tool_call_is_reported_with_who_what_and_how_it_ended(self):
        s, bridge, _ = self.server()
        s.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "clientInfo": {"name": "hermes-agent"}}})
        r = tools_call(s, "list_functions", {"filter": "ent", "limit": 5})
        self.assertFalse(r["isError"])
        e = bridge.log.list_events({})["events"][0]
        self.assertEqual((e["tool"], e["client"], e["kind"], e["state"]), ("list_functions", "hermes-agent", "read", "ok"))
        self.assertEqual(e["args"], "filter=ent, limit=5")
        self.assertIn("entry", e["preview"])
        self.assertEqual(e["size"], len(r["content"][0]["text"]))

    def test_the_call_is_visible_as_running_while_the_tool_works(self):
        s, bridge, _ = self.server({"list_functions": lambda p: self.during(bridge)})  # `bridge` is bound by the time this runs
        tools_call(s, "list_functions")
        self.assertEqual(self.states_during, ["running"])
        self.assertEqual(bridge.log.list_events({})["events"][0]["state"], "ok")

    def during(self, bridge):
        self.states_during = [e["state"] for e in bridge.log.list_events({})["events"]]
        return FUNCS

    def test_failures_edits_notes_and_open_are_told_apart(self):
        s, bridge, _ = self.server({"set_comment": {"ok": True}, "note_save": {"ok": True}}, edits="all")
        tools_call(s, "get_function_code", {})  # a bad call: no function given
        tools_call(s, "set_comment", {"address": "0x10", "text": "hello"})
        tools_call(s, "save_note", {"address": "0x10", "text": "does a thing"})
        tools_call(s, "open_program", {"path": ""})
        ev = {e["tool"]: e for e in bridge.log.list_events({})["events"]}
        self.assertEqual((ev["get_function_code"]["state"], ev["get_function_code"]["kind"]), ("error", "read"))
        self.assertIn("missing required argument", ev["get_function_code"]["preview"])
        self.assertEqual(ev["set_comment"]["kind"], "edit")
        self.assertEqual(ev["save_note"]["kind"], "notes")
        self.assertEqual((ev["open_program"]["kind"], ev["open_program"]["state"]), ("open", "error"))

    def test_a_tool_that_is_refused_is_still_shown(self):
        s, bridge, _ = self.server(edits="none")
        r = tools_call(s, "set_comment", {"address": "0x10", "text": "x"})
        self.assertTrue(r["isError"])
        e = bridge.log.list_events({})["events"][0]
        self.assertEqual((e["tool"], e["state"], e["kind"]), ("set_comment", "error", "edit"))
        self.assertIn("not enabled", e["preview"])

    def test_a_broken_log_never_breaks_a_tool_call(self):
        s, bridge, sink = self.server()
        bridge.methods["agent_activity_report"] = lambda p: (_ for _ in ()).throw(RuntimeError("log is down"))
        self.assertFalse(tools_call(s, "list_functions")["isError"])
        self.assertTrue(sink.enabled)  # a passing problem: keep trying

    def test_an_older_jix_window_that_does_not_know_the_log_is_asked_only_once(self):
        asked = []
        bridge = BridgeSide({"list_functions": FUNCS})
        del bridge.methods["agent_activity_report"]
        real_call = bridge.call
        bridge.call = lambda m, p: (asked.append(m), real_call(m, p))[1]
        s = McpServer(bridge, "safe", activity=A.ActivitySink(bridge))
        for _ in range(3):
            self.assertFalse(tools_call(s, "list_functions")["isError"])
        self.assertEqual(asked.count("agent_activity_report"), 1)

    def test_without_a_sink_nothing_extra_is_called(self):
        bridge = BridgeSide({"list_functions": FUNCS})
        calls = []
        real_call = bridge.call
        bridge.call = lambda m, p: (calls.append(m), real_call(m, p))[1]
        tools_call(McpServer(bridge, "safe"), "list_functions")
        self.assertEqual(calls, ["list_functions"])


class OverTcpTest(unittest.TestCase):
    def test_a_window_polling_the_bridge_sees_a_call_from_another_process(self):
        log = A.ActivityLog()
        methods = {**log.methods(), "list_functions": lambda p: FUNCS}
        srv = BridgeServer(("127.0.0.1", 0), methods)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        agent_side = TcpCaller("127.0.0.1", srv.server_address[1])
        window_side = TcpCaller("127.0.0.1", srv.server_address[1])
        self.addCleanup(agent_side.close)
        self.addCleanup(window_side.close)
        server = McpServer(agent_side, "safe", activity=A.ActivitySink(agent_side, "hermes"))
        first = window_side.call("agent_activity_list", {})
        self.assertEqual(first["events"], [])
        tools_call(server, "list_functions")
        seen = window_side.call("agent_activity_list", {"since": first["rev"], "epoch": first["epoch"]})
        self.assertEqual([(e["tool"], e["state"], e["client"]) for e in seen["events"]], [("list_functions", "ok", "hermes")])
        time.sleep(0.01)
        self.assertEqual(window_side.call("agent_activity_list", {"since": seen["rev"], "epoch": seen["epoch"]})["events"], [])


class StdioSubprocessTest(unittest.TestCase):
    """The real server process attached to a bridge that keeps an activity log, like Hermes and the Jix window."""

    def setUp(self):
        self.log = A.ActivityLog()
        methods = {**self.log.methods(), "ping": lambda p: {"pong": True}, "list_functions": lambda p: FUNCS}
        srv = BridgeServer(("127.0.0.1", 0), methods)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        self.port = srv.server_address[1]

    def session(self, *extra):
        p = subprocess.Popen([sys.executable, "-m", "bridge.mcp_server", "--attach", f"127.0.0.1:{self.port}", *extra],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=ROOT)
        try:
            for i, msg in enumerate((
                    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "clientInfo": {"name": "hermes-agent"}}},
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "list_functions", "arguments": {"filter": "ent"}}})):
                p.stdin.write(json.dumps(msg).encode() + b"\n")
                p.stdin.flush()
                self.assertTrue(p.stdout.readline(), "no answer to message %d" % i)
        finally:
            p.stdin.close()
            p.stdout.read()
            p.stderr.read()
            p.wait(timeout=10)
            for f in (p.stdout, p.stderr):
                f.close()

    def test_a_tool_call_from_the_real_process_shows_up_with_the_clients_name(self):
        self.session("--edits", "none")
        events = self.log.list_events({})["events"]
        self.assertEqual([(e["tool"], e["client"], e["state"], e["args"]) for e in events], [("list_functions", "hermes-agent", "ok", "filter=ent")])
        self.assertIn("entry", events[0]["preview"])

    def test_no_activity_keeps_the_log_empty(self):
        self.session("--edits", "none", "--no-activity")
        self.assertEqual(self.log.list_events({})["events"], [])


class WireShapeTest(unittest.TestCase):
    """src/activity.c reads exactly these fields; renaming one here without changing the window would blank the view."""

    EVENT_FIELDS = {"call", "tool", "client", "args", "kind", "state", "t", "ms", "size", "rev", "preview"}
    LIST_FIELDS = {"epoch", "rev", "reset", "running", "events"}

    def test_the_list_answer_has_the_fields_the_window_reads(self):
        log = A.ActivityLog()
        report(log, "a", "start", tool="t", client="c", args="x=1", kind="edit")
        report(log, "a", "end", ok=True, ms=3, preview="p", size=1)
        answer = log.list_events({})
        self.assertEqual(set(answer), self.LIST_FIELDS)
        self.assertEqual(set(answer["events"][0]), self.EVENT_FIELDS)
        self.assertIn(answer["events"][0]["state"], ("running", "ok", "error"))
        self.assertIn(answer["events"][0]["kind"], A.KINDS)


class SummaryTest(unittest.TestCase):
    def test_arguments_read_as_one_short_line(self):
        self.assertEqual(A.summarize_args({"function": "main", "max_lines": 40}), "function=main, max_lines=40")
        self.assertEqual(A.summarize_args({}), "")
        self.assertEqual(A.summarize_args(None), "")
        self.assertEqual(A.summarize_args({"fields": [1, 2]}), "fields=[1,2]")
        self.assertLessEqual(len(A.summarize_args({"text": "z" * 900})), A.MAX_ARGS)
        self.assertNotIn("\n", A.summarize_args({"text": "a\nb"}))


if __name__ == "__main__":
    unittest.main()
