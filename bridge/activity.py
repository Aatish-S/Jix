"""What an outside agent (Hermes, Claude Code, any MCP client) is doing through Jix, so the person watching can follow along.

Two halves:

* ``ActivityLog`` lives in the bridge (the Jix window's process). The MCP server reports each tool call to it
  (``agent_activity_report``) and the window polls it (``agent_activity_list``).
* ``ActivitySink`` lives in the MCP server process. It turns a tool call into the two reports (started, finished) and
  never lets a logging problem break the tool call itself.

Everything stored is text for a person to read: arguments are summarised, results are clipped, and non-ASCII characters
become '?' so the window's font can always draw them. The log is in memory only and holds the last MAX_RECORDS calls.
"""

from __future__ import annotations

import json
import os
import threading
import time
import uuid
from typing import Any

from . import protocol as P

MAX_RECORDS = 300
MAX_ARGS = 300
MAX_PREVIEW = 3000
STALE_AFTER_S = 35 * 60  # open_program may wait up to 30 minutes; a call that has been "running" longer lost its client
KINDS = ("read", "notes", "edit", "open")
PHASES = ("start", "end")


def text(value: Any, limit: int, keep_newlines: bool = False) -> str:
    """Printable ASCII only (anything else becomes '?'), at most ``limit`` characters."""
    s = "" if value is None else str(value)
    out = []
    for ch in s:
        if ch == "\n" and keep_newlines:
            out.append(ch)
        elif ch == "\t":
            out.append("    ")
        elif " " <= ch <= "~":
            out.append(ch)
        elif ch in "\r\n":
            out.append(" ")
        else:
            out.append("?")
    s = "".join(out)
    return s if len(s) <= limit else s[: limit - 3] + "..."


def summarize_args(args: Any) -> str:
    """'function=main, max_lines=40' - one line that tells a person what the call asked for."""
    if not isinstance(args, dict):
        return text(args, MAX_ARGS) if args not in (None, {}) else ""
    parts = []
    for k, v in args.items():
        shown = json.dumps(v, separators=(",", ":")) if isinstance(v, (dict, list)) else v
        parts.append(f"{text(k, 40)}={text(shown, 100)}")
    return text(", ".join(parts), MAX_ARGS)


class ActivityLog:
    """The bridge's record of tool calls made by outside agents. Thread-safe."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._epoch = uuid.uuid4().hex[:12]  # a poller that sees another epoch knows the bridge restarted and starts over
        self._rev = 0
        self._records: dict[str, dict] = {}  # insertion order = order the calls started

    def methods(self) -> dict:
        return {"agent_activity_report": self.report, "agent_activity_list": self.list_events, "agent_activity_clear": self.clear}

    def _touch(self, rec: dict) -> None:
        self._rev += 1
        rec["rev"] = self._rev

    def report(self, params: dict) -> dict:
        """params: call (str id), phase ('start' | 'end'), tool, client, args, kind, and for 'end': ok, ms, preview, size."""
        call = P.str_param(params, "call", required=True)
        phase = params.get("phase")
        if phase not in PHASES:
            raise P.BridgeError(P.INVALID_PARAMS, "'phase' must be 'start' or 'end'")
        call = text(call, 64)
        with self._lock:
            rec = self._records.get(call)
            if rec is None:
                kind = params.get("kind")
                rec = {"call": call, "tool": text(params.get("tool"), 80) or "?", "client": text(params.get("client"), 80),
                       "args": text(params.get("args"), MAX_ARGS), "kind": kind if kind in KINDS else "read",
                       "state": "running", "t": time.time(), "ms": 0, "preview": "", "size": 0}
                self._records[call] = rec
                while len(self._records) > MAX_RECORDS:
                    del self._records[next(iter(self._records))]
            if phase == "end":
                ms = params.get("ms")
                rec["state"] = "ok" if params.get("ok") is True else "error"
                rec["ms"] = int(ms) if isinstance(ms, (int, float)) and not isinstance(ms, bool) and ms >= 0 else 0
                rec["preview"] = text(params.get("preview"), MAX_PREVIEW, keep_newlines=True)
                size = params.get("size")
                rec["size"] = int(size) if isinstance(size, int) and not isinstance(size, bool) and size >= 0 else len(rec["preview"])
            self._touch(rec)
            return {"ok": True}

    def list_events(self, params: dict) -> dict:
        """params: since (int, default 0 = everything), epoch (str; another epoch than ours means start over), limit (<= MAX_RECORDS).

        Returns {epoch, rev, reset, running, events}: the calls that changed after ``since``, oldest change first."""
        since = P.int_param(params, "since", 0, 0, 1 << 62)
        limit = P.int_param(params, "limit", MAX_RECORDS, 1, MAX_RECORDS)
        epoch = params.get("epoch")
        with self._lock:
            reset = epoch != self._epoch
            if reset or since > self._rev:
                since = 0
            now = time.time()
            for rec in self._records.values():  # a client that vanished mid-call must not look busy for ever
                if rec["state"] == "running" and now - rec["t"] > STALE_AFTER_S:
                    rec["state"] = "error"
                    rec["preview"] = "(no answer: the agent's connection ended before this call finished)"
                    self._touch(rec)
            changed = sorted((r for r in self._records.values() if r["rev"] > since), key=lambda r: r["rev"])[-limit:]
            return {"epoch": self._epoch, "rev": self._rev, "reset": bool(reset),
                    "running": sum(1 for r in self._records.values() if r["state"] == "running"),
                    "events": [dict(r) for r in changed]}

    def clear(self, params: dict) -> dict:
        with self._lock:
            self._records.clear()
            self._rev += 1
            self._epoch = uuid.uuid4().hex[:12]  # every window starts over, not only the one that pressed Clear
            return {"ok": True}


class ActivitySink:
    """In the MCP server process: reports each tool call to the bridge. Failures are swallowed - watching is optional."""

    def __init__(self, caller: Any, client: str = "") -> None:
        self.caller = caller
        self.client = client
        self.enabled = True

    def _send(self, params: dict) -> None:
        if not self.enabled:
            return
        try:
            self.caller.call("agent_activity_report", params)
        except P.BridgeError as e:
            if e.code == P.METHOD_NOT_FOUND:  # an older Jix window: stop asking
                self.enabled = False
        except Exception:  # noqa: BLE001 - the tool call must go on whatever happens here
            pass

    def start(self, tool: str, args: Any, kind: str) -> str:
        call = f"{os.getpid()}-{uuid.uuid4().hex[:10]}"
        self._send({"call": call, "phase": "start", "tool": tool, "client": self.client, "args": summarize_args(args), "kind": kind})
        return call

    def finish(self, call: str, tool: str, ok: bool, ms: float, result_text: str, kind: str) -> None:
        self._send({"call": call, "phase": "end", "tool": tool, "client": self.client, "kind": kind, "ok": ok, "ms": int(ms),
                    "preview": text(result_text, MAX_PREVIEW, keep_newlines=True), "size": len(result_text or "")})
