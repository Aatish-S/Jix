"""Shared pieces of the learning loop: where the logs live, how a conversation is
told apart from the next one, how a streamed model reply is put back together and
how a tool result is judged. Standard library only.

Jix sends the whole conversation with every request, so the proxy never sees a
"session" as such: it sees requests whose message lists grow. SessionTracker
recognises the same conversation by its first user message and hands back only
the messages that are new since the previous request.
"""
import hashlib
import json
import os
import threading
import time

LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "::1")


def learn_dir():
    """Root of everything the learning loop writes (JIX_LEARN_DIR overrides)."""
    base = os.environ.get("JIX_LEARN_DIR")
    if not base:
        appdata = os.environ.get("APPDATA") or os.path.join(os.path.expanduser("~"), ".config")
        base = os.path.join(appdata, "Jix", "learning")
    return base


def sessions_dir(base=None):
    return os.path.join(base or learn_dir(), "sessions")


def message_text(message):
    """The text of an OpenAI chat message (a string, or a list of typed parts)."""
    content = (message or {}).get("content")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "".join(part.get("text", "") for part in content
                       if isinstance(part, dict) and part.get("type") == "text")
    return ""


def first_user_text(messages):
    for message in messages:
        if isinstance(message, dict) and message.get("role") == "user":
            return message_text(message)
    return ""


def last_user_text(messages):
    for message in reversed(messages):
        if isinstance(message, dict) and message.get("role") == "user":
            return message_text(message)
    return ""


def is_error_result(text):
    """A tool result that reports a failure. Jix's agent words its failures as
    "Error: ..."; MCP-style JSON results use "error" or "isError"."""
    stripped = (text or "").lstrip()
    if stripped[:5].lower() == "error":
        return True
    if stripped.startswith("{"):
        try:
            obj = json.loads(stripped)
        except ValueError:
            return False
        return isinstance(obj, dict) and (bool(obj.get("error")) or obj.get("isError") is True)
    return False


class SessionTracker:
    """Maps each request's message list to (session_id, turn, new_messages)."""

    def __init__(self):
        self._lock = threading.Lock()
        self._state = {}

    def track(self, messages):
        key = hashlib.sha1(first_user_text(messages).encode("utf-8", "replace")).hexdigest()[:10]
        with self._lock:
            state = self._state.get(key)
            if state is None or len(messages) < state["n"]:
                # First sight of this conversation, or the history got shorter: a new one.
                generation = state["gen"] + 1 if state else 0
                state = {"gen": generation, "n": 0, "turn": 0,
                         "id": f"{time.strftime('%Y%m%dT%H%M%S')}-{key}-{generation}"}
                self._state[key] = state
            previous = state["n"]
            turn = state["turn"]
            state["n"] = len(messages)
            state["turn"] = turn + 1
            # The assistant messages in the history are the replies already logged.
            new = [m for m in messages[previous:] if not (isinstance(m, dict) and m.get("role") == "assistant")]
            return state["id"], turn, new


class StreamAssembler:
    """Rebuilds the assistant message from OpenAI-style server-sent events."""

    def __init__(self):
        self.content = []
        self.reasoning = []
        self.calls = {}
        self.finish_reason = None
        self.model = None
        self.error = None

    def feed(self, line):
        line = line.strip()
        if not line.startswith("data:"):
            return
        data = line[5:].strip()
        if not data or data == "[DONE]":
            return
        try:
            obj = json.loads(data)
        except ValueError:
            return
        if not isinstance(obj, dict):
            return
        if obj.get("error"):
            self.error = obj["error"]
        self.model = obj.get("model") or self.model
        for choice in obj.get("choices") or []:
            delta = choice.get("delta") or {}
            if delta.get("content"):
                self.content.append(delta["content"])
            piece = delta.get("reasoning_content") or delta.get("reasoning")
            if piece:
                self.reasoning.append(piece)
            for fragment in delta.get("tool_calls") or []:
                call = self.calls.setdefault(fragment.get("index", 0), {"id": None, "name": "", "arguments": ""})
                call["id"] = fragment.get("id") or call["id"]
                function = fragment.get("function") or {}
                call["name"] += function.get("name") or ""
                call["arguments"] += function.get("arguments") or ""
            if choice.get("finish_reason"):
                self.finish_reason = choice["finish_reason"]

    def result(self):
        return {"content": "".join(self.content), "reasoning": "".join(self.reasoning),
                "tool_calls": [self.calls[i] for i in sorted(self.calls)],
                "finish_reason": self.finish_reason, "model": self.model, "error": self.error}


def parse_plain_response(body):
    """The same shape as StreamAssembler.result() for a non-streamed reply."""
    out = {"content": "", "reasoning": "", "tool_calls": [], "finish_reason": None, "model": None, "error": None}
    try:
        obj = json.loads(body)
    except ValueError:
        return out
    if not isinstance(obj, dict):
        return out
    out["model"] = obj.get("model")
    out["error"] = obj.get("error")
    for choice in (obj.get("choices") or [])[:1]:
        message = choice.get("message") or {}
        out["content"] = message.get("content") or ""
        out["reasoning"] = message.get("reasoning_content") or message.get("reasoning") or ""
        out["finish_reason"] = choice.get("finish_reason")
        for call in message.get("tool_calls") or []:
            function = call.get("function") or {}
            out["tool_calls"].append({"id": call.get("id"), "name": function.get("name", ""),
                                      "arguments": function.get("arguments", "")})
    return out
