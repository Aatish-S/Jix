"""A small, dependency-free chat client for local model servers (Ollama, LM Studio, any OpenAI-compatible server).

Used by the headless parts of Jix (batch auto-annotation, the evaluation harness). The C window has its own client
(src/llm.c); this one has the same privacy rule: only loopback servers are accepted, so decompiled code never leaves
the machine.
"""

from __future__ import annotations

import http.client
import json
import re
import socket
import time
from dataclasses import dataclass, field
from typing import Any

from .server import is_loopback

DIALECT_OLLAMA, DIALECT_OPENAI = "ollama", "openai"
DEFAULT_PORTS = {DIALECT_OLLAMA: 11434, DIALECT_OPENAI: 1234}

THINK_RE = re.compile(r"<think>.*?</think>", re.S | re.I)
THINK_OPEN_RE = re.compile(r"<think>.*\Z", re.S | re.I)  # an unterminated block (the reply was cut off while thinking)
FENCE_RE = re.compile(r"^\s*```[a-zA-Z0-9_-]*\s*\n?(.*?)\n?```\s*$", re.S)


class LlmError(Exception):
    """The model server could not give a usable answer. `retryable` is true for network and 5xx problems."""

    def __init__(self, message: str, retryable: bool = False):
        super().__init__(message)
        self.retryable = retryable


@dataclass
class LlmConfig:
    model: str
    dialect: str = DIALECT_OPENAI
    host: str = "127.0.0.1"
    port: int = 0  # 0 = the dialect's usual port
    path: str = ""  # "" = the dialect's usual path
    api_key: str = ""
    timeout_s: float = 300.0
    num_ctx: int = 0  # Ollama only: context window to request (0 = server default)
    temperature: float = 0.2
    max_tokens: int = 1024
    retries: int = 2
    think: bool | None = None  # Ollama only: True/False to switch reasoning on/off for models that support it

    def validated(self) -> "LlmConfig":
        if self.dialect not in (DIALECT_OLLAMA, DIALECT_OPENAI):
            raise ValueError(f"dialect must be 'ollama' or 'openai', not {self.dialect!r}")
        if not is_loopback(self.host):
            raise ValueError(f"refusing {self.host!r}: the model server must be on this machine (decompiled code stays local)")
        if not self.model:
            raise ValueError("a model name is required")
        return self

    @property
    def effective_port(self) -> int:
        return self.port or DEFAULT_PORTS[self.dialect]

    @property
    def effective_path(self) -> str:
        if self.path:
            return self.path
        return "/api/chat" if self.dialect == DIALECT_OLLAMA else "/v1/chat/completions"


@dataclass
class Reply:
    text: str  # the answer, with any <think> block removed
    reasoning: str = ""
    finish: str = ""  # "stop", "length", ...
    prompt_tokens: int = 0
    completion_tokens: int = 0
    raw: dict = field(default_factory=dict)
    tool_calls: list = field(default_factory=list)  # [{"id", "name", "arguments": dict | str (raw text when it is not JSON)}]

    @property
    def truncated(self) -> bool:
        return self.finish in ("length", "max_tokens")


class LlmClient:
    def __init__(self, cfg: LlmConfig):
        self.cfg = cfg.validated()
        self.requests = 0
        self.prompt_tokens = 0
        self.completion_tokens = 0

    # -- public ----------------------------------------------------------------------------------------------------

    def chat(self, messages: list[dict], *, json_mode: bool = False, max_tokens: int | None = None,
             temperature: float | None = None, schema: dict | None = None, tools: list[dict] | None = None) -> Reply:
        """One reply. With ``schema`` the answer is constrained to that JSON schema where the server can do it.

        Servers disagree on how to ask: llama-server and llama-cpp-python take {"type": "json_object", "schema": ...}, LM Studio and
        OpenAI take {"type": "json_schema", "json_schema": {...}}. They are tried in turn (remembering the one that worked), then
        plain JSON mode, so the caller never has to know which server it is talking to.
        """
        if schema is not None and tools is None and self.cfg.dialect == DIALECT_OPENAI:
            return self._chat_structured(messages, schema, max_tokens, temperature)
        body = self._body(messages, json_mode or schema is not None, max_tokens, temperature)
        if tools:
            body["tools"] = [{"type": "function", "function": t} for t in tools]  # same shape for Ollama and OpenAI-style servers
        return self._chat_once(body)

    _STRUCTURED = ("json_object+schema", "json_schema", "json_object")

    def _chat_structured(self, messages: list[dict], schema: dict, max_tokens: int | None, temperature: float | None) -> Reply:
        modes = list(self._STRUCTURED)
        if getattr(self, "_mode", None) in modes:  # the one that worked last time first
            modes.remove(self._mode)
            modes.insert(0, self._mode)
        last: LlmError | None = None
        for mode in modes:
            body = self._body(messages, True, max_tokens, temperature)
            if mode == "json_object+schema":
                body["response_format"] = {"type": "json_object", "schema": schema}
            elif mode == "json_schema":
                body["response_format"] = {"type": "json_schema", "json_schema": {"name": "answer", "strict": True, "schema": schema}}
            try:
                reply = self._chat_once(body)
            except LlmError as e:
                last = e
                if e.retryable and "cannot reach" in str(e):
                    raise  # the server is down: another response format will not help
                if "HTTP 4" not in str(e) and "HTTP 5" not in str(e):
                    raise
                continue  # the server did not like this form of the request: try the next
            self._mode = mode
            return reply
        raise last or LlmError("no usable response format")

    def _chat_once(self, body: dict) -> Reply:
        last: LlmError | None = None
        for attempt in range(self.cfg.retries + 1):
            try:
                reply = self._parse(self._post(body))
            except LlmError as e:
                last = e
                if not e.retryable or attempt >= self.cfg.retries:
                    raise
                time.sleep(min(2.0 ** attempt, 8.0))
                continue
            self.requests += 1
            self.prompt_tokens += reply.prompt_tokens
            self.completion_tokens += reply.completion_tokens
            return reply
        raise last or LlmError("no reply")  # pragma: no cover

    def check_reachable(self, timeout_s: float = 3.0) -> None:
        """Raises LlmError at once when nothing listens at the model server's address (a cheap start-of-run check)."""
        c = self.cfg
        try:
            socket.create_connection((c.host, c.effective_port), timeout=timeout_s).close()
        except OSError as e:
            raise LlmError(f"cannot reach the model server at {c.host}:{c.effective_port} - is it running with a model loaded? ({e})",
                           retryable=True)

    def models(self) -> list[str]:
        """Names of the models the server offers (for a connection test)."""
        path = "/api/tags" if self.cfg.dialect == DIALECT_OLLAMA else "/v1/models"
        data = self._request("GET", path, None)
        if self.cfg.dialect == DIALECT_OLLAMA:
            return [str(m.get("name")) for m in data.get("models", []) if isinstance(m, dict)]
        return [str(m.get("id")) for m in data.get("data", []) if isinstance(m, dict)]

    # -- internals -------------------------------------------------------------------------------------------------

    def _body(self, messages: list[dict], json_mode: bool, max_tokens: int | None, temperature: float | None) -> dict:
        c = self.cfg
        mt = max_tokens or c.max_tokens
        temp = c.temperature if temperature is None else temperature
        if c.dialect == DIALECT_OLLAMA:
            opts: dict[str, Any] = {"temperature": temp, "num_predict": mt}
            if c.num_ctx:
                opts["num_ctx"] = c.num_ctx
            body: dict[str, Any] = {"model": c.model, "messages": messages, "stream": False, "options": opts}
            if json_mode:
                body["format"] = "json"
            if c.think is not None:
                body["think"] = c.think
            return body
        body = {"model": c.model, "messages": messages, "stream": False, "temperature": temp, "max_tokens": mt}
        if c.think is not None:  # llama-server switches Qwen3-style reasoning in the chat template; other servers ignore the field
            body["chat_template_kwargs"] = {"enable_thinking": bool(c.think)}
        if json_mode:
            body["response_format"] = {"type": "json_object"}
        return body

    def _post(self, body: dict) -> dict:
        return self._request("POST", self.cfg.effective_path, body)

    def _request(self, method: str, path: str, body: dict | None) -> dict:
        c = self.cfg
        headers = {"Accept": "application/json", "Connection": "close"}
        payload = None
        if body is not None:
            payload = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        if c.api_key:
            headers["Authorization"] = f"Bearer {c.api_key}"
        conn = http.client.HTTPConnection(c.host, c.effective_port, timeout=c.timeout_s)  # no proxy: http.client never uses one
        try:
            conn.request(method, path, body=payload, headers=headers)
            resp = conn.getresponse()
            raw = resp.read(64 * 1024 * 1024)
        except (OSError, http.client.HTTPException) as e:
            raise LlmError(f"cannot reach the model server at {c.host}:{c.effective_port}: {e}", retryable=True)
        finally:
            conn.close()
        if resp.status >= 400:
            msg = _error_text(raw)
            raise LlmError(f"model server answered HTTP {resp.status}: {msg}", retryable=resp.status >= 500 or resp.status == 429)
        try:
            data = json.loads(raw)
        except ValueError:
            raise LlmError("the model server sent something that is not JSON", retryable=False)
        if not isinstance(data, dict):
            raise LlmError("unexpected reply shape from the model server")
        return data

    def _parse(self, data: dict) -> Reply:
        if isinstance(data.get("error"), (str, dict)):
            raise LlmError(f"model server error: {_error_text(json.dumps(data).encode())}", retryable=False)
        if self.cfg.dialect == DIALECT_OLLAMA:
            msg = data.get("message") or {}
            text, reasoning = str(msg.get("content") or ""), str(msg.get("thinking") or "")
            finish = "length" if data.get("done_reason") == "length" else str(data.get("done_reason") or "stop")
            usage = (int(data.get("prompt_eval_count") or 0), int(data.get("eval_count") or 0))
        else:
            choices = data.get("choices")
            if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
                raise LlmError("the reply has no choices")
            msg = choices[0].get("message") or {}
            text = str(msg.get("content") or "")
            reasoning = str(msg.get("reasoning_content") or msg.get("reasoning") or "")
            finish = str(choices[0].get("finish_reason") or "")
            u = data.get("usage") or {}
            usage = (int(u.get("prompt_tokens") or 0), int(u.get("completion_tokens") or 0))
        text, inline = strip_thinking(text)
        return Reply(text=text, reasoning=(reasoning + ("\n" + inline if inline else "")).strip(), finish=finish,
                     prompt_tokens=usage[0], completion_tokens=usage[1], raw=data, tool_calls=_native_calls(msg))


def _native_calls(msg: dict) -> list[dict]:
    """The tool calls a server reported in its own structured field (OpenAI: arguments is a JSON *string*; Ollama: an object)."""
    out = []
    for i, c in enumerate(msg.get("tool_calls") or []):
        if not isinstance(c, dict):
            continue
        fn = c.get("function") or {}
        args = fn.get("arguments", {})
        if isinstance(args, str):
            try:
                parsed = json.loads(args) if args.strip() else {}
                args = parsed if isinstance(parsed, dict) else args
            except ValueError:
                pass  # left as the raw text: the caller can see that the model's arguments were not JSON
        out.append({"id": str(c.get("id") or f"call_{i}"), "name": str(fn.get("name", "")), "arguments": args})
    return out


def assistant_message(dialect: str, reply: "Reply") -> dict:
    """The assistant turn to put back into the conversation after ``reply`` (so a server sees its own calls)."""
    msg: dict = {"role": "assistant", "content": reply.text}
    if reply.tool_calls:
        if dialect == DIALECT_OLLAMA:
            msg["tool_calls"] = [{"function": {"name": c["name"], "arguments": c["arguments"] if isinstance(c["arguments"], dict) else {}}} for c in reply.tool_calls]
        else:
            msg["tool_calls"] = [{"id": c["id"], "type": "function", "function": {
                "name": c["name"], "arguments": c["arguments"] if isinstance(c["arguments"], str) else json.dumps(c["arguments"])}} for c in reply.tool_calls]
    return msg


def tool_message(dialect: str, call: dict, text: str) -> dict:
    """The result of one call, as the server expects to see it."""
    if dialect == DIALECT_OLLAMA:
        return {"role": "tool", "content": text, "tool_name": call["name"]}
    return {"role": "tool", "tool_call_id": call["id"], "name": call["name"], "content": text}


def strip_thinking(text: str) -> tuple[str, str]:
    """Split inline <think>...</think> reasoning from the answer."""
    found = [m.group(0)[7:-8] for m in THINK_RE.finditer(text)]
    text = THINK_RE.sub("", text)
    m = THINK_OPEN_RE.search(text)
    if m:
        found.append(m.group(0)[7:])
        text = text[: m.start()]
    return text.strip(), "\n".join(x.strip() for x in found)


def _error_text(raw: bytes) -> str:
    try:
        d = json.loads(raw)
        e = d.get("error", d) if isinstance(d, dict) else d
        if isinstance(e, dict):
            e = e.get("message") or e
        return str(e)[:300]
    except ValueError:
        return raw[:300].decode("utf-8", "replace")


def extract_json(text: str) -> Any:
    """The first JSON object in a model's reply: tolerates a code fence and prose around it. Raises ValueError."""
    t = text.strip()
    m = FENCE_RE.match(t)
    if m:
        t = m.group(1).strip()
    try:
        return json.loads(t)
    except ValueError:
        pass
    start = t.find("{")
    while start != -1:
        depth, in_str, esc = 0, False, False
        for i in range(start, len(t)):
            ch = t[i]
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
            elif ch == '"':
                in_str = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    try:
                        return json.loads(t[start : i + 1])
                    except ValueError:
                        break
        start = t.find("{", start + 1)
    raise ValueError("no JSON object found in the reply")
