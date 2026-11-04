"""Jix's tool definitions in the form a model server expects, and parsers for calls a model writes as text instead of using the
server's structured field (many small models do)."""

from __future__ import annotations

import json
import re
from typing import Any

from ..mcp_tools import Tool

TOOL_CALL_RE = re.compile(r"<tool_call>\s*(.*?)\s*(?:</tool_call>|$)", re.S)
FUNCTION_RE = re.compile(r"<function(?:=([\w.-]+))?>\s*(.*?)\s*</function>", re.S)


def openai_tools(tools: list[Tool]) -> list[dict]:
    return [{"name": t.name, "description": t.description, "parameters": t.input_schema()} for t in tools]


def _as_call(obj: Any, known: set[str], i: int, hint: str | None = None) -> dict | None:
    if not isinstance(obj, dict):
        return None
    name = obj.get("name") or obj.get("function") or hint
    if isinstance(name, dict):  # {"function": {"name": ..., "arguments": ...}}
        obj, name = name, name.get("name")
    if not isinstance(name, str):
        return None
    args = obj.get("arguments", obj.get("parameters", obj.get("args")))
    if args is None and hint:  # <function=name>{"filter": "x"}</function>: the object is the arguments
        args = {k: v for k, v in obj.items() if k not in ("name", "function")}
    if isinstance(args, str):
        try:
            args = json.loads(args)
        except ValueError:
            pass
    return {"id": f"text_{i}", "name": name, "arguments": args if args is not None else {}, "native": False}


def parse_text_calls(text: str, known: set[str], first_only: bool = True) -> list[dict]:
    """Tool calls written in the reply text: ``<tool_call>{json}</tool_call>`` (Qwen), ``<function>{json}</function>`` or
    ``<function=name>{json}</function>``, or a bare JSON object naming a known tool. ``first_only`` stops at the first completed
    call: some small models keep writing after it."""
    out: list[dict] = []

    def add(raw: str, hint: str | None = None) -> None:
        try:
            obj = json.loads(raw)
        except ValueError:
            return
        for o in obj if isinstance(obj, list) else [obj]:
            c = _as_call(o, known, len(out), hint)
            if c:
                out.append(c)

    spans = []
    for m in TOOL_CALL_RE.finditer(text):
        spans.append((m.start(), m.group(1), None))
    for m in FUNCTION_RE.finditer(text):
        spans.append((m.start(), m.group(2), m.group(1)))
    for _, raw, hint in sorted(spans):
        add(raw, hint)
        if out and first_only:
            return out[:1]
    if not out:
        start = text.find("{")
        if start != -1:  # a bare object, accepted only when it names a tool we have
            depth = 0
            for i in range(start, len(text)):
                depth += (text[i] == "{") - (text[i] == "}")
                if depth == 0:
                    try:
                        obj = json.loads(text[start : i + 1])
                    except ValueError:
                        break
                    if isinstance(obj, dict) and (obj.get("name") in known):
                        c = _as_call(obj, known, 0)
                        if c:
                            out.append(c)
                    break
    return out[:1] if first_only else out
