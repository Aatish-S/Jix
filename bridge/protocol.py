"""Wire protocol for the extraction bridge.

Transport: TCP on loopback, newline-delimited JSON (one JSON object per line,
UTF-8, no embedded raw newlines -- json.dumps guarantees this).

Messages follow JSON-RPC 2.0 so the C client (Component 2) can reuse the same
cJSON helpers it uses for MCP:

    -> {"jsonrpc":"2.0","id":1,"method":"decompile","params":{"address":"0x401000"}}
    <- {"jsonrpc":"2.0","id":1,"result":{...}}
    <- {"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"..."}}
"""

from __future__ import annotations

import json
from typing import Any

JSONRPC = "2.0"
MAX_LINE_BYTES = 1 << 20  # 1 MiB cap on a single request line

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603
# Application-defined range (-32000..-32099)
NOT_FOUND = -32001
DECOMPILE_FAILED = -32002
TIMEOUT = -32003


class BridgeError(Exception):
    """Raised by handlers to produce a structured JSON-RPC error."""

    def __init__(self, code: int, message: str, data: Any = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.data = data


def ok(req_id: Any, result: Any) -> bytes:
    return _encode({"jsonrpc": JSONRPC, "id": req_id, "result": result})


def err(req_id: Any, code: int, message: str, data: Any = None) -> bytes:
    error: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        error["data"] = data
    return _encode({"jsonrpc": JSONRPC, "id": req_id, "error": error})


def _encode(obj: dict[str, Any]) -> bytes:
    # ensure_ascii keeps the stream 7-bit clean; decompiler output can contain
    # arbitrary bytes from string literals.
    return json.dumps(obj, ensure_ascii=True, separators=(",", ":")).encode("ascii") + b"\n"


def int_param(params: dict, key: str, default: int, lo: int, hi: int) -> int:
    value = params.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int):
        raise BridgeError(INVALID_PARAMS, f"'{key}' must be an integer")
    if not lo <= value <= hi:
        raise BridgeError(INVALID_PARAMS, f"'{key}' must be in [{lo}, {hi}]")
    return value


def str_param(params: dict, key: str, required: bool = False) -> str | None:
    value = params.get(key)
    if value is None:
        if required:
            raise BridgeError(INVALID_PARAMS, f"'{key}' is required")
        return None
    if not isinstance(value, str) or not value.strip():
        raise BridgeError(INVALID_PARAMS, f"'{key}' must be a non-empty string")
    return value.strip()
