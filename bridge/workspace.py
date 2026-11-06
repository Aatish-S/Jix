"""Workspace management: a folder of binaries, and the one program currently open.

``ProgramManager`` owns the workspace root and the active backend. It exposes the
same JSON-RPC surface as a plain backend (``program_info`` / ``list_functions`` /
``decompile`` ...) plus ``workspace_*`` methods, so the server and the UI never
need to know that the program underneath can change.

Opening a program can take minutes (Ghidra auto-analysis), so it runs on a worker
thread: ``workspace_open_program`` returns at once with ``state == "loading"`` and
clients poll ``workspace_status``. The previously open program keeps serving
requests until the new one is ready, then the two are swapped.

Only files under the workspace root can be opened, so a (loopback) client cannot
ask the bridge to read arbitrary paths.
"""

from __future__ import annotations

import logging
import os
import threading
from pathlib import Path
from typing import Any, Callable

from . import protocol as P

log = logging.getLogger("bridge.workspace")

MAX_FILES = 5000
MAX_DEPTH = 8
SKIP_DIRS = {"__pycache__", "node_modules", ".ghidra_projects"}
BINARY_EXTS = {
    ".dll", ".exe", ".sys", ".drv", ".ocx", ".cpl", ".scr", ".ax", ".efi", ".mui",
    ".so", ".dylib", ".elf", ".bin", ".o", ".obj", ".lib", ".a", ".ko", ".axf",
    # Android and Java programs, which Ghidra opens too (an APK's classes.dex, a jar's classes), and DLLs in disguise
    ".apk", ".dex", ".odex", ".jar", ".aar", ".class", ".pyd", ".node",
}
MAGICS = (b"MZ", b"\x7fELF", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf",
          b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe")

# Application-defined errors (-32000..-32099), continuing protocol.py's range.
NOT_READY = -32004
BUSY = -32005

STATE_IDLE, STATE_LOADING, STATE_READY, STATE_ERROR = "idle", "loading", "ready", "error"

# Backend methods that need an open program.
PROGRAM_METHODS = (
    "program_info",
    "list_functions",
    "decompile",
    "function_refs",
    "xrefs_to",
    "list_strings",
    "disassemble",
    "list_imports",
    "list_exports",
    "read_bytes",
    "analyze_function",
    "note_save",
    "notes_list",
    "note_delete",
    "journal_list",
    "journal_undo",
    "report",
    "rename_function",
    "rename_variable",
    "set_comment",
    # deeper analysis and type edits (ghidra_analysis.py)
    "call_graph",
    "find_ioctls",
    "function_tables",
    "function_fingerprints",
    "call_paths",
    "call_tree",
    "reachable_imports",
    "dangerous_calls",
    "search_code",
    "find_constants",
    "find_bytes",
    "memory_map",
    "pe_info",
    "get_type",
    "set_signature",
    "retype_variable",
    "create_struct",
    # the code map (map_methods.py)
    "map_build",
    "map_status",
    "map_overview",
    "map_children",
    "map_node",
    "map_find",
    "map_plan",
    "map_summarize",
    "map_job",
    "map_stop",
    "map_pin",
    "map_export",
    "map_scopes",
    "map_path",
)

# The deeper-analysis tools. The in-app agent calls them through "tool_call", which validates the arguments and renders the
# answer exactly like the MCP server does (mcp_tools.py), so both front ends behave the same.
TEXT_TOOLS = (
    "find_call_paths", "get_call_tree", "reachable_imports", "scan_dangerous_calls", "search_code", "find_constants",
    "find_bytes", "get_memory_map", "get_pe_info", "get_type", "set_function_signature", "create_struct", "retype_variable",
    "decode_ioctl", "find_ioctls", "find_function_tables",
    # plain read-only tools the Analyze menu shows as text
    "read_bytes", "list_imports", "search_strings",
    "build_code_map", "code_map_overview", "code_map_find", "code_map_explain",
)

def decode_ioctl(params: dict) -> dict:
    """Split an I/O control code into its fields (needs no program). params: value (str: 0x... or decimal)"""
    from . import ioctl as IO
    from . import triage as T

    raw = P.str_param(params, "value", required=True)
    try:
        return IO.decode(T.parse_int(raw))
    except ValueError as e:
        raise P.BridgeError(P.INVALID_PARAMS, str(e))


PROGRAMLESS_METHODS = {"decode_ioctl": decode_ioctl}  # answered without an open program

Opener = Callable[[Path], "tuple[Any, Callable[[], None]]"]


def _looks_binary(path: Path) -> bool:
    ext = path.suffix.lower()
    if ext in BINARY_EXTS:
        return True
    if ext:
        return False
    try:  # extensionless: sniff the magic number
        with open(path, "rb") as f:
            head = f.read(4)
    except OSError:
        return False
    return head.startswith(MAGICS)


def scan(root: Path, show_all: bool = False) -> tuple[list[dict], bool]:
    """Walk ``root`` and return ``(files, truncated)``; paths are relative, '/'-separated."""
    rows: list[dict] = []
    truncated = False
    root_depth = len(root.parts)
    for dirpath, dirnames, filenames in os.walk(root, onerror=lambda e: None, followlinks=False):
        here = Path(dirpath)
        if len(here.parts) - root_depth >= MAX_DEPTH:
            dirnames[:] = []
        else:
            dirnames[:] = sorted(d for d in dirnames if not d.startswith(".") and d not in SKIP_DIRS)
        for name in sorted(filenames):
            p = here / name
            if name.startswith(".") or not (show_all or _looks_binary(p)):
                continue
            try:
                size = p.stat().st_size
            except OSError:
                continue
            if len(rows) >= MAX_FILES:
                truncated = True
                break
            rows.append({"path": p.relative_to(root).as_posix(), "size": size})
        if truncated:
            break
    rows.sort(key=lambda r: r["path"].lower())
    return rows, truncated


class ProgramManager:
    def __init__(self, opener: Opener, state_dir: Path | None = None):
        from .activity import ActivityLog
        from .annotate_service import AnnotateService

        self._opener = opener
        self._annotate = AnnotateService(self, state_dir)
        self.activity = ActivityLog()  # tool calls made by outside agents (the MCP server), for the Agent activity window
        self._lock = threading.RLock()  # guards the fields below
        self._call_lock = threading.RLock()  # held while a request runs on the backend
        self._root: Path | None = None
        self._state = STATE_IDLE
        self._program: str | None = None  # relative path of the open program
        self._error: str | None = None
        self._backend: Any = None
        self._closer: Callable[[], None] | None = None
        self._loading: str | None = None  # relative path being loaded
        self._worker: threading.Thread | None = None
        self._backend_methods: dict = {}

    # -- RPC surface ---------------------------------------------------------

    def methods(self) -> dict:
        m: dict = {
            "ping": lambda params: {"pong": True},
            "workspace_open": self.workspace_open,
            "workspace_list": self.workspace_list,
            "workspace_status": self.workspace_status,
            "workspace_open_program": self.workspace_open_program,
            "workspace_close_program": self.workspace_close_program,
            "tool_call": self.tool_call,
            "overview": self.overview,
            **PROGRAMLESS_METHODS,
        }
        for name in PROGRAM_METHODS:
            m[name] = self._delegate(name)
        m.update(self._annotate.methods())
        m.update(self.activity.methods())
        return m

    def overview(self, params: dict) -> dict:
        """A one-screen summary of the open program (bridge/overview.py)."""
        from .annotate_service import _GuardedCaller
        from .overview import build

        program = self.current_program()
        if program is None:
            raise P.BridgeError(NOT_READY, "no program is open")
        return build(_GuardedCaller(self, program), budget_s=P.int_param(params, "budget_s", 15, 2, 120))

    def current_program(self) -> str | None:
        """Relative path of the program that is open and ready, else None."""
        with self._lock:
            return self._program if self._backend is not None else None

    def delegate(self, name: str) -> Callable[[dict], Any]:
        return self._delegate(name)

    def _delegate(self, name: str) -> Callable[[dict], Any]:
        def call(params: dict) -> Any:
            with self._call_lock:
                with self._lock:
                    fn = self._backend_methods.get(name)
                if fn is None:
                    raise P.BridgeError(NOT_READY, "no program is open")
                return fn(params)

        return call

    def tool_call(self, params: dict) -> dict:
        """Run one of the TEXT_TOOLS with the MCP tool's argument checking and return its answer as text.

        params: tool (str), arguments (object), source ('agent' | 'agent-auto' | 'user', for edits; default 'agent')
        Returns {"text": str, "edit": bool}.
        """
        from . import mcp_tools as MT

        name = P.str_param(params, "tool", required=True)
        if name not in TEXT_TOOLS:
            raise P.BridgeError(P.INVALID_PARAMS, f"{name!r} is not a tool that can be called this way")
        tool = next(t for t in MT.build_tools() if t.name == name)
        args = params.get("arguments")
        try:
            bridge_params = tool.bridge_params(args if args is not None else {})
        except MT.ToolError as e:
            raise P.BridgeError(P.INVALID_PARAMS, str(e))
        edit = tool.access != MT.READ
        if edit:
            source = params.get("source", "agent")
            bridge_params["source"] = source if source in ("user", "agent", "agent-auto") else "agent"
        run = PROGRAMLESS_METHODS.get(tool.method) or self._delegate(tool.method)
        result = run(bridge_params)
        return {"text": MT.clip(tool.render(result)), "edit": edit}

    def workspace_open(self, params: dict) -> dict:
        raw = P.str_param(params, "path", required=True)
        root = Path(raw).expanduser()
        if not root.is_dir():
            raise P.BridgeError(P.NOT_FOUND, f"not a folder: {raw}")
        root = root.resolve()
        with self._lock:
            if self._state == STATE_LOADING:
                raise P.BridgeError(BUSY, "a program is still loading; wait for it to finish")
            changed = root != self._root
            self._root = root
        if changed:
            self.workspace_close_program({})
        log.info("workspace: %s", root)
        return self.workspace_status({})

    def workspace_list(self, params: dict) -> dict:
        with self._lock:
            root = self._root
        if root is None:
            raise P.BridgeError(NOT_READY, "no workspace folder is open")
        rows, truncated = scan(root, show_all=bool(params.get("all", False)))
        return {"root": str(root), "total": len(rows), "truncated": truncated, "files": rows}

    def workspace_status(self, params: dict) -> dict:
        with self._lock:
            return {
                "root": str(self._root) if self._root else None,
                "state": self._state,
                "program": self._program,
                "loading": self._loading,
                "error": self._error,
            }

    def workspace_open_program(self, params: dict) -> dict:
        raw = P.str_param(params, "path", required=True)
        with self._lock:
            root = self._root
            if root is None:
                raise P.BridgeError(NOT_READY, "no workspace folder is open")
            if self._state == STATE_LOADING:
                raise P.BridgeError(BUSY, f"already loading {self._loading}")
        path = self._resolve(root, raw)
        rel = path.relative_to(root).as_posix()
        with self._lock:
            if self._state == STATE_LOADING:  # lost a race with another client
                raise P.BridgeError(BUSY, f"already loading {self._loading}")
            self._state = STATE_LOADING
            self._loading = rel
            self._error = None
            self._worker = threading.Thread(target=self._load, args=(path, rel), daemon=True, name="load-program")
            worker = self._worker
        worker.start()
        return self.workspace_status({})

    def workspace_close_program(self, params: dict) -> dict:
        with self._lock:
            if self._state == STATE_LOADING:
                raise P.BridgeError(BUSY, f"still loading {self._loading}")
        self._swap(None, None, None)
        return self.workspace_status({})

    # -- lifecycle -----------------------------------------------------------

    def open_blocking(self, path: Path) -> None:
        """Set the workspace to ``path``'s folder and load it before returning (CLI start-up)."""
        path = path.resolve()
        with self._lock:
            self._root = path.parent
            self._state = STATE_LOADING
            self._loading = path.name
        self._load(path, path.name)
        with self._lock:
            if self._error:
                raise RuntimeError(self._error)

    def close(self) -> None:
        self._annotate.shutdown()
        w = self._worker
        if w is not None and w.is_alive():
            w.join(timeout=5)
        self._swap(None, None, None)

    # -- internals -----------------------------------------------------------

    def _resolve(self, root: Path, raw: str) -> Path:
        if os.sep != "\\":
            raw = raw.replace("\\", "/")  # clients are Windows UIs: a backslash is always a separator
        p = Path(raw).expanduser()
        p = (p if p.is_absolute() else root / p).resolve()
        if not p.is_relative_to(root):
            raise P.BridgeError(P.INVALID_PARAMS, "path is outside the workspace folder")
        if not p.is_file():
            raise P.BridgeError(P.NOT_FOUND, f"no such file in the workspace: {raw}")
        return p

    def _load(self, path: Path, rel: str) -> None:
        try:
            log.info("opening %s (analysis can take minutes for large binaries)", path)
            backend, closer = self._opener(path)
        except Exception as e:
            log.error("failed to open %s: %s", path, e)
            with self._lock:
                self._state = STATE_ERROR if self._backend is None else STATE_READY
                self._error = f"{rel}: {e}"
                self._loading = None
            return
        self._swap(backend, closer, rel)
        log.info("READY %s", rel)

    def _swap(self, backend: Any, closer: Callable[[], None] | None, rel: str | None) -> None:
        self._annotate.cancel()  # a batch run must not carry on into the next program
        with self._call_lock:  # waits for in-flight requests on the old backend
            with self._lock:
                old = self._closer
                self._backend = backend
                self._closer = closer
                self._backend_methods = backend.methods() if backend is not None else {}
                self._program = rel
                self._loading = None
                self._error = None
                self._state = STATE_READY if backend is not None else STATE_IDLE
            if old is not None:
                try:
                    old()
                except Exception:
                    log.exception("closing the previous program failed")
