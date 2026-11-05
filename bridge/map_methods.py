"""The code map as bridge methods (``map_*``), and the program source that reads the real Ghidra program.

``MapMixin`` is mixed into ``GhidraBackend``. The map is built on a background thread (map_service.py); this file
only adapts Ghidra: it walks the functions in chunks of ``CHUNK``, taking the backend lock for one chunk at a time so
decompiling and every other request keep being served, and reuses the call-graph helpers of ghidra_analysis.py (thunks
are transparent, imported functions appear as callees).
"""

from __future__ import annotations

import hashlib
import logging
from typing import Any

from . import triage as T
from .map_service import MapService

log = logging.getLogger("bridge.map")

CHUNK = 200
HASH_SAMPLE = 1024  # bytes of a function that go into its change fingerprint (with its size)


# triage.categorize_import knows Windows and C library names; Java and Android programs call into these instead.
_JAVA_CATEGORIES = (
    ("network", ("java::net::", "javax::net::", "android::net::", "org::apache::http::", "android::webkit::")),
    ("crypto", ("javax::crypto::", "java::security::", "android::security::")),
    ("process", ("java::lang::Runtime::exec", "java::lang::ProcessBuilder::", "android::os::Process::")),
    ("library", ("java::lang::System::load", "java::lang::Runtime::load", "dalvik::system::DexClassLoader",
                 "dalvik::system::PathClassLoader", "dalvik::system::InMemoryDexClassLoader")),
    ("file", ("java::io::File", "java::nio::file::", "android::os::Environment::")),
    ("anti-debug", ("android::os::Debug::isDebuggerConnected", "android::os::Debug::waitingForDebugger")),
)


def categorize(name: str) -> str:
    """What kind of behaviour an imported function points at: the Windows/C rules first, then Java and Android ones."""
    category = T.categorize_import(name)
    if category != "other":
        return category
    for label, prefixes in _JAVA_CATEGORIES:
        if name.startswith(prefixes):
            return label
    return "other"


def _fast_bytes(buf, got: int) -> bytes:
    """A Java byte[] as Python bytes; the memoryview path is much faster than converting element by element."""
    try:
        return memoryview(buf).cast("B")[:got].tobytes()
    except Exception:       # noqa: BLE001 - older JPype: slow but sure
        return bytes(int(b) & 0xFF for b in buf[:got])


class GhidraProgramSource:
    """The program source of codemap/binary.py for the open Ghidra program."""

    def __init__(self, backend: Any):
        self.b = backend

    def info(self) -> dict:
        b = self.b
        with b._lock:
            p = b._program
            count = int(p.getFunctionManager().getFunctionCount())
            name = str(p.getName())
            md5 = str(p.getExecutableMD5() or "")
            return {"name": name, "format": str(p.getExecutableFormat()), "language": str(p.getLanguageID()),
                    "key": md5 or hashlib.sha1(f"{name}:{count}".encode()).hexdigest(), "function_count": count}

    def import_library(self, name: str):
        return self.b._import_lib().get(name)

    def _fingerprint(self, mem, space, off: int, size: int) -> tuple[str, str]:
        """(hash of the function's first bytes plus its size, name of the memory block it is in)."""
        import jpype

        addr = space.getAddress(off)
        block = mem.getBlock(addr)
        if block is None:
            return "", ""
        digest = ""
        if block.isInitialized() and size > 0:
            take = min(size, HASH_SAMPLE, int(block.getEnd().subtract(addr)) + 1)
            buf = jpype.JArray(jpype.JByte)(take)
            got = int(mem.getBytes(addr, buf))
            digest = hashlib.sha1(_fast_bytes(buf, got) + str(size).encode()).hexdigest()[:12]
        return digest, str(block.getName())

    def functions(self):
        b = self.b
        with b._lock:
            index = b._get_function_index()
            b._import_uses()                 # built once; every function's callees include the imports it uses
            mem = b._program.getMemory()
            space = b._program.getAddressFactory().getDefaultAddressSpace()
        for start in range(0, len(index), CHUNK):
            chunk = []
            with b._lock:                    # one chunk at a time: other requests are served between chunks
                for row in index[start:start + CHUNK]:
                    off = int(row["address"], 16)
                    out = {"offset": off, "name": row["name"], "namespace": row.get("namespace", ""),
                           "size": row["size"], "thunk": row["thunk"], "external": row["external"],
                           "callees": [], "hash": "", "block": ""}
                    if not row["external"]:
                        try:
                            out["callees"] = b._g_callees(("f", off))
                            out["hash"], out["block"] = self._fingerprint(mem, space, off, row["size"])
                        except Exception as error:      # noqa: BLE001 - one odd function must not sink the map
                            log.warning("map: %s at %#x: %s", row["name"], off, error)
                    chunk.append(out)
            yield from chunk


class MapMixin:
    def _init_map(self) -> None:
        self._map: MapService | None = None

    def _map_service(self) -> MapService:
        if self._map is None:
            self._map = MapService(GhidraProgramSource(self), decompile=self._map_decompile, save_note=self.note_save,
                                   categorize=categorize)
        return self._map

    def _map_decompile(self, address: str) -> str:
        """Decompiled C for the map's summaries; a function the decompiler gives up on has no summary."""
        return self.decompile({"address": address, "max_lines": 120, "timeout": 20}).get("code", "")

    def _map_close(self) -> None:
        if self._map is not None:
            self._map.close()

    def map_methods(self) -> dict:
        def call(name):
            return lambda params: getattr(self._map_service(), name)(params)

        return {
            "map_build": lambda params: self._map_service().build(bool(params.get("force", False))),
            "map_status": call("status"), "map_overview": call("overview"), "map_children": call("children"),
            "map_node": call("node"), "map_find": call("find"), "map_plan": call("plan"),
            "map_summarize": call("summarize"), "map_job": call("job_snapshot"), "map_stop": call("stop"),
            "map_pin": call("pin"), "map_export": call("export"), "map_scopes": call("scopes"), "map_path": call("path"),
        }
