"""A fake Ghidra + fake model server for trying the Jix window without either installed.

    python tools/demo_stack.py            # prints the ports, then serves until Ctrl+C
    jix.exe --bridge-port <bridge> --provider lmstudio --llm-port <llm> --model demo-model

The bridge is the real ProgramManager/BridgeServer over an in-memory program (tests/fake_program.py), so auto-annotation,
notes, edits and undo behave as they do against Ghidra. The model server answers with a name derived from each function's
address. Nothing here talks to a real model or binary.
"""

import json
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from bridge import workspace as W  # noqa: E402
from bridge.server import BridgeServer  # noqa: E402
from fake_llm import FakeLlm  # noqa: E402
from fake_program import FakeProgram, fn  # noqa: E402

NAMES = ["read_config", "parse_header", "compute_crc32", "send_packet", "open_device", "free_buffer", "init_driver", "handle_ioctl"]


def build_program(n=40):
    funcs = []
    for i in range(n):
        addr = 0x401000 + i * 0x100
        callees = [addr + 0x100] if i % 3 != 2 and i + 1 < n else []
        if i % 5 == 0 and i + 3 < n:
            callees += [addr + 0x200, addr + 0x300]
        funcs.append(fn(addr, size=64 + (i * 13) % 300, callees=callees, imports=["CreateFileW"] if i % 4 == 0 else [],
                        strings=[f"message {i}"], code=f"int f_{i}(int param_1)\n{{\n  return param_1 + {i};\n}}\n"))
    funcs.append(fn(0x4F0000, name="DllMain", size=200, callees=[0x401000]))
    return FakeProgram(funcs)


class Backend:
    def __init__(self, prog):
        self.prog = prog

    def methods(self):
        p = self.prog

        def decompile(params):
            x = p._find(params.get("address") or params.get("function") or params.get("name"))
            return {"name": x["name"], "address": p.hx(x["addr"]), "signature": f"int {x['name']}(int)", "code": x["code"],
                    "total_lines": x["code"].count("\n"), "end_line": x["code"].count("\n"), "start_line": 1, "cached": False}

        def list_functions(params):
            r = p.m_list_functions(params)
            r["functions"] = [{**f, "namespace": ""} for f in r["functions"]]
            return r

        m = {n: (lambda q, n=n: p.call(n, q)) for n in ("call_graph", "function_refs", "analyze_function", "rename_function", "set_comment",
                                                          "rename_variable", "note_save", "notes_list", "program_info")}
        m.update(decompile=decompile, list_functions=list_functions,
                 journal_list=lambda q: {"total": len(p.journal), "entries": [
                     {"id": i + 1, "kind": j[0], "address": j[1], "old": j[2], "new": j[3], "source": j[4], "time": "2026-01-01T00:00:00", "undone": False}
                     for i, j in enumerate(reversed(p.journal))]})
        imports = ["CreateFileW", "WriteFile", "ReadFile", "CloseHandle", "send", "recv", "WSAStartup", "RegOpenKeyExW", "RegSetValueExW",
                   "CryptEncrypt", "CryptHashData", "OpenPrinterW", "StartDocPrinterW", "IsDebuggerPresent", "DeviceIoControl", "malloc", "free", "LoadLibraryW"]
        m["list_imports"] = lambda q: {"total": len(imports), "offset": q.get("offset", 0), "imports": [
            {"library": "KERNEL32.DLL", "name": n, "uses": 1 + (i * 7) % 11} for i, n in enumerate(imports)][q.get("offset", 0):q.get("offset", 0) + q.get("limit", 50)]}
        m["pe_info"] = lambda q: {"is_dll": True, "machine": "x64", "subsystem": "Windows GUI", "dll_characteristics": ["DEP (NX)"],
                                  "is_signed": False, "warnings": ["the .rsrc section has very high entropy (7.6)"],
                                  "version_info": {"strings": {"CompanyName": "Acme Imaging", "ProductName": "Port Monitor"}}}
        m["memory_map"] = lambda q: {"blocks": [{"name": ".text"}, {"name": ".data"}, {"name": ".rsrc"}], "warnings": [".data is writable and executable"]}
        m["dangerous_calls"] = lambda q: {"total": 9, "apis": {"strcpy": 4, "sprintf": 3, "memcpy": 2}, "rows": []}
        m["program_info"] = lambda q: {"name": "demo.dll", "format": "PE", "language": "x86:LE:64", "compiler": "windows",
                                       "image_base": "0x400000", "function_count": len(p.f)}
        return m


def main():
    root = Path(tempfile.mkdtemp(prefix="jix_demo_"))
    (root / "demo.dll").write_bytes(b"MZ" + b"\0" * 128)
    prog = build_program()
    mgr = W.ProgramManager(lambda path: (Backend(prog), lambda: None), state_dir=root / "state")
    mgr.workspace_open({"path": str(root)})
    mgr.open_blocking(root / "demo.dll")

    def respond(messages, body):
        user = messages[-1]["content"]
        addr = user.split("address: 0x", 1)[1][:8] if "address: 0x" in user else "0"
        time.sleep(0.15)  # a slow model, so the progress bar is visible
        return json.dumps({"name": f"{NAMES[int(addr, 16) // 0x100 % len(NAMES)]}_{int(addr, 16) // 0x100 % 97}", "confidence": 0.8,
                           "summary": f"Demo summary for the function at {addr}."})

    with FakeLlm(respond) as llm:
        server = BridgeServer(("127.0.0.1", 0), mgr.methods())
        import threading
        threading.Thread(target=server.serve_forever, daemon=True).start()
        print(f"workspace={root}\nbridge_port={server.server_address[1]}\nllm_port={llm.port}", flush=True)
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            pass
        finally:
            server.shutdown()
            mgr.close()


if __name__ == "__main__":
    main()
