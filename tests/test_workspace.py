"""Workspace / ProgramManager tests with a fake opener (no Ghidra needed)."""

import tempfile
import threading
import time
import unittest
from pathlib import Path

from bridge import protocol as P
from bridge import workspace as W


class FakeBackend:
    def __init__(self, name):
        self.name = name
        self.closed = False

    def methods(self):
        return {
            "program_info": lambda p: {"name": self.name, "function_count": 1},
            "list_functions": lambda p: {"total": 1, "offset": 0, "functions": []},
            "decompile": lambda p: {"code": "int f(void){}"},
        }


class WorkspaceTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        (self.root / "sub").mkdir()
        (self.root / "a.dll").write_bytes(b"MZ\x00\x00")
        (self.root / "sub" / "b.exe").write_bytes(b"MZ\x00\x00")
        (self.root / "notes.txt").write_text("hi")
        (self.root / "rawelf").write_bytes(b"\x7fELF....")  # no extension, sniffed by magic
        (self.root / "plain").write_bytes(b"nothing")
        (self.root / ".hidden").mkdir()
        (self.root / ".hidden" / "c.dll").write_bytes(b"MZ")
        self.gate = threading.Event()
        self.gate.set()
        self.opened, self.backends = [], []
        self.fail_open = False

        def opener(path):
            self.gate.wait(5)
            if self.fail_open:
                raise RuntimeError("bad format")
            b = FakeBackend(path.name)
            self.opened.append(path)
            self.backends.append(b)

            def closer():
                b.closed = True

            return b, closer

        self.mgr = W.ProgramManager(opener)
        self.m = self.mgr.methods()
        self.addCleanup(self.mgr.close)

    def wait_state(self, want):
        for _ in range(200):
            st = self.m["workspace_status"]({})
            if st["state"] == want:
                return st
            time.sleep(0.01)
        self.fail(f"state never became {want}: {st}")

    def test_requires_workspace(self):
        with self.assertRaises(P.BridgeError) as c:
            self.m["workspace_list"]({})
        self.assertEqual(c.exception.code, W.NOT_READY)
        with self.assertRaises(P.BridgeError) as c:
            self.m["decompile"]({"address": "0x1"})
        self.assertEqual(c.exception.code, W.NOT_READY)

    def test_open_and_list(self):
        st = self.m["workspace_open"]({"path": str(self.root)})
        self.assertEqual((st["root"], st["state"]), (str(self.root), "idle"))
        files = [f["path"] for f in self.m["workspace_list"]({})["files"]]
        self.assertEqual(files, ["a.dll", "rawelf", "sub/b.exe"])
        everything = [f["path"] for f in self.m["workspace_list"]({"all": True})["files"]]
        self.assertIn("notes.txt", everything)
        self.assertNotIn(".hidden/c.dll", everything)

    def test_android_java_and_other_program_files_are_listed(self):
        for name in ("game.apk", "classes.dex", "lib.jar", "Main.class", "ext.pyd", "addon.node", "UPPER.APK"):
            (self.root / name).write_bytes(b"PK\x03\x04")
        for name in ("readme.md", "photo.png", "data.zip", "notes.txt"):
            (self.root / name).write_bytes(b"x")
        self.m["workspace_open"]({"path": str(self.root)})
        files = [f["path"] for f in self.m["workspace_list"]({})["files"]]
        for name in ("game.apk", "classes.dex", "lib.jar", "Main.class", "ext.pyd", "addon.node", "UPPER.APK"):
            self.assertIn(name, files, f"{name} is a program Ghidra can open but the Files list hides it")
        for name in ("readme.md", "photo.png", "data.zip", "notes.txt"):
            self.assertNotIn(name, files)  # still a list of programs, not of every file

    def test_open_missing_folder(self):
        with self.assertRaises(P.BridgeError) as c:
            self.m["workspace_open"]({"path": str(self.root / "nope")})
        self.assertEqual(c.exception.code, P.NOT_FOUND)

    def test_open_program_and_delegate(self):
        self.m["workspace_open"]({"path": str(self.root)})
        self.m["workspace_open_program"]({"path": "sub/b.exe"})
        st = self.wait_state("ready")
        self.assertEqual(st["program"], "sub/b.exe")
        self.assertEqual(self.m["program_info"]({})["name"], "b.exe")

    def test_switch_closes_previous(self):
        self.m["workspace_open"]({"path": str(self.root)})
        self.m["workspace_open_program"]({"path": "a.dll"})
        self.wait_state("ready")
        self.m["workspace_open_program"]({"path": "sub/b.exe"})
        for _ in range(200):
            if self.m["workspace_status"]({})["program"] == "sub/b.exe":
                break
            time.sleep(0.01)
        self.assertTrue(self.backends[0].closed)
        self.assertFalse(self.backends[1].closed)

    def test_old_program_serves_while_loading_and_busy_rejected(self):
        self.m["workspace_open"]({"path": str(self.root)})
        self.m["workspace_open_program"]({"path": "a.dll"})
        self.wait_state("ready")
        self.gate.clear()
        self.m["workspace_open_program"]({"path": "sub/b.exe"})
        st = self.m["workspace_status"]({})
        self.assertEqual((st["state"], st["loading"], st["program"]), ("loading", "sub/b.exe", "a.dll"))
        self.assertEqual(self.m["program_info"]({})["name"], "a.dll")
        for method, params in (("workspace_open_program", {"path": "a.dll"}),
                               ("workspace_open", {"path": str(self.root)}),
                               ("workspace_close_program", {})):
            with self.assertRaises(P.BridgeError) as c:
                self.m[method](params)
            self.assertEqual(c.exception.code, W.BUSY, method)
        self.gate.set()
        self.wait_state("ready")

    def test_path_must_stay_inside_workspace(self):
        self.m["workspace_open"]({"path": str(self.root / "sub")})
        for bad in ("../a.dll", str(self.root / "a.dll"), "..\\a.dll"):
            with self.assertRaises(P.BridgeError) as c:
                self.m["workspace_open_program"]({"path": bad})
            self.assertEqual(c.exception.code, P.INVALID_PARAMS, bad)
        with self.assertRaises(P.BridgeError) as c:
            self.m["workspace_open_program"]({"path": "missing.exe"})
        self.assertEqual(c.exception.code, P.NOT_FOUND)

    def test_failed_open_reports_error(self):
        self.m["workspace_open"]({"path": str(self.root)})
        self.fail_open = True
        self.m["workspace_open_program"]({"path": "a.dll"})
        st = self.wait_state("error")
        self.assertIn("bad format", st["error"])
        self.fail_open = False  # recoverable
        self.m["workspace_open_program"]({"path": "a.dll"})
        self.wait_state("ready")

    def test_failed_open_keeps_previous_program(self):
        self.m["workspace_open"]({"path": str(self.root)})
        self.m["workspace_open_program"]({"path": "a.dll"})
        self.wait_state("ready")
        self.fail_open = True
        self.m["workspace_open_program"]({"path": "sub/b.exe"})
        for _ in range(200):
            st = self.m["workspace_status"]({})
            if st["error"]:
                break
            time.sleep(0.01)
        self.assertEqual((st["state"], st["program"]), ("ready", "a.dll"))
        self.assertEqual(self.m["program_info"]({})["name"], "a.dll")

    def test_new_workspace_closes_program(self):
        self.m["workspace_open"]({"path": str(self.root)})
        self.m["workspace_open_program"]({"path": "a.dll"})
        self.wait_state("ready")
        self.m["workspace_open"]({"path": str(self.root / "sub")})
        self.assertEqual(self.m["workspace_status"]({})["state"], "idle")
        self.assertTrue(self.backends[0].closed)

    def test_open_blocking(self):
        self.mgr.open_blocking(self.root / "a.dll")
        st = self.m["workspace_status"]({})
        self.assertEqual((st["state"], st["program"], st["root"]), ("ready", "a.dll", str(self.root)))
        self.fail_open = True
        with self.assertRaises(RuntimeError):
            W.ProgramManager.open_blocking(self.mgr, self.root / "sub" / "b.exe")


if __name__ == "__main__":
    unittest.main()
