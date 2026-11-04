"""tools/setup_jix.py: hardware planning, picking the llama.cpp download, resumable verified downloads, safe unzipping and the
settings.json contract with the C loader."""

import hashlib
import http.server
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import setup_jix as S  # noqa: E402

GIB = S.GIB


class HardwareTest(unittest.TestCase):
    def test_nvidia_smi_parsing(self):
        self.assertEqual(S.parse_nvidia_smi("NVIDIA GeForce RTX 4070 Laptop GPU, 8188\n"), ("NVIDIA GeForce RTX 4070 Laptop GPU", 8188 / 1024))
        two = S.parse_nvidia_smi("NVIDIA GeForce GT 1030, 2048\nNVIDIA RTX A4000, 16376\n")
        self.assertEqual(two[0], "NVIDIA RTX A4000")
        self.assertIsNone(S.parse_nvidia_smi(""))
        self.assertIsNone(S.parse_nvidia_smi("garbage\n,abc"))

    def test_detect_with_and_without_a_driver(self):
        ok = type("R", (), {"returncode": 0, "stdout": "NVIDIA GeForce RTX 4070 Laptop GPU, 8188\n"})()
        hw = S.detect_hardware(lambda *a, **k: ok)
        self.assertEqual((hw.vendor, round(hw.vram_gib, 1)), ("nvidia", 8.0))

        def boom(*a, **k):
            raise FileNotFoundError("nvidia-smi")
        self.assertIsNone(S.detect_hardware(boom).vendor if os.name != "nt" else None)


def nv(gib, ram=32):
    return S.Hardware("NVIDIA test GPU", "nvidia", gib, ram)


class PlanTest(unittest.TestCase):
    def test_the_choice_follows_the_gpu_memory(self):
        p = S.plan_for(nv(8188 / 1024))  # an 8 GB laptop RTX 4070
        self.assertEqual((p.model.key, p.gpu_layers, p.backend), ("8b", 99, "cuda"))
        self.assertGreaterEqual(p.ctx, 12288)
        p12 = S.plan_for(nv(12))
        self.assertEqual((p12.model.key, p12.ctx), ("8b", 32768))  # a 14B would leave under 16k of context: the 8B with all of it is better
        self.assertEqual(S.plan_for(nv(16)).model.key, "14b")
        self.assertEqual((S.plan_for(nv(24)).model.key, S.plan_for(nv(24)).ctx), ("14b", 32768))
        self.assertEqual(S.plan_for(nv(6)).model.key, "4b")

    def test_every_plan_fits_the_memory_it_was_made_for(self):
        for gib in (4, 6, 8, 10, 12, 16, 24, 48):
            p = S.plan_for(nv(gib))
            if p.gpu_layers == 99:
                self.assertLessEqual(S.need_gib(p.model, p.ctx), gib * S.USABLE_VRAM, f"{gib} GB: {p.model.name} at {p.ctx}")

    def test_too_small_a_gpu_offloads_part_of_the_model(self):
        p = S.plan_for(nv(3))
        self.assertEqual(p.model.key, "4b")
        self.assertTrue(0 <= p.gpu_layers < p.model.layers)
        self.assertTrue(any("does not fit" in n for n in p.notes))
        forced = S.plan_for(nv(8), "14b")
        self.assertEqual(forced.model.key, "14b")
        self.assertTrue(0 < forced.gpu_layers < 40)  # forcing the 14B onto 8 GB: partial offload, not a crash

    def test_amd_intel_and_no_gpu(self):
        a = S.plan_for(S.Hardware("AMD Radeon RX 7800", "amd", None, 32))
        self.assertEqual((a.backend, a.model.key, a.gpu_layers), ("vulkan", "4b", 99))
        self.assertEqual(S.plan_for(S.Hardware("AMD", "amd", None, 32), "8b").model.key, "8b")
        c = S.plan_for(S.Hardware(None, None, None, 16))
        self.assertEqual((c.backend, c.gpu_layers, c.model.key), ("cpu", 0, "4b"))
        self.assertTrue(any("slow" in n for n in c.notes))
        self.assertTrue(any("RAM" in n for n in S.plan_for(S.Hardware(None, None, None, 4)).notes))

    def test_the_model_table_is_consistent(self):
        for m in S.MODELS.values():
            self.assertEqual(len(m.sha256), 64)
            self.assertTrue(m.file.endswith("Q4_K_M.gguf") and m.url.startswith("https://huggingface.co/Qwen/"))
            self.assertGreater(m.size, 2 * GIB)
        self.assertEqual(S.MODELS["8b"].kv_per_token, 147456)  # 36 layers x 8 KV heads x 128 x 2 (K,V) x 2 bytes


class LlamaAssetTest(unittest.TestCase):
    # names llama.cpp has used for its Windows zips, old and new
    OLD = ["llama-b4567-bin-win-avx2-x64.zip", "llama-b4567-bin-win-avx512-x64.zip", "llama-b4567-bin-win-noavx-x64.zip",
           "llama-b4567-bin-win-cuda-cu11.7-x64.zip", "llama-b4567-bin-win-cuda-cu12.4-x64.zip", "cudart-llama-bin-win-cu11.7-x64.zip",
           "cudart-llama-bin-win-cu12.4-x64.zip", "llama-b4567-bin-win-vulkan-x64.zip", "llama-b4567-bin-ubuntu-x64.zip",
           "llama-b4567-bin-win-arm64.zip", "llama-b4567-bin-macos-arm64.zip"]
    NEW = ["llama-b9000-bin-win-cpu-x64.zip", "llama-b9000-bin-win-cpu-arm64.zip", "llama-b9000-bin-win-cuda-12.4-x64.zip",
           "llama-b9000-bin-win-cuda-13.1-x64.zip", "cudart-llama-bin-win-cuda-12.4-x64.zip", "cudart-llama-bin-win-cuda-13.1-x64.zip",
           "llama-b9000-bin-win-vulkan-x64.zip", "llama-b9000-bin-win-hip-radeon-x64.zip", "llama-b9000-bin-win-sycl-x64.zip"]

    def test_cuda_prefers_12_and_brings_its_runtime(self):
        self.assertEqual(S.pick_llama_assets(self.OLD, "cuda"), ("llama-b4567-bin-win-cuda-cu12.4-x64.zip", "cudart-llama-bin-win-cu12.4-x64.zip"))
        self.assertEqual(S.pick_llama_assets(self.NEW, "cuda"), ("llama-b9000-bin-win-cuda-12.4-x64.zip", "cudart-llama-bin-win-cuda-12.4-x64.zip"))

    def test_only_a_newer_cuda_is_better_than_nothing(self):
        only13 = [n for n in self.NEW if "12.4" not in n]
        self.assertEqual(S.pick_llama_assets(only13, "cuda")[0], "llama-b9000-bin-win-cuda-13.1-x64.zip")
        self.assertEqual(S.pick_llama_assets(only13, "cuda")[1], "cudart-llama-bin-win-cuda-13.1-x64.zip")

    def test_other_backends_and_fallbacks(self):
        self.assertEqual(S.pick_llama_assets(self.NEW, "vulkan"), ("llama-b9000-bin-win-vulkan-x64.zip", None))
        self.assertEqual(S.pick_llama_assets(self.NEW, "cpu")[0], "llama-b9000-bin-win-cpu-x64.zip")
        self.assertEqual(S.pick_llama_assets(self.OLD, "cpu")[0], "llama-b4567-bin-win-avx2-x64.zip")
        no_cuda = [n for n in self.NEW if "cuda" not in n]
        self.assertEqual(S.pick_llama_assets(no_cuda, "cuda")[0], "llama-b9000-bin-win-vulkan-x64.zip")  # no CUDA build: the next best
        self.assertEqual(S.pick_llama_assets(["llama-b1-bin-ubuntu-x64.zip", "README.md"], "cpu"), (None, None))

    def test_arm_and_other_systems_are_never_picked(self):
        for backend in ("cuda", "vulkan", "cpu"):
            main, _ = S.pick_llama_assets(self.NEW + self.OLD, backend)
            self.assertNotIn("arm", main)
            self.assertIn("win", main)


class RangeServer:
    """A local HTTP server for one file, with Range support, an optional redirect and optional flakiness."""

    def __init__(self, data, honor_range=True, drop_after=None):
        outer = self
        self.data, self.honor_range, self.drop_after, self.requests = data, honor_range, drop_after, []

        class H(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def do_GET(self):
                outer.requests.append(self.headers.get("Range"))
                if self.path not in ("/file", "/redirect"):
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if self.path == "/redirect":
                    self.send_response(302)
                    self.send_header("Location", "/file")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                start = 0
                rng = self.headers.get("Range")
                if rng and outer.honor_range:
                    start = int(rng.split("=")[1].split("-")[0])
                    if start >= len(outer.data):
                        self.send_response(416)
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                    self.send_response(206)
                else:
                    self.send_response(200)
                body = outer.data[start:]
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if outer.drop_after is not None and start == 0:
                    self.wfile.write(body[:outer.drop_after])
                    self.wfile.flush()
                    self.close_connection = True
                    outer.drop_after = None
                    return
                self.wfile.write(body)

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


class DownloadTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.data = os.urandom(3_000_000)
        self.sha = hashlib.sha256(self.data).hexdigest()

    def serve(self, **kw):
        srv = RangeServer(self.data, **kw)
        self.addCleanup(srv.close)
        return srv

    def test_download_follows_redirects_and_verifies(self):
        srv = self.serve()
        p = S.download(srv.url + "/redirect", self.tmp / "a.bin", size=len(self.data), sha256=self.sha)
        self.assertEqual(p.read_bytes(), self.data)
        self.assertFalse((self.tmp / "a.bin.part").exists())

    def test_a_finished_file_is_not_downloaded_again(self):
        srv = self.serve()
        S.download(srv.url + "/file", self.tmp / "a.bin", size=len(self.data), sha256=self.sha)
        n = len(srv.requests)
        S.download(srv.url + "/file", self.tmp / "a.bin", size=len(self.data), sha256=self.sha)
        self.assertEqual(len(srv.requests), n)

    def test_an_interrupted_download_resumes_with_a_range_request(self):
        srv = self.serve(drop_after=1_200_000)
        S.download(srv.url + "/file", self.tmp / "a.bin", size=len(self.data), sha256=self.sha)
        self.assertEqual((self.tmp / "a.bin").read_bytes(), self.data)
        self.assertTrue(any(r and r.startswith("bytes=") for r in srv.requests), srv.requests)

    def test_a_partial_file_from_an_earlier_run_is_continued(self):
        srv = self.serve()
        (self.tmp / "a.bin.part").write_bytes(self.data[:1_000_000])
        S.download(srv.url + "/file", self.tmp / "a.bin", size=len(self.data), sha256=self.sha)
        self.assertEqual((self.tmp / "a.bin").read_bytes(), self.data)
        self.assertEqual(srv.requests[0], "bytes=1000000-")

    def test_a_server_that_ignores_ranges_still_works(self):
        srv = self.serve(honor_range=False)
        (self.tmp / "a.bin.part").write_bytes(self.data[:500_000])
        S.download(srv.url + "/file", self.tmp / "a.bin", size=len(self.data), sha256=self.sha)
        self.assertEqual((self.tmp / "a.bin").read_bytes(), self.data)

    def test_a_complete_part_file_is_finished_off(self):
        srv = self.serve()
        (self.tmp / "a.bin.part").write_bytes(self.data)  # 416: nothing left to fetch
        S.download(srv.url + "/file", self.tmp / "a.bin", size=len(self.data), sha256=self.sha)
        self.assertEqual((self.tmp / "a.bin").read_bytes(), self.data)

    def test_a_wrong_checksum_is_refused_and_discarded(self):
        srv = self.serve()
        with self.assertRaises(S.SetupError) as c:
            S.download(srv.url + "/file", self.tmp / "a.bin", size=len(self.data), sha256="0" * 64)
        self.assertIn("checksum", str(c.exception))
        self.assertFalse((self.tmp / "a.bin").exists() or (self.tmp / "a.bin.part").exists())

    def test_a_wrong_size_and_a_missing_file(self):
        srv = self.serve()
        with self.assertRaises(S.SetupError):
            S.download(srv.url + "/file", self.tmp / "b.bin", size=len(self.data) + 5)
        with self.assertRaises(S.SetupError) as c:
            S.download(srv.url + "/nothing", self.tmp / "c.bin", retries=1)
        self.assertTrue("404" in str(c.exception) or "could not" in str(c.exception))


class ExtractTest(unittest.TestCase):
    def test_zip_slip_is_refused(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("ok/file.txt", "fine")
            z.writestr("../evil.txt", "bad")
        with tempfile.TemporaryDirectory() as d:
            with zipfile.ZipFile(buf) as z, self.assertRaises(S.SetupError):
                S.safe_extract(z, Path(d, "x"))
            self.assertFalse(Path(d, "evil.txt").exists())

    def test_a_normal_zip_extracts_and_the_folder_is_found(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("llama-b1/llama-server.exe", "MZ")
            z.writestr("llama-b1/ggml.dll", "x")
        with tempfile.TemporaryDirectory() as d:
            with zipfile.ZipFile(buf) as z:
                S.safe_extract(z, Path(d))
            self.assertEqual(S.find_dir_with(Path(d), "llama-server.exe"), Path(d, "llama-b1"))
            self.assertIsNone(S.find_dir_with(Path(d), "nothing.exe"))


class SettingsContractTest(unittest.TestCase):
    """What the setup writes must be what Jix's C loader reads."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        cls.exe = cls.tmp / ("settings_dump.exe" if os.name == "nt" else "settings_dump")
        srcs = [str(ROOT / "src" / n) for n in ("netio.c", "jsonrpc.c", "mcp.c", "analysis.c", "llm.c", "settings.c")] + [str(ROOT / "third_party" / "cJSON.c")]
        cls.ok = shutil.which("gcc") is not None and subprocess.run(
            ["gcc", "-std=c99", "-D_DEFAULT_SOURCE", f"-I{ROOT / 'src'}", f"-I{ROOT / 'third_party'}", str(ROOT / "tests/c/settings_dump.c")] + srcs
            + ["-o", str(cls.exe)] + (["-lws2_32", "-lcrypt32"] if os.name == "nt" else ["-lm"]), capture_output=True).returncode == 0

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, True)

    def load(self, data):
        f = self.tmp / "settings.json"
        f.write_text(json.dumps(data))
        out = subprocess.run([str(self.exe), str(f)], capture_output=True, text=True).stdout
        return dict(line.split("=", 1) for line in out.splitlines() if "=" in line)

    @unittest.skipUnless(shutil.which("gcc"), "needs gcc")
    def test_written_settings_are_read_back(self):
        self.assertTrue(self.ok, "the C settings loader did not compile")
        plan = S.plan_for(nv(8188 / 1024))
        data = S.merge_settings({}, plan=plan, llama_server=Path("C:/jix/runtime/llama/llama-server.exe"), model_file=Path("C:/jix/runtime/models/m.gguf"),
                                ghidra=Path("C:/jix/runtime/ghidra/ghidra_x"), java_home=Path("C:/jix/runtime/jdk/jdk-21"),
                                python=Path("C:/jix/.venv/Scripts/python.exe"), bridge_dir=Path("C:/jix"))
        got = self.load(data)
        self.assertEqual((got["provider"], got["host"], got["port"], got["path"]), ("3", "127.0.0.1", "8088", "/v1/chat/completions"))
        self.assertEqual((got["model"], got["num_ctx"], got["builtin_autostart"], got["gpu_layers"], got["parallel"]), ("qwen3-8b", str(plan.ctx), "1", "99", "1"))
        P = lambda x: str(Path(x))  # noqa: E731  (Windows writes backslashes)
        self.assertEqual((got["llama_server"], got["model_path"]), (P("C:/jix/runtime/llama/llama-server.exe"), P("C:/jix/runtime/models/m.gguf")))
        self.assertEqual((got["ghidra_dir"], got["java_home"], got["bridge_dir"], got["python"]),
                         (P("C:/jix/runtime/ghidra/ghidra_x"), P("C:/jix/runtime/jdk/jdk-21"), P("C:/jix"), P("C:/jix/.venv/Scripts/python.exe")))
        self.assertEqual((got["reasoner"], got["agent_mode"], got["bridge_autostart"], got["valid"]), ("qwen3-8b", "1", "1", "1"))

    @unittest.skipUnless(shutil.which("gcc"), "needs gcc")
    def test_the_users_other_settings_survive_a_rerun(self):
        plan = S.plan_for(nv(16))
        before = {"ui": {"zoom_pct": 130}, "agent": {"mode": 0, "auto_approve": 1}, "tools": [{"name": "n", "cmd": "notepad {code}"}], "session": {"last_root": "D:\\bins"}}
        data = S.merge_settings(before, plan=plan, llama_server=None, model_file=None, ghidra=None, java_home=None, python=None, bridge_dir=Path("/jix"))
        self.assertEqual(data["ui"]["zoom_pct"], 130)
        self.assertEqual(data["agent"]["mode"], 0)  # the user's choice is not overridden
        self.assertEqual(data["agent"]["auto_approve"], 1)
        self.assertEqual(data["session"]["last_root"], "D:\\bins")
        self.assertEqual(data["tools"][0]["cmd"], "notepad {code}")
        self.assertEqual(self.load(data)["zoom"], "130")
        self.assertEqual(before["ui"]["zoom_pct"], 130)  # the input was not modified

    def test_write_keeps_a_backup(self):
        p = self.tmp / "sub" / "settings.json"
        S.write_settings(p, {"a": 1})
        S.write_settings(p, {"a": 2})
        self.assertEqual(json.loads(p.read_text())["a"], 2)
        self.assertEqual(json.loads(p.with_suffix(".json.bak").read_text())["a"], 1)
        self.assertEqual(S.read_settings(self.tmp / "missing.json"), {})


class CheckTest(unittest.TestCase):
    def test_the_check_refuses_to_run_while_the_port_is_taken(self):
        import socket
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))  # any free port: the check must not depend on 8088 being free on this machine
        srv.listen(16)  # a backlog of 1 is full after the first unaccepted connection on Windows, which refuses the next
        port = srv.getsockname()[1]
        real = S.BUILTIN_PORT
        S.BUILTIN_PORT = port
        try:
            self.assertTrue(S.port_in_use(port))
            with self.assertRaises(S.SetupError) as c:
                S.check_model(Path("llama-server"), Path("m.gguf"), S.plan_for(nv(8)))
            self.assertIn("already listening", str(c.exception))
        finally:
            S.BUILTIN_PORT = real
            srv.close()

    def test_a_free_port_is_free(self):
        self.assertFalse(S.port_in_use(54321))


class ConformanceHookTest(unittest.TestCase):
    def test_setup_runs_the_suite_against_the_model_with_thinking_off(self):
        import contextlib as cl
        from unittest import mock

        started = []

        @cl.contextmanager
        def fake_running(server, model, plan, timeout_s=300):
            started.append((server, model))
            yield object(), 1.0
            started.append("stopped")
        seen = {}
        with mock.patch.object(S, "running_model", fake_running), \
                mock.patch("bridge.conformance.__main__.main", lambda argv: seen.setdefault("argv", argv) and 0):
            code = S.run_conformance(Path("llama-server"), Path("m.gguf"), S.plan_for(nv(8)), repeats=3, out=Path("o"))
        self.assertEqual(code, 0)
        self.assertEqual(started[-1], "stopped")  # the model server is always stopped again
        argv = seen["argv"]
        self.assertEqual(argv[0], "run")
        self.assertEqual(argv[argv.index("--llm-think") + 1], "off")
        self.assertEqual(argv[argv.index("--repeats") + 1], "3")
        self.assertEqual(argv[argv.index("--llm-model") + 1], "qwen3-8b")


class CommandTest(unittest.TestCase):
    def test_llama_command(self):
        plan = S.plan_for(nv(8))
        cmd = S.llama_command(Path("llama-server.exe"), Path("m.gguf"), plan)
        self.assertEqual(cmd[cmd.index("--host") + 1], "127.0.0.1")  # loopback only
        for flag in ("--jinja", "-np", "-ngl", "-c", "-a", "-m", "--port"):
            self.assertIn(flag, cmd)
        self.assertEqual(cmd[cmd.index("-a") + 1], plan.model.alias)

    def test_dry_run_prints_a_plan_and_installs_nothing(self):
        import contextlib
        out = io.StringIO()
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(out):
            code = S.main(["--dry-run", "--dir", d, "--vram-gb", "8"])
            self.assertEqual(os.listdir(d), [])
        self.assertEqual(code, 0)
        self.assertIn("Qwen3-8B", out.getvalue())


if __name__ == "__main__":
    unittest.main()
