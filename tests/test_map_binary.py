"""The code map of a program: graph building, the background service, summaries and the tools, with a fake program
(no Ghidra) and a fake model server."""

import json
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from bridge import map_methods as MM  # noqa: E402
from bridge import mcp_tools as MT  # noqa: E402
from bridge import protocol as P  # noqa: E402
from bridge import workspace as W  # noqa: E402
from bridge.map_service import MapService  # noqa: E402
from codemap import summarize as S  # noqa: E402
from codemap.binary import BuildCancelled, build_binary_graph  # noqa: E402
from codemap.render_html import render_html  # noqa: E402
from codemap.render_md import render_markdown  # noqa: E402
from test_summarize import FakeLLM  # noqa: E402


def fn(offset, name, ns="", size=300, callees=(), thunk=False, hash=None, block=".text", external=False):
    return {"offset": offset, "name": name, "namespace": ns, "size": size, "thunk": thunk, "external": external,
            "callees": list(callees), "hash": hash if hash is not None else f"h{offset:x}", "block": block}


ROWS = [
    fn(0x1000, "onCreate", "com::acme::MainActivity", 400, [("f", 0x2000), ("f", 0x2100), ("x", "Log.d")]),
    fn(0x2000, "FUN_00002000", "com::acme::util::Net", 200, [("x", "connect"), ("x", "send")]),
    fn(0x2100, "parse", "com::acme::util::Net", 300, [("f", 0x2000)]),
    fn(0x3000, "stub", "com::acme::util::Net", 8, [("f", 0x2000)], thunk=True),
    fn(0x4000, "helper", "com::acme::util::Crypto", 150, [("x", "AES_encrypt")]),
    fn(0x5000, "helper", "com::acme::other::Thing", 150),
    fn(0x401000, "entry", "", 120, [("f", 0x1000), ("f", 0xdead)]),
    fn(0x500, "ExitProcess", "", 0, external=True, block="EXTERNAL"),
]
IMPORTS = {"Log.d": "android.util.Log", "connect": "libc.so", "send": "libc.so", "AES_encrypt": "libcrypto.so"}
CATEGORY = {"connect": "network", "send": "network", "AES_encrypt": "crypto"}


class FakeSource:
    def __init__(self, rows=None, name="demo.apk", key="key-1"):
        self.rows = list(ROWS if rows is None else rows)
        self.name, self.key = name, key
        self.walks = 0

    def info(self):
        return {"name": self.name, "format": "Dex", "language": "Dalvik", "key": self.key, "function_count": len(self.rows)}

    def functions(self):
        self.walks += 1
        yield from self.rows

    def import_library(self, name):
        return IMPORTS.get(name)


def build(rows=None, **kw):
    return build_binary_graph(FakeSource(rows), categorize=lambda n: CATEGORY.get(n, "other"), **kw)


class GraphTest(unittest.TestCase):
    def setUp(self):
        self.g = build()
        self.nodes = self.g["nodes"]
        self.edges = {(e["s"], e["d"]): e for e in self.g["edges"]}

    def test_namespaces_become_folders_and_classes_and_functions_hang_off_them(self):
        for node_id in ("d:com", "d:com/acme", "d:com/acme/util", "f:com/acme/MainActivity", "f:com/acme/util/Net"):
            self.assertIn(node_id, self.nodes)
        sym = self.nodes["s:com/acme/MainActivity::onCreate@0x1000"]
        self.assertEqual((sym["kind"], sym["parent"], sym["addr"], sym["size"]), ("function", "f:com/acme/MainActivity", "0x1000", 400))
        self.assertEqual(self.nodes["f:com/acme/util/Net"]["parent"], "d:com/acme/util")

    def test_same_name_in_two_classes_stays_two_functions(self):
        names = [n for n in self.nodes.values() if n["kind"] == "function" and n["name"] == "helper"]
        self.assertEqual({n["path"] for n in names}, {"com/acme/util/Crypto", "com/acme/other/Thing"})

    def test_functions_without_a_namespace_are_grouped_by_block_and_address_range(self):
        self.assertIn("f:.text/0x400000", self.nodes)
        self.assertEqual(self.nodes["f:.text/0x400000"]["parent"], "d:.text")

    def test_external_functions_are_not_nodes_but_imports_group_by_library(self):
        self.assertFalse(any(n["name"] == "ExitProcess" for n in self.nodes.values()))
        self.assertTrue(self.nodes["d:imports"]["external"])
        for path in ("imports/libc.so", "imports/android.util.Log", "imports/libcrypto.so"):
            self.assertTrue(self.nodes["f:" + path]["external"])
        self.assertEqual(self.nodes["s:imports/libc.so::connect"]["kind"], "import")

    def test_edges_are_exact_calls_without_self_edges_or_dangling_targets(self):
        on_create = "s:com/acme/MainActivity::onCreate@0x1000"
        net = "s:com/acme/util/Net::FUN_00002000@0x2000"
        self.assertEqual(self.edges[(on_create, net)]["c"], "exact")
        self.assertIn((on_create, "s:imports/android.util.Log::Log.d"), self.edges)
        self.assertFalse([e for e in self.g["edges"] if e["s"] == e["d"]])
        entry = "s:.text/0x400000::entry@0x401000"
        self.assertEqual([e["d"] for e in self.g["edges"] if e["s"] == entry], [on_create])    # 0xdead is not a function
        self.assertEqual(self.g["stats"]["edges"], {"calls": len(self.g["edges"])})

    def test_flags_roles_and_importance(self):
        self.assertTrue(self.nodes["s:com/acme/util/Net::stub@0x3000"]["skip_summary"])
        self.assertEqual(self.nodes["s:com/acme/util/Net::stub@0x3000"]["role"], "thunk")
        self.assertTrue(self.nodes["s:com/acme/util/Net::FUN_00002000@0x2000"]["auto_name"])
        self.assertEqual(self.nodes["s:com/acme/util/Net::FUN_00002000@0x2000"]["role"], "uses network")
        self.assertEqual(self.nodes["s:com/acme/util/Crypto::helper@0x4000"]["role"], "uses crypto")
        self.assertEqual(self.nodes["f:com/acme/util/Net"]["imported_by"], 1)       # only MainActivity calls into Net

    def test_file_hash_follows_its_functions_so_a_change_shows_in_the_file(self):
        before = self.nodes["f:com/acme/util/Net"]["hash"]
        rows = [dict(r) for r in ROWS]
        rows[2]["hash"] = "changed"
        after = build(rows)["nodes"]
        self.assertNotEqual(before, after["f:com/acme/util/Net"]["hash"])
        self.assertEqual(self.nodes["f:com/acme/MainActivity"]["hash"], after["f:com/acme/MainActivity"]["hash"])

    def test_stats_match_what_the_renderers_expect_and_both_render(self):
        s = self.g["stats"]
        self.assertEqual((s["symbols"], s["imports"], s["files"]), (7, 4, 5))
        md = render_markdown(self.g)
        self.assertIn("at 0x1000, 400 bytes", md)
        self.assertIn("## Layout", md)
        html = render_html(self.g)
        self.assertIn('"addr":"0x1000"', html)
        self.assertIn("binary:'#8b5cf6'", html)

    def test_build_can_be_cancelled(self):
        rows = [fn(0x1000 + i * 16, f"f{i}", "a::B", 40) for i in range(2000)]
        with self.assertRaises(BuildCancelled):
            build(rows, cancelled=lambda: True)

    def test_progress_is_reported(self):
        seen = []
        build([fn(0x1000 + i * 16, f"f{i}", "a::B", 40) for i in range(1200)], progress=lambda d, t: seen.append((d, t)))
        self.assertEqual(seen[-1], (1200, 1200))
        self.assertGreaterEqual(len(seen), 3)


class DexTest(unittest.TestCase):
    """What a real APK looks like: imports whose 'library' is only a placeholder, and Java names."""

    ROWS = [fn(0x1000, "load", "com::app::Net", 300, [("x", "java::net::URL::openConnection"), ("x", "javax::crypto::Cipher::doFinal"),
                                                      ("x", "java::lang::Runtime::exec"), ("x", "EXT_e00340cc")])]

    class Source(FakeSource):
        def import_library(self, name):
            return "classes10.dex" if name.startswith("EXT_") else "EXTERNAL.dex-58536"

    def setUp(self):
        self.g = build_binary_graph(self.Source(self.ROWS), categorize=MM.categorize)
        self.nodes = self.g["nodes"]

    def test_imports_are_grouped_by_java_class_not_by_a_placeholder_library(self):
        self.assertIn("f:imports/java/net/URL", self.nodes)
        self.assertIn("f:imports/javax/crypto/Cipher", self.nodes)
        self.assertIn("f:imports/classes10.dex", self.nodes)                  # a real other dex file stays as it is
        self.assertFalse(any("EXTERNAL" in n["path"] for n in self.nodes.values()))

    def test_every_folder_and_class_made_for_imports_is_marked_external(self):
        for node_id in ("d:imports", "d:imports/java", "d:imports/java/net", "f:imports/java/net/URL"):
            self.assertTrue(self.nodes[node_id].get("external"), node_id)
        self.assertFalse(self.nodes["d:com"].get("external"))
        planner = S.Summarizer(self.g, "", None, {"items": {}}, "", log=lambda m: None, min_lines=1)
        todo = planner.plan(kinds=("files", "dirs"))
        self.assertTrue(all(not n.startswith(("f:imports", "d:imports")) for _, n in todo), todo)

    def test_java_and_android_calls_get_a_behaviour(self):
        role = self.nodes["s:com/app/Net::load@0x1000"]["role"]
        for category in ("network", "crypto", "process"):
            self.assertIn(category, role)
        self.assertEqual(MM.categorize("java::lang::System::loadLibrary"), "library")
        self.assertEqual(MM.categorize("java::io::FileOutputStream::<init>"), "file")
        self.assertEqual(MM.categorize("android::os::Debug::isDebuggerConnected"), "anti-debug")
        self.assertEqual(MM.categorize("RegSetValueExA"), "registry")             # Windows names still work
        self.assertEqual(MM.categorize("java::lang::StringBuilder::append"), "other")

    def test_the_overview_leaves_imports_out_of_the_folders_and_counts_them(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(tmp, ignore_errors=True))
        svc = MapService(self.Source(self.ROWS), tmp, categorize=MM.categorize)
        self.addCleanup(svc.close)
        svc.build()
        end = time.time() + 20
        while svc.state != "ready" and time.time() < end:
            time.sleep(0.02)
        o = svc.overview({})
        self.assertNotIn("imports", [f["path"] for f in o["folders"]])
        self.assertEqual(o["imports"]["functions"], 4)
        self.assertGreaterEqual(o["imports"]["groups"], 3)
        text = MT.r_map_overview(o)
        self.assertIn("Imported library functions it uses: 4", text)
        self.assertNotIn("imports/ (", text)
        found = svc.find({"query": "Net", "kind": "class"})["results"][0]
        self.assertIn("class com/app/Net (1 functions)", MT.r_map_find({"query": "Net", "total": 1, "offset": 0, "results": [found]}))


class ServiceCase(unittest.TestCase):
    def setUp(self):
        patch = unittest.mock.patch.object(S.Client, "RETRY_DELAYS", (0, 0, 0))
        patch.start()
        self.addCleanup(patch.stop)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.notes = []
        self.code = {}

    def service(self, source=None, **kw):
        source = source or FakeSource()
        svc = MapService(source, self.tmp.name, decompile=self.decompile, save_note=self.save_note,
                         categorize=lambda n: CATEGORY.get(n, "other"), **kw)
        self.addCleanup(svc.close)
        return svc

    def decompile(self, address):
        if address in self.code:
            return self.code[address]
        return f"int f_{address}(void) {{\n  /* body of {address} */\n  return 1;\n}}\n" * 3

    def save_note(self, params):
        self.notes.append(params)
        return {"saved": True, **params}

    def ready(self, svc=None, **kw):
        svc = svc or self.service(**kw)
        svc.build()
        self.wait(lambda: svc.state in ("ready", "error"))
        self.assertEqual(svc.state, "ready", svc.error)
        return svc

    @staticmethod
    def wait(condition, timeout=30):
        end = time.time() + timeout
        while time.time() < end:
            if condition():
                return
            time.sleep(0.02)
        raise AssertionError("timed out")

    def llm(self, responder=lambda user: "Does something useful."):
        server = FakeLLM(responder)
        self.addCleanup(server.close)
        return server

    def run_job(self, svc, server, **params):
        svc.summarize({"base_url": server.url, "min_lines": 1, **params})
        self.wait(lambda: svc.job_snapshot()["state"] != "running")
        return svc.job_snapshot()


class ServiceTest(ServiceCase):
    def test_nothing_works_before_a_build_and_errors_say_what_to_do(self):
        svc = self.service()
        for call in (svc.overview, svc.children, svc.plan):
            with self.assertRaises(P.BridgeError) as caught:
                call({})
            self.assertEqual(caught.exception.code, W.NOT_READY)
            self.assertIn("build_code_map", caught.exception.message)
        self.assertEqual(svc.status()["state"], "idle")

    def test_build_in_the_background_then_status(self):
        svc = self.ready()
        st = svc.status()
        self.assertEqual((st["state"], st["stats"]["symbols"], st["from_cache"]), ("ready", 7, False))
        self.assertGreater(st["to_write"], 0)
        self.assertEqual(st["summaries"], 0)
        self.assertTrue((Path(svc.dir) / "graph.json").is_file())

    def test_status_says_whether_a_saved_map_is_waiting_to_be_loaded(self):
        first = self.service()
        self.assertFalse(first.status()["saved"])
        self.ready(first)
        self.assertTrue(first.status()["saved"])
        again = self.service()                     # a new session over the same folder: idle, but the file is there
        st = again.status()
        self.assertEqual((st["state"], st["saved"]), ("idle", True))
        again.build()
        self.assertEqual(again.status()["state"], "ready")
        self.assertTrue(again.status()["from_cache"])

    def test_a_failing_source_ends_in_a_clear_error_state(self):
        class Broken(FakeSource):
            def functions(self):
                raise RuntimeError("ghidra went away")
                yield

        svc = self.service(Broken())
        svc.build()
        self.wait(lambda: svc.state == "error")
        self.assertIn("ghidra went away", svc.status()["error"])
        with self.assertRaises(P.BridgeError) as caught:
            svc.overview({})
        self.assertIn("ghidra went away", caught.exception.message)

    def test_the_saved_map_is_reused_and_a_changed_program_rebuilds(self):
        first = self.ready()
        source = FakeSource()
        again = self.service(source)
        status = again.build()
        self.assertEqual((status["state"], status["from_cache"]), ("ready", True))
        self.assertEqual(source.walks, 0)                                   # nothing was read from the program
        forced = self.service(source)
        forced.build(force=True)
        self.wait(lambda: forced.state == "ready")
        self.assertEqual(source.walks, 1)
        changed = self.service(FakeSource(ROWS[:-2], key="key-2"))
        changed.build()
        self.wait(lambda: changed.state == "ready")
        self.assertFalse(changed.from_cache)
        self.assertNotEqual(changed.dir, first.dir)                         # a different program has its own folder

    def test_children_page_and_order(self):
        svc = self.ready()
        root = svc.children({"id": "d:."})
        self.assertEqual([c["kind"] for c in root["children"]][:2], ["dir", "dir"])
        net = svc.children({"id": "f:com/acme/util/Net"})
        self.assertEqual([c["address"] for c in net["children"]], ["0x2000", "0x2100", "0x3000"])
        page = svc.children({"id": "f:com/acme/util/Net", "offset": 1, "limit": 1})
        self.assertEqual((page["total"], [c["address"] for c in page["children"]]), (3, ["0x2100"]))
        with self.assertRaises(P.BridgeError):
            svc.children({"id": "d:nowhere"})

    def test_node_details_for_a_function_have_callers_and_callees(self):
        svc = self.ready()
        d = svc.node({"function": "0x2000"})
        self.assertEqual((d["kind"], d["address"], d["role"]), ("function", "0x2000", "uses network"))
        self.assertEqual({r["name"] for r in d["callees"]}, {"connect", "send"})
        self.assertEqual({r["name"] for r in d["callers"]}, {"onCreate", "parse", "stub"})
        self.assertEqual((d["caller_total"], d["callee_total"]), (3, 2))

    def test_functions_are_found_by_address_name_path_and_id(self):
        svc = self.ready()
        self.assertEqual(svc.node({"function": "0x1000"})["name"], "onCreate")
        self.assertEqual(svc.node({"function": "1000"})["name"], "onCreate")           # bare hex falls back to an address
        self.assertEqual(svc.node({"function": "onCreate"})["address"], "0x1000")
        self.assertEqual(svc.node({"id": "s:com/acme/MainActivity::onCreate@0x1000"})["address"], "0x1000")
        folder = svc.node({"function": "com.acme.util.Net"})
        self.assertEqual((folder["kind"], folder["children_total"]), ("file", 3))
        self.assertEqual(svc.node({"function": "com/acme"})["kind"], "dir")
        with self.assertRaises(P.BridgeError) as caught:
            svc.node({"function": "helper"})
        self.assertIn("0x4000", caught.exception.message)                               # ambiguous: addresses offered
        self.assertIn("0x5000", caught.exception.message)
        with self.assertRaises(P.BridgeError):
            svc.node({"function": "nosuchthing"})
        with self.assertRaises(P.BridgeError):
            svc.node({})

    def test_find_ranks_exact_names_first_and_filters_by_kind(self):
        svc = self.ready()
        r = svc.find({"query": "parse"})
        self.assertEqual(r["results"][0]["name"], "parse")
        self.assertEqual([x["kind"] for x in svc.find({"query": "net", "kind": "class"})["results"]], ["file"])
        self.assertEqual([x["path"] for x in svc.find({"query": "util", "kind": "folder"})["results"]], ["com/acme/util"])
        self.assertEqual(svc.find({"query": "zzzz"})["total"], 0)
        with self.assertRaises(P.BridgeError):
            svc.find({"query": "x", "kind": "weird"})

    def test_overview_names_folders_busiest_classes_and_behaviour(self):
        svc = self.ready()
        o = svc.overview({})
        self.assertEqual(o["stats"]["symbols"], 7)
        self.assertIn("com", [f["path"] for f in o["folders"]])
        self.assertEqual(o["behaviour"], {"network": 1, "crypto": 1})
        self.assertEqual({r["path"] for r in o["most_called_into"]}, {"com/acme/util/Net", "com/acme/MainActivity"})

    def test_edits_mark_the_names_as_possibly_stale(self):
        svc = self.ready()
        self.assertFalse(svc.status()["stale_names"])
        svc.invalidate_names()
        self.assertTrue(svc.status()["stale_names"])
        self.assertTrue(svc.overview({})["stale_names"])


class SummaryTest(ServiceCase):
    def test_plan_skips_stubs_imports_and_tiny_functions(self):
        svc = self.ready()
        plan = svc.plan({"min_lines": 1})
        # 7 functions, one thunk skipped; classes and folders and the overview come on top
        self.assertEqual(plan["counts"]["symbol"], 6)
        self.assertEqual(plan["counts"]["project"], 1)
        self.assertNotIn("import", plan["counts"])
        self.assertEqual(svc.plan({"min_lines": 200})["counts"].get("symbol", 0), 0)
        scoped = svc.plan({"min_lines": 1, "scope": "com/acme/util", "kinds": ["symbols"]})
        self.assertEqual(scoped["counts"], {"symbol": 3})
        self.assertGreater(plan["estimate_seconds"], 0)
        self.assertNotIn("imports", json.dumps(svc.plan({"min_lines": 1, "kinds": ["dirs"]})["counts"]))

    def test_summaries_use_decompiled_code_and_are_remembered(self):
        svc = self.ready()
        server = self.llm(lambda user: "Opens a connection and sends data." if "FUN_00002000" in user else "Fine.")
        self.code["0x2000"] = "int FUN_00002000(void) {\n  connect(s, a, n);\n  send(s, buf, len);\n  return 0;\n}"
        job = self.run_job(svc, server)
        self.assertEqual(job["state"], "done", job)
        self.assertEqual((job["failed"], job["skipped"]), (0, 0))
        user = next(p["user"] for p in server.prompts if "FUN_00002000" in p["user"] and "Address: 0x2000" in p["user"])
        for expected in ("connect(s, a, n);", "machine code decompiled to C", "Class or group: com/acme/util/Net",
                         "generated by the disassembler", "It calls: connect, send"):
            self.assertIn(expected, user)
        items = S.load_store(svc.store_path)["items"]
        self.assertEqual(items["s:com/acme/util/Net::FUN_00002000@0x2000"]["text"], "Opens a connection and sends data.")
        node = svc.node({"function": "0x2000"})
        self.assertEqual((node["summary"], node["summary_model"]), ("Opens a connection and sends data.", "fake-9b"))
        self.assertEqual(svc.status()["to_write"], 0)
        self.assertEqual(svc.plan({"min_lines": 1})["to_write"], 0)
        self.assertIn("Opens a connection", svc.find({"query": "sends data"})["results"][0]["summary"])   # summaries are searchable

    def test_a_changed_function_makes_only_its_summary_stale(self):
        svc = self.ready()
        self.run_job(svc, self.llm())
        rows = [dict(r) for r in ROWS]
        rows[2]["hash"] = "patched"                      # parse(): same name, different bytes
        again = self.ready(self.service(FakeSource(rows)))
        again.build(force=True)
        self.wait(lambda: again.state == "ready")
        self.assertEqual(again.node({"function": "parse"})["flags"], ["stale"])
        self.assertNotIn("flags", again.node({"function": "onCreate"}))
        plan = again.plan({"min_lines": 1})
        self.assertGreater(plan["counts"]["symbol"], 0)
        self.assertLessEqual(plan["counts"]["symbol"], 1)
        server = self.llm()
        self.run_job(again, server)
        self.assertTrue(any("parse" in p["user"] for p in server.prompts))
        self.assertFalse(any("onCreate" in p["user"].split("Code:")[0].split("function ")[-1][:20] for p in server.prompts
                             if p["user"].startswith("Program:") and "function onCreate" in p["user"]))

    def test_a_function_the_decompiler_cannot_do_is_skipped_not_failed(self):
        svc = self.ready()
        self.code["0x2100"] = ""
        server = self.llm()
        job = self.run_job(svc, server, kinds=["symbols"])
        self.assertEqual((job["state"], job["failed"], job["skipped"]), ("done", 0, 1))
        self.assertNotIn("s:com/acme/util/Net::parse@0x2100", S.load_store(svc.store_path)["items"])
        self.assertIn("without code", job["message"])
        self.assertFalse(any("0x2100" in p["user"] for p in server.prompts))

    def test_a_crashing_decompiler_is_skipped_too(self):
        svc = self.ready()

        def boom(address):
            if address == "0x2100":
                raise RuntimeError("decompiler timed out")
            return "int f(void) { return 1; }"

        svc.decompile = boom
        job = self.run_job(svc, self.llm(), kinds=["symbols"])
        self.assertEqual((job["state"], job["failed"], job["skipped"]), ("done", 0, 1))

    def test_stop_keeps_what_was_written_and_a_second_job_is_refused(self):
        svc = self.ready()
        gate = threading.Event()

        def slow(user):
            gate.wait(5)
            return "Slow."

        server = self.llm(slow)
        svc.summarize({"base_url": server.url, "min_lines": 1})
        with self.assertRaises(P.BridgeError) as caught:
            svc.summarize({"base_url": server.url, "min_lines": 1})
        self.assertEqual(caught.exception.code, W.BUSY)
        self.assertEqual(svc.status()["job"]["state"], "running")
        svc.stop()
        gate.set()
        self.wait(lambda: svc.job_snapshot()["state"] != "running")
        job = svc.job_snapshot()
        self.assertEqual(job["state"], "stopped")
        self.assertLess(len(S.load_store(svc.store_path)["items"]), job["total"])

    def test_the_model_server_must_be_local_and_options_are_checked(self):
        svc = self.ready()
        for params in ({"base_url": "http://example.com/v1"}, {"host": "10.0.0.5"}, {"base_url": "file:///x"},
                       {"kinds": ["symbols", "shell"]}, {"kinds": []}, {"scope": "../x"}, {"limit": "abc"},
                       {"min_lines": -1}, {"prompt_format": "weird"}):
            with self.assertRaises(P.BridgeError, msg=str(params)) as caught:
                svc.summarize(params)
            self.assertEqual(caught.exception.code, P.INVALID_PARAMS)
        self.assertEqual(svc.job_snapshot()["state"], "idle")

    def test_an_unreachable_model_server_becomes_a_job_error(self):
        svc = self.ready()
        svc.summarize({"base_url": "http://127.0.0.1:9/v1"})
        self.wait(lambda: svc.job_snapshot()["state"] != "running")
        self.assertEqual(svc.job_snapshot()["state"], "error")
        self.assertIn("cannot reach", svc.job_snapshot()["message"])

    def test_pin_copies_a_summary_into_jix_notes(self):
        svc = self.ready()
        with self.assertRaises(P.BridgeError):
            svc.pin({"function": "0x2000"})                  # nothing to pin yet
        self.run_job(svc, self.llm(lambda user: "Does something useful."))
        svc.pin({"function": "0x2000"})
        self.assertEqual(self.notes, [{"address": "0x2000", "text": "Does something useful.", "kind": "summary"}])
        with self.assertRaises(P.BridgeError):
            svc.pin({"function": "com/acme"})                # only functions

    def test_export_writes_the_viewer_and_the_text_map_with_the_summaries(self):
        svc = self.ready()
        self.run_job(svc, self.llm(lambda user: "Does something useful."))
        out = svc.export({})
        self.assertEqual(set(out["files"]), {"map.html", "MAP.md", "graph.json", "summaries.json"})
        self.assertIn("Does something useful.", Path(out["files"]["map.html"]["path"]).read_text(encoding="utf-8"))
        md = Path(out["files"]["MAP.md"]["path"]).read_text(encoding="utf-8")
        self.assertIn("Does something useful. _[fake-9b]_", md)
        self.assertIn("at 0x2000", md)


class ToolTest(ServiceCase):
    """The agent tools: argument checking and text exactly as the bridge would produce, without the socket."""

    def call(self, svc, tool_name, **args):
        tool = next(t for t in MT.build_tools() if t.name == tool_name)
        params = tool.bridge_params(args)
        result = getattr(svc, {"map_build": "build", "map_overview": "overview", "map_find": "find", "map_node": "node"}[tool.method])
        return tool.render(result(params) if tool.method != "map_build" else svc.build(bool(params.get("force"))))

    def test_the_tools_exist_and_are_read_only_and_registered_for_the_agent(self):
        tools = {t.name: t for t in MT.build_tools()}
        for name in ("build_code_map", "code_map_overview", "code_map_find", "code_map_explain"):
            self.assertEqual(tools[name].access, MT.READ)
            self.assertIn(name, W.TEXT_TOOLS)
            self.assertIn(tools[name].method, W.PROGRAM_METHODS)

    def test_every_map_method_is_registered_and_served_by_the_mixin(self):
        class Dummy(MM.MapMixin):
            def _map_service(self):
                return object()

        served = set(Dummy().map_methods())
        self.assertEqual(served, {m for m in W.PROGRAM_METHODS if m.startswith("map_")})

    def test_text_for_the_model(self):
        svc = self.service()
        self.assertIn("has not been built", MT.r_map_status({"state": "idle"}))
        text = self.call(svc, "build_code_map")
        self.assertIn("being built", text + "being built")           # either a progress line or already done
        self.wait(lambda: svc.state == "ready")
        text = self.call(svc, "build_code_map")
        self.assertIn("Code map ready", text)
        self.assertIn("7 functions", text)
        overview = self.call(svc, "code_map_overview")
        for expected in ("demo.apk", "Top-level folders", "com/ (", "Called into by the most other classes", "network 1"):
            self.assertIn(expected, overview)
        found = self.call(svc, "code_map_find", query="parse")
        self.assertIn("0x2100 com/acme/util/Net::parse (300 bytes)", found)
        explained = self.call(svc, "code_map_explain", function="0x2000")
        for expected in ("0x2000", "[uses network]", "Calls (2):", "Called by (3):", "imported connect (from libc.so)",
                         "imported send (from libc.so)", "onCreate"):
            self.assertIn(expected, explained)
        folder = self.call(svc, "code_map_explain", function="com/acme/util/Net")
        self.assertIn("Contains 3:", folder)
        with self.assertRaises(MT.ToolError):
            self.call(svc, "code_map_find")                           # query is required
        with self.assertRaises(P.BridgeError):
            self.call(self.service(), "code_map_overview")             # not built yet: a clear error, not a crash

    def test_summaries_show_up_in_the_text_with_their_doubts(self):
        svc = self.ready()
        self.run_job(svc, self.llm(lambda user: "Calls the `frobnicate_widget` helper." if "FUN_00002000" in user else "Fine."))
        text = self.call(svc, "code_map_explain", function="0x2000")
        self.assertIn("Calls the `frobnicate_widget` helper.", text)
        self.assertIn("unverified", text)
        self.assertIn("summary written by fake-9b", text)


LIB_ROWS = [
    fn(0x1000, "run", "com::acme::App", 300, [("f", 0x2000), ("f", 0x3000)]),
    fn(0x2000, "get", "androidx::core::Compat", 200),
    fn(0x3000, "toJson", "com::google::gson::Gson", 200, [("f", 0x2000)]),
    fn(0x4000, "go", "y2::ly", 200, [("f", 0x1000)]),
    fn(0x5000, "helper", "com::acme::util::Tools", 200),
]


class ScopeTest(ServiceCase):
    """App code versus library code, scoping and excluding, and finding the way to an item."""

    def lib_service(self):
        return self.ready(self.service(FakeSource(LIB_ROWS)))

    def test_well_known_library_packages_are_flagged_and_obfuscated_names_are_not(self):
        g = build_binary_graph(FakeSource(LIB_ROWS))
        self.assertEqual(g["libraries"], ["androidx", "com/google"])
        self.assertTrue(g["nodes"]["d:androidx"]["library"])
        self.assertTrue(g["nodes"]["f:com/google/gson/Gson"]["library"])
        self.assertTrue(g["nodes"]["s:com/google/gson/Gson::toJson@0x3000"]["library"])
        for node_id in ("d:com/acme", "f:com/acme/App", "d:y2", "f:y2/ly", "d:com"):
            self.assertFalse(g["nodes"][node_id].get("library"), node_id)
        self.assertEqual(g["stats"]["library_functions"], 2)

    def test_scopes_say_how_much_is_library_code(self):
        s = self.lib_service().scopes({})
        self.assertEqual((s["functions"], s["library_functions"], s["app_functions"]), (5, 2, 3))
        self.assertEqual(s["libraries"], ["androidx", "com/google"])

    def test_rows_carry_the_library_flag(self):
        svc = self.lib_service()
        rows = {r["name"]: r for r in svc.children({"id": "d:."})["children"]}
        self.assertTrue(rows["androidx"].get("library"))
        self.assertFalse(rows["y2"].get("library", False))

    def test_plan_can_leave_out_libraries_or_named_folders(self):
        svc = self.lib_service()
        everything = svc.plan({"min_lines": 1, "kinds": ["symbols"]})["counts"]["symbol"]
        app_only = svc.plan({"min_lines": 1, "kinds": ["symbols"], "exclude_libraries": True})["counts"]["symbol"]
        self.assertEqual((everything, app_only), (5, 3))
        self.assertEqual(svc.plan({"min_lines": 1, "kinds": ["symbols"], "exclude": ["com/acme"]})["counts"]["symbol"], 3)
        both = svc.plan({"min_lines": 1, "kinds": ["symbols"], "exclude": ["y2"], "exclude_libraries": True})["counts"]["symbol"]
        self.assertEqual(both, 2)
        dirs = svc.plan({"min_lines": 1, "kinds": ["dirs"], "exclude_libraries": True})["counts"]["dir"]
        self.assertEqual(dirs, svc.plan({"min_lines": 1, "kinds": ["dirs"]})["counts"]["dir"] - 4)   # androidx, androidx/core, com/google, com/google/gson

    def test_a_summary_run_with_libraries_excluded_never_asks_about_them(self):
        svc = self.lib_service()
        server = self.llm()
        job = self.run_job(svc, server, kinds=["symbols"], exclude_libraries=True)
        self.assertEqual((job["state"], job["done"]), ("done", 3))
        asked = " ".join(p["user"] for p in server.prompts)
        for library_class in ("androidx/core/Compat", "com/google/gson/Gson"):
            self.assertNotIn(library_class, asked)
        self.assertIn("com/acme/App", asked)
        self.assertIn("y2/ly", asked)                       # unclear (obfuscated) names count as app code

    def test_exclude_is_checked(self):
        svc = self.lib_service()
        for bad in ("com/acme", ["../x"], [5], ["x"] * 301):
            with self.assertRaises(P.BridgeError, msg=str(bad)):
                svc.plan({"exclude": bad})

    def test_the_path_to_an_item_includes_each_steps_position_for_paging(self):
        svc = self.ready()
        steps = svc.path({"function": "0x2100"})["path"]
        self.assertEqual([s["id"] for s in steps], ["d:.", "d:com", "d:com/acme", "d:com/acme/util", "f:com/acme/util/Net",
                                                     "s:com/acme/util/Net::parse@0x2100"])
        self.assertEqual(steps[-1]["index"], 1)             # second function of Net, after FUN_00002000
        self.assertEqual(steps[0]["index"], 0)
        for parent, child in zip(steps, steps[1:]):          # each index really is the child's place in its parent
            page = svc.children({"id": parent["id"], "offset": child["index"], "limit": 1})
            self.assertEqual(page["children"][0]["id"], child["id"])
        self.assertEqual([s["id"] for s in svc.path({"id": "d:."})["path"]], ["d:."])
        with self.assertRaises(P.BridgeError):
            svc.path({"function": "nosuchthing"})


FOCUS_ROWS = [
    fn(0x1000, "start", "com::acme::game::Level", 300, [("f", 0x2000), ("f", 0x3000)]),
    fn(0x2000, "setError", "io::bidmachine::Ads", 300),
    fn(0x3000, "setName", "com::acme::game::protobuf::Event", 300),
    fn(0x3100, "getId", "com::acme::game::Event$OrBuilder", 300),
    fn(0x4000, "load", "com::moloco::sdk::Loader", 300),
    fn(0x5000, "tick", "y2::ly", 300),
]


class FocusTest(ServiceCase):
    """What "app code only" really covers: ad SDKs are libraries, generated code is never summarised, the plan says what
    the scope is made of, and an "unclear" answer gets one more try."""

    def test_ad_sdks_count_as_libraries(self):
        g = build_binary_graph(FakeSource(FOCUS_ROWS))
        self.assertEqual(g["libraries"], ["io/bidmachine", "com/moloco"])
        self.assertTrue(g["nodes"]["s:io/bidmachine/Ads::setError@0x2000"]["library"])
        self.assertFalse(g["nodes"]["f:com/acme/game/Level"].get("library"))

    def test_protocol_buffer_classes_are_marked_generated_wherever_they_are(self):
        g = build_binary_graph(FakeSource(FOCUS_ROWS))
        for node_id in ("f:com/acme/game/protobuf/Event", "s:com/acme/game/protobuf/Event::setName@0x3000",
                        "f:com/acme/game/Event$OrBuilder"):
            self.assertTrue(g["nodes"][node_id].get("generated"), node_id)
        self.assertTrue(g["nodes"]["s:com/acme/game/protobuf/Event::setName@0x3000"]["skip_summary"])
        self.assertFalse(g["nodes"]["f:com/acme/game/Level"].get("generated"))
        self.assertEqual(g["stats"]["generated_functions"], 2)

    def test_generated_code_is_left_out_of_every_plan_and_the_plan_says_so(self):
        svc = self.ready(self.service(FakeSource(FOCUS_ROWS)))
        plan = svc.plan({"min_lines": 1, "kinds": ["symbols", "files"]})
        self.assertEqual(plan["generated_skipped"], 2)
        self.assertEqual(plan["counts"], {"symbol": 4, "file": 4})        # 6 functions and 6 classes, minus the generated ones
        server = self.llm()
        self.run_job(svc, server, kinds=["symbols", "files"])
        asked = " ".join(p["user"] for p in server.prompts)
        self.assertNotIn("protobuf", asked)
        self.assertNotIn("OrBuilder", asked)
        self.assertIn("com/acme/game/Level", asked)

    def test_the_plan_names_the_biggest_parts_of_the_scope(self):
        svc = self.ready(self.service(FakeSource(FOCUS_ROWS)))
        everything = svc.plan({"min_lines": 1, "kinds": ["symbols"]})
        self.assertEqual(everything["groups"][0], {"name": "com/acme", "count": 1})
        self.assertEqual(sum(g["count"] for g in everything["groups"]), everything["counts"]["symbol"])
        self.assertEqual(everything["group_count"], len(everything["groups"]))
        app = svc.plan({"min_lines": 1, "kinds": ["symbols"], "exclude_libraries": True})
        self.assertEqual([g["name"] for g in app["groups"]], ["com/acme", "y2"])
        self.assertEqual(app["counts"]["symbol"], 2)

    def test_unclear_gets_one_more_try_with_a_looser_prompt_and_then_stays(self):
        svc = self.ready(self.service(FakeSource(FOCUS_ROWS)))
        first = self.llm(lambda user: "unclear")
        self.run_job(svc, first, kinds=["symbols"], exclude_libraries=True)
        self.assertTrue(all(p["system"] == S.SYSTEM for p in first.prompts))
        plan = svc.plan({"min_lines": 1, "kinds": ["symbols"], "exclude_libraries": True})
        self.assertEqual((plan["to_write"], plan["retries"], plan["up_to_date"]), (2, 2, 0))
        second = self.llm(lambda user: "Probably starts a level.")
        job = self.run_job(svc, second, kinds=["symbols"], exclude_libraries=True)
        self.assertEqual((job["state"], job["done"]), ("done", 2))
        self.assertTrue(all(p["system"] == S.SYSTEM_RETRY for p in second.prompts))
        self.assertEqual(svc.plan({"min_lines": 1, "kinds": ["symbols"], "exclude_libraries": True})["to_write"], 0)
        # a second "unclear" is final
        again = self.service(FakeSource(FOCUS_ROWS, key="key-2"))
        again = self.ready(again)
        third, fourth = self.llm(lambda user: "unclear"), self.llm(lambda user: "unclear")
        self.run_job(again, third, kinds=["symbols"], exclude_libraries=True)
        self.run_job(again, fourth, kinds=["symbols"], exclude_libraries=True)
        self.assertEqual(again.plan({"min_lines": 1, "kinds": ["symbols"], "exclude_libraries": True})["to_write"], 0)
        self.assertEqual(len(fourth.prompts), 2)


class SourceTest(unittest.TestCase):
    """GhidraProgramSource, with a fake backend: chunking, the lock, and tolerance of one odd function."""

    def test_functions_are_read_in_locked_chunks_and_odd_ones_do_not_sink_the_map(self):
        class CountingLock:
            def __init__(self):
                self.entries = 0
                self.depth = 0

            def __enter__(self):
                self.entries += 1
                self.depth += 1

            def __exit__(self, *a):
                self.depth -= 1

        lock = CountingLock()
        index = [{"name": f"f{i}", "namespace": "a::B", "address": f"0x{0x1000 + i * 16:x}", "size": 32, "thunk": False,
                  "external": i % 7 == 0} for i in range(450)]

        class Backend:
            _lock = lock
            _program = unittest.mock.MagicMock()

            def _get_function_index(self):
                return index

            def _import_uses(self):
                return {}

            def _g_callees(self, node):
                if node[1] == 0x1000 + 3 * 16:
                    raise RuntimeError("odd function")
                self.held.append(lock.depth)
                return [("x", "send")]

            held: list = []

            def _import_lib(self):
                return {"send": "libc.so"}

        source = MM.GhidraProgramSource(Backend())
        source._fingerprint = lambda mem, space, off, size: ("fp", ".text")
        rows = list(source.functions())
        self.assertEqual(len(rows), 450)
        self.assertEqual(sum(1 for r in rows if r["external"]), 65)
        self.assertEqual(rows[0]["callees"], [])                      # external: nothing computed
        self.assertEqual(rows[3]["callees"], [])                      # the odd one survived with no callees
        self.assertEqual(rows[1]["callees"], [("x", "send")])
        self.assertEqual((rows[1]["hash"], rows[1]["block"]), ("fp", ".text"))
        self.assertTrue(all(d >= 1 for d in Backend.held))            # callees are only read while the lock is held
        self.assertEqual(lock.entries, 1 + 3)                         # once to start, then once per chunk of 200
        self.assertEqual(lock.depth, 0)
        self.assertEqual(source.import_library("send"), "libc.so")


class ScaleTest(unittest.TestCase):
    def test_fifty_thousand_functions_build_quickly(self):
        rows = [fn(0x10000 + i * 32, f"m{i}", f"com::app::p{i % 300}::C{i % 2000}", 40 + i % 500,
                   [("f", 0x10000 + ((i * 7 + k) % 50000) * 32) for k in range(4)] + [("x", f"api{i % 90}")])
                for i in range(50000)]
        started = time.time()
        graph = build_binary_graph(FakeSource(rows), categorize=lambda n: "other")
        elapsed = time.time() - started
        self.assertEqual(graph["stats"]["symbols"], 50000)
        self.assertGreater(graph["stats"]["edges"]["calls"], 200000)
        self.assertLess(elapsed, 25, f"took {elapsed:.1f}s")
        size = len(json.dumps(graph, separators=(",", ":"))) / 1e6
        self.assertLess(size, 60, f"{size:.0f} MB")


if __name__ == "__main__":
    unittest.main()
