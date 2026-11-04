"""Evaluation harness: answer-key loaders, metrics, the runner on a fake program, and the CLI."""

import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from bridge.evaluation import __main__ as CLI  # noqa: E402
from bridge.evaluation import metrics as M  # noqa: E402
from bridge.evaluation import report as R  # noqa: E402
from bridge.evaluation import runner as RN  # noqa: E402
from bridge.evaluation import truth as T  # noqa: E402
from fake_program import FakeProgram, fn  # noqa: E402
from test_autoannotate import ScriptedLlm, ans  # noqa: E402


def _gcc_makes_elf():
    """MinGW's gcc (Windows runners) writes PE files; this test needs ELF."""
    try:
        out = subprocess.run(["gcc", "-dumpmachine"], capture_output=True, text=True).stdout.lower()
    except OSError:
        return False
    return not any(w in out for w in ("mingw", "windows", "cygwin", "msys"))


class TruthTest(unittest.TestCase):
    def test_json_forms(self):
        self.assertEqual(T.from_json('{"0x401000": "main", "4198400": "x"}'), {0x401000: "main", 4198400: "x"})
        self.assertEqual(T.from_json('[{"address": "0x10", "name": "a"}]'), {0x10: "a"})
        self.assertEqual(T.from_json('{"functions": [{"address": "0x10", "name": "a"}]}'), {0x10: "a"})
        for bad in ("nope", "5", '[{"name": "a"}]', '{"zz": "a"}'):
            with self.assertRaises(T.TruthError, msg=bad):
                T.from_json(bad)

    def test_nm_keeps_only_text_symbols(self):
        text = "0000000000401000 T main\n0000000000401100 t helper\n0000000000601000 D table\n                 U printf\n0000000000401200 W weak_fn\n"
        self.assertEqual(T.from_nm(text), {0x401000: "main", 0x401100: "helper", 0x401200: "weak_fn"})

    def test_msvc_map(self):
        text = """ Address         Publics by Value              Rva+Base       Lib:Object

 0001:00000000       _main                      00401000 f   main.obj
 0001:00000040       ?Read@Parser@@QAEHXZ       00401040 f   parser.obj
 0002:00000010       _table                     00403010     data.obj
"""
        self.assertEqual(T.from_msvc_map(text), {0x401000: "_main", 0x401040: "?Read@Parser@@QAEHXZ"})

    @unittest.skipUnless(shutil.which("gcc") and shutil.which("nm") and shutil.which("strip") and _gcc_makes_elf(), "needs an ELF-producing gcc, nm and strip")
    def test_elf_symbol_table_matches_nm_and_stripped_files_are_refused(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d, "a.c")
            src.write_text("int helper_add(int a,int b){return a+b;}\nstatic int hidden_mul(int a,int b){return a*b;}\n"
                           "int main(void){return helper_add(1,2)+hidden_mul(2,3);}\n")
            exe = Path(d, "a.out")
            subprocess.run(["gcc", "-O0", "-no-pie", str(src), "-o", str(exe)], check=True)
            got = T.from_elf(exe.read_bytes())
            self.assertIn("helper_add", got.values())
            self.assertIn("hidden_mul", got.values())
            nm = subprocess.run(["nm", str(exe)], capture_output=True, text=True, check=True).stdout
            expected = T.from_nm(nm)
            for addr, name in expected.items():
                if name in ("helper_add", "hidden_mul", "main"):
                    self.assertEqual(got.get(addr), name)
            self.assertEqual(T.load(exe), got)  # auto-detected by its magic number
            subprocess.run(["strip", str(exe)], check=True)
            with self.assertRaises(T.TruthError):
                T.from_elf(exe.read_bytes())
        with self.assertRaises(T.TruthError):
            T.from_elf(b"\x7fELF" + b"\0" * 100)
        with self.assertRaises(T.TruthError):
            T.from_elf(b"MZ")

    def test_load_autodetects_formats(self):
        with tempfile.TemporaryDirectory() as d:
            j, nmf = Path(d, "t.json"), Path(d, "t.nm")
            j.write_text('{"0x10": "a_b"}')
            nmf.write_text("0000000000000020 T c_d\n")
            self.assertEqual(T.load(j), {0x10: "a_b"})
            self.assertEqual(T.load(nmf), {0x20: "c_d"})
            with self.assertRaises(T.TruthError):
                T.load(Path(d, "missing"))

    def test_clean_truth_drops_uninformative_names_and_shifts(self):
        t = {0x10: "read_config", 0x20: "FUN_00000020", 0x30: "_security_init_cookie", 0x40: "helper"}
        self.assertEqual(T.clean_truth(t), {0x10: "read_config", 0x30: "_security_init_cookie"})
        self.assertEqual(T.clean_truth(t, exclude="^_security", offset=0x1000), {0x1010: "read_config"})

    def test_export_from_a_live_program_leaves_out_generated_names(self):
        p = FakeProgram([fn(1, name="real_name"), fn(2), fn(3, name="other_real")])
        self.assertEqual(T.export_truth(p), {1: "real_name", 3: "other_real"})
        self.assertEqual(json.loads(T.to_json({0x10: "a"})), {"0x00000010": "a"})


class MetricsTest(unittest.TestCase):
    def items(self):
        return [
            M.Item(1, "read_config", "read_config", 0.9, depth=0, size=100),       # exact
            M.Item(2, "ParseHeader", "header_parse", 0.8, depth=1, size=300),     # equivalent
            M.Item(3, "free_buffer", "release_buffer", 0.6, depth=2, size=70),    # equivalent via synonyms
            M.Item(4, "read_config_file", "read_config", 0.7, depth=3, size=900),  # partial
            M.Item(5, "send_packet", "open_file", 0.95, depth=5, size=2000),       # confidently wrong
            M.Item(6, "draw_text", None, 0.0, depth=0, size=80),                   # abstained
        ]

    def test_aggregates(self):
        r = M.evaluate(self.items())
        self.assertEqual(r["grades"], {"exact": 1, "equivalent": 2, "partial": 1, "related": 0, "wrong": 1, "abstained": 1})
        self.assertAlmostEqual(r["accuracy"], 3 / 6, places=3)
        self.assertAlmostEqual(r["accuracy_answered"], 3 / 5, places=3)
        self.assertAlmostEqual(r["coverage"], 5 / 6, places=3)
        self.assertAlmostEqual(r["lenient_accuracy"], 4 / 6, places=3)
        self.assertAlmostEqual(r["mean_credit"], (1 + 1 + 1 + 0.5 + 0 + 0) / 6, places=3)
        self.assertEqual(r["by_depth"]["leaf (0)"]["n"], 2)
        self.assertEqual(r["by_depth"]["4+"]["accuracy"], 0.0)
        self.assertEqual([m["pred"] for m in r["confident_mistakes"]], ["open_file"])
        lo, hi = r["mean_credit_ci95"]
        self.assertTrue(lo <= r["mean_credit"] <= hi)
        self.assertEqual(len(r["items"]), 6)
        self.assertTrue(0 <= r["ece"] <= 1)

    def test_empty_and_all_abstained(self):
        r = M.evaluate([])
        self.assertEqual((r["n"], r["accuracy"], r["coverage"]), (0, 0.0, 0.0))
        r = M.evaluate([M.Item(1, "a_b", None)])
        self.assertEqual((r["accuracy"], r["accuracy_answered"], r["mean_credit"]), (0.0, 0.0, 0.0))

    def test_threshold_curve_trades_coverage_for_precision(self):
        curve = M.threshold_curve(self.items())
        self.assertEqual(curve[0]["coverage"], round(5 / 6, 4))
        hi = next(c for c in curve if c["min_confidence"] == 0.9)
        self.assertLess(hi["coverage"], curve[0]["coverage"])

    def test_compare_finds_regressions_and_judges_significance(self):
        base = M.evaluate([M.Item(i, "read_config", "wrong_name_here", 0.5) for i in range(1, 41)])
        cand = M.evaluate([M.Item(i, "read_config", "read_config", 0.9) for i in range(1, 41)])
        c = M.compare(base, cand)
        self.assertEqual((c["improved"], c["regressed"], c["verdict"]), (40, 0, "candidate is better"))
        back = M.compare(cand, base)
        self.assertEqual((back["regressed"], back["verdict"]), (40, "candidate is worse"))
        self.assertEqual(len(back["regressions"]), 25)
        same = M.compare(cand, cand)
        self.assertEqual(same["verdict"], "no clear difference")
        noisy_a = M.evaluate([M.Item(i, "read_config", "read_config" if i % 2 else "zzz", 0.5) for i in range(1, 7)])
        noisy_b = M.evaluate([M.Item(i, "read_config", "read_config" if i % 2 == 0 else "zzz", 0.5) for i in range(1, 7)])
        self.assertEqual(M.compare(noisy_a, noisy_b)["verdict"], "no clear difference")  # a swap on 6 items proves nothing
        text = R.comparison_markdown(back)
        self.assertIn("Regressions", text)
        self.assertIn("candidate is worse", text)


def stripped_program(n_extra=0, shift=0, named=()):
    """main -> parse -> crc ; main -> log ; reader (imports file APIs) ; each also present in `truth`."""
    fns = [
        fn(0x1000 + shift, size=200, callees=[0x2000 + shift, 0x4000 + shift], strings=["config file loaded"]),
        fn(0x2000 + shift, size=120, callees=[0x3000 + shift]),
        fn(0x3000 + shift, size=80),
        fn(0x4000 + shift, size=60, imports=["printf"], strings=["log message"]),
        fn(0x5000 + shift, size=90, imports=["CreateFileW", "ReadFile"]),
    ]
    prog = FakeProgram(fns)
    for a, name in named:
        prog.f[a + shift]["name"] = name
    return prog


TRUTH = {0x1000: "load_config", 0x2000: "parse_header", 0x3000: "compute_crc32", 0x4000: "write_log", 0x5000: "read_file_contents"}


class RunnerTest(unittest.TestCase):
    def llm(self):
        return ScriptedLlm({
            "0x00003000": ans("compute_crc32", "crc", 0.9),         # exact
            "0x00002000": ans("header_parse", "parse", 0.8),         # equivalent
            "0x00001000": ans("load_config_file", "load", 0.7),      # partial
            "0x00004000": ans("", "", 0.1),                           # abstains
            "0x00005000": ans("open_socket", "net", 0.95),            # confidently wrong
        })

    def test_scores_the_proposals_and_leaves_the_program_alone(self):
        prog = stripped_program()
        llm = self.llm()
        res = RN.run_eval(prog, llm, TRUTH, RN.EvalConfig(min_size=24))
        a = res["annotator"]
        self.assertEqual(a["n"], 5)
        self.assertEqual(a["grades"], {"exact": 1, "equivalent": 1, "partial": 1, "related": 0, "wrong": 1, "abstained": 1})
        self.assertEqual(prog.journal, [])  # dry run
        self.assertTrue(all(f["name"].startswith("FUN_") for f in prog.f.values()))
        self.assertEqual(res["program"]["matched"], 5)
        self.assertIn("comparison", res)
        self.assertIn("file_operation", [i["pred"] for i in res["baseline"]["items"]])  # heuristic: CreateFileW / ReadFile
        # it is fair: the callers' prompts saw proposed callee names, never the truth
        main_prompt = next(p[1]["content"] for p in llm.prompts if "address: 0x00001000 " in p[1]["content"])
        self.assertIn("header_parse", main_prompt)
        self.assertNotIn("parse_header", main_prompt)
        self.assertNotIn("compute_crc32", [x for x in main_prompt.split("calls (functions of this program):")[0].split()])
        md = R.markdown(res)
        self.assertIn("Annotator", md)
        self.assertIn("Confident mistakes", md)
        self.assertIn("open_socket", md)

    def test_sampling_is_reproducible_and_covers_depths(self):
        prog = stripped_program()
        r1 = RN.run_eval(prog, self.llm(), TRUTH, RN.EvalConfig(sample=3, seed=7, baseline=False))
        r2 = RN.run_eval(stripped_program(), self.llm(), TRUTH, RN.EvalConfig(sample=3, seed=7, baseline=False))
        self.assertEqual([i["address"] for i in r1["annotator"]["items"]], [i["address"] for i in r2["annotator"]["items"]])
        self.assertEqual(r1["annotator"]["n"], 3)
        self.assertGreater(r1["program"]["annotated_for_context"], 0)
        self.assertNotIn("baseline", r1)

    def test_context_closure_brings_in_callees(self):
        g = RN.CallGraph.load(stripped_program())
        self.assertEqual(RN.closure(g, [0x1000], 0), {0x1000})
        self.assertEqual(RN.closure(g, [0x1000], 1), {0x1000, 0x2000, 0x4000})
        self.assertEqual(RN.closure(g, [0x1000], 5), {0x1000, 0x2000, 0x3000, 0x4000})

    def test_image_base_difference_is_found_automatically(self):
        prog = stripped_program(shift=0x400000)
        res = RN.run_eval(prog, self.llm(), TRUTH, RN.EvalConfig(baseline=False))
        self.assertEqual(res["truth_offset_used"], 0x400000)
        self.assertEqual(res["annotator"]["n"], 5)
        manual = RN.run_eval(stripped_program(shift=0x400000), self.llm(), TRUTH, RN.EvalConfig(baseline=False, truth_offset=0x400000, auto_offset=False))
        self.assertEqual(manual["annotator"]["n"], 5)

    def test_clear_errors(self):
        with self.assertRaises(RN.EvalError) as c:
            RN.run_eval(stripped_program(shift=0x77000), self.llm(), TRUTH, RN.EvalConfig(auto_offset=False))
        self.assertIn("truth-offset", str(c.exception))
        named = stripped_program(named=[(a, n) for a, n in TRUTH.items()])  # not stripped
        with self.assertRaises(RN.EvalError) as c:
            RN.run_eval(named, self.llm(), TRUTH)
        self.assertIn("stripped", str(c.exception))
        with self.assertRaises(RN.EvalError):
            RN.run_eval(FakeProgram([]), self.llm(), TRUTH)

    def test_functions_that_already_have_a_real_name_are_not_scored(self):
        prog = stripped_program(named=[(0x5000, "read_file_contents")])
        res = RN.run_eval(prog, self.llm(), TRUTH, RN.EvalConfig(baseline=False))
        self.assertEqual((res["annotator"]["n"], res["program"]["contaminated"]), (4, 1))

    def test_heuristic_baseline(self):
        self.assertEqual(RN.heuristic_name({"imports": ["RegOpenKeyExW"]}), "registry_access")
        self.assertEqual(RN.heuristic_name({"imports": ["weird"], "strings": [{"value": "Failed to open the device"}]}), "failed_open_device")
        self.assertIsNone(RN.heuristic_name({"imports": [], "strings": []}))


class CliTest(unittest.TestCase):
    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = CLI.main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_truth_score_compare_round_trip(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            nm = d / "t.nm"
            nm.write_text("0000000000001000 T load_config\n0000000000002000 T parse_header\n0000000000003000 T FUN_00003000\n")
            code, out, _ = self.run_cli("truth", "--file", str(nm), "-o", str(d / "truth.json"))
            self.assertEqual(code, 0)
            self.assertEqual(json.loads((d / "truth.json").read_text()), {"0x00001000": "load_config", "0x00002000": "parse_header"})
            (d / "good.json").write_text(json.dumps({"0x00001000": "load_config", "0x00002000": {"name": "header_parse", "confidence": 0.9}}))
            (d / "bad.json").write_text(json.dumps({"0x00001000": "send_data"}))
            code, out, _ = self.run_cli("score", "--predictions", str(d / "good.json"), "--truth", str(d / "truth.json"), "-o", str(d), "--name", "good")
            self.assertEqual(code, 0)
            self.assertIn("accuracy 100.0%", out)
            self.run_cli("score", "--predictions", str(d / "bad.json"), "--truth", str(d / "truth.json"), "-o", str(d), "--name", "bad")
            self.assertTrue((d / "good.md").is_file() and (d / "bad.json").is_file())
            code, out, _ = self.run_cli("compare", str(d / "good.json"), str(d / "bad.json"), "-o", str(d / "cmp.md"))
            self.assertEqual(code, 0)
            self.assertIn("candidate is", out)

    def test_run_over_tcp_against_a_bridge_and_a_model_server(self):
        from bridge.server import BridgeServer
        import threading
        from fake_llm import FakeLlm

        prog = stripped_program()
        names = ("call_graph", "analyze_function", "list_functions", "notes_list", "rename_function", "note_save", "set_comment")
        srv = BridgeServer(("127.0.0.1", 0), {n: (lambda p, n=n: prog.call(n, p)) for n in names})
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        script = {"address: 0x00003000 ": ans("compute_crc32"), "address: 0x00002000 ": ans("parse_header")}

        def respond(messages, body):
            for key, a in script.items():
                if key in messages[1]["content"]:
                    return json.dumps(a)
            return json.dumps(ans("", "", 0.0))
        try:
            with tempfile.TemporaryDirectory() as d, FakeLlm(respond) as llm:
                truth = Path(d, "truth.json")
                truth.write_text(json.dumps({f"0x{a:08x}": n for a, n in TRUTH.items()}))
                code, out, err = self.run_cli("run", "--attach", f"127.0.0.1:{srv.server_address[1]}", "--truth", str(truth),
                                              "--llm-model", "m", "--llm-port", str(llm.port), "-o", d)
                self.assertEqual(code, 0, err)
                self.assertIn("scored 5 functions", out)
                res = json.loads(Path(d, "eval.json").read_text())
                self.assertEqual(res["annotator"]["grades"]["exact"], 2)
                self.assertTrue(Path(d, "eval.md").read_text().startswith("# Jix evaluation"))
                code, out, err = self.run_cli("run", "--attach", f"127.0.0.1:{srv.server_address[1]}", "--truth", str(truth),
                                              "--llm-model", "m", "--llm-host", "8.8.8.8", "-o", d)
                self.assertEqual(code, 2)
                self.assertIn("must be on this machine", err)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_errors_exit_nonzero_with_a_message(self):
        code, _, err = self.run_cli("truth", "--file", "/nonexistent/file")
        self.assertEqual(code, 2)
        self.assertIn("no such file", err)


if __name__ == "__main__":
    unittest.main()
