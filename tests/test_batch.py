"""Folder batch mode: per-program outputs, ranking, failures, annotation and resume."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from bridge import batch as B  # noqa: E402
from bridge import workspace as W  # noqa: E402
from fake_program import FakeProgram, fn  # noqa: E402
from test_autoannotate import ScriptedLlm, ans  # noqa: E402


class Backend:
    def __init__(self, prog, risky=0, fail_on=None):
        self.prog, self.risky = prog, risky

    def methods(self):
        p = self.prog
        m = {n: (lambda q, n=n: p.call(n, q)) for n in ("call_graph", "analyze_function", "rename_function", "set_comment", "note_save",
                                                          "notes_list", "program_info", "list_functions")}
        m["dangerous_calls"] = lambda q: {"total": self.risky, "apis": {"strcpy": self.risky} if self.risky else {}, "rows": []}
        m["report"] = lambda q: {"markdown": f"# Jix report: {p.m_program_info({})['name']}\n"}
        return m


def make_mgr(programs, bad=()):
    """programs: file name -> FakeProgram. ProgramManager's opener is told which file is opened."""
    def opener(path):
        if path.name in bad:
            raise RuntimeError("Ghidra cannot read this file")
        return Backend(programs[path.name], risky=3 if path.name == "risky.dll" else 0), lambda: None
    return W.ProgramManager(opener)


def prog(n_unnamed):
    return FakeProgram([fn(0x1000 + i * 0x100, size=100) for i in range(n_unnamed)])


class BatchTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.root = self.tmp / "bins"
        self.root.mkdir()
        for name in ("calm.dll", "risky.dll", "broken.dll"):
            (self.root / name).write_bytes(b"MZ" + b"\0" * 64)

    def run_it(self, annotate=0, llm=None):
        mgr = make_mgr({"calm.dll": prog(3), "risky.dll": prog(4)}, bad=("broken.dll",))
        self.addCleanup(mgr.close)
        out = self.tmp / "out"
        res = B.run_batch(mgr, lambda m: B._LocalCaller(m), self.root, ["broken.dll", "calm.dll", "risky.dll"], out, llm, annotate, say=lambda s: None)
        return res, out

    def test_each_program_gets_outputs_and_a_failure_does_not_stop_the_rest(self):
        res, out = self.run_it()
        self.assertEqual((res["programs"], res["failed"]), (3, 1))
        for stem in ("calm.dll", "risky.dll"):
            self.assertTrue((out / f"{stem}.overview.txt").read_text().startswith("fake.dll"))
            self.assertIn("Jix report", (out / f"{stem}.report.md").read_text())
        self.assertFalse((out / "broken.dll.overview.txt").exists())
        by = {r["file"]: r for r in res["rows"]}
        self.assertEqual(by["broken.dll"]["status"], "failed")
        self.assertIn("cannot read", by["broken.dll"]["error"])
        self.assertEqual((by["calm.dll"]["functions"], by["calm.dll"]["unnamed"]), (3, 3))

    def test_the_index_ranks_by_what_deserves_a_look(self):
        res, out = self.run_it()
        idx = (out / "index.md").read_text()
        self.assertLess(idx.index("risky.dll"), idx.index("calm.dll"))  # risky calls first
        self.assertIn("## Failed", idx)
        self.assertIn("broken.dll: RuntimeError", idx)
        self.assertIn("3 programs, 1 failed", idx)

    def test_annotation_is_applied_and_counted_per_program(self):
        llm = ScriptedLlm({}, default=lambda m: ans("compute_something", "Does a thing.", 0.9))
        # each function needs its own name: the annotator adds a suffix on clashes
        res, out = self.run_it(annotate=2, llm=llm)
        by = {r["file"]: r for r in res["rows"]}
        self.assertEqual((by["calm.dll"]["annotated"], by["risky.dll"]["annotated"]), (2, 2))
        data = json.loads((out / "calm.dll.annotations.json").read_text())
        self.assertEqual(data["counts"]["renamed"], 2)
        self.assertTrue((out / "calm.dll.annotate-state.json").is_file())  # a resume file per program

    def test_names(self):
        self.assertEqual(B.safe_stem("sub dir/a b.dll"), "sub_dir_a_b.dll")
        self.assertEqual(B.safe_stem("///"), "program")
        self.assertEqual(B.attention_score({"findings": [{"level": "warn"}, {"level": "info"}], "risky": {"groups": 99},
                                            "functions": {"unnamed": 5000}}), 3 + 10 + 5)
        self.assertEqual(B.attention_score({}), 0)


if __name__ == "__main__":
    unittest.main()
