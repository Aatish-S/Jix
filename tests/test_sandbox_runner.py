"""sandbox_runner: code run directly gets its parameters, temporary files are removed, failures report their exit code."""

import asyncio
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from bridge.sandbox_runner import SandboxRunner  # noqa: E402


class SandboxRunnerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.data = os.path.join(self.tmp.name, "memory")  # does not exist yet: the runner creates it
        self.runner = SandboxRunner(data_dir=self.data)

    def run_code(self, code, params=None):
        return asyncio.run(self.runner.execute_async(code, params or {}))

    def test_code_gets_its_parameters_as_params(self):
        res = self.run_code("import json\nprint(json.dumps(PARAMS))", {"flag": True, "none": None, "n": 4660, "s": "x\"y"})
        self.assertTrue(res.success, res.stderr)
        self.assertEqual(json.loads(res.stdout), {"flag": True, "none": None, "n": 4660, "s": "x\"y"})

    def test_temporary_script_is_deleted(self):
        self.run_code("print(1)")
        self.run_code("raise SystemExit(2)")
        self.assertEqual([n for n in os.listdir(self.data) if n.endswith(".py")], [])

    def test_failure_reports_exit_code_and_stderr(self):
        res = self.run_code("import sys\nsys.stderr.write('boom')\nsys.exit(3)")
        self.assertEqual((res.success, res.exit_code, res.stderr.strip()), (False, 3, "boom"))

    def test_timeout_kills_the_script(self):
        res = asyncio.run(self.runner.execute_async("import time\ntime.sleep(30)", {}, timeout_seconds=1))
        self.assertEqual((res.success, res.exit_code), (False, -1))

    def test_an_existing_file_is_run_as_it_is(self):
        script = os.path.join(self.tmp.name, "s.py")
        Path(script).write_text("print('from file')", encoding="utf-8")
        res = asyncio.run(self.runner.execute_async(script, {}))
        self.assertEqual((res.success, res.stdout.strip()), (True, "from file"))
        self.assertTrue(os.path.exists(script))  # a caller's own file is never deleted


if __name__ == "__main__":
    unittest.main()
