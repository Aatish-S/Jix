"""codemap tests: a small fixture repository, built in a temp folder, through the whole pipeline."""
import io
import json
import os
import re
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from codemap import __main__ as cli  # noqa: E402
from codemap.ctags_util import find_ctags  # noqa: E402
from codemap.graph import build_graph  # noqa: E402
from codemap.jsparse import import_specifiers  # noqa: E402
from codemap.render_html import render_html  # noqa: E402
from codemap.render_md import render_markdown  # noqa: E402

FILES = {
    # python: absolute, relative, re-export, a name that shadows the stdlib, calls of every kind
    "backend/app/__init__.py": "",
    "backend/app/main.py": '''"""Entry point."""
import json
import requests
from app.services import run_job, helper
from .models import User
from . import db
from app.services.base import Base


@router.get("/users/{id}")
def get_user(id):
    """Return one user."""
    user = User.load(id)
    db.connect()
    run_job(user)
    json.dumps({})
    return user


class Child(Base):
    def go(self):
        self.step()
        self.helper_method()
        return helper()

    def step(self):
        return len([1])
''',
    "backend/app/models.py": '''class User:
    @staticmethod
    def load(id):
        return User()
''',
    "backend/app/db.py": '''def connect():
    return rarely_defined_name()


def rarely_defined_name():
    return 1
''',
    "backend/app/services/__init__.py": "from .jobs import run_job\nfrom .util import helper\n",
    "backend/app/services/jobs.py": '''def run_job(user):
    """Runs a job. </script><b>not html</b>"""
    return user
''',
    "backend/app/services/util.py": "def helper():\n    return 1\n",
    "backend/app/services/base.py": "class Base:\n    def helper_method(self):\n        return 2\n",
    "backend/app/json.py": "def dumps(x):\n    return x\n",
    "backend/tests/test_main.py": "from app.main import get_user\n\n\ndef test_it():\n    get_user(1)\n",
    "backend/broken.py": "def oops(:\n",
    "backend/requirements.txt": "fastapi>=0.1\nrequests==2.0  # http\n",
    # typescript / tsx / javascript
    "web/tsconfig.json": '{ // comment\n "compilerOptions": { "baseUrl": ".", "paths": { "@/*": ["src/*"] },},\n}\n',
    "web/package.json": '{"name": "web", "dependencies": {"react": "1", "next": "1"}, "scripts": {"dev": "next dev"}}',
    "web/src/app/dashboard/page.tsx": '''import React from "react";
import { Card } from "@/components/card";
import { api } from "../../lib/api.js";
export default function Dashboard() { return <Card />; }
''',
    "web/src/components/card.tsx": 'export const Card = () => <div/>;\nexport interface Props { a: number }\n',
    "web/src/lib/api.ts": '''import fs from "node:fs";
import("./lazy");
const x = require("lodash");
export function api() { return x; }
''',
    "web/src/lib/lazy.ts": "export class Lazy {}\n",
    "web/node_modules/dep/index.js": "module.exports = 1;\n",
    # c
    "native/src/main.c": '#include "util.h"\n#include <stdio.h>\nint main(void) {\n  return util();\n}\n',
    "native/src/util.h": "int util(void);\n",
    "native/src/util.c": '#include "util.h"\nint util(void) {\n  return 1;\n}\n',
    "README.md": "# Fixture\n\nA fixture.\n",
}


def make_repo(root):
    for name, text in FILES.items():
        path = Path(root, *name.split("/"))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


class CodemapTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        make_repo(cls.tmp.name)
        cls.graph = build_graph(cls.tmp.name, use_ctags=False)
        cls.nodes = cls.graph["nodes"]
        cls.edges = {(e["s"], e["d"], e["k"]): e for e in cls.graph["edges"]}

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def edge(self, source, target, kind):
        return self.edges.get((source, target, kind))

    def test_dependency_folders_are_skipped(self):
        self.assertFalse(any("node_modules" in n.get("path", "") for n in self.nodes.values()))

    def test_python_imports_resolve_to_repo_files(self):
        main = "f:backend/app/main.py"
        for target in ("backend/app/services/__init__.py", "backend/app/models.py", "backend/app/db.py",
                       "backend/app/services/base.py"):
            self.assertIsNotNone(self.edge(main, f"f:{target}", "imports"), target)
        # the test file reaches app.main through the source root, not through the cwd
        self.assertIsNotNone(self.edge("f:backend/tests/test_main.py", main, "imports"))

    def test_a_repo_file_named_like_a_stdlib_module_is_not_what_import_means(self):
        # backend/app/json.py sits right next to main.py, but `import json` is the standard library
        self.assertIsNone(self.edge("f:backend/app/main.py", "f:backend/app/json.py", "imports"))
        self.assertIn("requests", self.graph["externals"]["backend/app/main.py"])
        self.assertNotIn("json", self.graph["externals"]["backend/app/main.py"])      # stdlib is not "third-party"

    def test_calls_carry_a_confidence(self):
        get_user = "s:backend/app/main.py::get_user"
        load = self.edge(get_user, "s:backend/app/models.py::User.load", "calls")
        self.assertEqual(load["c"], "likely")                      # a method on a class imported by name
        run_job = self.edge(get_user, "s:backend/app/services/jobs.py::run_job", "calls")
        self.assertEqual(run_job["c"], "exact")                    # through `from app.services import run_job` re-export
        connect = self.edge(get_user, "s:backend/app/db.py::connect", "calls")
        self.assertEqual(connect["c"], "exact")                    # through the `db` module
        go = "s:backend/app/main.py::Child.go"
        self.assertEqual(self.edge(go, "s:backend/app/main.py::Child.step", "calls")["c"], "likely")
        inherited = self.edge(go, "s:backend/app/services/base.py::Base.helper_method", "calls")
        self.assertEqual(inherited["c"], "likely")                 # found on the base class
        self.assertEqual(self.edge(go, "s:backend/app/services/util.py::helper", "calls")["c"], "exact")

    def test_common_names_and_builtins_do_not_become_edges(self):
        step = "s:backend/app/main.py::Child.step"
        self.assertFalse([e for e in self.edges.values() if e["s"] == step])        # len() only
        self.assertEqual(self.edge("s:backend/app/db.py::connect", "s:backend/app/db.py::rarely_defined_name",
                                   "calls")["c"], "exact")

    def test_inheritance_edge(self):
        self.assertEqual(self.edge("s:backend/app/main.py::Child", "s:backend/app/services/base.py::Base",
                                   "inherits")["c"], "exact")

    def test_routes_and_roles(self):
        self.assertEqual(self.nodes["s:backend/app/main.py::get_user"]["role"], "GET /users/{id}")
        self.assertEqual(self.nodes["f:web/src/app/dashboard/page.tsx"]["role"], "page /dashboard")
        self.assertEqual(self.nodes["f:backend/tests/test_main.py"]["role"], "test")

    def test_syntax_errors_are_recorded_not_fatal(self):
        self.assertIn("SyntaxError", self.nodes["f:backend/broken.py"]["error"])
        self.assertEqual(self.graph["stats"]["parse_errors"], 1)

    def test_typescript_imports_aliases_and_externals(self):
        page = "f:web/src/app/dashboard/page.tsx"
        self.assertIsNotNone(self.edge(page, "f:web/src/components/card.tsx", "imports"))     # tsconfig paths
        self.assertIsNotNone(self.edge(page, "f:web/src/lib/api.ts", "imports"))              # ./api.js -> api.ts
        api = "f:web/src/lib/api.ts"
        self.assertIsNotNone(self.edge(api, "f:web/src/lib/lazy.ts", "imports"))              # import()
        self.assertEqual(sorted(self.graph["externals"]["web/src/lib/api.ts"]), ["lodash", "node:fs"])
        self.assertEqual(self.graph["externals"]["web/src/app/dashboard/page.tsx"], ["react"])

    def test_typescript_symbols_from_the_regex_reader(self):
        kinds = {n["name"]: n["kind"] for n in self.nodes.values() if n["path"] == "web/src/components/card.tsx"
                 and n["kind"] not in ("dir", "file")}
        self.assertEqual(kinds, {"Card": "component", "Props": "interface"})
        self.assertEqual(self.nodes["s:web/src/app/dashboard/page.tsx::Dashboard"]["kind"], "component")

    def test_c_includes_and_functions(self):
        self.assertIsNotNone(self.edge("f:native/src/main.c", "f:native/src/util.h", "imports"))
        self.assertIsNotNone(self.edge("f:native/src/util.c", "f:native/src/util.h", "imports"))
        self.assertIn("stdio.h", self.graph["externals"]["native/src/main.c"])
        names = {n["name"] for n in self.nodes.values() if n["path"] == "native/src/main.c" and n["kind"] == "function"}
        self.assertEqual(names, {"main"})

    def test_manifests(self):
        self.assertEqual(self.graph["manifests"]["web/package.json"]["deps"], ["next", "react"])
        self.assertEqual(self.graph["manifests"]["backend/requirements.txt"]["deps"], ["fastapi", "requests"])

    def test_every_node_has_a_parent_that_exists(self):
        for node in self.nodes.values():
            if node["id"] != "d:.":
                self.assertIn(node["parent"], self.nodes, node["id"])
        for edge in self.graph["edges"]:
            self.assertIn(edge["s"], self.nodes)
            self.assertIn(edge["d"], self.nodes)

    def test_build_is_deterministic(self):
        again = build_graph(self.tmp.name, use_ctags=False)
        a = {k: v for k, v in self.graph.items() if k not in ("generated", "seconds")}
        b = {k: v for k, v in again.items() if k not in ("generated", "seconds")}
        self.assertEqual(json.dumps(a, sort_keys=True), json.dumps(b, sort_keys=True))

    def test_markdown_map_has_the_sections_and_the_facts(self):
        text = render_markdown(self.graph)
        for heading in ("## Size", "## Stack", "## Layout", "## Entry points and routes", "## Files and their symbols"):
            self.assertIn(heading, text)
        self.assertIn("GET /users/{id}", text)
        self.assertIn("page /dashboard", text)
        self.assertIn("No model summaries yet", text)
        self.assertLess(len(render_markdown(self.graph, max_lines=60).splitlines()), 80)

    def test_html_is_self_contained_and_survives_script_tags_in_the_code(self):
        page = render_html(self.graph)
        self.assertEqual(page.count("</script>"), 2)               # the data block and the code, nothing from the repo
        payload = re.search(r'<script id="graph" type="application/json">(.*?)</script>', page, re.S).group(1)
        self.assertEqual(json.loads(payload.replace("<\\/", "</"))["repo"], self.graph["repo"])
        self.assertNotIn("http://", re.sub(r"http://www\.w3\.org/2000/svg", "", page))     # no CDN, no network

    def test_cli_build_and_find(self):
        with tempfile.TemporaryDirectory() as out:
            with redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(["build", self.tmp.name, "--out", out, "--no-ctags"]), 0)
            for name in ("graph.json", "MAP.md", "map.html"):
                self.assertTrue(os.path.getsize(os.path.join(out, name)) > 100, name)
            buffer = io.StringIO()
            with redirect_stdout(buffer):
                self.assertEqual(cli.main(["find", os.path.join(out, "graph.json"), "connect"]), 0)
            self.assertIn("calls    <- backend/app/main.py :: get_user  (exact)", buffer.getvalue())


class RegressionTest(unittest.TestCase):
    """Bugs found by throwing awkward repositories at the tool."""

    def build(self, files, binary=None):
        tmp = tempfile.mkdtemp(prefix="cm_reg_")
        self.addCleanup(lambda: __import__("shutil").rmtree(tmp, ignore_errors=True))
        for name, data in files.items():
            target = Path(tmp, *name.split("/"))
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))
        return tmp

    def test_an_empty_repository_builds_and_renders(self):
        for files in ({}, {"notes.txt": "x", "data.csv": "a,b"}):
            graph = build_graph(self.build(files), use_ctags=False)
            self.assertEqual(graph["stats"]["files"], 0)
            self.assertIn("d:.", graph["nodes"])
            self.assertIn("## Size", render_markdown(graph))
            self.assertIn("<svg", render_html(graph))

    def test_a_utf8_bom_does_not_break_python_parsing(self):
        tmp = self.build({"a.py": b"\xef\xbb\xbfdef f():\n    return 1\n\n\ndef g():\n    return f()\n"})
        graph = build_graph(tmp, use_ctags=False)
        self.assertIsNone(graph["nodes"]["f:a.py"]["error"])
        self.assertIsNotNone({(e["s"], e["d"]): e for e in graph["edges"]}.get(("s:a.py::g", "s:a.py::f")))

    def test_pathological_import_lines_stay_fast(self):
        import time
        text = "import " + "a, " * 30000 + "z from 'x';\nimport {" + " " * 50000 + "\n"
        minified = ("import a from 'x';var q=function(){return import('y')};export{" + "a," * 50 + "};") * 4000
        tmp = self.build({"slow.ts": text, "app.min.js": minified[:1_400_000]})
        started = time.time()
        build_graph(tmp, use_ctags=False)
        self.assertLess(time.time() - started, 5)

    def test_malformed_summaries_are_ignored_not_fatal(self):
        tmp = self.build({"a.py": "def f():\n    return 1\n"})
        with tempfile.TemporaryDirectory() as out:
            for bad in ("{not json", json.dumps({"items": {"d:.": {"nope": 1}, "s:a.py::f": "text", "f:a.py": {"text": "  "}}})):
                Path(out, "summaries.json").write_text(bad, encoding="utf-8")
                with redirect_stdout(io.StringIO()):
                    self.assertEqual(cli.main(["build", tmp, "--out", out, "--no-ctags"]), 0)
                self.assertNotIn('"summary"', Path(out, "graph.json").read_text(encoding="utf-8"))

    def test_unreadable_graph_files_give_a_message_and_exit_code_2(self):
        with tempfile.TemporaryDirectory() as out:
            bad = Path(out, "bad.json")
            bad.write_text("[1, 2]", encoding="utf-8")
            for target in (Path(out, "missing.json"), bad):
                for command in ("render", "find"):
                    errors = io.StringIO()
                    argv = [command, str(target)] + (["x"] if command == "find" else [])
                    with redirect_stdout(io.StringIO()), redirect_stderr(errors):
                        self.assertEqual(cli.main(argv), 2)
                    self.assertIn("cannot read", errors.getvalue())

    def test_the_viewer_has_the_navigation_and_phone_features(self):
        graph = build_graph(self.build({"a.py": "def f():\n    return 1\n"}), use_ctags=False)
        page = render_html(graph)
        for needle in ('id="f-imports"', 'id="f-calls"', 'id="fit"', "hashchange", "color-scheme:light dark",
                       "@media (max-width:900px)", "flex-basis:100%", ".lab.hid{display:none}", "ev.key === '/'"):
            self.assertIn(needle, page, needle)


class SpecifierTest(unittest.TestCase):
    def test_import_forms(self):
        text = '''
import a from "a";
import { b,
  c } from '@scope/pkg/deep';
import * as d from "./d";
import "side-effect";
import type { T } from "types";
export * from "./reexport";
export { e } from "../e";
const f = require("f");
const g = await import("g");
// import nothing from "commented"
/* import x from "blocked" */
const url = "https://example.com/not-an-import";
'''
        self.assertEqual(import_specifiers(text), ["a", "@scope/pkg/deep", "./d", "side-effect", "types",
                                                   "./reexport", "../e", "f", "g"])


@unittest.skipUnless(find_ctags(), "Universal Ctags not installed")
class CtagsTest(unittest.TestCase):
    def test_ctags_symbols_match_the_regex_reader_on_the_fixture(self):
        with tempfile.TemporaryDirectory() as tmp:
            make_repo(tmp)
            graph = build_graph(tmp, use_ctags=True)
        names = {n["name"]: n["kind"] for n in graph["nodes"].values()
                 if n["path"] == "web/src/components/card.tsx" and n["kind"] not in ("dir", "file")}
        self.assertEqual(names.get("Card"), "component")
        self.assertEqual(names.get("Props"), "interface")
        c_functions = {n["name"] for n in graph["nodes"].values() if n["path"] == "native/src/util.c" and n["kind"] == "function"}
        self.assertEqual(c_functions, {"util"})
        self.assertTrue(graph["tooling"]["ctags"])

    def test_names_inside_an_import_list_are_not_symbols(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "a.tsx").write_text(
                'import {\n  type Imported,\n  helper,\n} from "./b";\nexport type Real = number;\n'
                'export interface Shape { a: number }\n', encoding="utf-8")
            Path(tmp, "b.ts").write_text("export type Imported = string;\nexport function helper() {}\n", encoding="utf-8")
            graph = build_graph(tmp, use_ctags=True)
        names = sorted(n["name"] for n in graph["nodes"].values() if n["path"] == "a.tsx" and n["kind"] not in ("dir", "file"))
        self.assertEqual(names, ["Real", "Shape"])


if __name__ == "__main__":
    unittest.main()
