"""TypeScript / JavaScript / TSX / JSX: import edges by pattern, symbols from ctags or a regex fallback.

Import edges are exact for static imports, require() and import(). Call edges are not attempted:
without a type checker they would be guesses, and the map should not contain guesses it cannot label.
"""
import json
import os
import re

EXTENSIONS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts")

_BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.S)
_LINE_COMMENT = re.compile(r"(?m)(^|\s)//.*$")
_FROM = re.compile(r"""\b(?:import|export)\s+(?:type\s+)?(?:[\w*$\s{},]{1,3000}?\s+from\s+)?["']([^"'\n]{1,500})["']""")
_BARE_IMPORT = re.compile(r"""^\s*import\s+["']([^"'\n]{1,500})["']""", re.M)
_REQUIRE = re.compile(r"""\brequire\(\s*["']([^"'\n]{1,500})["']\s*\)""")
_DYNAMIC = re.compile(r"""\bimport\(\s*["']([^"'\n]{1,500})["']\s*\)""")


def strip_comments(text):
    return _LINE_COMMENT.sub(r"\1", _BLOCK_COMMENT.sub("", text))


def import_specifiers(text):
    """Every module specifier the file imports, in order of first appearance."""
    text = strip_comments(text)
    hits = []
    for pattern in (_FROM, _BARE_IMPORT, _REQUIRE, _DYNAMIC):
        hits += [(match.start(), match.group(1)) for match in pattern.finditer(text)]
    found = []
    for _, spec in sorted(hits):
        if spec not in found:
            found.append(spec)
    return found


def _load_jsonc(path):
    try:
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
    except OSError:
        return {}
    text = _LINE_COMMENT.sub(r"\1", _BLOCK_COMMENT.sub("", text))
    text = re.sub(r",(\s*[}\]])", r"\1", text)
    try:
        data = json.loads(text)
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


class AliasResolver:
    """tsconfig / jsconfig `paths` and `baseUrl`, found by walking up from each file."""

    def __init__(self, root):
        self.root = root
        self._cache = {}

    def _config_for(self, rel_dir):
        if rel_dir in self._cache:
            return self._cache[rel_dir]
        found = None
        for name in ("tsconfig.json", "jsconfig.json"):
            path = os.path.join(self.root, rel_dir, name) if rel_dir != "." else os.path.join(self.root, name)
            if os.path.isfile(path):
                options = _load_jsonc(path).get("compilerOptions") or {}
                found = {"dir": rel_dir, "base": options.get("baseUrl", "."), "paths": options.get("paths") or {}}
                break
        if found is None and rel_dir != ".":
            parent = os.path.dirname(rel_dir).replace(os.sep, "/") or "."
            found = self._config_for(parent)
        self._cache[rel_dir] = found
        return found

    def candidates(self, from_path, spec):
        """Repo-relative candidate bases (without extension) for a non-relative specifier."""
        config = self._config_for(os.path.dirname(from_path).replace(os.sep, "/") or ".")
        out = []
        if config:
            base = os.path.normpath(os.path.join(config["dir"], config["base"])).replace(os.sep, "/")
            for pattern, targets in config["paths"].items():
                if pattern.endswith("*") and spec.startswith(pattern[:-1]):
                    rest = spec[len(pattern) - 1:]
                    star = True
                elif pattern == spec:
                    rest, star = "", False
                else:
                    continue
                for target in targets:
                    mapped = target.replace("*", rest) if star else target
                    out.append(os.path.normpath(os.path.join(base, mapped)).replace(os.sep, "/"))
            out.append(os.path.normpath(os.path.join(base, spec)).replace(os.sep, "/"))
            if spec.startswith("@/"):
                out.append(os.path.normpath(os.path.join(config["dir"], "src", spec[2:])).replace(os.sep, "/"))
                out.append(os.path.normpath(os.path.join(config["dir"], spec[2:])).replace(os.sep, "/"))
        return out


def resolve_to_file(base, files):
    """The repo file a module path (no extension) points at, or None."""
    options = [base] + [base + ext for ext in EXTENSIONS] + [f"{base}/index{ext}" for ext in EXTENSIONS]
    # `./foo.js` written in TypeScript sources really means foo.ts
    stem, ext = os.path.splitext(base)
    if ext in (".js", ".jsx", ".mjs", ".cjs"):
        options += [stem + e for e in (".ts", ".tsx", ".mts", ".cts")]
    return next((o for o in options if o in files), None)


def package_name(spec):
    parts = spec.split("/")
    return "/".join(parts[:2]) if spec.startswith("@") and len(parts) > 1 else parts[0]


def resolve_import(from_path, spec, files, aliases):
    """('file', path) for a file inside the repo, ('external', package) otherwise."""
    if spec.startswith("."):
        base = os.path.normpath(os.path.join(os.path.dirname(from_path), spec)).replace(os.sep, "/")
        hit = resolve_to_file(base, files)
        return ("file", hit) if hit else ("unresolved", spec)
    for base in aliases.candidates(from_path, spec):
        hit = resolve_to_file(base, files)
        if hit:
            return ("file", hit)
    return ("external", package_name(spec))


# ---- symbols ---------------------------------------------------------------------------------------------

_FALLBACK = (
    ("function", re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\*?\s+([A-Za-z_$][\w$]*)\s*(<[^>]*>)?\s*(\([^)]*\))?")),
    ("class", re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:abstract\s+)?class\s+([A-Za-z_$][\w$]*)")),
    ("function", re.compile(r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*(?:async\s*)?(\([^)]*\)|[\w$]+)\s*(?::\s*[^=]+)?=>")),
    ("interface", re.compile(r"^\s*(?:export\s+)?(?:default\s+)?interface\s+([A-Za-z_$][\w$]*)")),
    ("enum", re.compile(r"^\s*(?:export\s+)?(?:const\s+)?enum\s+([A-Za-z_$][\w$]*)")),
    ("type", re.compile(r"^\s*(?:export\s+)?type\s+([A-Za-z_$][\w$]*)\s*(?:<[^>]*>)?\s*=")),
)


def symbols_from_regex(text, path):
    symbols = []
    for number, line in enumerate(text.splitlines(), 1):
        if line[:1] in (" ", "\t") and not line.lstrip().startswith("export"):
            continue
        for kind, pattern in _FALLBACK:
            match = pattern.match(line)
            if match:
                symbols.append(_symbol(match.group(1), kind, number, line, path, "", None))
                break
    return symbols


_CTAGS_KIND = {"function": "function", "generator": "function", "class": "class", "method": "method",
               "interface": "interface", "enum": "enum", "alias": "type", "constant": "function",
               "variable": "function"}


def symbols_from_ctags(tags, path):
    symbols = []
    for tag in tags:
        kind = _CTAGS_KIND.get(tag.get("kind"))
        if not kind or tag.get("scopeKind") in ("function", "method", "variable", "constant"):
            continue
        pattern = tag.get("pattern", "")
        if tag.get("kind") == "alias" and "=" not in pattern:
            continue          # `type Foo,` inside an import list is a name being imported, not a definition
        if tag.get("kind") in ("constant", "variable"):
            # Only the ones that hold a function or component.
            if "=>" not in pattern and "function" not in pattern:
                continue
        parent = tag.get("scope") if kind == "method" else None
        signature = tag.get("signature", "") if kind in ("function", "method") else ""
        symbols.append(_symbol(tag["name"], kind, tag.get("line", 1), pattern, path, signature.strip(), parent))
    return symbols


def _symbol(name, kind, line, source, path, signature, parent):
    if kind == "function" and path.endswith((".tsx", ".jsx")) and name[:1].isupper():
        kind = "component"
    qual = f"{parent}.{name}" if parent else name
    return {"name": name, "qual": qual, "kind": kind, "line": line, "end": line, "sig": signature[:200],
            "doc": "", "parent": parent, "route": "", "decorators": []}


def parse_js(text, path, files, aliases, tags=None):
    """{"symbols", "imports": [(kind, target)], "externals": [...], "error": None}"""
    imports, externals = [], []
    for spec in import_specifiers(text):
        kind, target = resolve_import(path, spec, files, aliases)
        if kind == "file":
            if target != path and target not in imports:
                imports.append(target)
        elif kind == "external" and target not in externals:
            externals.append(target)
    symbols = symbols_from_ctags(tags, path) if tags is not None else symbols_from_regex(text, path)
    return {"symbols": symbols, "imports": imports, "externals": externals, "error": None}
