"""C and header files: #include edges by pattern, symbols from ctags or a regex fallback."""
import os
import re

_INCLUDE = re.compile(r'^\s*#\s*include\s+([<"])([^>"]+)[>"]', re.M)
_FUNCTION = re.compile(r"^(?:static\s+|inline\s+|extern\s+)*[A-Za-z_][\w\s\*]*?\b([A-Za-z_]\w*)\s*(\([^;{]*\))\s*\{", re.M)
_KEYWORDS = frozenset({"if", "for", "while", "switch", "return", "sizeof", "else", "do"})
_CTAGS_KIND = {"function": "function", "struct": "struct", "enum": "enum", "typedef": "type", "union": "struct"}


def parse_c(text, path, files, by_name, tags=None):
    """{"symbols", "imports", "externals", "error"}; `by_name` maps a file's base name to its paths."""
    imports, externals = [], []
    for angle, spec in _INCLUDE.findall(text):
        if angle == "<":
            if spec not in externals:
                externals.append(spec)
            continue
        base = os.path.normpath(os.path.join(os.path.dirname(path), spec)).replace(os.sep, "/")
        target = base if base in files else None
        if target is None:
            candidates = by_name.get(os.path.basename(spec), [])
            target = candidates[0] if len(candidates) == 1 else next(
                (c for c in candidates if c.startswith(os.path.dirname(path))), None)
        if target and target != path and target not in imports:
            imports.append(target)
    symbols = []
    if tags is not None:
        for tag in tags:
            kind = _CTAGS_KIND.get(tag.get("kind"))
            if kind and not tag.get("scope"):
                symbols.append(_symbol(tag["name"], kind, tag.get("line", 1), tag.get("signature", "")))
    else:
        for match in _FUNCTION.finditer(text):
            if match.group(1) not in _KEYWORDS:
                symbols.append(_symbol(match.group(1), "function", text.count("\n", 0, match.start()) + 1,
                                       " ".join(match.group(2).split())))
    return {"symbols": symbols, "imports": imports, "externals": externals, "error": None}


def _symbol(name, kind, line, signature):
    return {"name": name, "qual": name, "kind": kind, "line": line, "end": line,
            "sig": signature[:200] if kind == "function" else "", "doc": "", "parent": None, "route": "",
            "decorators": []}
