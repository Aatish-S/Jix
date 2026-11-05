"""Python files through the standard library's ast: symbols, imports and calls."""
import ast
import re

ROUTE_DECORATOR = re.compile(r"\.(get|post|put|delete|patch|route|websocket)\(\s*[\"']([^\"']*)")


def _first_line(doc):
    if not doc:
        return ""
    for line in doc.strip().splitlines():
        if line.strip():
            return line.strip()[:200]
    return ""


def _signature(node):
    try:
        args = ast.unparse(node.args)
        returns = f" -> {ast.unparse(node.returns)}" if getattr(node, "returns", None) else ""
    except Exception:
        return ""
    return f"({args}){returns}"[:200]


def _dotted(node):
    """'a.b.c' for a chain of names and attributes, else None."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


def parse_python(text):
    """{"symbols", "imports", "calls", "bases", "error"} for one module."""
    out = {"symbols": [], "imports": [], "calls": {}, "bases": {}, "error": None}
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError) as error:
        out["error"] = f"{type(error).__name__}: {error}"[:200]
        return out

    def add_symbol(node, qual, kind, parent):
        decorators = []
        for deco in getattr(node, "decorator_list", []):
            try:
                decorators.append(ast.unparse(deco)[:80])
            except Exception:
                pass
        route = ""
        for deco in decorators:
            match = ROUTE_DECORATOR.search(deco)
            if match:
                route = f"{match.group(1).upper()} {match.group(2)}"
                break
        out["symbols"].append({
            "name": node.name, "qual": qual, "kind": kind, "line": node.lineno,
            "end": getattr(node, "end_lineno", node.lineno), "sig": _signature(node) if kind != "class" else "",
            "doc": _first_line(ast.get_docstring(node)), "parent": parent, "route": route,
            "decorators": decorators[:4]})

    def record_call(scope, node):
        func = node.func
        if isinstance(func, ast.Name):
            key = (scope, "name", None, func.id)
        elif isinstance(func, ast.Attribute):
            key = (scope, "attr", _dotted(func.value), func.attr)
        else:
            return
        out["calls"][key] = out["calls"].get(key, 0) + 1

    def visit_body(nodes, scope, class_qual):
        for node in nodes:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qual = f"{class_qual}.{node.name}" if class_qual else node.name
                add_symbol(node, qual, "method" if class_qual else "function", class_qual)
                for deco in node.decorator_list:
                    collect_calls(deco, scope)
                collect_calls_in_function(node, qual)
            elif isinstance(node, ast.ClassDef):
                qual = f"{class_qual}.{node.name}" if class_qual else node.name
                add_symbol(node, qual, "class", class_qual)
                out["bases"][qual] = [b for b in (_dotted(base) for base in node.bases) if b]
                for deco in node.decorator_list:
                    collect_calls(deco, scope)
                visit_body(node.body, scope, qual)
            else:
                collect_statement(node, scope, class_qual)

    def collect_calls(node, scope):
        for child in ast.walk(node):
            if isinstance(child, ast.Call):
                record_call(scope, child)

    def collect_calls_in_function(node, qual):
        for statement in node.body:
            collect_calls(statement, qual)
        for default in list(node.args.defaults) + [d for d in node.args.kw_defaults if d is not None]:
            collect_calls(default, qual)

    def collect_statement(node, scope, class_qual):
        if isinstance(node, ast.Import):
            for alias in node.names:
                out["imports"].append({"kind": "import", "module": alias.name, "asname": alias.asname,
                                       "level": 0, "names": [], "line": node.lineno})
        elif isinstance(node, ast.ImportFrom):
            out["imports"].append({"kind": "from", "module": node.module or "", "asname": None,
                                   "level": node.level or 0, "line": node.lineno,
                                   "names": [(a.name, a.asname) for a in node.names]})
        elif isinstance(node, (ast.If, ast.Try, ast.With, ast.AsyncWith, ast.For, ast.AsyncFor, ast.While)):
            # Imports and definitions inside guards (try/except ImportError, if TYPE_CHECKING) still count.
            for field in ("body", "orelse", "finalbody"):
                inner = getattr(node, field, None)
                if inner:
                    visit_body(inner, scope, class_qual)
            for handler in getattr(node, "handlers", []):
                visit_body(handler.body, scope, class_qual)
            for header in (getattr(node, "test", None), getattr(node, "iter", None)):
                if header is not None:
                    collect_calls(header, scope)
        else:
            collect_calls(node, scope)

    visit_body(tree.body, None, None)
    return out
