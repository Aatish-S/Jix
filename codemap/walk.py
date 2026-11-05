"""Finding the files of a repository and judging what each one is."""
import fnmatch
import hashlib
import os
import re

IGNORE_DIRS = frozenset({
    ".git", ".hg", ".svn", "node_modules", ".next", ".nuxt", "dist", "build", "out", "target", "coverage",
    ".venv", "venv", "env", ".env", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".tox",
    "site-packages", ".idea", ".vscode", ".turbo", ".cache", ".gradle", "bower_components", ".codemap",
})
MAX_BYTES = 1_500_000

LANG_BY_EXT = {
    ".py": "python", ".pyi": "python",
    ".ts": "typescript", ".tsx": "typescript", ".mts": "typescript", ".cts": "typescript",
    ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".c": "c", ".h": "c",
    ".md": "markdown", ".mdx": "markdown",
}
CONFIG_NAMES = frozenset({
    "package.json", "tsconfig.json", "jsconfig.json", "pyproject.toml", "requirements.txt", "setup.py", "setup.cfg",
    "dockerfile", "docker-compose.yml", "docker-compose.yaml", "makefile", "cmakelists.txt", "next.config.js",
    "next.config.mjs", "next.config.ts", "vite.config.ts", "vite.config.js", "tailwind.config.js",
    "tailwind.config.ts",
})


def language_of(name):
    lower = os.path.basename(name).lower()
    if lower in CONFIG_NAMES:
        return "config"
    return LANG_BY_EXT.get(os.path.splitext(lower)[1])


def read_text(path):
    """The file's text, or None for a binary or oversized file."""
    try:
        if os.path.getsize(path) > MAX_BYTES:
            return None
        with open(path, "rb") as handle:
            data = handle.read()
    except OSError:
        return None
    if b"\0" in data[:4096]:
        return None
    return data.decode("utf-8-sig", "replace")      # a leading BOM (common from Windows editors) is not code


def file_hash(text):
    return hashlib.sha1(text.encode("utf-8", "replace")).hexdigest()[:12]


def walk_repo(root, excludes=()):
    """Relative posix paths of the files worth mapping, sorted."""
    found = []
    root = os.path.abspath(root)
    for current, dirs, files in os.walk(root):
        rel_dir = os.path.relpath(current, root).replace(os.sep, "/")
        dirs[:] = sorted(d for d in dirs if d not in IGNORE_DIRS and not d.endswith(".egg-info")
                         and not _excluded(f"{rel_dir}/{d}".lstrip("./"), d, excludes))
        for name in sorted(files):
            rel = (name if rel_dir == "." else f"{rel_dir}/{name}")
            if language_of(name) and not _excluded(rel, name, excludes):
                found.append(rel)
    return found


def _excluded(rel, name, patterns):
    return any(fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(name, p) for p in patterns)


def line_count(text):
    return sum(1 for line in text.splitlines() if line.strip())


_TEST_NAME = re.compile(r"(^test_.*\.py$|_test\.py$|\.(test|spec)\.[jt]sx?$|^conftest\.py$)")


def role_of(path, lang):
    """A short label for files whose place in the project is clear from their name."""
    parts = path.split("/")
    name = parts[-1]
    lower = name.lower()
    if _TEST_NAME.search(name) or any(p in ("tests", "test", "__tests__", "e2e") for p in parts[:-1]):
        return "test"
    if lang == "markdown":
        return "doc"
    if lang == "config":
        return "config"
    if lang == "typescript" or lang == "javascript":
        stem = lower.rsplit(".", 1)[0]
        if "app" in parts[:-1] or "pages" in parts[:-1]:
            if stem == "page":
                segs = [p for p in parts[parts.index("app") + 1:-1] if not p.startswith("(")] if "app" in parts else []
                return "page /" + "/".join(segs)
            if stem == "route":
                segs = [p for p in parts[parts.index("app") + 1:-1] if not p.startswith("(")] if "app" in parts else []
                return "api route /" + "/".join(segs)
            if stem == "layout":
                return "layout"
        if stem in ("index", "main", "server", "app") and len(parts) <= 3:
            return "entry"
    if lang == "python" and lower in ("main.py", "__main__.py", "manage.py", "wsgi.py", "asgi.py", "app.py"):
        return "entry"
    return ""
