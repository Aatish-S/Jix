"""Symbols from Universal Ctags, when it is installed. Without it the regex readers in
jsparse.py and cparse.py give a coarser answer, and the map says so."""
import json
import os
import shutil
import subprocess
import tempfile

KNOWN = (os.path.join(os.path.expanduser("~"), "tools", "winlibs", "extracted", "mingw64", "bin", "ctags.exe"),)


def find_ctags():
    """Path to a Universal Ctags, or None. CODEMAP_CTAGS overrides; 'none' turns it off."""
    wanted = os.environ.get("CODEMAP_CTAGS")
    if wanted:
        return None if wanted.lower() == "none" else (wanted if os.path.isfile(wanted) else None)
    for candidate in (shutil.which("ctags"),) + KNOWN:
        if candidate and os.path.isfile(candidate):
            try:
                out = subprocess.run([candidate, "--version"], capture_output=True, text=True, timeout=20).stdout
            except (OSError, subprocess.SubprocessError):
                continue
            if "Universal Ctags" in out:
                return candidate
    return None


def run_ctags(ctags, root, rel_paths, force_language=None, chunk=1500):
    """{relative path: [tag, ...]} for the files; tags are ctags' JSON objects."""
    result = {}
    root = os.path.abspath(root)
    by_abs = {os.path.normcase(os.path.abspath(os.path.join(root, p))): p for p in rel_paths}
    for start in range(0, len(rel_paths), chunk):
        batch = rel_paths[start:start + chunk]
        with tempfile.NamedTemporaryFile("w", suffix=".lst", delete=False, encoding="utf-8") as handle:
            handle.write("\n".join(os.path.join(root, p) for p in batch))
            listing = handle.name
        try:
            command = [ctags, "--output-format=json", "--fields=+nKSz", "-f", "-", "-L", listing]
            if force_language:
                command.insert(1, f"--language-force={force_language}")
            out = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", errors="replace",
                                 timeout=600).stdout
        except (OSError, subprocess.SubprocessError):
            out = ""
        finally:
            os.unlink(listing)
        for line in out.splitlines():
            try:
                tag = json.loads(line)
            except ValueError:
                continue
            if tag.get("_type") != "tag":
                continue
            rel = by_abs.get(os.path.normcase(os.path.abspath(tag.get("path", ""))))
            if rel:
                result.setdefault(rel, []).append(tag)
    return result
