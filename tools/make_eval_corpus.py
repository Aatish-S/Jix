"""Build an evaluation corpus: compile C sources to a Windows PE with symbols, strip a copy, and write the answer key.

    python tools/make_eval_corpus.py eval_corpus/printmon.c -o eval_corpus [--cc x86_64-w64-mingw32-gcc]

Writes <name>.exe (stripped: what you analyse), <name>.symbols.exe (with symbols: ground truth only) and <name>.truth.json
(address -> function name, limited to the functions the source itself defines, so C runtime symbols are not in the key).
Then:   python -m bridge.evaluation run --workspace eval_corpus --program printmon.exe --truth eval_corpus/printmon.truth.json ...
"""

import argparse
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from bridge.evaluation import truth as T  # noqa: E402

FUNC_RE = re.compile(r"^(?:NOINLINE\s+)?(?:static\s+)?[A-Za-z_][\w\s\*]*?\b([A-Za-z_]\w*)\s*\([^;{]*\)\s*$", re.M)


def source_functions(text: str) -> set[str]:
    """Names of the functions a C file defines (a definition has its '{' on the next line)."""
    names = set()
    lines = text.splitlines()
    for i, line in enumerate(lines[:-1]):
        if lines[i + 1].strip() == "{":
            m = FUNC_RE.match(line)
            if m:
                names.add(m.group(1))
    return names


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("source", type=Path)
    ap.add_argument("-o", "--out", type=Path, default=Path("eval_corpus"))
    ap.add_argument("--cc", default="x86_64-w64-mingw32-gcc")
    ap.add_argument("--opt", default="-O1", help="optimisation level; the harder the optimisation, the harder the naming")
    args = ap.parse_args()
    prefix = args.cc.rsplit("-gcc", 1)[0]
    strip, nm = shutil.which(f"{prefix}-strip") or "strip", shutil.which(f"{prefix}-nm") or "nm"
    args.out.mkdir(parents=True, exist_ok=True)
    stem = args.source.stem
    sym_exe, exe = args.out / f"{stem}.symbols.exe", args.out / f"{stem}.exe"
    subprocess.run([args.cc, args.opt, "-fno-inline", "-fno-ident", "-Wl,--no-insert-timestamp", "-o", str(sym_exe), str(args.source)], check=True)
    shutil.copy(sym_exe, exe)
    subprocess.run([strip, str(exe)], check=True)
    ours = source_functions(args.source.read_text())
    table = subprocess.run([nm, str(sym_exe)], capture_output=True, text=True, check=True).stdout
    underscore = args.cc.startswith(("i686", "i386"))  # 32-bit Windows C names carry one leading underscore in the symbol table

    def source_name(sym: str) -> str | None:
        n = sym[1:] if underscore and sym.startswith("_") else sym
        return n if n in ours else None  # exact: the C runtime's own __main or _start are not ours

    truth = {a: source_name(n) for a, n in T.from_nm(table).items() if source_name(n)}
    missing = ours - set(truth.values())
    if missing:
        print(f"note: {len(missing)} source functions are not in the symbol table (inlined away?): {', '.join(sorted(missing))}")
    (args.out / f"{stem}.truth.json").write_text(T.to_json(truth), encoding="utf-8")
    print(f"{exe} ({exe.stat().st_size} bytes), {sym_exe.name}, and {len(truth)} names in {stem}.truth.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
