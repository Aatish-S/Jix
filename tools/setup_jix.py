#!/usr/bin/env python3
"""Set up everything Jix needs on this PC, then check that it works.

    py -3 tools\\setup_jix.py              # detect the hardware, show the plan, ask, install
    py -3 tools\\setup_jix.py --dry-run    # only show the plan
    py -3 tools\\setup_jix.py --check      # verify an existing install: start the model, make a tool call, report speed

It installs into <jix folder>\\runtime (nothing is installed system-wide):
    runtime\\jdk       a JDK 21 (Eclipse Temurin), only if no Java 21+ is found
    runtime\\ghidra    Ghidra, and PyGhidra into <jix folder>\\.venv
    runtime\\llama     llama.cpp's llama-server (CUDA, Vulkan or CPU build, chosen for this PC)
    runtime\\models    a Qwen3 model (Q4_K_M GGUF), sized to the GPU's memory
and writes %APPDATA%\\Jix\\settings.json so that Jix starts the model server and the Ghidra bridge by itself.

Downloads are resumable and the model is verified against its published SHA-256. Run it again at any time: finished steps
are skipped.
"""

from __future__ import annotations

import argparse
import contextlib
import ctypes
import hashlib
import http.client
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parent.parent
GIB = 1024**3
USER_AGENT = "jix-setup/1.0"
LLAMA_REPO = "ggml-org/llama.cpp"
GHIDRA_REPO = "NationalSecurityAgency/ghidra"
JDK_URL = "https://api.adoptium.net/v3/binary/latest/21/ga/windows/x64/jdk/hotspot/normal/eclipse"
BUILTIN_PORT = 8088
OVERHEAD_GIB = 0.8  # CUDA context and compute buffers, on top of the weights and the KV cache
USABLE_VRAM = 0.9   # leave a tenth for the desktop and other programs


# ---- models (official Qwen GGUFs; sizes and SHA-256 are from the Hugging Face repositories) --------------------------------


@dataclass(frozen=True)
class Model:
    key: str
    name: str
    repo: str
    file: str
    size: int
    sha256: str
    layers: int
    kv_per_token: int  # bytes of KV cache per token of context (fp16): 2 * layers * kv_heads * head_dim * 2
    min_ctx: int       # the smallest context worth running this model with

    @property
    def url(self) -> str:
        return f"https://huggingface.co/{self.repo}/resolve/main/{self.file}"

    @property
    def alias(self) -> str:
        return self.name.lower()


MODELS = {
    "4b": Model("4b", "Qwen3-4B", "Qwen/Qwen3-4B-GGUF", "Qwen3-4B-Q4_K_M.gguf", 2497280256,
                "7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5", 36, 2 * 36 * 8 * 128 * 2, 8192),
    "8b": Model("8b", "Qwen3-8B", "Qwen/Qwen3-8B-GGUF", "Qwen3-8B-Q4_K_M.gguf", 5027783488,
                "d98cdcbd03e17ce47681435b5150e34c1417f50b5c0019dd560e4882c5745785", 36, 2 * 36 * 8 * 128 * 2, 12288),
    "14b": Model("14b", "Qwen3-14B", "Qwen/Qwen3-14B-GGUF", "Qwen3-14B-Q4_K_M.gguf", 9001752960,
                 "500a8806e85ee9c83f3ae08420295592451379b4f8cf2d0f41c15dffeb6b81f0", 40, 2 * 40 * 8 * 128 * 2, 16384),
}
CTX_STEPS = (32768, 24576, 16384, 12288, 8192)


# ---- hardware ----------------------------------------------------------------------------------------------------------------


@dataclass
class Hardware:
    gpu_name: str | None = None
    vendor: str | None = None      # nvidia | amd | intel | None
    vram_gib: float | None = None  # known for NVIDIA only
    ram_gib: float = 0.0


def parse_nvidia_smi(text: str) -> tuple[str, float] | None:
    """'NVIDIA GeForce RTX 4070 Laptop GPU, 8188' lines (name, MiB) -> the GPU with the most memory."""
    best = None
    for line in text.splitlines():
        name, _, mib = line.rpartition(",")
        try:
            gib = float(mib.strip()) / 1024
        except ValueError:
            continue
        if name.strip() and (best is None or gib > best[1]):
            best = (name.strip(), gib)
    return best


def total_ram_gib() -> float:
    try:
        if os.name == "nt":
            class MS(ctypes.Structure):
                _fields_ = [("l", ctypes.c_ulong), ("m", ctypes.c_ulong), ("total", ctypes.c_ulonglong), ("a", ctypes.c_ulonglong),
                            ("tp", ctypes.c_ulonglong), ("ap", ctypes.c_ulonglong), ("tv", ctypes.c_ulonglong),
                            ("av", ctypes.c_ulonglong), ("e", ctypes.c_ulonglong)]
            st = MS()
            st.l = ctypes.sizeof(MS)
            ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(st))
            return st.total / GIB
        return os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / GIB
    except (OSError, ValueError, AttributeError):
        return 0.0


def detect_hardware(run: Callable[..., Any] = subprocess.run) -> Hardware:
    hw = Hardware(ram_gib=total_ram_gib())
    try:
        out = run(["nvidia-smi", "--query-gpu=name,memory.total", "--format=csv,noheader,nounits"], capture_output=True, text=True, timeout=20)
        found = parse_nvidia_smi(out.stdout) if out.returncode == 0 else None
        if found:
            hw.gpu_name, hw.vram_gib, hw.vendor = found[0], found[1], "nvidia"
            return hw
    except (OSError, subprocess.SubprocessError):
        pass
    if os.name == "nt":  # no NVIDIA driver: see what else is there
        try:
            out = run(["powershell", "-NoProfile", "-Command", "(Get-CimInstance Win32_VideoController).Name -join ';'"],
                      capture_output=True, text=True, timeout=30)
            names = [n.strip() for n in out.stdout.split(";") if n.strip()]
            for n in names:
                low = n.lower()
                if "amd" in low or "radeon" in low:
                    hw.gpu_name, hw.vendor = n, "amd"
                    break
                if "intel" in low and "arc" in low:
                    hw.gpu_name, hw.vendor = n, "intel"
                    break
        except (OSError, subprocess.SubprocessError):
            pass
    return hw


# ---- the plan: which model, how much context, how many layers on the GPU -------------------------------------------------------


@dataclass
class Plan:
    model: Model
    gpu_layers: int
    ctx: int
    backend: str  # cuda | vulkan | cpu
    notes: list[str] = field(default_factory=list)


def need_gib(m: Model, ctx: int) -> float:
    return m.size / GIB + m.kv_per_token * ctx / GIB + OVERHEAD_GIB


def plan_for(hw: Hardware, force: str | None = None) -> Plan:
    notes: list[str] = []
    if hw.vendor == "nvidia" and hw.vram_gib:
        usable = hw.vram_gib * USABLE_VRAM
        order = [MODELS[force]] if force else [MODELS["14b"], MODELS["8b"], MODELS["4b"]]
        for m in order:
            for ctx in CTX_STEPS:
                if ctx >= m.min_ctx and need_gib(m, ctx) <= usable:
                    notes.append(f"{m.name} with {ctx} tokens of context fits entirely in {hw.vram_gib:.1f} GB of GPU memory (estimate).")
                    return Plan(m, 99, ctx, "cuda", notes)
        m = order[-1] if force else MODELS["4b"]  # nothing fits fully: offload as many layers as fit, the rest runs on the CPU
        ctx = 8192
        room = usable - m.kv_per_token * ctx / GIB - OVERHEAD_GIB
        layers = max(0, min(m.layers, int(m.layers * room / (m.size / GIB))))
        notes.append(f"{m.name} does not fit in {hw.vram_gib:.1f} GB: {layers} of {m.layers} layers go to the GPU, the rest to the CPU (slower).")
        return Plan(m, layers, ctx, "cuda", notes)
    if hw.vendor in ("amd", "intel"):
        m = MODELS[force] if force else MODELS["4b"]
        notes.append(f"{hw.gpu_name}: using the Vulkan build. Its memory cannot be read automatically, so {m.name} was chosen conservatively"
                     + ("." if force else "; pass --model 8b if the GPU has 8 GB or more."))
        return Plan(m, 99, 12288, "vulkan", notes)
    m = MODELS[force] if force else MODELS["4b"]
    notes.append("No supported GPU found: the model will run on the CPU, which is slow (a few tokens per second). "
                 "Auto-annotating many functions will take a long time; a GPU is strongly recommended.")
    if hw.ram_gib and hw.ram_gib < 8:
        notes.append(f"Only {hw.ram_gib:.0f} GB of RAM: this may not work.")
    return Plan(m, 0, 8192, "cpu", notes)


# ---- picking the llama.cpp download -----------------------------------------------------------------------------------------


def _cuda_version(name: str) -> tuple[int, ...]:
    m = re.search(r"cu(?:da)?[-_]?(\d+)\.(\d+)", name) or re.search(r"cu(\d+)\.(\d+)", name)
    return (int(m.group(1)), int(m.group(2))) if m else (0, 0)


def pick_llama_assets(names: list[str], backend: str) -> tuple[str | None, str | None]:
    """(main zip, runtime zip) of a llama.cpp release for Windows x64 and the wanted backend, with fallbacks.

    llama.cpp has changed its asset names over time (avx2 / cpu, cuda-cu12.4 / cuda-12.4, cudart-llama-bin-...), so the match is on
    words, not on an exact name. A CUDA 12.x build is preferred over 13.x: it needs an older driver.
    """
    win = [n for n in names if n.endswith(".zip") and "win" in n.lower() and "x64" in n.lower() and "arm" not in n.lower()]
    mains = [n for n in win if n.lower().startswith("llama-") and "cudart" not in n.lower()]

    def with_word(word: str) -> list[str]:
        return [n for n in mains if word in n.lower()]

    order = {"cuda": ["cuda", "vulkan", "cpu", "avx2"], "vulkan": ["vulkan", "cpu", "avx2"], "cpu": ["cpu", "avx2", "avx"]}[backend]
    for word in order:
        found = with_word(word)
        if not found:
            continue
        if word == "cuda":
            twelve = [n for n in found if _cuda_version(n)[0] == 12]
            pool = twelve or found
            main = max(pool, key=lambda n: _cuda_version(n))
            runtimes = [n for n in win if n.lower().startswith("cudart") and _cuda_version(n) == _cuda_version(main)]
            return main, (runtimes[0] if runtimes else None)
        return found[0], None
    return None, None


# ---- downloading ---------------------------------------------------------------------------------------------------------------


class SetupError(Exception):
    pass


def sha256_of(path: Path, chunk: int = 4 << 20) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(chunk)
            if not b:
                return h.hexdigest()
            h.update(b)


def download(url: str, dest: Path, *, size: int | None = None, sha256: str | None = None,
             progress: Callable[[int, int | None, float], None] | None = None,
             opener: Callable[..., Any] = urllib.request.urlopen, retries: int = 4) -> Path:
    """Download ``url`` to ``dest``: resumes a partial download, follows redirects, verifies size and SHA-256 when given."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.is_file() and (size is None or dest.stat().st_size == size) and (sha256 is None or sha256_of(dest) == sha256):
        return dest
    part = dest.with_name(dest.name + ".part")
    last: Exception | None = None
    for attempt in range(retries):
        have = part.stat().st_size if part.is_file() else 0
        if size is not None and have > size:
            part.unlink()
            have = 0
        headers = {"User-Agent": USER_AGENT}
        if have:
            headers["Range"] = f"bytes={have}-"
        try:
            t0 = time.monotonic()
            with opener(urllib.request.Request(url, headers=headers), timeout=60) as resp:
                status = getattr(resp, "status", 200)
                if have and status == 200:  # the server ignored the range: start over
                    have = 0
                total = None
                cl = resp.headers.get("Content-Length")
                if cl and cl.isdigit():
                    total = int(cl) + have
                with open(part, "ab" if have else "wb") as out:
                    got = have
                    while True:
                        chunk = resp.read(1 << 20)
                        if not chunk:
                            break
                        out.write(chunk)
                        got += len(chunk)
                        if progress:
                            progress(got, size or total, (got - have) / max(time.monotonic() - t0, 1e-6))
            expected = size or total
            if expected is not None and got < expected:  # the connection dropped mid-body: keep what we have and resume
                last = SetupError(f"connection dropped after {got} of {expected} bytes")
                time.sleep(min(2 ** attempt, 10))
                continue
            break
        except urllib.error.HTTPError as e:
            if e.code == 416 and part.is_file():  # asked for bytes past the end: the file is complete (or not; checked below)
                break
            last = e
            if 400 <= e.code < 500:
                raise SetupError(f"{url}: HTTP {e.code} {e.reason}")
        except (urllib.error.URLError, OSError, TimeoutError, http.client.HTTPException) as e:
            last = e
        time.sleep(min(2 ** attempt, 10))
    else:
        raise SetupError(f"could not download {url}: {last}")
    if size is not None and part.stat().st_size != size:
        part.unlink()
        raise SetupError(f"{dest.name}: downloaded {part.stat().st_size if part.exists() else 0} bytes, expected {size}")
    if sha256 is not None and sha256_of(part) != sha256:
        part.unlink()
        raise SetupError(f"{dest.name}: checksum mismatch; the download was discarded, run setup again")
    os.replace(part, dest)
    return dest


def safe_extract(zf: zipfile.ZipFile, dest: Path) -> None:
    """Extract a zip, refusing any member that would land outside ``dest``."""
    root = dest.resolve()
    for info in zf.infolist():
        target = (dest / info.filename).resolve()
        if root != target and root not in target.parents:
            raise SetupError(f"unsafe path in archive: {info.filename}")
    zf.extractall(dest)


def get_json(url: str, opener: Callable[..., Any] = urllib.request.urlopen) -> Any:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"})
    try:
        with opener(req, timeout=30) as r:
            return json.loads(r.read())
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise SetupError(f"could not read {url}: {e}")


# ---- installing the pieces -----------------------------------------------------------------------------------------------------


def java_major(java: str = "java") -> int | None:
    try:
        out = subprocess.run([java, "-version"], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    m = re.search(r'version "(\d+)(?:\.(\d+))?', out.stderr + out.stdout)
    if not m:
        return None
    return int(m.group(2)) if m.group(1) == "1" and m.group(2) else int(m.group(1))


def find_dir_with(root: Path, relative: str, depth: int = 3) -> Path | None:
    """The folder under ``root`` (up to ``depth`` levels) that contains ``relative``."""
    if (root / relative).exists():
        return root
    if depth > 0 and root.is_dir():
        for sub in sorted(p for p in root.iterdir() if p.is_dir()):
            hit = find_dir_with(sub, relative, depth - 1)
            if hit:
                return hit
    return None


def say(msg: str = "") -> None:
    print(msg, flush=True)


def progress_printer(label: str) -> Callable[[int, int | None, float], None]:
    last = [0.0]

    def p(got: int, total: int | None, rate: float) -> None:
        now = time.monotonic()
        if now - last[0] < 0.5 and not (total and got >= total):
            return
        last[0] = now
        pct = f" {100 * got / total:5.1f}%" if total else ""
        sys.stdout.write(f"\r  {label}: {got / 1e6:8.1f} MB{pct}  {rate / 1e6:5.1f} MB/s   ")
        sys.stdout.flush()
        if total and got >= total:
            sys.stdout.write("\n")
    return p


def install_llama(rt: Path, backend: str, url: str | None) -> Path:
    target = rt / "llama"
    existing = find_dir_with(target, "llama-server.exe") or find_dir_with(target, "llama-server")
    if existing:
        say(f"  llama-server already installed: {existing}")
        return existing
    if url:
        urls = [url]
    else:
        rel = get_json(f"https://api.github.com/repos/{LLAMA_REPO}/releases/latest")
        assets = {a["name"]: a["browser_download_url"] for a in rel.get("assets", [])}
        main, cudart = pick_llama_assets(list(assets), backend)
        if not main:
            raise SetupError("no Windows build found in the latest llama.cpp release. Download llama-server yourself "
                             "(https://github.com/ggml-org/llama.cpp/releases), unzip it into runtime\\llama, or pass --llama-url.")
        say(f"  llama.cpp {rel.get('tag_name', '?')}: {main}" + (f" + {cudart}" if cudart else ""))
        urls = [assets[main]] + ([assets[cudart]] if cudart else [])
    for u in urls:
        z = download(u, rt / "downloads" / u.rsplit("/", 1)[-1], progress=progress_printer(u.rsplit("/", 1)[-1][:40]))
        with zipfile.ZipFile(z) as zf:
            safe_extract(zf, target)
    found = find_dir_with(target, "llama-server.exe") or find_dir_with(target, "llama-server")
    if not found:
        raise SetupError("the llama.cpp download did not contain llama-server")
    return found


def install_model(rt: Path, m: Model, local_file: Path | None) -> Path:
    dest = rt / "models" / m.file
    if local_file:
        say(f"  using the model file you gave: {local_file}")
        return local_file
    say(f"  {m.name} Q4_K_M, {m.size / GIB:.1f} GB, from huggingface.co/{m.repo}")
    return download(m.url, dest, size=m.size, sha256=m.sha256, progress=progress_printer(m.file))


def install_jdk(rt: Path) -> Path | None:
    """Path of a JDK 21+ folder to use as JAVA_HOME, or None when the Java on PATH is fine."""
    major = java_major()
    if major and major >= 21:
        say(f"  Java {major} found on PATH")
        return None
    target = rt / "jdk"
    home = find_dir_with(target, "bin/java.exe") or find_dir_with(target, "bin/java")
    if home:
        say(f"  JDK already installed: {home}")
        return home
    say("  downloading Eclipse Temurin JDK 21 (Ghidra needs Java 21 or newer)")
    z = download(JDK_URL, rt / "downloads" / "temurin-jdk21.zip", progress=progress_printer("JDK 21"))
    with zipfile.ZipFile(z) as zf:
        safe_extract(zf, target)
    home = find_dir_with(target, "bin/java.exe") or find_dir_with(target, "bin/java")
    if not home:
        raise SetupError("the JDK download did not contain bin/java")
    return home


def install_ghidra(rt: Path) -> Path:
    target = rt / "ghidra"
    home = find_dir_with(target, "Ghidra/application.properties")
    if home:
        say(f"  Ghidra already installed: {home}")
        return home
    rel = get_json(f"https://api.github.com/repos/{GHIDRA_REPO}/releases/latest")
    pat = re.compile(r"^ghidra_[\d.]+(?:_\w+)?_PUBLIC_\d{8}\.zip$")
    assets = [a for a in rel.get("assets", []) if pat.match(a["name"])]
    if not assets:
        raise SetupError("no Ghidra zip in the latest release. Download it from https://github.com/NationalSecurityAgency/ghidra/releases "
                         "and unzip it into runtime\\ghidra.")
    a = assets[0]
    say(f"  Ghidra {rel.get('tag_name', '')}: {a['name']} ({a.get('size', 0) / 1e6:.0f} MB)")
    z = download(a["browser_download_url"], rt / "downloads" / a["name"], size=a.get("size"), progress=progress_printer("Ghidra"))
    with zipfile.ZipFile(z) as zf:
        safe_extract(zf, target)
    home = find_dir_with(target, "Ghidra/application.properties")
    if not home:
        raise SetupError("the Ghidra download did not look like a Ghidra install")
    return home


def venv_python(venv: Path) -> Path:
    return venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def install_venv(ghidra_home: Path, java_home: Path | None) -> Path:
    venv = ROOT / ".venv"
    py = venv_python(venv)
    if not py.is_file():
        say("  creating .venv")
        subprocess.run([sys.executable, "-m", "venv", str(venv)], check=True)
    dist = ghidra_home / "Ghidra" / "Features" / "PyGhidra" / "pypkg" / "dist"
    probe = subprocess.run([str(py), "-c", "import pyghidra"], capture_output=True)
    if probe.returncode != 0:
        say("  installing PyGhidra (from the copy inside Ghidra)")
        cmd = [str(py), "-m", "pip", "install", "--quiet"] + (["--find-links", str(dist)] if dist.is_dir() else []) + ["pyghidra"]
        env = dict(os.environ, GHIDRA_INSTALL_DIR=str(ghidra_home))
        if java_home:
            env["JAVA_HOME"] = str(java_home)
        subprocess.run(cmd, check=True, env=env)
    return py


# ---- Jix settings ------------------------------------------------------------------------------------------------------------------


def settings_path() -> Path:
    base = os.environ.get("APPDATA") or str(Path.home() / ".config")
    return Path(base) / "Jix" / "settings.json"


def merge_settings(existing: dict, *, plan: Plan, llama_server: Path | None, model_file: Path | None, ghidra: Path | None,
                   java_home: Path | None, python: Path | None, bridge_dir: Path) -> dict:
    """Jix's settings.json (see src/settings.c) with the built-in model and the Ghidra bridge configured; other settings are kept."""
    s = json.loads(json.dumps(existing)) if isinstance(existing, dict) else {}
    bridge = s.setdefault("bridge", {})
    bridge["autostart"] = 1
    bridge["bridge_dir"] = str(bridge_dir)
    if ghidra:
        bridge["ghidra_dir"] = str(ghidra)
    if python:
        bridge["python"] = str(python)
    bridge["java_home"] = str(java_home) if java_home else bridge.get("java_home", "")
    llm = s.setdefault("llm", {})
    llm.update(provider=3, host="127.0.0.1", port=BUILTIN_PORT, path="/v1/chat/completions", model=plan.model.alias,
               num_ctx=plan.ctx, max_tokens=3072, temperature=0.6, think=-1)
    bi = s.setdefault("builtin", {})
    bi.update(autostart=1, gpu_layers=plan.gpu_layers, parallel=1)
    if llama_server:
        bi["server"] = str(llama_server)
    if model_file:
        bi["model"] = str(model_file)
    agent = s.setdefault("agent", {})
    agent.setdefault("mode", 1)
    agent["reasoner_model"] = plan.model.alias  # the one local model also plays the reasoner (thinking on)
    return s


def write_settings(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_file():
        shutil.copy(path, path.with_suffix(".json.bak"))
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def read_settings(path: Path) -> dict:
    try:
        d = json.loads(path.read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


# ---- the check: start the model, make a tool call ----------------------------------------------------------------------------------


def llama_command(server: Path, model: Path, plan: Plan, port: int = BUILTIN_PORT) -> list[str]:
    """The exact command Jix uses (keep in step with lp_build_command in src/llm_proc.c)."""
    return [str(server), "-m", str(model), "--host", "127.0.0.1", "--port", str(port), "-c", str(plan.ctx), "-ngl", str(plan.gpu_layers),
            "-np", "1", "--jinja", "-a", plan.model.alias]


@contextlib.contextmanager
def running_model(server: Path, model: Path, plan: Plan, timeout_s: int = 300):
    """Start llama-server, wait until it answers, yield (client, seconds it took to load); always stops it. Raises SetupError with a reason."""
    sys.path.insert(0, str(ROOT))
    from bridge.llm_client import LlmClient, LlmConfig  # noqa: E402

    if port_in_use(BUILTIN_PORT):  # never test (or report on) a server that is not the one we start
        raise SetupError(f"something is already listening on port {BUILTIN_PORT} (Jix's model server, or another program). "
                         "Close Jix and run this again.")
    log = ROOT / "runtime" / "check-llama.log"
    log.parent.mkdir(parents=True, exist_ok=True)
    with open(log, "wb") as lf:
        proc = subprocess.Popen(llama_command(server, model, plan), stdout=lf, stderr=subprocess.STDOUT, cwd=str(server.parent))
        try:
            client = LlmClient(LlmConfig(model=plan.model.alias, port=BUILTIN_PORT, timeout_s=120, retries=0, max_tokens=300, think=False))
            t0 = time.monotonic()
            while True:
                if proc.poll() is not None:
                    raise SetupError(f"llama-server exited with code {proc.returncode}; see {log}\n" + tail(log))
                try:
                    client.models()
                    break
                except Exception:
                    if time.monotonic() - t0 > timeout_s:
                        raise SetupError(f"llama-server did not become ready in {timeout_s} s; see {log}")
                    time.sleep(1.5)
            yield client, time.monotonic() - t0
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                proc.kill()


def check_model(server: Path, model: Path, plan: Plan, timeout_s: int = 300) -> dict:
    """Start the model, ask for a JSON answer, report load time and speed."""
    from bridge.llm_client import extract_json  # noqa: E402

    with running_model(server, model, plan, timeout_s) as (client, load_s):
        t1 = time.monotonic()
        schema = {"type": "object", "properties": {"ok": {"type": "boolean"}, "word": {"type": "string"}}, "required": ["ok", "word"]}
        reply = client.chat([{"role": "user", "content": 'Answer with only this JSON, changing nothing: {"ok": true, "word": "jix"}'}],
                            json_mode=True, schema=schema)
        took = time.monotonic() - t1
        answer = extract_json(reply.text)
        if answer.get("ok") is not True:
            raise SetupError(f"the model answered, but not as asked: {reply.text[:200]!r}")
        return {"load_s": round(load_s, 1), "reply_s": round(took, 1), "tokens": reply.completion_tokens,
                "tok_per_s": round(reply.completion_tokens / took, 1) if took > 0 and reply.completion_tokens else None}


def run_conformance(server: Path, model: Path, plan: Plan, repeats: int = 2, out: Path | None = None) -> int:
    """Start the model and run the tool-calling conformance suite against it (thinking off, as the model cards advise for tool use)."""
    from bridge.conformance.__main__ import main as conformance  # noqa: E402

    out = out or ROOT / "conformance-out"
    with running_model(server, model, plan, 300):
        return conformance(["run", "--llm-model", plan.model.alias, "--llm-port", str(BUILTIN_PORT), "--llm-think", "off", "--max-tokens", "1024",
                            "--repeats", str(repeats), "-o", str(out), "--name", plan.model.alias])


def port_in_use(port: int, host: str = "127.0.0.1") -> bool:
    import socket

    try:  # create_connection: a plain connect_ex on a socket with a timeout can answer "would block" on Windows
        with socket.create_connection((host, port), timeout=1.0):
            return True
    except OSError:
        return False


def tail(path: Path, n: int = 12) -> str:
    try:
        return "\n".join(path.read_text(errors="replace").splitlines()[-n:])
    except OSError:
        return ""


# ---- main ------------------------------------------------------------------------------------------------------------------------


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0], formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dir", type=Path, default=ROOT / "runtime", help="where to install (default: <jix folder>\\runtime)")
    ap.add_argument("--model", choices=("auto", "4b", "8b", "14b"), default="auto")
    ap.add_argument("--backend", choices=("auto", "cuda", "vulkan", "cpu"), default="auto")
    ap.add_argument("--vram-gb", type=float, help="pretend the GPU has this much memory (planning)")
    ap.add_argument("--llama-url", help="a llama.cpp Windows zip to use instead of looking up the latest release")
    ap.add_argument("--model-file", type=Path, help="use this .gguf instead of downloading one")
    ap.add_argument("--skip-jdk", action="store_true")
    ap.add_argument("--skip-ghidra", action="store_true")
    ap.add_argument("--skip-llama", action="store_true")
    ap.add_argument("--skip-model", action="store_true")
    ap.add_argument("--skip-venv", action="store_true")
    ap.add_argument("--no-settings", action="store_true", help="do not touch %%APPDATA%%\\Jix\\settings.json")
    ap.add_argument("--dry-run", action="store_true", help="only show the plan")
    ap.add_argument("--check", action="store_true", help="verify an existing install (starts the model, makes a tool call)")
    ap.add_argument("--conformance", action="store_true", help="start the model and run the tool-calling conformance suite against it")
    ap.add_argument("--repeats", type=int, default=2, help="repeats per scenario for --conformance")
    ap.add_argument("-y", "--yes", action="store_true", help="do not ask for confirmation")
    return ap.parse_args(argv)


def make_plan(args: argparse.Namespace, hw: Hardware) -> Plan:
    if args.vram_gb is not None:
        hw = Hardware(hw.gpu_name or "GPU", "nvidia", args.vram_gb, hw.ram_gib)
    plan = plan_for(hw, None if args.model == "auto" else args.model)
    if args.backend != "auto" and args.backend != plan.backend:
        plan.notes.append(f"Backend forced to {args.backend}.")
        plan.backend = args.backend
        if args.backend == "cpu":
            plan.gpu_layers = 0
    return plan


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    rt: Path = args.dir
    hw = detect_hardware()
    plan = make_plan(args, hw)
    say("Jix setup")
    say(f"  GPU: {hw.gpu_name or 'none found'}" + (f", {hw.vram_gib:.1f} GB" if hw.vram_gib else "") + f"   RAM: {hw.ram_gib:.0f} GB")
    say(f"  Model: {plan.model.name} Q4_K_M ({plan.model.size / GIB:.1f} GB download), context {plan.ctx}, "
        f"{plan.gpu_layers} GPU layers, {plan.backend} build of llama.cpp")
    for n in plan.notes:
        say(f"  - {n}")
    say(f"  Install folder: {rt}")
    if args.dry_run:
        return 0
    try:
        if args.check or args.conformance:
            server = find_dir_with(rt / "llama", "llama-server.exe") or find_dir_with(rt / "llama", "llama-server")
            model = args.model_file or (rt / "models" / plan.model.file)
            if not server or not model.is_file():
                raise SetupError("not installed yet: run setup without --check first")
            exe = next(p for p in (server / "llama-server.exe", server / "llama-server") if p.is_file())
            if args.conformance:
                say(f"Starting {plan.model.name} and running the tool-calling conformance suite ({args.repeats} repeats; a few minutes)...")
                code = run_conformance(exe, model, plan, args.repeats)
                say("The report is conformance-out\\" + plan.model.alias + ".md")
                return code
            say("Starting the model server and asking it for a JSON answer...")
            r = check_model(exe, model, plan)
            say(f"OK: loaded in {r['load_s']} s, answered in {r['reply_s']} s" + (f", {r['tok_per_s']} tokens/s" if r["tok_per_s"] else ""))
            return 0
        if not args.yes:
            todo = [] if args.skip_model else [f"the model (~{plan.model.size / GIB:.1f} GB)"]
            todo += [] if args.skip_llama else ["llama.cpp"]
            todo += [] if args.skip_ghidra else ["Ghidra (~0.5 GB)"]
            todo += [] if args.skip_jdk else ["a JDK if Java 21 is missing"]
            if input(f"Download and install: {', '.join(todo)}? [Y/n] ").strip().lower() in ("n", "no"):
                say("Cancelled.")
                return 1
        say("1/5 Java")
        java_home = None if args.skip_jdk else install_jdk(rt)
        say("2/5 Ghidra")
        ghidra = None if args.skip_ghidra else install_ghidra(rt)
        say("3/5 llama.cpp")
        llama_dir = None if args.skip_llama else install_llama(rt, plan.backend, args.llama_url)
        say("4/5 Model")
        model_file = None if args.skip_model else install_model(rt, plan.model, args.model_file)
        say("5/5 Python environment and Jix settings")
        py = install_venv(ghidra, java_home) if ghidra and not args.skip_venv else None
        server = None
        if llama_dir:
            server = next((p for p in (llama_dir / "llama-server.exe", llama_dir / "llama-server") if p.is_file()), None)
        if not args.no_settings:
            data = merge_settings(read_settings(settings_path()), plan=plan, llama_server=server, model_file=model_file, ghidra=ghidra,
                                  java_home=java_home, python=py, bridge_dir=ROOT)
            write_settings(settings_path(), data)
            say(f"  wrote {settings_path()}")
        if server and model_file:
            say("Checking the model (starts it, asks for a JSON answer)...")
            try:
                r = check_model(server, model_file, plan)
                say(f"  OK: loaded in {r['load_s']} s" + (f", {r['tok_per_s']} tokens/s" if r["tok_per_s"] else ""))
            except SetupError as e:
                say(f"  The check did not pass: {e}")
                say("  Jix is configured anyway; Settings > Built-in model shows the model log. Fix the cause and run: setup_jix.py --check")
        say("")
        say("Done. Start Jix (Start Jix.bat). It starts the model server and Ghidra by itself; open a folder of binaries to begin.")
        return 0
    except SetupError as e:
        say(f"\nSetup stopped: {e}")
        return 2
    except KeyboardInterrupt:
        say("\nInterrupted. Run it again: finished steps are skipped and downloads resume.")
        return 130


if __name__ == "__main__":
    sys.exit(main())
