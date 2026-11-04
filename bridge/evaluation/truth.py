"""The answer key: function address -> real name.

Sources, all reduced to ``{address: name}``:
  * JSON      {"0x401000": "main", ...} or [{"address": "0x401000", "name": "main"}, ...] or {"functions": [...]}
  * nm        text from ``nm`` / ``llvm-nm`` (``0000000000401000 T main``), text symbols only
  * ELF       the .symtab of an unstripped ELF file (functions with a size)
  * MSVC map  a linker .map file's "Publics by Value" list (symbols flagged ``f``)
  * program   a live, unstripped program through the bridge (export_truth)
"""

from __future__ import annotations

import json
import re
import struct
from pathlib import Path
from typing import Any

from .. import naming as N

MAX_FILE = 256 << 20


class TruthError(Exception):
    pass


def _addr(x: Any) -> int:
    if isinstance(x, int):
        return x
    s = str(x).strip().lower()
    return int(s, 16) if s.startswith("0x") or re.search(r"[a-f]", s) else int(s, 10)


def from_json(text: str) -> dict[int, str]:
    try:
        data = json.loads(text)
    except ValueError as e:
        raise TruthError(f"not valid JSON: {e}")
    if isinstance(data, dict) and isinstance(data.get("functions"), list):
        data = data["functions"]
    out: dict[int, str] = {}
    try:
        if isinstance(data, dict):
            for k, v in data.items():
                out[_addr(k)] = str(v)
        elif isinstance(data, list):
            for row in data:
                out[_addr(row["address"])] = str(row["name"])
        else:
            raise TruthError("expected an object or a list")
    except (KeyError, TypeError, ValueError) as e:
        raise TruthError(f"bad entry in the truth file: {e}")
    return out


NM_RE = re.compile(r"^\s*([0-9a-fA-F]{4,16})\s+([TtWwi])\s+(\S+)\s*$")


def from_nm(text: str) -> dict[int, str]:
    out: dict[int, str] = {}
    for line in text.splitlines():
        m = NM_RE.match(line)
        if m:
            out.setdefault(int(m.group(1), 16), m.group(3))
    return out


MAP_RE = re.compile(r"^\s*[0-9a-fA-F]{4}:[0-9a-fA-F]{8}\s+(\S+)\s+([0-9a-fA-F]{8,16})\s+(f)\b")


def from_msvc_map(text: str) -> dict[int, str]:
    out: dict[int, str] = {}
    for line in text.splitlines():
        m = MAP_RE.match(line)
        if m:
            out.setdefault(int(m.group(2), 16), m.group(1))
    return out


def from_elf(data: bytes) -> dict[int, str]:
    if data[:4] != b"\x7fELF" or len(data) < 64:
        raise TruthError("not an ELF file")
    is64, endian = data[4] == 2, "<" if data[5] == 1 else ">"
    try:
        if is64:
            shoff, = struct.unpack_from(endian + "Q", data, 0x28)
            shentsize, shnum = struct.unpack_from(endian + "HH", data, 0x3A)
        else:
            shoff, = struct.unpack_from(endian + "I", data, 0x20)
            shentsize, shnum = struct.unpack_from(endian + "HH", data, 0x2E)
        secs = []
        sh_fmt = endian + ("IIQQQQIIQQ" if is64 else "IIIIIIIIII")
        for i in range(shnum):
            secs.append(struct.unpack_from(sh_fmt, data, shoff + i * shentsize))
        # tuple: name, type, flags, addr, offset, size, link, info, align, entsize
        symtab = next((s for s in secs if s[1] == 2), None) or next((s for s in secs if s[1] == 11), None)
        if symtab is None:
            raise TruthError("the ELF file has no symbol table (it is stripped)")
        strtab = secs[symtab[6]]
        sym_fmt, sym_size = (endian + "IBBHQQ", 24) if is64 else (endian + "IIIBBH", 16)
        out: dict[int, str] = {}
        for off in range(symtab[4], symtab[4] + symtab[5], sym_size):
            if is64:
                name_off, info, _o, shndx, value, size = struct.unpack_from(sym_fmt, data, off)
            else:
                name_off, value, size, info, _o, shndx = struct.unpack_from(sym_fmt, data, off)
            if (info & 0xF) != 2 or shndx == 0 or not size:  # STT_FUNC, defined, sized
                continue
            start = strtab[4] + name_off
            end = data.index(b"\0", start)
            name = data[start:end].decode("utf-8", "replace")
            if name:
                out.setdefault(value, name)
        if not out:
            raise TruthError("the ELF file has no function symbols (it is stripped)")
        return out
    except TruthError:
        raise
    except (struct.error, IndexError, ValueError) as e:
        raise TruthError(f"damaged ELF file: {e}")


def load(path: str | Path, fmt: str = "auto") -> dict[int, str]:
    p = Path(path)
    if not p.is_file():
        raise TruthError(f"no such file: {p}")
    if p.stat().st_size > MAX_FILE:
        raise TruthError("file too large")
    raw = p.read_bytes()
    if fmt == "auto":
        if raw[:4] == b"\x7fELF":
            fmt = "elf"
        else:
            head = raw[:4096].decode("utf-8", "replace").lstrip()
            if head[:1] in "{[":
                fmt = "json"
            elif "Publics by Value" in raw[:200000].decode("utf-8", "replace"):
                fmt = "map"
            else:
                fmt = "nm"
    if fmt == "elf":
        return from_elf(raw)
    text = raw.decode("utf-8", "replace")
    if fmt == "json":
        return from_json(text)
    if fmt == "map":
        return from_msvc_map(text)
    if fmt == "nm":
        return from_nm(text)
    raise TruthError(f"unknown truth format {fmt!r}")


def clean_truth(truth: dict[int, str], exclude: str | None = None, offset: int = 0) -> dict[int, str]:
    """Drop names that carry no information (generated or generic) or that the caller excludes; shift by ``offset``."""
    rx = re.compile(exclude) if exclude else None
    out: dict[int, str] = {}
    for a, n in truth.items():
        if N.is_generic(n) or (rx and rx.search(n)):
            continue
        out[a + offset] = n
    return out


def export_truth(caller: Any, page: int = 1000) -> dict[int, str]:
    """The names in a live (unstripped) program, through the bridge. Only real names: generated ones are left out."""
    out: dict[int, str] = {}
    offset = 0
    while True:
        res = caller.call("list_functions", {"offset": offset, "limit": page})
        rows = res.get("functions", [])
        for f in rows:
            if not N.is_auto_name(f["name"]):
                out[int(f["address"], 16)] = f["name"]
        offset += len(rows)
        if not rows or offset >= int(res.get("total", 0)):
            return out


def to_json(truth: dict[int, str]) -> str:
    return json.dumps({f"0x{a:08x}": n for a, n in sorted(truth.items())}, indent=1)
