"""A small, defensive parser for the parts of a Windows PE image that tell you what a binary is.

Pure Python: it reads the image through ``read(rva, n) -> bytes`` (Ghidra memory in practice, a bytearray in the tests),
so it also works on a program that Ghidra has already mapped. It never trusts the file: every offset is bounds-checked
and a damaged part is reported as missing rather than raising. It reports facts (headers, sections, directories, version
strings, the PDB path) and a few warnings that are well-known packer / tampering signs; it does not decide anything.
"""

from __future__ import annotations

import struct
import time
from typing import Callable

Read = Callable[[int, int], bytes]

MACHINES = {0x14C: "x86", 0x8664: "x64", 0x1C0: "ARM", 0x1C4: "ARMv7 (Thumb-2)", 0xAA64: "ARM64", 0x200: "IA-64", 0x166: "MIPS",
            0xEBC: "EFI byte code", 0x5032: "RISC-V 32", 0x5064: "RISC-V 64"}
SUBSYSTEMS = {1: "native (driver)", 2: "Windows GUI", 3: "Windows console", 5: "OS/2 console", 7: "POSIX console", 9: "Windows CE",
              10: "EFI application", 11: "EFI boot driver", 12: "EFI runtime driver", 13: "EFI ROM", 14: "Xbox", 16: "Windows boot application"}
DLL_CHARACTERISTICS = [(0x0020, "high-entropy ASLR"), (0x0040, "ASLR (dynamic base)"), (0x0080, "forced integrity"), (0x0100, "DEP (NX)"),
                       (0x0200, "no isolation"), (0x0400, "no SEH"), (0x0800, "no bind"), (0x1000, "AppContainer"),
                       (0x2000, "WDM driver"), (0x4000, "Control Flow Guard"), (0x8000, "terminal-server aware")]
DATA_DIRECTORIES = ["export", "import", "resource", "exception", "security (certificate)", "base relocation", "debug", "architecture",
                    "global ptr", "TLS", "load config", "bound import", "IAT", "delay import", "CLR (.NET)", "reserved"]
PACKER_SECTIONS = {"upx0", "upx1", "upx2", ".aspack", ".adata", ".petite", ".themida", ".vmp0", ".vmp1", ".vmp2", ".enigma1", ".enigma2",
                   ".mpress1", ".mpress2", ".nsp0", ".nsp1", ".nsp2", "pec1", "pec2", ".perplex", ".yp", ".packed", ".boom", ".taz"}
VERSION_KEYS = ("CompanyName", "FileDescription", "FileVersion", "InternalName", "OriginalFilename", "ProductName", "ProductVersion",
                "LegalCopyright")

SEC_CODE, SEC_EXEC, SEC_READ, SEC_WRITE = 0x20, 0x20000000, 0x40000000, 0x80000000


class NotPE(ValueError):
    pass


def _u16(b: bytes, o: int) -> int:
    return struct.unpack_from("<H", b, o)[0]


def _u32(b: bytes, o: int) -> int:
    return struct.unpack_from("<I", b, o)[0]


def _u64(b: bytes, o: int) -> int:
    return struct.unpack_from("<Q", b, o)[0]


def _try(read: Read, rva: int, n: int) -> bytes | None:
    if rva < 0 or n <= 0 or n > (1 << 22):
        return None
    try:
        data = read(rva, n)
    except Exception:
        return None
    return data if data and len(data) >= 1 else None


def _cstring(read: Read, rva: int, limit: int = 260) -> str | None:
    data = _try(read, rva, limit)
    if data is None:
        return None
    end = data.find(b"\x00")
    return data[: end if end >= 0 else len(data)].decode("latin-1", "replace")


def parse_pe(read: Read) -> dict:
    """Facts about the PE image whose headers start at RVA 0. Raises NotPE if there is no PE header there."""
    dos = _try(read, 0, 64)
    if dos is None or dos[:2] != b"MZ" or len(dos) < 64:
        raise NotPE("no MZ header at the image base: this program is not a Windows PE image")
    pe_off = _u32(dos, 0x3C)
    if not 64 <= pe_off <= 0x1000:
        raise NotPE(f"unusual PE header offset {pe_off:#x}: the headers look damaged")
    nt = _try(read, pe_off, 24)
    if nt is None or len(nt) < 24 or nt[:4] != b"PE\x00\x00":
        raise NotPE("no PE signature: this program is not a Windows PE image")
    machine, n_sec, stamp, _sym, _nsym, opt_size, chars = struct.unpack_from("<HHIIIHH", nt, 4)
    opt = _try(read, pe_off + 24, min(max(opt_size, 96), 0x400)) or b""
    magic = _u16(opt, 0) if len(opt) >= 2 else 0
    plus = magic == 0x20B
    out: dict = {
        "machine": MACHINES.get(machine, f"unknown ({machine:#x})"),
        "format": "PE32+" if plus else ("PE32" if magic == 0x10B else f"unknown optional header {magic:#x}"),
        "is_dll": bool(chars & 0x2000),
        "is_executable": bool(chars & 0x0002),
        "is_system_file": bool(chars & 0x1000),
        "timestamp": stamp,
        "timestamp_utc": time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(stamp)) if 0 < stamp < 0x7FFFFFFF else None,
        "warnings": [],
    }
    dirs: list = []
    if len(opt) >= 70 and magic in (0x10B, 0x20B):
        out["linker_version"] = f"{opt[2]}.{opt[3]}"
        out["entry_rva"] = _u32(opt, 16)
        out["image_base"] = _u64(opt, 24) if plus else _u32(opt, 28)
        out["image_size"] = _u32(opt, 56)
        out["checksum"] = _u32(opt, 64)
        sub = _u16(opt, 68)
        out["subsystem"] = SUBSYSTEMS.get(sub, f"unknown ({sub})")
        dllc = _u16(opt, 70) if len(opt) >= 72 else 0
        out["dll_characteristics"] = [name for bit, name in DLL_CHARACTERISTICS if dllc & bit]
        n_dirs_at = 108 if plus else 92
        dir_at = 112 if plus else 96
        if len(opt) >= n_dirs_at + 4:
            n_dirs = min(_u32(opt, n_dirs_at), 16)
            for i in range(n_dirs):
                if dir_at + i * 8 + 8 > len(opt):
                    break
                rva, size = struct.unpack_from("<II", opt, dir_at + i * 8)
                if rva or size:
                    dirs.append({"name": DATA_DIRECTORIES[i], "index": i, "rva": rva, "size": size})
    out["directories"] = dirs

    sections: list = []
    table = _try(read, pe_off + 24 + opt_size, min(n_sec, 96) * 40) or b""
    for i in range(min(len(table) // 40, 96)):
        raw = table[i * 40: i * 40 + 40]
        name = raw[:8].split(b"\x00", 1)[0].decode("latin-1", "replace")
        vsize, vaddr, rsize, rptr = struct.unpack_from("<IIII", raw, 8)
        flags = _u32(raw, 36)
        sections.append({"name": name, "rva": vaddr, "virtual_size": vsize, "raw_size": rsize, "raw_offset": rptr,
                         "read": bool(flags & SEC_READ), "write": bool(flags & SEC_WRITE), "execute": bool(flags & SEC_EXEC),
                         "code": bool(flags & SEC_CODE)})
    out["sections"] = sections
    if n_sec and len(sections) < n_sec:
        out["warnings"].append(f"the header says {n_sec} sections but only {len(sections)} could be read")

    has = {d["name"]: d for d in dirs}
    out["is_dotnet"] = "CLR (.NET)" in has
    out["has_tls_callbacks_directory"] = "TLS" in has
    out["is_signed"] = "security (certificate)" in has
    out["export_name"] = _export_name(read, has.get("export"))
    out["pdb_path"] = _pdb_path(read, has.get("debug"))
    out["version_info"] = _version_info(read, has.get("resource"))
    out["warnings"] += _warnings(out, sections)
    return out


def _warnings(info: dict, sections: list) -> list:
    w = []
    for s in sections:
        if s["write"] and s["execute"]:
            w.append(f"section {s['name']!r} is writable AND executable (self-modifying or unpacking code)")
        if s["name"].lower() in PACKER_SECTIONS:
            w.append(f"section {s['name']!r} is a typical packer/protector section name")
        if s["raw_size"] == 0 and s["virtual_size"] > 0x1000 and s["execute"]:
            w.append(f"executable section {s['name']!r} has no data on disk but {s['virtual_size']:#x} bytes in memory (unpacks at run time)")
    entry = info.get("entry_rva")
    if entry:
        host = next((s for s in sections if s["rva"] <= entry < s["rva"] + max(s["virtual_size"], s["raw_size"])), None)
        if host is None:
            w.append(f"the entry point {entry:#x} is not inside any section")
        elif not host["execute"]:
            w.append(f"the entry point is in section {host['name']!r}, which is not executable")
        elif sections and host is sections[-1] and len(sections) > 1:
            w.append(f"the entry point is in the last section ({host['name']!r}), a common sign of appended or packed code")
    if info.get("checksum") == 0 and info.get("subsystem", "").startswith("native"):
        w.append("a driver with a zero checksum")
    if info.get("is_executable") is False and not info.get("is_dll"):
        w.append("the file header marks it as neither an executable nor a DLL")
    return w


def _export_name(read: Read, d: dict | None) -> str | None:
    if not d or d["size"] < 40:
        return None
    hdr = _try(read, d["rva"], 40)
    if hdr is None or len(hdr) < 40:
        return None
    name_rva = _u32(hdr, 12)
    return _cstring(read, name_rva, 128) if name_rva else None


def _pdb_path(read: Read, d: dict | None) -> str | None:
    if not d or d["size"] < 28:
        return None
    entries = _try(read, d["rva"], min(d["size"], 28 * 8))
    if entries is None:
        return None
    for i in range(len(entries) // 28):
        e = entries[i * 28: i * 28 + 28]
        if _u32(e, 12) != 2:  # IMAGE_DEBUG_TYPE_CODEVIEW
            continue
        data_rva, data_size = _u32(e, 20), _u32(e, 16)
        blob = _try(read, data_rva, min(max(data_size, 24), 600))
        if blob and blob[:4] == b"RSDS" and len(blob) > 24:
            path = blob[24:].split(b"\x00", 1)[0]
            return path.decode("utf-8", "replace")
    return None


def _version_info(read: Read, d: dict | None) -> dict | None:
    """File version and the StringFileInfo strings (company, product, original file name ...) from the RT_VERSION resource."""
    if not d or d["size"] < 16:
        return None
    base = d["rva"]

    def directory(off: int) -> list | None:
        head = _try(read, base + off, 16)
        if head is None or len(head) < 16:
            return None
        n = _u16(head, 12) + _u16(head, 14)
        raw = _try(read, base + off + 16, min(n, 256) * 8)
        if raw is None:
            return None
        return [struct.unpack_from("<II", raw, i * 8) for i in range(len(raw) // 8)]

    top = directory(0)
    if not top:
        return None
    entry = next((e for e in top if e[0] == 16), None)  # RT_VERSION
    if entry is None or not entry[1] & 0x80000000:
        return None
    level2 = directory(entry[1] & 0x7FFFFFFF)
    if not level2 or not level2[0][1] & 0x80000000:
        return None
    level3 = directory(level2[0][1] & 0x7FFFFFFF)
    if not level3 or level3[0][1] & 0x80000000:
        return None
    item = _try(read, base + level3[0][1], 16)
    if item is None or len(item) < 16:
        return None
    data_rva, data_size = _u32(item, 0), _u32(item, 4)
    blob = _try(read, data_rva, min(max(data_size, 0), 0x10000))
    if blob is None:
        return None
    return parse_version_blob(blob)


def parse_version_blob(blob: bytes) -> dict | None:
    """Parse a VS_VERSIONINFO structure into {"file_version": "1.2.3.4", "strings": {...}}."""
    info: dict = {"strings": {}}
    try:
        total, vlen = struct.unpack_from("<HH", blob, 0)
        end = min(total, len(blob))
        pos = _align(6 + _utf16_len(blob, 6))
        if vlen >= 52 and pos + 52 <= end and _u32(blob, pos) == 0xFEEF04BD:
            ms, ls = _u32(blob, pos + 8), _u32(blob, pos + 12)
            info["file_version"] = f"{ms >> 16}.{ms & 0xFFFF}.{ls >> 16}.{ls & 0xFFFF}"
        pos = _align(pos + vlen)
        _walk_strings(blob, pos, end, info["strings"], 0)
    except (struct.error, IndexError):
        pass
    info["strings"] = {k: v for k, v in info["strings"].items() if k in VERSION_KEYS and v}
    return info if info["strings"] or "file_version" in info else None


def _align(n: int) -> int:
    return (n + 3) & ~3


def _utf16_len(blob: bytes, pos: int) -> int:
    """Bytes taken by the NUL-terminated UTF-16 key at ``pos`` (including the terminator)."""
    i = pos
    while i + 1 < len(blob) and blob[i: i + 2] != b"\x00\x00":
        i += 2
    return i + 2 - pos


def _walk_strings(blob: bytes, pos: int, end: int, out: dict, depth: int) -> None:
    while pos + 6 <= end and depth < 4:
        length, vlen, vtype = struct.unpack_from("<HHH", blob, pos)
        if length < 6 or pos + length > end + 3:
            return
        klen = _utf16_len(blob, pos + 6)
        key = blob[pos + 6: pos + 6 + klen - 2].decode("utf-16-le", "replace")
        body = _align(pos + 6 + klen)
        block_end = min(pos + length, end)
        if vtype == 1 and vlen:  # a String entry: key + text value
            text = blob[body: min(body + vlen * 2, block_end)].decode("utf-16-le", "replace").split("\x00", 1)[0]
            out.setdefault(key, text)
        elif key == "StringFileInfo" or len(key) == 8:  # StringFileInfo holds language tables (keys like 040904B0)
            _walk_strings(blob, body, block_end, out, depth + 1)
        pos = _align(pos + length)
