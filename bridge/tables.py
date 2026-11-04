"""Finding tables of function pointers in a program's data: C++ vtables, COM interfaces, driver dispatch tables, callback
arrays, and DDI tables made of (index, function) records such as a printer or display driver's DRVFN array.

Pure Python: it works on bytes and a set of known function entry points, so it is testable without Ghidra.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Callable, Iterable

CHUNK = 1 << 20


@dataclass
class Table:
    address: int
    kind: str  # "pointers" (consecutive function pointers) or "indexed" ((index, pointer) records)
    stride: int
    entries: list[tuple[int | None, int]] = field(default_factory=list)  # (index or None, function entry)

    @property
    def size(self) -> int:
        return len(self.entries) * self.stride

    @property
    def distinct(self) -> int:
        return len({t for _, t in self.entries})


def _unpack(data: bytes, off: int, size: int, little: bool = True) -> int:
    return int.from_bytes(data[off : off + size], "little" if little else "big")


def find_tables(blocks: Iterable[tuple[int, bytes]], is_entry: Callable[[int], bool], ptr_size: int = 8, min_len: int = 3,
                kinds: tuple = ("pointers", "indexed"), max_index: int = 0x1000, max_tables: int = 500) -> list[Table]:
    """Scan data blocks for runs of function pointers.

    ``blocks`` yields (start address, bytes). A run needs ``min_len`` entries and at least two distinct targets (a run of
    one repeated stub is padding, not a table). An *indexed* run is made of records {u32 index < max_index; pointer} with
    the pointer aligned to ``ptr_size`` (16-byte records on x64, 8 bytes on x86).
    """
    out: list[Table] = []
    for start, data in blocks:
        if "pointers" in kinds:
            out.extend(_runs(start, data, is_entry, ptr_size, ptr_size, 0, min_len, None, max_index))
        if "indexed" in kinds:
            out.extend(_runs(start, data, is_entry, ptr_size, 2 * ptr_size, ptr_size, min_len, 4, max_index))
        if len(out) >= max_tables:
            break
    out = [t for t in out if t.distinct >= 2]
    out.sort(key=lambda t: t.address)
    return out[:max_tables]


def _runs(start: int, data: bytes, is_entry, ptr_size: int, stride: int, ptr_off: int, min_len: int, index_size: int | None,
          max_index: int) -> list[Table]:
    found: list[Table] = []
    cur: Table | None = None
    kind = "pointers" if index_size is None else "indexed"
    first_pos = (-start) % ptr_size  # keep pointers naturally aligned
    n = len(data)
    pos = first_pos
    while pos + stride <= n:
        index: int | None = None
        ok = is_entry(_unpack(data, pos + ptr_off, ptr_size))
        if ok and index_size is not None:
            index = _unpack(data, pos, index_size)
            ok = index < max_index
        if ok:
            target = _unpack(data, pos + ptr_off, ptr_size)
            if cur is None:
                cur = Table(start + pos, kind, stride)
            cur.entries.append((index, target))
        else:
            if cur is not None and len(cur.entries) >= min_len:
                found.append(cur)
            cur = None
        pos += stride
    if cur is not None and len(cur.entries) >= min_len:
        found.append(cur)
    if kind == "indexed":  # indexes in a real DDI table are distinct
        found = [t for t in found if len({i for i, _ in t.entries}) == len(t.entries)]
    return found


def describe(t: Table, name_of: Callable[[int], str] | None = None, max_entries: int = 12) -> dict:
    name_of = name_of or (lambda a: f"0x{a:08x}")
    rows = [{"index": i, "slot": k, "target": f"0x{a:08x}", "name": name_of(a)} for k, (i, a) in enumerate(t.entries[:max_entries])]
    return {"address": f"0x{t.address:08x}", "kind": t.kind, "entries": len(t.entries), "distinct_targets": t.distinct,
            "stride": t.stride, "first_entries": rows, "truncated": len(t.entries) > max_entries}
