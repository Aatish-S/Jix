"""The checked-in evaluation corpus (eval_corpus/): the answer key must really describe the stripped binary."""

import json
import re
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from bridge import naming as N  # noqa: E402
from bridge.evaluation import truth as T  # noqa: E402

CORPUS = ROOT / "eval_corpus"
STRIPPED, SYMBOLS, KEY, SOURCE = (CORPUS / n for n in ("printmon.exe", "printmon.symbols.exe", "printmon.truth.json", "printmon.c"))


def pe_layout(data: bytes):
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    assert data[pe:pe + 4] == b"PE\0\0"
    nsec, = struct.unpack_from("<H", data, pe + 6)
    symtab, nsyms = struct.unpack_from("<II", data, pe + 12)
    opt_size, = struct.unpack_from("<H", data, pe + 20)
    opt = pe + 24
    assert struct.unpack_from("<H", data, opt)[0] == 0x20B  # PE32+
    image_base, = struct.unpack_from("<Q", data, opt + 24)
    secs = []
    for i in range(nsec):
        off = opt + opt_size + i * 40
        name = data[off:off + 8].rstrip(b"\0").decode()
        vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", data, off + 8)
        secs.append((name, vaddr, max(vsize, 0), rawptr, rawsize))
    return image_base, secs, symtab, nsyms


def bytes_at(data: bytes, va: int, n: int) -> bytes:
    base, secs, _, _ = pe_layout(data)
    for _name, vaddr, vsize, rawptr, rawsize in secs:
        if base + vaddr <= va < base + vaddr + min(vsize, rawsize):
            off = rawptr + (va - base - vaddr)
            return data[off:off + n]
    raise AssertionError(f"{va:#x} is not in a section")


@unittest.skipUnless(STRIPPED.is_file() and SYMBOLS.is_file() and KEY.is_file(), "evaluation corpus not built (tools/make_eval_corpus.py)")
class CorpusTest(unittest.TestCase):
    def test_the_stripped_binary_carries_no_symbols_or_names(self):
        data = STRIPPED.read_bytes()
        _, _, symtab, nsyms = pe_layout(data)
        self.assertEqual((symtab, nsyms), (0, 0))
        key = T.from_json(KEY.read_text())
        for name in key.values():  # as a whole identifier: "main" inside the import "__getmainargs" is not a leak
            self.assertIsNone(re.search(rb"(?<![A-Za-z0-9_])" + re.escape(name.encode()) + rb"(?![A-Za-z0-9_])", data), f"{name} leaks into the stripped binary")
        self.assertGreater(pe_layout(SYMBOLS.read_bytes())[3], 0)  # while the symbols build does have a table

    def test_every_answer_key_address_holds_the_same_code_in_both_builds(self):
        stripped, symbols = STRIPPED.read_bytes(), SYMBOLS.read_bytes()
        key = T.from_json(KEY.read_text())
        self.assertGreaterEqual(len(key), 20)
        for addr, name in key.items():
            a, b = bytes_at(stripped, addr, 24), bytes_at(symbols, addr, 24)
            self.assertEqual(a, b, f"{name} at {addr:#x} differs between the builds")
            self.assertNotEqual(a, b"\0" * 24)

    def test_the_key_names_are_informative_and_defined_by_the_source(self):
        key = T.from_json(KEY.read_text())
        src = SOURCE.read_text()
        for name in key.values():
            self.assertFalse(N.is_generic(name), name)
            self.assertIn(f" {name}(", src)
        self.assertEqual(len(set(key.values())), len(key))

    def test_the_key_is_a_valid_input_for_the_harness(self):
        raw = json.loads(KEY.read_text())
        self.assertTrue(all(k.startswith("0x14") for k in raw))  # image base 0x140000000 of a 64-bit PE built by mingw
        self.assertEqual(T.clean_truth(T.from_json(KEY.read_text())), T.from_json(KEY.read_text()))


if __name__ == "__main__":
    unittest.main()
