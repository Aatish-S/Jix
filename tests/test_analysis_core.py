"""Tests for the pure-Python analysis helpers: graph search, triage rules, C declaration parsing and the PE parser.

No Ghidra needed. (The Ghidra adapters on top of these are covered by test_analysis_adapter.py with a fake program and by
test_ghidra_analysis_live.py with a real one.)
"""

import struct
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from bridge import ctypes_parse as C  # noqa: E402
from bridge import graph as G  # noqa: E402
from bridge import pe as PE  # noqa: E402
from bridge import triage as T  # noqa: E402


# ---- graph -------------------------------------------------------------------------------------------------------------


def nbrs(edges):
    return lambda n: edges.get(n, [])


class GraphTest(unittest.TestCase):
    EDGES = {"a": ["b", "c"], "b": ["d"], "c": ["d", "e"], "d": ["f"], "e": ["f"], "f": [], "x": ["a"]}

    def test_all_shortest_paths_are_found_and_only_shortest(self):
        r = G.bfs_paths("a", lambda n: n == "f", nbrs(self.EDGES), max_depth=5, max_paths=10)
        self.assertEqual(sorted(r["paths"]), [["a", "b", "d", "f"], ["a", "c", "d", "f"], ["a", "c", "e", "f"]])
        self.assertFalse(r["truncated"])

    def test_max_paths_limits_the_answer(self):
        r = G.bfs_paths("a", lambda n: n == "f", nbrs(self.EDGES), max_paths=2)
        self.assertEqual(len(r["paths"]), 2)

    def test_no_path_and_depth_limit_are_distinguished(self):
        none = G.bfs_paths("f", lambda n: n == "a", nbrs(self.EDGES))
        self.assertEqual((none["paths"], none["reason"]), ([], None))  # fully explored: there really is no path
        short = G.bfs_paths("a", lambda n: n == "f", nbrs(self.EDGES), max_depth=2)
        self.assertEqual((short["paths"], short["reason"]), ([], "depth limit"))

    def test_start_is_goal_and_cycles_terminate(self):
        self.assertEqual(G.bfs_paths("a", lambda n: n == "a", nbrs(self.EDGES))["paths"], [["a"]])
        cyc = {"a": ["b"], "b": ["a", "c"], "c": ["a"]}
        self.assertEqual(G.bfs_paths("a", lambda n: n == "z", nbrs(cyc), max_depth=30)["paths"], [])

    def test_node_and_time_limits_stop_the_search(self):
        wide = {0: list(range(1, 50))}
        wide.update({i: [i + 100] for i in range(1, 50)})
        r = G.bfs_paths(0, lambda n: n == -1, nbrs(wide), max_nodes=10)
        self.assertEqual(r["reason"], "node limit")
        calls = []
        r = G.bfs_paths(0, lambda n: n == -1, nbrs(wide), stop=lambda: bool(calls.append(1)) or len(calls) > 2)
        self.assertEqual(r["reason"], "time limit")

    def test_call_tree_marks_repeats_cycles_and_the_depth_limit(self):
        edges = {"main": ["parse", "log"], "parse": ["copy", "log"], "copy": ["parse"], "log": ["write"], "write": ["deep"], "deep": ["deeper"]}
        t = G.call_tree("main", nbrs(edges), depth=3)
        got = [(lv, n, flag, hid) for lv, n, flag, hid in t["lines"]]
        self.assertEqual(got[0], (0, "main", "", 0))
        self.assertIn((3, "parse", "cycle", 0), got)  # main -> parse -> copy -> parse
        self.assertTrue(any(n == "log" and flag == "seen" for _, n, flag, _ in got))
        self.assertIn((3, "write", "", 1), got)  # 'deep' is hidden by the depth limit
        self.assertFalse(t["truncated"])

    def test_call_tree_node_limit(self):
        edges = {i: [i + 1] for i in range(100)}
        t = G.call_tree(0, nbrs(edges), depth=100, max_nodes=7)
        self.assertEqual((len(t["lines"]), t["truncated"], t["reason"]), (7, True, "node limit"))

    def test_reachable_gives_a_shortest_path_tree(self):
        r = G.reachable("a", nbrs(self.EDGES), max_depth=10)
        self.assertEqual(set(r["order"]), {"a", "b", "c", "d", "e", "f"})
        self.assertEqual(r["depth"]["f"], 3)
        self.assertEqual(G.path_to(r["parent"], "f")[0], "a")
        self.assertEqual(len(G.path_to(r["parent"], "f")), 4)
        self.assertFalse(r["truncated"])
        shallow = G.reachable("a", nbrs(self.EDGES), max_depth=1)
        self.assertEqual((set(shallow["order"]), shallow["reason"]), ({"a", "b", "c"}, "depth limit"))


# ---- triage ------------------------------------------------------------------------------------------------------------


class ImportCategoryTest(unittest.TestCase):
    def test_names_are_normalised(self):
        self.assertEqual(T.normalize_api_name("__imp_strcpy"), "strcpy")
        self.assertEqual(T.normalize_api_name("_imp__lstrcpyA@8"), "lstrcpya")
        self.assertEqual(T.normalize_api_name("_strcpy"), "strcpy")

    def test_categories(self):
        for name, want in (("CreateFileW", "file"), ("RegOpenKeyExA", "registry"), ("recv", "network"), ("WSAStartup", "network"),
                           ("CreateProcessA", "process"), ("VirtualAlloc", "memory"), ("CryptEncrypt", "crypto"),
                           ("LoadLibraryW", "library"), ("OpenPrinterW", "printing"), ("StartDocPrinterA", "printing"),
                           ("DeviceIoControl", "service/driver"), ("IsDebuggerPresent", "anti-debug"), ("CoCreateInstance", "com/rpc"),
                           ("_imp__CreateFileA@28", "file"), ("TotallyUnknownThing", "other")):
            self.assertEqual(T.categorize_import(name), want, name)


class DangerousRuleTest(unittest.TestCase):
    def test_apis_are_recognised_through_decoration_and_ansi_wide_suffixes(self):
        for name, key in (("strcpy", "strcpy"), ("_strcpy", "strcpy"), ("lstrcpyA", "lstrcpy"), ("wsprintfW", "wsprintf"),
                          ("__imp_memcpy", "memcpy"), ("CreateProcessW", "createprocess"), ("ShellExecuteExA", "shellexecute"),
                          ("LoadLibraryExW", "loadlibraryex"), ("_alloca", "alloca")):
            hit = T.dangerous_rule(name)
            self.assertIsNotNone(hit, name)
            self.assertEqual(hit[0], key, name)
        for name in ("strlen", "CloseHandle", "main", "FUN_00401000"):
            self.assertIsNone(T.dangerous_rule(name), name)

    def test_split_args_respects_nesting_and_literals(self):
        self.assertEqual(T.split_args('a, f(b, c), "x,y", \'\\\'\', arr[1,2]'), ["a", "f(b, c)", '"x,y"', "'\\''", "arr[1,2]"])
        self.assertEqual(T.split_args(""), [])

    def test_find_calls_joins_wrapped_calls_and_ignores_lookalikes(self):
        code = ("void f(char *p) {\n  my_strcpy(a, b);\n  strcpy(local_20,\n         param_1);\n  x = strcpy2(1);\n"
                "  memcpy(dst, src, 0x20);\n}\n")
        calls = T.find_calls(code, "strcpy")
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["line"], 3)
        self.assertEqual(calls[0]["args"], ["local_20", "param_1"])
        self.assertEqual(T.find_calls(code, "memcpy")[0]["args"], ["dst", "src", "0x20"])

    def assess(self, api, args):
        return T.assess_call(T.dangerous_rule(api)[1], args)

    def test_unbounded_copy_is_worse_than_a_literal_source(self):
        self.assertEqual(self.assess("strcpy", ["buf", "param_1"])["risk"], 3)
        low = self.assess("strcpy", ["buf", '"default"'])
        self.assertEqual(low["risk"], 0)
        self.assertIn("literal", low["why"])

    def test_sized_copies_depend_on_the_size_argument(self):
        const = self.assess("memcpy", ["dst", "src", "0x20"])
        var = self.assess("memcpy", ["dst", "src", "param_3"])
        self.assertEqual((const["risk"], var["risk"]), (1, 3))
        self.assertIn("constant size 32", const["why"])
        self.assertIn("not a constant", var["why"])
        self.assertEqual(self.assess("memcpy", ["d", "s", "(size_t)8"])["risk"], 1)

    def test_format_strings(self):
        self.assertEqual(self.assess("printf", ['"hello %d\\n"', "x"])["risk"], 0)
        bad = self.assess("printf", ["param_1"])
        self.assertEqual(bad["risk"], 3)
        self.assertIn("format string is not a constant", bad["why"])
        self.assertEqual(self.assess("sprintf", ["buf", '"%s: %d"', "a", "b"])["risk"], 3)  # unbounded %s into an unbounded buffer
        self.assertEqual(self.assess("sprintf", ["buf", '"%d"', "a"])["risk"], 2)
        self.assertEqual(self.assess("sprintf", ["buf", "fmt", "a"])["risk"], 3)

    def test_allocation_size_arithmetic_is_flagged(self):
        self.assertEqual(self.assess("malloc", ["count * 0x10"])["risk"], 2)
        self.assertEqual(self.assess("malloc", ["0x100"])["risk"], 0)
        self.assertEqual(self.assess("malloc", ["n"])["risk"], 0)

    def test_missing_arguments_do_not_crash(self):
        for api in ("memcpy", "sprintf", "printf", "strcpy", "malloc", "HeapAlloc"):
            self.assertIn("risk", self.assess(api, []))


class ConstantsAndPatternsTest(unittest.TestCase):
    def test_parse_int(self):
        self.assertEqual(T.parse_int("0x9e3779b9"), 0x9E3779B9)
        self.assertEqual(T.parse_int("2654435769"), 0x9E3779B9)
        self.assertEqual(T.parse_int("9e3779b9"), 0x9E3779B9)  # bare hex
        self.assertEqual(T.parse_int("-1"), 0xFFFFFFFFFFFFFFFF)
        for bad in ("", "xyz", "0x1ffffffffffffffff"):
            with self.assertRaises(ValueError):
                T.parse_int(bad)

    def test_scalar_matching_respects_operand_width(self):
        self.assertTrue(T.scalar_matches(0x9E3779B9, 32, 0x9E3779B9))
        self.assertTrue(T.scalar_matches(-1, 32, 0xFFFFFFFFFFFFFFFF))  # sign-extended all-ones
        self.assertTrue(T.scalar_matches(-1, 32, 0xFFFFFFFF))
        self.assertFalse(T.scalar_matches(0x1234, 32, 0x1_0000_1234))  # a 33-bit constant cannot be a 32-bit operand
        self.assertFalse(T.scalar_matches(5, 32, 6))
        self.assertTrue(T.scalar_matches(0x6A09E667F3BCC908 - (1 << 64) if 0x6A09E667F3BCC908 >= 1 << 63 else 0x6A09E667F3BCC908, 64, 0x6A09E667F3BCC908))

    def test_presets_hold_real_constants(self):
        self.assertEqual(T.CONSTANT_PRESETS["crypto"][0x67452301], "MD5/SHA-1 init A")
        self.assertIn(0x811C9DC5, T.CONSTANT_PRESETS["hash"])
        self.assertIn(0x9908B0DF, T.CONSTANT_PRESETS["prng"])
        self.assertTrue(set(T.CONSTANT_PRESETS["crypto"]) <= set(T.CONSTANT_PRESETS["all"]))
        self.assertTrue(all(len(b) >= 8 for _, b in T.BYTE_PRESETS["crypto"]))

    def test_hex_patterns(self):
        data, mask = T.parse_hex_pattern("de ad ?? ef")
        self.assertEqual((data, mask), (b"\xde\xad\x00\xef", b"\xff\xff\x00\xff"))
        self.assertEqual(T.parse_hex_pattern("DEADBEEF")[0], b"\xde\xad\xbe\xef")
        self.assertEqual(T.parse_hex_pattern("0xDE, 0xAD")[0], b"\xde\xad")
        self.assertEqual(T.parse_hex_pattern("de-ad-be")[0], b"\xde\xad\xbe")
        self.assertEqual(T.parse_hex_pattern("de??beef")[1], b"\xff\x00\xff\xff")
        for bad in ("", "zz zz", "de", "?? ?? ?? de", "de ad " + "00 " * 70):
            with self.assertRaises(ValueError, msg=bad):
                T.parse_hex_pattern(bad)

    def test_query_wildcards_are_literal_otherwise(self):
        rx = T.compile_query("if (*== 0x5a4d)")
        self.assertTrue(rx.search("  if (uVar1 == 0x5a4d) {"))
        self.assertFalse(rx.search("if (x != 0x5a4d)"))
        self.assertTrue(T.compile_query("a.b(c)").search("A.B(C)"))
        self.assertFalse(T.compile_query("a.b").search("axb"))  # '.' is not a wildcard
        for bad in ("", "  ", "a*b*c*d*e"):
            with self.assertRaises(ValueError):
                T.compile_query(bad)
        t0 = time.time()
        T.compile_query("*a*a*a").search("a" * 400 + "b")  # cannot blow up: at most 3 wildcards, bounded gaps
        self.assertLess(time.time() - t0, 1.0)

    def test_entropy(self):
        self.assertEqual(T.entropy(b""), 0.0)
        self.assertEqual(T.entropy(b"\x00" * 100), 0.0)
        self.assertAlmostEqual(T.entropy(bytes(range(256)) * 4), 8.0, places=6)
        self.assertLess(T.entropy(b"hello hello hello world"), 4)


# ---- C declarations ----------------------------------------------------------------------------------------------------


class TypeParseTest(unittest.TestCase):
    def test_types(self):
        for text, want in (("int", ("int", 0, [])), ("unsigned int", ("uint", 0, [])), ("char *", ("char", 1, [])),
                           ("const char **", ("char", 2, [])), ("struct Foo *", ("Foo", 1, [])), ("uint8_t[16]", ("uchar", 0, [16])),
                           ("unsigned __int64", ("ulonglong", 0, [])), ("DWORD", ("DWORD", 0, [])), ("void *[4]", ("void", 1, [4])),
                           ("Outer::Inner *", ("Outer::Inner", 1, [])), ("unsigned long long", ("ulonglong", 0, []))):
            te = C.parse_type(text)
            self.assertEqual((te.base, te.pointers, te.dims), want, text)

    def test_bad_types(self):
        for bad in ("", "int;", "int (*)(void)", "char *p", "foo bar", "int[x]", "int[0]", "a" * 200, "int, int", "{int}"):
            with self.assertRaises(C.ParseError, msg=bad):
                C.parse_type(bad)

    def test_text_round_trip(self):
        for text in ("char *", "uint", "void **", "uchar[16]"):
            self.assertEqual(C.parse_type(C.parse_type(text).text()).text(), C.parse_type(text).text())


class SignatureParseTest(unittest.TestCase):
    def test_a_full_prototype(self):
        s = C.parse_signature("int __stdcall parse_header(void *ctx, unsigned int len, char buf[16], struct Foo *f, DWORD, ...)")
        self.assertEqual((s.name, s.convention, s.varargs), ("parse_header", "__stdcall", True))
        self.assertEqual(s.ret.text(), "int")
        self.assertEqual([(p.type.text(), p.name) for p in s.params],
                         [("void *", "ctx"), ("uint", "len"), ("char *", "buf"), ("Foo *", "f"), ("DWORD", None)])  # array param = pointer
        self.assertEqual(C.format_signature(C.parse_signature(C.format_signature(s))), C.format_signature(s))

    def test_void_and_empty_parameter_lists(self):
        for text in ("void f(void)", "void f()"):
            self.assertEqual(C.parse_signature(text).params, [])

    def test_calling_convention_can_come_before_or_after_the_return_type(self):
        self.assertEqual(C.parse_signature("__cdecl int f(int a)").convention, "__cdecl")
        self.assertEqual(C.parse_signature("int __fastcall f(int a)").convention, "__fastcall")
        self.assertIsNone(C.parse_signature("int f(int a)").convention)

    def test_pointer_return_and_unnamed_type_only_params(self):
        s = C.parse_signature("char *get_name(struct Foo *, unsigned int, const char *)")
        self.assertEqual((s.name, s.ret.text()), ("get_name", "char *"))
        self.assertEqual([(p.type.text(), p.name) for p in s.params], [("Foo *", None), ("uint", None), ("char *", None)])

    def test_rejects_anything_that_is_not_a_plain_prototype(self):
        for bad in ("", "f(int)", "int f(int a;)", "int f(int a) { return 1; }", "int f(int (*cb)(int))", "int f(int a, , int b)",
                    "int f(a b c d)", "int f(int a, int a)", "int f(..., int a)", "int f(int a", "int f int a)", "int Cls::f(int a)",
                    "int f(char *x = 0)", "int f(\"x\")", "x" * 500, "int 1f(int a)", "int f(int a) extra"):
            with self.assertRaises(C.ParseError, msg=bad):
                C.parse_signature(bad)

    def test_too_many_parameters(self):
        with self.assertRaises(C.ParseError):
            C.parse_signature("void f(" + ", ".join(f"int a{i}" for i in range(40)) + ")")


class FieldParseTest(unittest.TestCase):
    def test_fields_and_layout(self):
        decls = C.parse_fields("uint magic; ushort version; @0x10 char name[32]; void *next // trailing comment\n int count")
        self.assertEqual([(d.offset, d.type.text(), d.name) for d in decls],
                         [(None, "uint", "magic"), (None, "ushort", "version"), (0x10, "char[32]", "name"), (None, "void *", "next"), (None, "int", "count")])
        sizes = {"uint": 4, "ushort": 2, "char": 1, "void": 1, "int": 4}
        placed, total = C.layout_fields(decls, lambda te: 8 if te.pointers else sizes[te.base])
        self.assertEqual([(p.offset, p.length, p.name) for p in placed],
                         [(0, 4, "magic"), (4, 2, "version"), (0x10, 32, "name"), (0x30, 8, "next"), (0x38, 4, "count")])
        self.assertEqual(total, 0x3C)

    def test_size_pads_but_never_truncates(self):
        decls = C.parse_fields("int a")
        self.assertEqual(C.layout_fields(decls, lambda te: 4, size=16)[1], 16)
        with self.assertRaises(C.ParseError):
            C.layout_fields(decls, lambda te: 4, size=2)

    def test_overlap_is_rejected(self):
        decls = C.parse_fields("int a; @2 int b")
        with self.assertRaises(C.ParseError):
            C.layout_fields(decls, lambda te: 4)

    def test_bad_field_lists(self):
        for bad in ("", ";;", "int", "unsigned int", "struct Foo", "int a; int a", "int a = 3", "int f(void)", "int {x}", "@zz int a",
                    "; ".join(f"int f{i}" for i in range(250))):
            with self.assertRaises(C.ParseError, msg=bad):
                C.parse_fields(bad)

    def test_newline_separated_fields(self):
        self.assertEqual([d.name for d in C.parse_fields("int a\nint b\n\nchar c")], ["a", "b", "c"])


# ---- PE ----------------------------------------------------------------------------------------------------------------


def vs_block(key, value=b"", vtype=1, children=(), vlen=None):
    keyb = key.encode("utf-16-le") + b"\x00\x00"
    body = struct.pack("<HHH", 0, vlen if vlen is not None else (len(value) // 2 if vtype == 1 else len(value)), vtype) + keyb
    body += b"\x00" * (-len(body) % 4) + value
    body += b"\x00" * (-len(body) % 4)
    body += b"".join(c + b"\x00" * (-len(c) % 4) for c in children)
    return struct.pack("<H", len(body)) + body[2:]


def version_blob(strings, file_version=(1, 2, 3, 4)):
    fixed = struct.pack("<13I", 0xFEEF04BD, 0x10000, (file_version[0] << 16) | file_version[1], (file_version[2] << 16) | file_version[3], *([0] * 9))
    table = vs_block("040904B0", children=[vs_block(k, value=(v + "\x00").encode("utf-16-le"), vlen=len(v) + 1) for k, v in strings.items()], vlen=0)
    return vs_block("VS_VERSION_INFO", value=fixed, vtype=0, vlen=52, children=[vs_block("StringFileInfo", children=[table], vlen=0)])


def build_pe(sections=None, entry=0x1010, machine=0x8664, characteristics=0x2022, subsystem=2, dllc=0xC160, stamp=1700000000,
             checksum=0x1234, with_extras=True, strings=None):
    img = bytearray(0x4000)
    img[0:2] = b"MZ"
    struct.pack_into("<I", img, 0x3C, 0x80)
    img[0x80:0x84] = b"PE\x00\x00"
    sections = sections if sections is not None else [(".text", 0x1000, 0x1000, 0x1000, 0x60000020), (".rdata", 0x2000, 0x1000, 0x1000, 0x40000040),
                                                       (".data", 0x3000, 0x1000, 0x1000, 0xC0000040)]
    opt_size = 240
    struct.pack_into("<HHIIIHH", img, 0x84, machine, len(sections), stamp, 0, 0, opt_size, characteristics)
    o = 0x98
    struct.pack_into("<H", img, o, 0x20B)
    img[o + 2], img[o + 3] = 14, 29
    struct.pack_into("<I", img, o + 16, entry)
    struct.pack_into("<Q", img, o + 24, 0x180000000)
    struct.pack_into("<I", img, o + 56, 0x4000)
    struct.pack_into("<I", img, o + 64, checksum)
    struct.pack_into("<HH", img, o + 68, subsystem, dllc)
    struct.pack_into("<I", img, o + 108, 16)
    if with_extras:
        def directory(i, rva, size):
            struct.pack_into("<II", img, o + 112 + 8 * i, rva, size)

        directory(0, 0x2800, 0x80)  # export: the DLL's own name
        img[0x280C + 0:0x280C + 4] = struct.pack("<I", 0x2900)
        img[0x2900:0x2909] = b"test.dll\x00"
        directory(6, 0x2A00, 28)  # debug: a CodeView entry with the PDB path
        struct.pack_into("<IIHHIIII", img, 0x2A00, 0, 0, 0, 0, 2, 0x40, 0x2B00, 0)
        img[0x2B00:0x2B04] = b"RSDS"
        img[0x2B18:0x2B18 + 20] = b"C:\\build\\test.pdb\x00\x00"
        directory(2, 0x3400, 0x400)  # resource: root -> RT_VERSION -> id 1 -> language 0x409 -> data
        r = 0x3400
        struct.pack_into("<IIHHHH", img, r, 0, 0, 0, 0, 0, 1)
        struct.pack_into("<II", img, r + 16, 16, 0x80000000 | 0x20)
        struct.pack_into("<IIHHHH", img, r + 0x20, 0, 0, 0, 0, 0, 1)
        struct.pack_into("<II", img, r + 0x30, 1, 0x80000000 | 0x40)
        struct.pack_into("<IIHHHH", img, r + 0x40, 0, 0, 0, 0, 0, 1)
        struct.pack_into("<II", img, r + 0x50, 0x409, 0x60)
        blob = version_blob(strings or {"CompanyName": "Acme Print", "FileDescription": "Acme printer driver", "ProductName": "AcmeJet",
                                        "OriginalFilename": "acmejet.dll", "Irrelevant": "ignored"})
        struct.pack_into("<IIII", img, r + 0x60, 0x3500, len(blob), 0, 0)
        img[0x3500:0x3500 + len(blob)] = blob
    table = 0x98 + opt_size
    for i, (name, rva, vsize, rsize, flags) in enumerate(sections):
        struct.pack_into("<8sIIIIIIHHI", img, table + 40 * i, name.encode(), vsize, rva, rsize, rva, 0, 0, 0, 0, flags)
    return img


def reader(img):
    return lambda rva, n: bytes(img[rva: rva + n])


class PeTest(unittest.TestCase):
    def test_headers_sections_and_directories(self):
        info = PE.parse_pe(reader(build_pe()))
        self.assertEqual((info["machine"], info["format"], info["is_dll"], info["subsystem"]), ("x64", "PE32+", True, "Windows GUI"))
        self.assertEqual((info["entry_rva"], info["image_base"], info["image_size"], info["linker_version"]), (0x1010, 0x180000000, 0x4000, "14.29"))
        self.assertEqual(info["timestamp_utc"], "2023-11-14 22:13:20")
        self.assertIn("ASLR (dynamic base)", info["dll_characteristics"])
        self.assertIn("Control Flow Guard", info["dll_characteristics"])
        self.assertEqual([s["name"] for s in info["sections"]], [".text", ".rdata", ".data"])
        text, data = info["sections"][0], info["sections"][2]
        self.assertTrue(text["execute"] and text["read"] and not text["write"])
        self.assertTrue(data["write"] and not data["execute"])
        self.assertEqual({d["name"] for d in info["directories"]}, {"export", "debug", "resource"})
        self.assertEqual(info["warnings"], [])

    def test_export_name_pdb_path_and_version_strings(self):
        info = PE.parse_pe(reader(build_pe()))
        self.assertEqual(info["export_name"], "test.dll")
        self.assertEqual(info["pdb_path"], "C:\\build\\test.pdb")
        v = info["version_info"]
        self.assertEqual(v["file_version"], "1.2.3.4")
        self.assertEqual(v["strings"], {"CompanyName": "Acme Print", "FileDescription": "Acme printer driver", "ProductName": "AcmeJet",
                                        "OriginalFilename": "acmejet.dll"})  # only the well-known keys

    def test_missing_optional_parts_are_none_not_errors(self):
        info = PE.parse_pe(reader(build_pe(with_extras=False)))
        self.assertEqual((info["export_name"], info["pdb_path"], info["version_info"]), (None, None, None))

    def test_packer_and_tampering_warnings(self):
        sections = [("UPX0", 0x1000, 0x1800, 0, 0xE0000080), (".text", 0x2000, 0x1000, 0x1000, 0x60000020), ("UPX1", 0x3000, 0x1000, 0x1000, 0xE0000040)]
        info = PE.parse_pe(reader(build_pe(sections=sections, entry=0x3010, with_extras=False)))
        text = " | ".join(info["warnings"])
        self.assertIn("writable AND executable", text)
        self.assertIn("packer/protector section name", text)
        self.assertIn("no data on disk", text)
        self.assertIn("last section", text)
        outside = PE.parse_pe(reader(build_pe(entry=0x9000, with_extras=False)))
        self.assertTrue(any("not inside any section" in w for w in outside["warnings"]))
        nonexec = PE.parse_pe(reader(build_pe(entry=0x2010, with_extras=False)))
        self.assertTrue(any("not executable" in w for w in nonexec["warnings"]))

    def test_not_a_pe(self):
        for img in (bytearray(b"\x7fELF" + bytes(100)), bytearray(b"MZ" + bytes(62)), bytearray(0)):
            with self.assertRaises(PE.NotPE):
                PE.parse_pe(reader(img))
        bad = build_pe()
        struct.pack_into("<I", bad, 0x3C, 0x5000)  # PE offset out of range
        with self.assertRaises(PE.NotPE):
            PE.parse_pe(reader(bad))

    def test_truncated_and_hostile_images_do_not_raise(self):
        good = build_pe()
        for cut in (0x90, 0x98, 0x100, 0x200, 0x2800, 0x3450):
            try:
                PE.parse_pe(reader(good[:cut]))
            except PE.NotPE:
                pass  # acceptable; anything else (struct.error, IndexError ...) is a bug
        garbage = bytearray(good)
        for i in range(0x3400, 0x3600):  # scramble the resource tree
            garbage[i] = (i * 31) & 0xFF
        info = PE.parse_pe(reader(garbage))
        self.assertIsNone(info["version_info"]) if info["version_info"] is None else self.assertIsInstance(info["version_info"], dict)

    def test_reader_that_raises_is_tolerated_for_the_optional_parts(self):
        img = build_pe()

        def flaky(rva, n):
            if rva >= 0x2800:
                raise OSError("unmapped")
            return bytes(img[rva: rva + n])

        info = PE.parse_pe(flaky)
        self.assertEqual((info["export_name"], info["pdb_path"], info["version_info"]), (None, None, None))

    def test_32_bit_image(self):
        img = bytearray(build_pe(with_extras=False, machine=0x14C))
        struct.pack_into("<H", img, 0x98, 0x10B)
        struct.pack_into("<I", img, 0x98 + 28, 0x10000000)  # ImageBase for PE32
        struct.pack_into("<I", img, 0x98 + 92, 0)
        info = PE.parse_pe(reader(img))
        self.assertEqual((info["format"], info["machine"], info["image_base"]), ("PE32", "x86", 0x10000000))


class RegressionTest(unittest.TestCase):
    """Bugs found in review: each of these used to fail."""

    def test_pointer_qualifiers_after_the_star_are_accepted(self):
        for text in ("char * const", "char *const", "char * const volatile", "void *__ptr64"):
            te = C.parse_type(text)
            self.assertEqual(te.pointers, 1, text)
        sig = C.parse_signature("int f(char * const p, const Foo, const struct Bar *q)")
        self.assertEqual([(p.type.text(), p.name) for p in sig.params], [("char *", "p"), ("Foo", None), ("Bar *", "q")])
        self.assertEqual(C.parse_fields("char * const next")[0].type.pointers, 1)

    def test_a_pointer_star_glued_to_a_name_is_still_refused(self):
        with self.assertRaises(C.ParseError):
            C.parse_type("char *p")

    def test_a_number_with_a_leading_zero_does_not_crash_the_call_assessment(self):
        self.assertEqual(T._literal_number("08"), 8)
        self.assertEqual(T._literal_number("0x10"), 16)
        self.assertEqual(T._literal_number("(uint)010"), 10)
        a = T.assess_call(T.DANGEROUS["memcpy"], ["dst", "src", "08"])
        self.assertIn("constant size 8", a["why"])

    def test_all_digits_is_decimal_even_with_a_leading_zero(self):
        self.assertEqual(T.parse_int("010"), 10)
        self.assertEqual(T.parse_int("10"), 10)
        self.assertEqual(T.parse_int("0x10"), 16)
        self.assertEqual(T.parse_int("9e3779b9"), 0x9E3779B9)  # a bare hex number still works
        self.assertEqual(T.parse_int("-1"), 0xFFFFFFFFFFFFFFFF)

    def test_c99_swprintf_with_a_size_is_not_flagged_as_a_variable_format(self):
        a = T.assess_call(T.DANGEROUS["swprintf"], ["buf", "10", 'L"%s"', "x"])
        self.assertEqual(a["risk"], 0, a)
        old = T.assess_call(T.DANGEROUS["swprintf"], ["buf", "fmt", "x"])  # the two-argument form with a variable format
        self.assertEqual(old["risk"], 3, old)

    def test_reachable_is_not_truncated_when_everything_reachable_was_visited(self):
        edges = {1: [2], 2: [1]}
        self.assertFalse(G.reachable(1, nbrs(edges), max_depth=1)["truncated"])
        chain = {1: [2], 2: [3], 3: []}
        r = G.reachable(1, nbrs(chain), max_depth=1)
        self.assertEqual((r["truncated"], r["reason"]), (True, "depth limit"))  # 3 really was left unexplored


if __name__ == "__main__":
    unittest.main()
