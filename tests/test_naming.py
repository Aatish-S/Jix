import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from bridge import naming as N  # noqa: E402


class TokenTest(unittest.TestCase):
    def test_splitting_styles(self):
        self.assertEqual(N.split_tokens("ReadConfigFile"), ["read", "config", "file"])
        self.assertEqual(N.split_tokens("read_config_file"), ["read", "config", "file"])
        self.assertEqual(N.split_tokens("HTTPServerStart"), ["http", "server", "start"])
        self.assertEqual(N.split_tokens("parse_utf8_string"), ["parse", "utf", "8", "string"])
        self.assertEqual(N.split_tokens("alloc_buffer_2"), ["alloc", "buffer"])  # numeric suffix is a disambiguator

    def test_compiler_decoration_is_ignored(self):
        self.assertEqual(N.split_tokens("_CreateFileW@28"), ["create", "file", "w"])
        self.assertEqual(N.split_tokens("?ReadHeader@Parser@@QAEHXZ"), ["read", "header"])
        self.assertEqual(N.split_tokens("_Z9parse_fooi")[:2], ["parse", "foo"])
        self.assertEqual(N.split_tokens("__imp_recv"), ["recv"])
        self.assertEqual(N.split_tokens(""), [])

    def test_abbreviations_and_endings(self):
        self.assertEqual(N.canonical_tokens("cfg_rd_buf"), N.canonical_tokens("config_rd_buffer"))
        self.assertEqual(N.canonical_tokens("ParsingHeaders"), N.canonical_tokens("parse_header"))
        self.assertEqual(N.canonical_tokens("initialized_devices"), N.canonical_tokens("init_device"))
        self.assertEqual(N.canonical_tokens("string_length"), N.canonical_tokens("str_len"))
        self.assertNotEqual(N.canonical_tokens("string"), N.canonical_tokens("status"))


class GenericTest(unittest.TestCase):
    def test_generic_and_auto_names(self):
        for n in ("FUN_10001000", "sub_401000", "thunk_FUN_1234abcd", "func1", "function", "helper", "unknown_4", "do_1",
                  "process", "temp", "", "LAB_00401000"):
            self.assertTrue(N.is_generic(n), n)
        for n in ("read_config", "compute_checksum", "DrvEnablePDEV", "parse_header"):
            self.assertFalse(N.is_generic(n), n)
        self.assertTrue(N.is_auto_name("FUN_10001000"))
        self.assertFalse(N.is_auto_name("process"))

    def test_sanitize(self):
        s = N.sanitize_identifier
        self.assertEqual(s("Read Config File"), "read_config_file")
        self.assertEqual(s("`read_config_file(path)`"), "read_config_file")
        self.assertEqual(s("ReadConfigFile"), "read_config_file")
        self.assertEqual(s("  'parse-header' "), "parse_header")
        self.assertEqual(s("3d_transform"), "fn_3d_transform")
        for bad in ("", "  ", "ab", "FUN_10001000", "function", "helper", None, 5, "!!!"):
            self.assertIsNone(s(bad), bad)
        self.assertLessEqual(len(s("x" * 10 + "_word" * 40)), N.MAX_NAME_LEN)


class ScoreTest(unittest.TestCase):
    def grade(self, a, b):
        return N.score_name(a, b).grade

    def test_grades(self):
        self.assertEqual(self.grade("read_config", "read_config"), "exact")
        self.assertEqual(self.grade("ReadConfig", "read_config"), "equivalent")
        self.assertEqual(self.grade("cfg_read", "ReadConfiguration"), "equivalent")
        self.assertEqual(self.grade("init_driver", "InitializeDrv"), "equivalent")
        self.assertEqual(self.grade("release_buffer", "free_buffer"), "equivalent")  # synonyms count as equivalent
        self.assertEqual(self.grade("read_config_file", "read_config"), "partial")
        self.assertEqual(self.grade("copy_string", "compute_string_hash"), "related")
        self.assertEqual(self.grade("draw_text", "open_socket"), "wrong")

    def test_numbers_are_sane(self):
        s = N.score_name("read_config_file", "read_config")
        self.assertAlmostEqual(s.recall, 1.0)
        self.assertAlmostEqual(s.precision, 2 / 3, places=3)
        self.assertTrue(0 < s.f1 < 1)
        self.assertEqual(N.score_name("", "x_y").f1, 0.0)
        d = s.to_dict()
        self.assertIn("grade", d)

    def test_symmetry_of_perfect_match(self):
        self.assertEqual(N.score_name("a_b", "a_b").f1, 1.0)
        self.assertEqual(N.score_name("a_b", "a_b").char_ratio, 1.0)


class ObfuscatedNameTest(unittest.TestCase):
    def test_minified_names_are_recognised(self):
        for name in ("a", "b", "ab", "a1", "A", "q6", "x$a", "pkg.Cls.a", "q6/b2$a::b", "_a", "lI1", "Il", "O0"):
            self.assertTrue(N.is_obfuscated_name(name), name)

    def test_real_names_are_not(self):
        for name in ("invokeSuspend", "run", "main", "DllMain", "onCreate", "get", "compute_crc32", "<init>", "", "abc"):
            self.assertFalse(N.is_obfuscated_name(name), name)

    def test_needs_name_by_mode(self):
        self.assertTrue(N.needs_name("FUN_00401000", "unnamed"))
        self.assertFalse(N.needs_name("a", "unnamed"))
        self.assertTrue(N.needs_name("a", "obfuscated"))
        self.assertTrue(N.needs_name("FUN_00401000", "obfuscated"))
        self.assertFalse(N.needs_name("invokeSuspend", "obfuscated"))
        self.assertFalse(N.needs_name("run", "obfuscated"))  # a real name that merely looks generic is left alone
        self.assertTrue(N.needs_name("invokeSuspend", "all"))
        self.assertIn("auto", N.NAME_MODES)


if __name__ == "__main__":
    unittest.main()
