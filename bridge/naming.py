"""Function names: cleaning what a model proposes, and comparing a proposed name with the real one.

Pure Python. Used by batch annotation (is this name acceptable?) and by the evaluation harness (how close is it?).

Comparing names is fuzzy by nature: ``ReadConfigFile``, ``read_config_file`` and ``cfg_read_file`` mean the same thing.
Names are split into lowercase word tokens, abbreviations are expanded (``cfg`` -> ``config``), plurals and endings are
trimmed, and a second, looser view merges near-synonyms (``init`` / ``setup``, ``free`` / ``release``).
"""

from __future__ import annotations

import difflib
import re
from dataclasses import dataclass

MAX_NAME_LEN = 64

# Names a tool or a lazy model gives to things it does not understand. Never accepted as an answer.
GENERIC_RE = re.compile(
    r"^(?:fun|sub|func|function|fn|proc|procedure|thunk|loc|lab|unk|unknown|undefined|unnamed|helper|handler|do|my|test|tmp|temp|"
    r"foo|bar|baz|stub|wrapper|process|run|main_?helper|utility|util|misc|internal|private|impl)"
    r"(?:_[0-9a-f]{3,16}|_?\d+)?$",
    re.I,
)
AUTO_NAME_RE = re.compile(r"^(?:FUN|SUB|sub|thunk_FUN|thunk_SUB|LAB|DAT|PTR|func|loc|unk)_[0-9a-fA-F]+$")

# Which functions batch annotation treats as "still needs a name".
#   unnamed     only generated names (FUN_00401000, sub_401000 ...)
#   obfuscated  generated names plus minified ones (a, b, ab, a1, lI1) - what Android/DEX and other obfuscated programs
#               carry instead of FUN_xxxx. Real names that merely look generic (run, handler) are left alone.
#   all         every function, even ones with a real name
#   auto        "unnamed", and "obfuscated" when that leaves nothing to do
NAME_MODES = ("auto", "unnamed", "obfuscated", "all")

# The part of a name that matters: ``q6/b2$a::invokeSuspend`` -> ``invokeSuspend``, ``pkg.Cls.a`` -> ``a``.
_LAST_PART_RE = re.compile(r"[^:./\\$]+$")
_MINIFIED_RE = re.compile(r"^[A-Za-z_]{1,2}\d{0,2}$")
_LOOKALIKE_RE = re.compile(r"^[IlO01_]{2,}$")  # lI1l0O style names made only of look-alike characters


def is_obfuscated_name(name: str) -> bool:
    """True for names a minifier produces: one or two letters (a, ab, a1) or only look-alike characters (lI1O)."""
    m = _LAST_PART_RE.search((name or "").strip())
    last = m.group(0) if m else ""
    return bool(last) and bool(_MINIFIED_RE.match(last) or _LOOKALIKE_RE.match(last))


def needs_name(name: str, mode: str) -> bool:
    """Does a function called `name` count as unnamed under this mode? ("auto" behaves like "unnamed" here.)"""
    if mode == "all":
        return True
    if is_auto_name(name):
        return True
    return mode == "obfuscated" and is_obfuscated_name(name)

ABBREVIATIONS = {
    "buf": "buffer", "buff": "buffer", "len": "length", "str": "string", "cfg": "config", "conf": "config",
    "configuration": "config", "ctx": "context", "ctxt": "context", "mem": "memory", "msg": "message", "num": "number",
    "nr": "number", "ptr": "pointer", "idx": "index", "cnt": "count", "addr": "address", "dev": "device",
    "drv": "driver", "reg": "registry", "regs": "registry", "proc": "process", "param": "parameter", "params": "parameter",
    "arg": "argument", "args": "argument", "err": "error", "dir": "directory", "tmp": "temp", "temporary": "temp",
    "src": "source", "dst": "destination", "dest": "destination", "pkt": "packet", "sz": "size", "cb": "callback",
    "val": "value", "var": "variable", "init": "initialize", "initialise": "initialize", "alloc": "allocate",
    "dealloc": "free", "deallocate": "free", "info": "information", "stat": "status", "cmd": "command", "req": "request",
    "resp": "response", "res": "result", "ret": "return", "hdr": "header", "cur": "current", "prev": "previous",
    "max": "maximum", "min": "minimum", "ver": "version", "lib": "library", "mod": "module", "obj": "object",
    "attr": "attribute", "prop": "property", "evt": "event", "thr": "thread", "sem": "semaphore", "mtx": "mutex",
    "sync": "synchronize", "async": "asynchronous", "ioctl": "ioctl", "fd": "file", "fp": "file", "hdl": "handle",
    "col": "color", "colour": "color", "img": "image", "bmp": "bitmap", "prn": "printer", "spl": "spooler",
}

# Looser view: words that usually describe the same action.
SYNONYM_GROUPS = [
    {"initialize", "setup", "prepare", "start", "begin", "open"},
    {"free", "release", "destroy", "cleanup", "close", "dispose", "delete", "remove", "teardown", "shutdown", "stop", "end"},
    {"allocate", "create", "new", "make", "build", "construct"},
    {"get", "fetch", "read", "query", "retrieve", "load", "obtain", "lookup", "find"},
    {"set", "write", "store", "put", "assign", "update", "save"},
    {"check", "verify", "validate", "test", "is", "has", "can"},
    {"copy", "clone", "duplicate", "dup"},
    {"parse", "decode", "unpack", "deserialize", "extract"},
    {"format", "encode", "pack", "serialize", "build", "render"},
    {"send", "transmit", "post", "emit", "dispatch"},
    {"receive", "recv", "accept", "recieve"},
    {"compare", "cmp", "match", "equal"},
    {"calculate", "compute", "calc", "evaluate"},
    {"handler", "callback", "routine", "procedure", "dispatch"},
    {"error", "fail", "failure", "exception"},
]
STOPWORDS = {"the", "of", "a", "an", "to", "for", "and", "or", "in", "on", "with", "by", "from", "at", "do", "internal", "impl"}

_TOKEN_RE = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+")


def split_tokens(name: str) -> list[str]:
    """Lowercase word tokens of an identifier, ignoring compiler decoration. ``?Read@Foo@@YAHXZ`` -> ['read']."""
    n = (name or "").strip()
    if n.startswith("?"):  # MSVC C++ mangling: the first component is the function's own name
        n = n[1:].split("@", 1)[0]
    elif n.startswith("_Z"):  # Itanium mangling: skip the prefix, keep the first identifier run
        m = re.search(r"(\d+)([A-Za-z_]\w*)", n)  # <length><identifier>: the length says where the name ends
        n = m.group(2)[: int(m.group(1))] if m else n
    n = re.sub(r"^(?:__imp_|_imp__|j_|thunk_)", "", n)
    n = re.sub(r"@\d+$", "", n)  # stdcall decoration
    n = n.replace("::", "_").replace(".", "_").replace("-", "_")
    tokens: list[str] = []
    for part in n.split("_"):
        tokens.extend(t.lower() for t in _TOKEN_RE.findall(part))
    while tokens and tokens[-1].isdigit():  # _2, _3: disambiguators, not meaning
        tokens.pop()
    return [t for t in tokens if t and t not in STOPWORDS]


def _stem(t: str) -> str:
    """Cheap, consistent stemming: 'initialize', 'initialized' and 'initializing' all give 'initializ'."""
    if len(t) > 5 and t.endswith("ing") and len(t) - 3 >= 4:
        t = t[:-3]
    elif len(t) > 4 and t.endswith("ied"):
        t = t[:-3] + "y"
    elif len(t) > 4 and t.endswith("ed") and len(t) - 2 >= 4:
        t = t[:-2]
    elif len(t) > 4 and t.endswith("ies"):
        t = t[:-3] + "y"
    elif len(t) > 4 and t.endswith("es") and not t.endswith(("ses", "ees")):
        t = t[:-1]
    elif len(t) > 3 and t.endswith("s") and not t.endswith(("ss", "us", "is")):
        t = t[:-1]
    if len(t) > 4 and t.endswith("e"):
        t = t[:-1]
    if len(t) > 3 and t[-1] == t[-2] and t[-1] not in "lsz":  # runn -> run
        t = t[:-1]
    return t


def _norm_word(w: str) -> str:
    return _stem(ABBREVIATIONS.get(w, w))


def canonical_tokens(name: str) -> list[str]:
    """Tokens after abbreviation expansion and stemming: the 'strict' view of what a name says."""
    return [_norm_word(t) for t in split_tokens(name)]


def semantic_tokens(name: str) -> list[str]:
    """The 'loose' view: near-synonyms collapse to one marker."""
    return [_SYN.get(t, t) for t in canonical_tokens(name)]


_SYN: dict = {}
for _i, _g in enumerate(SYNONYM_GROUPS):
    for _w in _g:
        _SYN.setdefault(_norm_word(_w), f"~{_i}")


def is_auto_name(name: str) -> bool:
    """A name a tool generated (FUN_10001000, sub_401000, thunk_FUN_..): the function is still unnamed."""
    return bool(AUTO_NAME_RE.match(name or ""))


def is_generic(name: str) -> bool:
    n = (name or "").strip()
    return not n or is_auto_name(n) or bool(GENERIC_RE.match(n))


def sanitize_identifier(text: str, max_len: int = MAX_NAME_LEN) -> str | None:
    """Turn a model's proposed name into a snake_case C identifier, or None when it is unusable."""
    if not isinstance(text, str):
        return None
    t = text.strip().strip("`'\"")
    if "(" in t:  # "read_file(path)" -> "read_file"
        t = t.split("(", 1)[0]
    parts = split_tokens(t) if re.search(r"[A-Z][a-z]", t) and "_" not in t else [x for x in re.split(r"[^A-Za-z0-9]+", t.lower()) if x]
    if not parts:
        return None
    ident = "_".join(parts)
    if ident[0].isdigit():
        ident = "fn_" + ident
    ident = ident[:max_len].rstrip("_")
    if len(ident) < 3 or is_generic(ident):
        return None
    return ident


# -- scoring ----------------------------------------------------------------------------------------------------------


@dataclass
class NameScore:
    grade: str  # exact | equivalent | partial | related | wrong
    exact: bool
    f1: float  # strict token F1
    semantic_f1: float
    precision: float
    recall: float
    char_ratio: float

    def to_dict(self) -> dict:
        return {k: (round(v, 4) if isinstance(v, float) else v) for k, v in self.__dict__.items()}


def _prf(pred: list[str], truth: list[str]) -> tuple[float, float, float]:
    if not pred or not truth:
        return (0.0, 0.0, 0.0)
    remaining = list(truth)
    hit = 0
    for t in pred:
        if t in remaining:
            remaining.remove(t)
            hit += 1
    p, r = hit / len(pred), hit / len(truth)
    return (p, r, 0.0 if hit == 0 else 2 * p * r / (p + r))


def score_name(pred: str, truth: str) -> NameScore:
    """How close ``pred`` is to the real name ``truth``. Grades:

    exact       identical text
    equivalent  same words once case, abbreviations and endings are ignored (``cfgRead`` vs ``read_config``)
    partial     at least half of the words agree (F1 >= 0.5), counting near-synonyms
    related     some word in common
    wrong       nothing in common
    """
    p_tok, t_tok = canonical_tokens(pred), canonical_tokens(truth)
    p, r, f1 = _prf(p_tok, t_tok)
    _, _, sf1 = _prf(semantic_tokens(pred), semantic_tokens(truth))
    ratio = difflib.SequenceMatcher(None, "".join(p_tok), "".join(t_tok)).ratio() if p_tok and t_tok else 0.0
    exact = pred == truth
    if exact:
        grade = "exact"
    elif p_tok and sorted(p_tok) == sorted(t_tok):
        grade = "equivalent"
    elif sf1 >= 0.999 and f1 >= 0.5:
        grade = "equivalent"
    elif max(f1, sf1) >= 0.5:
        grade = "partial"
    elif max(f1, sf1) > 0:
        grade = "related"
    else:
        grade = "wrong"
    return NameScore(grade, exact, f1, sf1, p, r, ratio)


GRADE_CREDIT = {"exact": 1.0, "equivalent": 1.0, "partial": 0.5, "related": 0.2, "wrong": 0.0}
