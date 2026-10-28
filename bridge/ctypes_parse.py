"""Parsing of the small C-like texts the type tools accept: a type, a function prototype, a list of struct fields.

Pure Python (no Ghidra): this checks the *syntax* and rejects anything that is not a plain declaration, so nothing but
well-formed names and types ever reaches Ghidra. Turning the type names into Ghidra data types is done in
ghidra_analysis.py.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
CALLING_CONVENTIONS = ("__stdcall", "__cdecl", "__fastcall", "__thiscall", "__vectorcall", "__clrcall")
MAX_SIGNATURE_CHARS = 400
MAX_PARAMS = 32
MAX_FIELDS = 200
MAX_ARRAY = 1 << 20

_BASE_KEYWORDS = {"int", "char", "short", "long", "unsigned", "signed", "float", "double", "void", "bool", "_bool", "wchar_t"}
_INT_SIZED = {"__int8", "__int16", "__int32", "__int64"}
_QUALIFIERS = {"const", "volatile", "struct", "union", "enum", "restrict", "__restrict", "__ptr64", "__ptr32", "far", "near"}

# C spellings -> the names Ghidra's built-in types use
BUILTIN_ALIASES = {
    "unsigned": "uint", "unsigned int": "uint", "signed": "int", "signed int": "int",
    "unsigned char": "uchar", "signed char": "char",
    "unsigned short": "ushort", "unsigned short int": "ushort", "short int": "short", "signed short": "short",
    "long int": "long", "unsigned long": "ulong", "unsigned long int": "ulong", "signed long": "long",
    "long long": "longlong", "long long int": "longlong", "unsigned long long": "ulonglong", "unsigned long long int": "ulonglong",
    "__int64": "longlong", "unsigned __int64": "ulonglong", "__int32": "int", "unsigned __int32": "uint",
    "__int16": "short", "unsigned __int16": "ushort", "__int8": "char", "unsigned __int8": "uchar",
    "int8_t": "char", "uint8_t": "uchar", "int16_t": "short", "uint16_t": "ushort", "int32_t": "int", "uint32_t": "uint",
    "int64_t": "longlong", "uint64_t": "ulonglong", "bool": "bool", "_bool": "bool", "wchar_t": "wchar_t",
}


class ParseError(ValueError):
    """The text is not a declaration this tool understands; the message says what to change."""


@dataclass
class TypeExpr:
    base: str  # 'uint', 'char', 'MyStruct', 'void'
    pointers: int = 0
    dims: list = field(default_factory=list)  # array dimensions, outermost first

    def text(self) -> str:
        return self.base + (" " + "*" * self.pointers if self.pointers else "") + "".join(f"[{d}]" for d in self.dims)


@dataclass
class Param:
    type: TypeExpr
    name: str | None


@dataclass
class Signature:
    ret: TypeExpr
    convention: str | None
    name: str
    params: list
    varargs: bool = False


@dataclass
class FieldDecl:
    offset: int | None  # explicit @offset, or None to follow the previous field
    type: TypeExpr
    name: str


@dataclass
class Placed:
    offset: int
    length: int  # total bytes (element size * count)
    type: TypeExpr
    name: str


def parse_type(text: str) -> TypeExpr:
    """'unsigned int', 'char *', 'struct Foo **', 'uint8_t[16]' -> TypeExpr (qualifiers dropped, names plain)."""
    t = " ".join(str(text).split())
    if not t:
        raise ParseError("empty type")
    if len(t) > 120:
        raise ParseError("type is too long")
    if not re.fullmatch(r"[A-Za-z0-9_\s\*\[\]:]+", t):
        raise ParseError(f"{t!r} is not a plain type: use letters, digits, '_', '*' and [N] only")
    dims = [int(d) for d in re.findall(r"\[(\d+)\]", t)]
    if re.search(r"\[(?!\d+\])", t) or t.count("[") != t.count("]"):
        raise ParseError("array sizes must be numbers, like uint8_t[16]")
    if any(d <= 0 or d > MAX_ARRAY for d in dims):
        raise ParseError(f"array size must be between 1 and {MAX_ARRAY}")
    t = re.sub(r"\[\d+\]", " ", t)
    t = re.sub(r"(\*\s*)(?:(?:const|volatile|restrict|__restrict|__ptr64|__ptr32)(?![A-Za-z0-9_])\s*)+", r"\1", t)  # 'char * const'
    pointers = t.count("*")
    if re.search(r"\*\s*[A-Za-z0-9_]", t):
        raise ParseError(f"{t!r}: put the '*' after the type name, e.g. 'char *'")
    words = [w for w in t.replace("*", " ").split() if w.lower() not in _QUALIFIERS]
    if not words:
        raise ParseError("no type name")
    base = " ".join(words)
    if "::" in base:
        pass  # a namespaced name such as Foo::Bar; the resolver looks for it as written
    elif base.lower() in BUILTIN_ALIASES:
        base = BUILTIN_ALIASES[base.lower()]
    elif len(words) > 1:
        # 'unsigned int', 'long long' ... are keyword combinations; anything else with spaces is a mistake
        if not all(w.lower() in _BASE_KEYWORDS or w.lower() in ("__int64", "__int32", "__int16", "__int8") for w in words):
            raise ParseError(f"{base!r} is not a type name (a variable name after the type?)")
        raise ParseError(f"unknown combination {base!r}; use a single name such as uint, ulonglong or uchar")
    if not all(NAME_RE.match(p) for p in base.split("::")):
        raise ParseError(f"{base!r} is not a valid type name")
    return TypeExpr(base=base, pointers=pointers, dims=dims)


def _split_top(text: str, sep: str) -> list[str]:
    out, depth, cur = [], 0, []
    for ch in text:
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        if ch == sep and depth == 0:
            out.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    out.append("".join(cur))
    return out


def _split_type_and_name(text: str, what: str) -> tuple[str, str | None]:
    """'unsigned int count' -> ('unsigned int', 'count'); 'DWORD' -> ('DWORD', None); 'char *p' -> ('char *', 'p')."""
    t = " ".join(text.split())
    m = re.match(r"^(.*?[\s\*])([A-Za-z_]\w*)((?:\[\d*\])*)$", t)
    if not m or not m.group(1).strip():
        return t, None  # a single word: only a type
    head, word, arr = m.group(1).strip(), m.group(2), m.group(3)
    if not arr and (word.lower() in _BASE_KEYWORDS or word.lower() in _INT_SIZED
                    or all(w.lower() in _QUALIFIERS for w in head.replace("*", " ").split())):
        return t, None  # 'unsigned int', 'struct Foo', 'const Foo': the last word is part of the type
    if arr:  # 'char buf[16]' as a parameter is a pointer; as a field it is an array, the caller decides
        head = head + arr
    return head, word


def parse_signature(text: str) -> Signature:
    """'int __stdcall parse(void *ctx, unsigned int len, ...)' -> Signature. One function, no bodies, no function pointers."""
    s = " ".join(str(text).replace("\r", " ").replace("\n", " ").split())
    if not s:
        raise ParseError("empty signature")
    if len(s) > MAX_SIGNATURE_CHARS:
        raise ParseError(f"signature is longer than {MAX_SIGNATURE_CHARS} characters")
    if re.search(r"[;{}=#\"'`]", s):
        raise ParseError("write only the prototype, like 'int __stdcall name(void *ctx, uint len)' - no ';', body or values")
    lp, rp = s.find("("), s.rfind(")")
    if lp < 1 or rp < lp or s[rp + 1:].strip():
        raise ParseError("not a function prototype: expected 'return_type name(parameters)'")
    head, inner = s[:lp].strip(), s[lp + 1: rp].strip()
    if "(" in inner or ")" in inner:
        raise ParseError("function-pointer parameters are not supported here; use 'void *' for them")
    m = re.match(r"^(.*?)([A-Za-z_][\w:]*)$", head)
    if not m or not m.group(1).strip():
        raise ParseError("the prototype needs a return type before the name, e.g. 'void name(...)'")
    ret_text, name = m.group(1).strip(), m.group(2)
    if "::" in name:
        raise ParseError("give the plain function name; rename_function does not take Class:: either")
    if not NAME_RE.match(name):
        raise ParseError(f"{name!r} is not a valid function name")
    convention = None
    words = ret_text.split()
    keep = []
    for w in words:
        if w.lower() in CALLING_CONVENTIONS:
            convention = w.lower()
        else:
            keep.append(w)
    ret_text = " ".join(keep)
    if not ret_text:
        raise ParseError("the prototype needs a return type before the name, e.g. 'void name(...)'")
    ret = parse_type(ret_text)
    if ret.dims:
        raise ParseError("a function cannot return an array")
    params: list[Param] = []
    varargs = False
    if inner and inner.lower() != "void":
        pieces = [p.strip() for p in _split_top(inner, ",")]
        for i, piece in enumerate(pieces):
            if piece == "...":
                if i != len(pieces) - 1:
                    raise ParseError("'...' must be the last parameter")
                varargs = True
                continue
            if not piece:
                raise ParseError("empty parameter (stray comma?)")
            ttext, pname = _split_type_and_name(piece, "parameter")
            pt = parse_type(ttext)
            if pt.dims:  # an array parameter is really a pointer
                pt = TypeExpr(pt.base, pt.pointers + 1, [])
            if pname is not None and not NAME_RE.match(pname):
                raise ParseError(f"{pname!r} is not a valid parameter name")
            params.append(Param(pt, pname))
        if len(params) > MAX_PARAMS:
            raise ParseError(f"at most {MAX_PARAMS} parameters")
        names = [p.name for p in params if p.name]
        if len(names) != len(set(names)):
            raise ParseError("two parameters have the same name")
    return Signature(ret=ret, convention=convention, name=name, params=params, varargs=varargs)


def format_signature(sig: Signature) -> str:
    parts = [p.type.text() + (f" {p.name}" if p.name else "") for p in sig.params] + (["..."] if sig.varargs else [])
    cc = f" {sig.convention}" if sig.convention else ""
    return f"{sig.ret.text()}{cc} {sig.name}({', '.join(parts) if parts else 'void'})"


def parse_fields(spec: str) -> list[FieldDecl]:
    """'uint magic; char name[16]; @0x40 void *next;' -> field declarations (a field follows the previous one unless @offset)."""
    text = str(spec).replace("\r", "\n")
    text = re.sub(r"//[^\n]*", "", text)
    if len(text) > 6000:
        raise ParseError("the field list is too long")
    out: list[FieldDecl] = []
    for raw in re.split(r"[;\n]", text):
        decl = raw.strip()
        if not decl:
            continue
        if re.search(r"[{}()=#\"'`]", decl):
            raise ParseError(f"{decl!r}: write plain 'type name' fields, e.g. 'uint magic; char name[16]'")
        offset = None
        m = re.match(r"^@\s*(0[xX][0-9a-fA-F]+|\d+)\s+(.*)$", decl)
        if m:
            offset, decl = int(m.group(1), 0), m.group(2).strip()
        m = re.match(r"^(.*?[\s\*])([A-Za-z_]\w*)((?:\[\d+\])*)$", " ".join(decl.split()))
        if not m or not m.group(1).strip():
            raise ParseError(f"{raw.strip()!r}: expected 'type name' (and optionally [N] after the name, @offset before)")
        ttext, name, arr = m.group(1).strip(), m.group(2), m.group(3)
        if name.lower() in _BASE_KEYWORDS or name.lower() in _INT_SIZED or ttext.split()[-1].lower() in ("struct", "union", "enum"):
            raise ParseError(f"{raw.strip()!r}: a field needs a name after its type")
        if not NAME_RE.match(name):
            raise ParseError(f"{name!r} is not a valid field name")
        ftype = parse_type(ttext + arr)
        out.append(FieldDecl(offset, ftype, name))
    if not out:
        raise ParseError("no fields given")
    if len(out) > MAX_FIELDS:
        raise ParseError(f"at most {MAX_FIELDS} fields")
    names = [f.name for f in out]
    if len(names) != len(set(names)):
        dup = next(n for n in names if names.count(n) > 1)
        raise ParseError(f"two fields are called {dup!r}")
    return out


def layout_fields(decls: list[FieldDecl], length_of, size: int | None = None) -> tuple[list[Placed], int]:
    """Give each field an offset (packed, no padding, unless @offset says otherwise) and return (fields, total size).

    ``length_of(type_expr)`` returns the size in bytes of ONE element (a pointer counts as pointers, an array element is
    the base type); it raises ParseError for a type that cannot be placed. ``size`` makes the struct at least that big."""
    placed: list[Placed] = []
    cursor = 0
    for d in decls:
        elem = length_of(d.type)
        if elem <= 0:
            raise ParseError(f"field {d.name!r} has a zero-size type")
        count = 1
        for dim in d.type.dims:
            count *= dim
        length = elem * count
        off = cursor if d.offset is None else d.offset
        if off < cursor and d.offset is not None:
            prev = placed[-1] if placed else None
            raise ParseError(f"field {d.name!r} at offset {off:#x} overlaps {prev.name!r}" if prev else f"bad offset for {d.name!r}")
        if off + length > (1 << 24):
            raise ParseError("the structure would be larger than 16 MB")
        placed.append(Placed(off, length, d.type, d.name))
        cursor = off + length
    total = max(cursor, size or 0)
    if size is not None and cursor > size:
        raise ParseError(f"the fields need {cursor} bytes but size={size}")
    return placed, max(total, 1)
