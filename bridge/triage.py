"""Deterministic triage helpers: API categories, dangerous-call rules, constant presets, pattern parsing.

Pure Python (no Ghidra). The rules here are heuristics for pointing a reader (or a model) at code worth reading; they do
not prove a bug. Everything works on names and on decompiler text, both of which come from the analysed binary.
"""

from __future__ import annotations

import math
import re
from collections import Counter

# ---- API names ---------------------------------------------------------------------------------------------------------


def normalize_api_name(name: str) -> str:
    """'_imp__lstrcpyA@8' / '__imp_strcpy' / '_strcpy' -> 'lstrcpya' / 'strcpy' / 'strcpy' (lower case, undecorated)."""
    n = name.strip().lower()
    for prefix in ("__imp_", "_imp__", "imp_"):
        if n.startswith(prefix):
            n = n[len(prefix):]
            break
    n = n.lstrip("_")
    n = re.sub(r"@\d+$", "", n)  # stdcall decoration
    return n


def _variants(name: str) -> tuple[str, ...]:
    """The normalised name, and without a trailing A/W (ANSI/wide) or Ex."""
    n = normalize_api_name(name)
    out = [n]
    if len(n) > 3 and n[-1] in "aw":
        out.append(n[:-1])
    if n.endswith("exa") or n.endswith("exw"):
        out.append(n[:-3])
    elif n.endswith("ex"):
        out.append(n[:-2])
    return tuple(out)


# category -> (exact names, prefixes), all on normalised names
_CATEGORIES: dict[str, tuple[frozenset, tuple]] = {
    "file": (frozenset({"fopen", "fread", "fwrite", "fclose", "fgets", "fputs", "open", "read", "write", "close", "unlink", "remove",
                        "rename", "stat", "mkdir", "rmdir", "opendir", "readdir", "wfopen", "sopen"}),
             ("createfile", "readfile", "writefile", "deletefile", "movefile", "copyfile", "replacefile", "findfirstfile",
              "findnextfile", "getfileattributes", "setfileattributes", "getfilesize", "setfilepointer", "setendoffile",
              "flushfilebuffers", "createdirectory", "removedirectory", "gettemp", "getfullpathname", "getmodulefilename",
              "getwindowsdirectory", "getsystemdirectory", "ntcreatefile", "ntreadfile", "ntwritefile", "ntopenfile",
              "zwcreatefile", "zwreadfile", "zwwritefile", "zwopenfile", "mapviewoffile", "unmapviewoffile", "shgetfolderpath",
              "shgetknownfolderpath", "pathcombine", "pathappend")),
    "registry": (frozenset(), ("regopen", "regcreate", "regquery", "regset", "regdelete", "regenum", "regclose", "regget",
                               "regsave", "regload", "regnotify", "ntopenkey", "ntquerykey", "ntsetvaluekey", "ntcreatekey",
                               "zwopenkey", "zwquerykey", "zwsetvaluekey", "zwcreatekey", "shgetvalue", "shsetvalue")),
    "network": (frozenset({"socket", "connect", "bind", "listen", "accept", "send", "recv", "sendto", "recvfrom", "select",
                           "closesocket", "gethostbyname", "getaddrinfo", "inet_addr", "inet_ntoa", "htons", "ntohs", "wsastartup",
                           "wsacleanup", "wsasocket", "wsasend", "wsarecv", "wsaconnect"}),
                ("internet", "http", "winhttp", "urldownload", "urlopen", "dnsquery", "wsa", "getaddrinfo", "getnameinfo",
                 "gethostby", "wnet", "netuse", "netshare")),
    "process": (frozenset({"system", "popen", "winexec", "exit", "terminateprocess", "exitprocess", "fork", "execl", "execv",
                           "execve", "execvp", "execlp"}),
                ("createprocess", "shellexecute", "openprocess", "createthread", "createremotethread", "resumethread",
                 "suspendthread", "queueuserapc", "setthreadcontext", "getthreadcontext", "ntcreatethread", "ntcreateprocess",
                 "zwcreateprocess", "ntunmapviewofsection", "createtoolhelp32snapshot", "process32", "module32", "thread32",
                 "enumprocess", "openthread", "ntopenprocess", "zwopenprocess")),
    "memory": (frozenset({"malloc", "calloc", "realloc", "free", "alloca", "memcpy", "memmove", "memset", "memcmp", "memchr",
                          "mmap", "munmap", "mprotect", "copymemory", "movememory", "zeromemory", "fillmemory", "securezeromemory"}),
               ("virtualalloc", "virtualfree", "virtualprotect", "virtualquery", "heapalloc", "heaprealloc", "heapfree",
                "heapcreate", "localalloc", "localfree", "globalalloc", "globalfree", "globallock", "readprocessmemory",
                "writeprocessmemory", "ntallocatevirtualmemory", "ntprotectvirtualmemory", "ntwritevirtualmemory",
                "zwallocatevirtualmemory", "zwprotectvirtualmemory", "rtlcopymemory", "rtlmovememory", "rtlzeromemory",
                "rtlfillmemory", "exallocatepool", "exfreepool")),
    "crypto": (frozenset({"rand_bytes", "md5", "sha1", "sha256", "aes_encrypt", "aes_decrypt", "evp_digestinit"}),
               ("crypt", "bcrypt", "ncrypt", "cert", "evp_", "ssl_", "md5", "sha1", "sha256", "sha512", "aes_", "rc4", "des_",
                "rsa_", "hash", "rtlgenrandom", "bcryptgenrandom")),
    "library": (frozenset(), ("loadlibrary", "freelibrary", "getprocaddress", "getmodulehandle", "ldrloaddll", "ldrgetprocedure",
                              "dlopen", "dlsym", "ldrgetdllhandle")),
    "service/driver": (frozenset({"deviceiocontrol"}),
                       ("openscmanager", "createservice", "openservice", "startservice", "controlservice", "deleteservice",
                        "changeserviceconfig", "queryserviceconfig", "ntdeviceiocontrolfile", "zwdeviceiocontrolfile",
                        "ntloaddriver", "zwloaddriver", "iocreatedevice", "iocreatesymboliclink", "iocompleterequest",
                        "ntfscontrolfile")),
    "anti-debug": (frozenset({"isdebuggerpresent", "checkremotedebuggerpresent", "outputdebugstring", "debugbreak",
                              "ntqueryinformationprocess", "zwqueryinformationprocess", "ntsetinformationthread",
                              "ntqueryinformationthread"}),
                   ("ntsetinformationthread",)),
    "printing": (frozenset({"startdoc", "enddoc", "startpage", "endpage", "abortdoc", "escape", "extescape", "createdc",
                            "documentproperties", "devicecapabilities", "devquerydevicecaps", "createic"}),
                 ("openprinter", "closeprinter", "startdocprinter", "enddocprinter", "startpageprinter", "endpageprinter",
                  "writeprinter", "readprinter", "enumprinter", "getprinter", "setprinter", "addprinter", "deleteprinter",
                  "printerproperties", "advanceddocumentproperties", "getdefaultprinter", "setdefaultprinter", "getjob",
                  "setjob", "enumjobs", "addjob", "schedulejob", "enumforms", "getform", "addform", "drv")),
    "com/rpc": (frozenset(), ("cocreate", "coinitialize", "couninitialize", "cogetclassobject", "cogetobject", "cotaskmem",
                              "sysallocstring", "sysfreestring", "variantclear", "variantinit", "oleinitialize", "rpcbinding",
                              "rpcserver", "rpcstring", "ndrclient", "ndrserver", "ndrasync", "ndrmesg", "midl")),
    "string": (frozenset({"strlen", "strcmp", "stricmp", "strncmp", "strncmpi", "strchr", "strrchr", "strstr", "strtok", "strdup",
                          "wcslen", "wcscmp", "wcsicmp", "wcsstr", "atoi", "atol", "strtol", "strtoul", "itoa", "mbstowcs",
                          "wcstombs", "tolower", "toupper", "isalpha", "isdigit"}),
               ("lstr", "multibytetowidechar", "widechartomultibyte", "compare", "charupper", "charlower", "wsprintf",
                "strcpy", "strcat", "wcscpy", "wcscat", "sprintf", "snprintf", "sscanf")),
}
CATEGORY_NAMES = tuple(_CATEGORIES) + ("other",)


def categorize_import(name: str) -> str:
    """Which kind of behaviour an imported function name points at ('other' when it is none of the known kinds)."""
    variants = _variants(name)
    for category, (exact, prefixes) in _CATEGORIES.items():
        for v in variants:
            if v in exact:
                return category
    for category, (exact, prefixes) in _CATEGORIES.items():
        if prefixes and any(v.startswith(prefixes) for v in variants):
            return category
    return "other"


# ---- dangerous calls ---------------------------------------------------------------------------------------------------

# name -> (category, severity 1..3, note, size argument index, format argument index, source argument index)
# Indices are 0-based positions in the call.
Rule = tuple
DANGEROUS: dict[str, Rule] = {}


def _rules(category: str, severity: int, note: str, names: str, size: int | None = None, fmt: int | None = None,
           src: int | None = None) -> None:
    for n in names.split():
        DANGEROUS[n] = (category, severity, note, size, fmt, src)


_rules("unbounded-copy", 3, "copies until a NUL byte with no length limit", "strcpy wcscpy mbscpy lstrcpy stpcpy strcat wcscat lstrcat "
       "strcatbuff strcpyex", src=1)
_rules("unbounded-copy", 3, "reads a whole line/word into a buffer with no length limit", "gets getws")
_rules("format", 3, "formats into a buffer with no length limit", "sprintf wsprintf vsprintf vswprintf wvsprintf swprintf", fmt=1)
_rules("format", 2, "bounded, but may not NUL-terminate and the return value is easy to misuse", "snprintf vsnprintf", fmt=2)
_rules("format", 2, "format string; dangerous when it is not a constant", "printf wprintf vprintf", fmt=0)
_rules("format", 2, "format string; dangerous when it is not a constant", "fprintf fwprintf vfprintf", fmt=1)
_rules("sized-copy", 2, "copies a caller-chosen number of bytes; check the size against the destination", "memcpy memmove wmemcpy "
       "wmemmove copymemory movememory rtlcopymemory rtlmovememory", size=2)
_rules("sized-copy", 2, "bounded copy that does not always NUL-terminate; the size is easy to get wrong", "strncpy wcsncpy strncat "
       "wcsncat lstrcpyn", size=2)
_rules("input", 2, "scans text into buffers; %s without a width is unbounded", "scanf sscanf fscanf vsscanf wscanf swscanf")
_rules("input", 1, "data from outside; check how its length is used", "recv recvfrom readfile", size=2)
_rules("input", 1, "data from outside; check how its length is used", "fgets", size=1)
_rules("alloc", 1, "allocation size; check for integer overflow in the size arithmetic", "malloc alloca", size=0)
_rules("alloc", 1, "allocation size; check for integer overflow in the size arithmetic", "realloc localalloc globalalloc virtualalloc",
       size=1)
_rules("alloc", 1, "allocation size; check for integer overflow in the size arithmetic", "heapalloc", size=2)
_rules("exec", 3, "runs a command", "system popen winexec execl execv execve execvp execlp", )
_rules("exec", 2, "starts a program", "shellexecute createprocess createprocessasuser createprocesswithlogon")
_rules("load", 2, "loads a DLL by name; check for search-path hijacking", "loadlibrary loadlibraryex")
_rules("weak-random", 1, "not suitable for security decisions", "rand srand")
_rules("temp-file", 2, "predictable temporary file name", "mktemp tmpnam tempnam")

DANGEROUS_CATEGORIES = tuple(sorted({r[0] for r in DANGEROUS.values()}))


def dangerous_rule(name: str) -> tuple[str, Rule] | None:
    """(normalised name, rule) when the function name is a known risky API, else None."""
    for v in _variants(name):
        if v in DANGEROUS:
            return v, DANGEROUS[v]
    return None


def split_args(text: str) -> list[str]:
    """Split a call's argument text at top-level commas (not inside brackets or string/char literals)."""
    out, depth, cur, quote, esc = [], 0, [], "", False
    for ch in text:
        if quote:
            cur.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == quote:
                quote = ""
            continue
        if ch in "\"'":
            quote = ch
            cur.append(ch)
        elif ch in "([{":
            depth += 1
            cur.append(ch)
        elif ch in ")]}":
            depth -= 1
            cur.append(ch)
        elif ch == "," and depth == 0:
            out.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail or out:
        out.append(tail)
    return out


def find_calls(code: str, symbol: str, max_calls: int = 8) -> list[dict]:
    """Calls of ``symbol`` in decompiled text: [{"line": n, "text": line, "args": [..]}].

    A call that the decompiler wrapped over several lines is joined (up to 8 lines) so the arguments are complete."""
    rx = re.compile(r"(?<![\w.])" + re.escape(symbol) + r"\s*\(")
    lines = code.replace("\r", "").split("\n")
    out = []
    for i, line in enumerate(lines):
        m = rx.search(line)
        if not m:
            continue
        text, j = line[m.start():], i
        while text.count("(") > text.count(")") and j + 1 < len(lines) and j - i < 8:
            j += 1
            text += " " + lines[j].strip()
        depth, end = 0, None
        for k in range(text.index("("), len(text)):
            if text[k] == "(":
                depth += 1
            elif text[k] == ")":
                depth -= 1
                if depth == 0:
                    end = k
                    break
        inner = text[text.index("(") + 1: end if end is not None else len(text)]
        out.append({"line": i + 1, "text": line.strip(), "args": split_args(inner)})
        if len(out) >= max_calls:
            break
    return out


_NUM = re.compile(r"^\(?\s*(?:\(\s*[A-Za-z_][\w\s\*]*\)\s*)?(0x[0-9a-fA-F]+|\d+)[uUlL]*\s*\)?$")


def _literal_number(arg: str) -> int | None:
    m = _NUM.match(arg.strip())
    if not m:
        return None
    digits = m.group(1)
    return int(digits, 16) if digits[:2].lower() == "0x" else int(digits, 10)  # not base 0: '08' would raise


def _is_string_literal(arg: str) -> bool:
    a = arg.strip()
    a = re.sub(r"^\(\s*[A-Za-z_][\w\s\*]*\)\s*", "", a)  # a cast in front
    return a.startswith('"') or a.startswith('L"') or a.startswith("u8\"")


def assess_call(rule: Rule, args: list[str]) -> dict:
    """How worrying one call looks: {"risk": 0..3, "why": str}. 0 = looks fine, 3 = unbounded input to a buffer."""
    category, severity, note, size_i, fmt_i, src_i = rule
    risk, why = severity, []
    if size_i is not None and size_i < len(args):
        n = _literal_number(args[size_i])
        if n is not None:
            risk, why = max(0, severity - 1), [f"constant size {n}"]
        else:
            why = [f"size is not a constant ({_short(args[size_i])})"]
            if category == "alloc" and re.search(r"[*+<]|<<", args[size_i]):
                why.append("computed with arithmetic: check for overflow")
                risk += 1
            elif category == "alloc":
                risk = max(0, severity - 1)
            elif category == "sized-copy":
                risk += 1
    if category == "unbounded-copy" and src_i is not None and src_i < len(args) and _is_string_literal(args[src_i]):
        risk, why = 0, ["source is a string literal"]
    if fmt_i is not None and fmt_i < len(args):
        fmt = args[fmt_i]
        if (not _is_string_literal(fmt) and fmt_i + 1 < len(args) and _literal_number(fmt) is not None
                and _is_string_literal(args[fmt_i + 1])):
            # C99 swprintf(buf, count, fmt, ...): the second argument is the buffer size, so this call is bounded
            return {"risk": 0, "why": "constant format string with a size limit"}
        if not _is_string_literal(fmt):
            risk = 3
            why.append(f"format string is not a constant ({_short(fmt)})")
        elif severity >= 3:  # sprintf-like: the output buffer has no limit
            if re.search(r"%[lhw]*[sS]", fmt):
                risk = 3
                why.append("format has an unbounded %s into a buffer with no limit")
            else:
                risk = 2
                why.append("constant format, but the output buffer has no limit")
        else:
            risk = 0
            why.append("constant format string")
    if not why:
        why.append(note)
    return {"risk": min(risk, 3), "why": "; ".join(why)}


def _short(text: str, n: int = 40) -> str:
    t = " ".join(text.split())
    return t if len(t) <= n else t[: n - 3] + "..."


# ---- constants and byte patterns --------------------------------------------------------------------------------------

# preset -> {value: label}
CONSTANT_PRESETS: dict[str, dict[int, str]] = {
    "crypto": {
        0x67452301: "MD5/SHA-1 init A", 0xEFCDAB89: "MD5/SHA-1 init B", 0x98BADCFE: "MD5/SHA-1 init C", 0x10325476: "MD5/SHA-1 init D",
        0xC3D2E1F0: "SHA-1 init E", 0x5A827999: "SHA-1 K1", 0x6ED9EBA1: "SHA-1 K2", 0x8F1BBCDC: "SHA-1 K3", 0xCA62C1D6: "SHA-1 K4",
        0x6A09E667: "SHA-256 init H0", 0xBB67AE85: "SHA-256 init H1", 0x3C6EF372: "SHA-256 init H2", 0xA54FF53A: "SHA-256 init H3",
        0x510E527F: "SHA-256 init H4", 0x9B05688C: "SHA-256 init H5", 0x1F83D9AB: "SHA-256 init H6", 0x5BE0CD19: "SHA-256 init H7",
        0x428A2F98: "SHA-256 K0", 0x71374491: "SHA-256 K1", 0x6A09E667F3BCC908: "SHA-512 init H0", 0xBB67AE8584CAA73B: "SHA-512 init H1",
        0xD76AA478: "MD5 T[0]", 0xE8C7B756: "MD5 T[1]", 0x9E3779B9: "TEA/XTEA delta (or RC5/RC6 Q)", 0xB7E15163: "RC5/RC6 P",
        0x61707865: "ChaCha/Salsa 'expa'", 0x3320646E: "ChaCha/Salsa 'nd 3'", 0x79622D32: "ChaCha/Salsa '2-by'", 0x6B206574: "ChaCha/Salsa 'te k'",
        0xC66363A5: "AES Te0[0]", 0x243F6A88: "Blowfish P[0] / pi", 0x85A308D3: "Blowfish P[1] / pi",
        0xEDB88320: "CRC-32 (reflected polynomial)", 0x04C11DB7: "CRC-32 polynomial", 0x82F63B78: "CRC-32C (reflected polynomial)",
    },
    "hash": {
        0x811C9DC5: "FNV-1 32-bit offset basis", 0x01000193: "FNV-1 32-bit prime", 0xCBF29CE484222325: "FNV-1 64-bit offset basis",
        0x100000001B3: "FNV-1 64-bit prime", 0xCC9E2D51: "MurmurHash3 c1", 0x1B873593: "MurmurHash3 c2", 0x5BD1E995: "MurmurHash2 m",
        0xEDB88320: "CRC-32 (reflected polynomial)", 0x04C11DB7: "CRC-32 polynomial", 0x82F63B78: "CRC-32C (reflected polynomial)",
    },
    "prng": {
        0x9908B0DF: "Mersenne Twister matrix", 0x6C078965: "Mersenne Twister init multiplier", 0x9D2C5680: "Mersenne Twister tempering B",
        0xEFC60000: "Mersenne Twister tempering C", 0x41C64E6D: "glibc/MSVC-style LCG multiplier", 0x343FD: "MSVC rand() multiplier",
        0x269EC3: "MSVC rand() increment", 0x5851F42D4C957F2D: "PCG multiplier",
    },
}
CONSTANT_PRESETS["all"] = {k: v for d in CONSTANT_PRESETS.values() for k, v in d.items()}

# preset -> [(label, bytes)] for find_bytes
BYTE_PRESETS: dict[str, list[tuple[str, bytes]]] = {
    "crypto": [
        ("AES S-box", bytes.fromhex("637c777bf26b6fc5")),
        ("AES inverse S-box", bytes.fromhex("52096ad53036a538")),
        ("SHA-256 K table", bytes.fromhex("982f8a4291443771")),
        ("MD5 T table", bytes.fromhex("78a46ad756b7c7e8")),
        ("CRC-32 table", bytes.fromhex("0000000096300777")),
        ("Blowfish P/pi table", bytes.fromhex("886a3f24d308a385")),
        ("ChaCha/Salsa constant", b"expand 32-byte k"),
        ("Base64 alphabet", b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef"),
    ],
}


def parse_int(text: str) -> int:
    """'0x9e3779b9', '2654435769', '-1' -> int (negative values are taken as 64-bit two's complement)."""
    t = text.strip().replace("_", "")
    if re.fullmatch(r"-?\d+", t):
        v = int(t, 10)  # all digits is decimal, also with a leading zero ('010' is ten)
    else:
        try:
            v = int(t, 0)
        except ValueError:
            if re.fullmatch(r"[0-9a-fA-F]+", t):
                v = int(t, 16)  # a bare hex number such as 9e3779b9
            else:
                raise ValueError(f"not a number: {text!r}")
    if v < 0:
        v &= 0xFFFFFFFFFFFFFFFF
    if v > 0xFFFFFFFFFFFFFFFF:
        raise ValueError("the value does not fit in 64 bits")
    return v


def scalar_matches(raw_signed: int, bits: int, wanted: int) -> bool:
    """Does an operand of ``bits`` bits with this value equal ``wanted``? (wanted is compared at the operand's width)."""
    if bits <= 0 or bits > 64:
        bits = 64
    mask = (1 << bits) - 1
    return (raw_signed & mask) == (wanted & mask) and (wanted <= mask or wanted == (raw_signed & 0xFFFFFFFFFFFFFFFF))


_HEX_TOKEN = re.compile(r"^(?:0x)?([0-9a-fA-F]{2})$|^(\?{1,2}|\.{2}|\*{1,2})$")


def parse_hex_pattern(text: str) -> tuple[bytes, bytes]:
    """'de ad ?? be ef' -> (bytes, mask); a wildcard byte has mask 0x00. Raises ValueError when it cannot be understood."""
    t = text.strip()
    if not t:
        raise ValueError("empty pattern")
    if re.fullmatch(r"(?:[0-9a-fA-F]{2}|\?\?)+", t):  # 'deadbeef' or 'de??beef' without separators
        tokens = re.findall(r"[0-9a-fA-F]{2}|\?\?", t)
    else:
        tokens = [x for x in re.split(r"[\s,;:-]+", t) if x]
    data, mask = bytearray(), bytearray()
    for tok in tokens:
        m = _HEX_TOKEN.match(tok)
        if not m:
            raise ValueError(f"bad byte {tok!r}: write the pattern as hex bytes, e.g. 'de ad ?? be ef'")
        if m.group(1):
            data.append(int(m.group(1), 16))
            mask.append(0xFF)
        else:
            data.append(0)
            mask.append(0)
    if len(data) > 64:
        raise ValueError("a pattern can have at most 64 bytes")
    if sum(1 for x in mask if x) < 2:
        raise ValueError("give at least two exact bytes (a pattern of mostly wildcards matches everywhere)")
    return bytes(data), bytes(mask)


def compile_query(text: str) -> re.Pattern:
    """A case-insensitive literal search where '*' stands for 'anything' (at most 3 of them; no other pattern syntax)."""
    if not text.strip():
        raise ValueError("the query is empty")
    if text.count("*") > 3:
        raise ValueError("use at most 3 '*' wildcards")
    parts = [re.escape(p) for p in text.split("*")]
    return re.compile(".{0,200}?".join(parts), re.IGNORECASE)


def entropy(data: bytes) -> float:
    """Shannon entropy in bits per byte (0..8). Packed or encrypted data is close to 8."""
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())
