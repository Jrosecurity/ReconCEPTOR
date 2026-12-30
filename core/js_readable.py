"""JS text as the analysis should see it: modules out of eval("..."), strings out of the tables of obfuscators.

Nothing is executed. The tables of javascript-obfuscator (obfuscator.io) are decoded here the way its own decoder
does it: a list of strings, rotated until a checksum fits, read by `decode(index - offset[, key])`, plain, base64 or RC4.
"""
import ast
import base64
import hashlib
import json
import re
import threading
from collections import OrderedDict
from urllib.parse import unquote

from core.js_parse import plain_escapes, unescape

_EVAL_MODULE = re.compile(
    r"""\beval\(\s*(?:[\w$.]{1,60}\(\s*)?("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')\s*\)?\s*\)""", re.S)
_NAME = r"[A-Za-z_$][\w$]*"
_NUM = re.compile(r"0[xX][0-9a-fA-F]+|\d+(?:\.\d+)?(?:[eE][+-]?\d+)?")
_STR = re.compile(r""""(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'""", re.S)
_ALPHABET = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/="
_STANDARD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
_ARRAY_FN = re.compile(rf"function\s+({_NAME})\s*\(\s*\)\s*\{{\s*(?:const|let|var)\s+({_NAME})\s*=\s*\[")
_ARRAY_VAR = re.compile(rf"(?:const|let|var)\s+({_NAME})\s*=\s*\[(?=\s*['\"])")
_FN = re.compile(rf"function\s+({_NAME})\s*\(([^()]*)\)\s*\{{|(?<![\w$.])({_NAME})\s*=\s*(?:function\s*(?:{_NAME})?\s*\(([^()]*)\)\s*\{{|\(?([\w$,\s]*)\)?\s*=>\s*\{{)")
_MAX_STRINGS = 60_000


_PACKED = re.compile(r"""\beval\(\s*function\s*\(p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*[dr]\s*\)""")
_PACK_ARGS = re.compile(r"""\}\s*\(\s*('(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*")\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*('(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*")"""
                        r"""\s*\.split\(\s*['"]\|['"]\s*\)[^()]{0,40}\)\s*\)""", re.S)
_ENCODED = re.compile(r"""(?:\bnew\s+)?\b(?:eval|Function|setTimeout)\(\s*(?:(?:window|self)\.)?(atob|unescape|decodeURIComponent)\(\s*("[^"\\\n]*"|'[^'\\\n]*')\s*\)\s*(?:,\s*\d+\s*)?\)""")
_DIGITS = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"


def _unpack(text):
    """Dean Edwards' packer: eval(function(p,a,c,k,e,d){...}('0 1=2', 62, 3, 'var|x|y'.split('|')))"""
    out, i = [], 0
    for m in _PACKED.finditer(text):
        a = _PACK_ARGS.search(text, m.end(), m.end() + 4_000_000) if m.start() >= i else None
        if not a or not 2 <= int(a.group(2)) <= 95 or a.start() - m.end() > 3000:
            continue
        base, words = int(a.group(2)), unescape(a.group(4)[1:-1]).split("|")

        def word(w):
            n = 0
            for c in w.group(0):
                d = _DIGITS.find(c)
                if not 0 <= d < base:
                    return w.group(0)
                n = n * base + d
            return words[n] if n < len(words) and words[n] else w.group(0)
        code = unescape(a.group(1)[1:-1])
        if base <= 62:
            out += [text[i:m.start()], "{", re.sub(r"\b\w+\b", word, code), "\n}"]
            i = a.end()
    return "".join(out) + text[i:]


def _decode_code(m):
    text = m.group(2)[1:-1]
    try:
        code = base64.b64decode(text + "=" * (-len(text) % 4), validate=True).decode("utf-8") if m.group(1) == "atob" else unquote(text)
    except ValueError:
        return m.group(0)
    return "{" + code + "\n}" if len(code) > 8 else m.group(0)


def unwrap_eval_modules(text):
    """Code that is shipped as a string: webpack devtool "eval*", packed scripts, eval(atob("..."))."""
    for _ in range(3):              # packed twice is not rare
        new = _unpack(_ENCODED.sub(_decode_code, text)) if "(atob(" in text or "unescape(" in text or "ecodeURIComponent(" in text or "p,a,c,k" in text else text
        if new == text:
            break
        text = new
    if "eval(" not in text:
        return text

    def _open(m):
        code = m.group(1)[1:-1]
        if len(code) < 40:
            return m.group(0)
        code = re.sub(r"//[#@] sourceMappingURL=data:\S+", "", unescape(code))
        return "{" + code + "\n}"
    return _EVAL_MODULE.sub(_open, text)


def _skip(s, i):
    """End of the string, template or comment that starts at i, or i."""
    if s[i] in "\"'":
        m = _STR.match(s, i)
        return m.end() if m else i + 1
    if s[i] == "`":
        j = i + 1
        while j < len(s) and s[j] != "`":
            j += 2 if s[j] == "\\" else 1
        return j + 1
    return i


def _close(s, i, limit=2_000_000):
    """Position of the bracket that closes the one at i, or -1."""
    depth, end = 0, min(len(s), i + limit)
    while i < end:
        c = s[i]
        if c in "\"'`":
            i = _skip(s, i)
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if not depth:
                return i
        i += 1
    return -1


def _split(s):
    """The arguments of a call as text."""
    out, start, i, depth = [], 0, 0, 0
    while i < len(s):
        c = s[i]
        if c in "\"'`":
            i = _skip(s, i)
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == "," and not depth:
            out.append(s[start:i])
            start = i + 1
        i += 1
    return out + [s[start:]] if s.strip() else []


class _Unknown(Exception):
    pass


def _value(text, names, tables):
    """A constant expression of numbers, one string, parameters and numeric members of constant objects."""
    text = text.strip()
    m = _STR.fullmatch(text)
    if m:
        return unescape(text[1:-1])
    if text in names:
        return names[text]
    if len(text) > 6000 or not text:
        raise _Unknown

    def name(m):
        w = m.group(0)
        if _NUM.fullmatch(w):
            return str(int(w, 16)) if w[:2].lower() == "0x" else w
        obj, _, key = w.partition(".")
        v = tables.get(obj, {}).get(key) if key else names.get(w)
        if not isinstance(v, (int, float)):
            raise _Unknown
        return f"({v})"
    text = re.sub(rf"({_NAME})\[\s*(['\"])({_NAME})\2\s*\]", r"\1.\3", text)
    text = re.sub(rf"0[xX][0-9a-fA-F]+|\d+(?:\.\d+)?|{_NAME}(?:\.{_NAME})?", name, text)
    if not re.fullmatch(r"[\d.\s+\-*/%()]+", text):
        raise _Unknown
    try:
        return _arith(ast.parse(re.sub(r"\s+", " ", text), mode="eval").body)
    except (SyntaxError, ValueError, ZeroDivisionError, RecursionError, MemoryError):
        raise _Unknown


def _arith(n):
    if isinstance(n, ast.Constant) and isinstance(n.value, (int, float)):
        return n.value
    if isinstance(n, ast.UnaryOp) and isinstance(n.op, (ast.UAdd, ast.USub)):
        v = _arith(n.operand)
        return -v if isinstance(n.op, ast.USub) else v
    if isinstance(n, ast.BinOp):
        a, b = _arith(n.left), _arith(n.right)
        if isinstance(n.op, ast.Add):
            return a + b
        if isinstance(n.op, ast.Sub):
            return a - b
        if isinstance(n.op, ast.Mult):
            return a * b
        if isinstance(n.op, ast.Div):
            return a / b
        if isinstance(n.op, ast.Mod):
            return a - b * int(a / b)
    raise _Unknown


def _b64(s, standard):
    s = (s if standard else s.translate(str.maketrans(_ALPHABET, _STANDARD))).rstrip("=")
    if len(s) % 4 == 1:
        raise _Unknown
    try:
        return base64.b64decode(s + "=" * (-len(s) % 4), validate=True).decode("utf-8")
    except ValueError:
        raise _Unknown


def _rc4(data, key):
    box, j, out = list(range(256)), 0, []
    for i in range(256):
        j = (j + box[i] + ord(key[i % len(key)])) % 256
        box[i], box[j] = box[j], box[i]
    i = j = 0
    for c in data:
        i = (i + 1) % 256
        j = (j + box[i]) % 256
        box[i], box[j] = box[j], box[i]
        out.append(chr(ord(c) ^ box[(box[i] + box[j]) % 256]))
    return "".join(out)


def _parse_int(s):
    m = re.match(r"\s*([+-]?\d+)", s)
    if not m:
        raise _Unknown          # NaN: the checksum cannot fit
    return int(m.group(1))


class _Table:
    """One list of strings and the functions that read it."""

    def __init__(self, blob, name, strings, start, end):
        self.name, self.strings, self.span = name, strings, (start, end)
        self.decoders, self.memo = {}, {}

    def read(self, how, index, key=None):
        k = (how[1], index, key)
        if k not in self.memo:
            i = index - how[0]
            if i != int(i) or not 0 <= i < len(self.strings):
                raise _Unknown
            s = self.strings[int(i)]
            if how[1] != "plain":
                s = _b64(s, how[1][:4] == "std-")
            if how[1][-3:] == "rc4":
                if not key:
                    raise _Unknown
                s = _rc4(s, key)
            self.memo[k] = s
        return self.memo[k]


def _strings_at(blob, i):
    """The list of string literals whose "[" is at i: (strings, end) or None. Split strings ('a'+'b') are joined."""
    end = _close(blob, i, 8_000_000)
    if end < 0:
        return None
    out = []
    for part in _split(blob[i + 1:end]):
        pieces = _STR.findall(part)
        if not pieces or _STR.sub("", part).strip(" \n\t+"):
            return None
        out.append("".join(unescape(p[1:-1]) for p in pieces))
        if len(out) > _MAX_STRINGS:
            return None
    return out, end


def _tables(blob):
    for m in _ARRAY_FN.finditer(blob):
        got = _strings_at(blob, m.end() - 1)
        if got and len(got[0]) > 1 and re.match(rf"[^{{}}]{{0,40}}\b{re.escape(m.group(1))}\s*=\s*function\s*\(\s*\)\s*\{{\s*return\s+{re.escape(m.group(2))}\b", blob[got[1] + 1:got[1] + 200]):
            yield _Table(blob, m.group(1), got[0], m.start(), _close(blob, blob.index("{", m.start()), 8_000_000) + 1)
    for m in _ARRAY_VAR.finditer(blob):
        # version 0 to 2: var list = [...]; (function (list, n) {...}(list, 0x1f4)); var decode = function (i, key) {i = i - 0x0; var s = list[i]; ...}
        if re.search(rf"=\s*{re.escape(m.group(1))}\[{_NAME}\]", blob):
            got = _strings_at(blob, m.end() - 1)
            if got and len(got[0]) > 1:
                yield _Table(blob, m.group(1), got[0], m.start(), got[1] + 1)


def _find_decoders(blob, table):
    call = re.escape(table.name)
    reads = re.compile(rf"=\s*{call}\s*\(\s*\)|=\s*{call}\[{_NAME}\]")
    for m in _FN.finditer(blob):
        name = m.group(1) or m.group(3)
        params = [p.strip() for p in (m.group(2) or m.group(4) or m.group(5) or "").split(",")]
        if name == table.name or len(params) not in (1, 2):
            continue
        end = _close(blob, blob.index("{", m.end() - 1), 20_000)
        body = blob[m.end():end] if end > 0 else ""
        if not reads.search(body) or "while(!![])" in body or "while (true)" in body:
            continue
        off = re.search(rf"({_NAME})\s*=\s*\1\s*-\s*(\(?[^;,}}]{{1,200}})[;,]", body)
        if not off:
            continue
        try:
            shift = _value(off.group(2), {}, {})
        except _Unknown:
            continue
        kind = "plain"
        if _ALPHABET in body or _STANDARD in body or "atob(" in body:
            kind = "rc4" if re.search(r"%\s*\(?\s*256\b", body) and body.count("charCodeAt") > 1 else "b64"
            if _ALPHABET not in body:
                kind = "std-" + kind
        table.decoders[name] = (shift, kind)
        yield m.start(), end + 1


_CONST_OBJ = re.compile(rf"(?<![\w$.])({_NAME})\s*=\s*\{{((?:\s*['\"]?{_NAME}['\"]?\s*:\s*-?(?:0[xX][0-9a-fA-F]+|\d+)\s*,?)+)\}}")


def _readers(blob, table):
    """{name: how to read a call of it}: the decoders, their other names and the small functions around them."""
    out = {n: ("dec", d) for n, d in table.decoders.items()}
    count = {}
    for m in re.finditer(rf"(?<![\w$.])({_NAME})\s*=(?![=>])|function\s+({_NAME})\s*\(", blob):
        count[m.group(1) or m.group(2)] = count.get(m.group(1) or m.group(2), 0) + 1
    alias = re.compile(rf"(?<![\w$.])({_NAME})\s*=\s*({_NAME})(?=\s*[,;)}}\n])")
    around = re.compile(rf"(?:function\s+({_NAME})\s*\(([\w$,\s]*)\)|(?<![\w$.])({_NAME})\s*=\s*(?:function\s*\(([\w$,\s]*)\)|\(([\w$,\s]*)\)\s*=>))"
                        rf"\s*\{{\s*return\s+({_NAME})\s*\(([^{{}};]*)\)\s*;?\s*\}}")
    found = [("a", m.group(1), m.group(2), None, None) for m in alias.finditer(blob)]
    found += [("w", m.group(1) or m.group(3), m.group(6), [p.strip() for p in (m.group(2) or m.group(4) or m.group(5) or "").split(",")], _split(m.group(7)))
              for m in around.finditer(blob)]
    for _ in range(12):
        new = 0
        for kind, name, of, params, args in found:
            # A name with two meanings (short names are used again in every function) cannot be read safely.
            if name in out or of not in out or count.get(name, 0) != 1:
                continue
            out[name] = out[of] if kind == "a" else ("fn", params, args, of)
            new += 1
        if not new:
            break
    return out


def _call(table, readers, tables, name, args, depth=0):
    how = readers[name]
    if how[0] == "dec":
        if not args or not isinstance(args[0], (int, float, str)):
            raise _Unknown
        index = args[0]
        if isinstance(index, str):
            index = int(index, 16) if re.fullmatch(r"0x[0-9a-fA-F]+", index) else _parse_int(index)
        return table.read(how[1], index, args[1] if len(args) > 1 and isinstance(args[1], str) else None)
    if depth > 8:
        raise _Unknown
    names = {p: a for p, a in zip(how[1], args) if a is not None}
    return _call(table, readers, tables, how[3], [_quiet(x, names, tables) for x in how[2]], depth + 1)


def _quiet(text, names, tables):
    try:
        return _value(text, names, tables)
    except _Unknown:
        return None


def _checksum(blob, table, readers, tables):
    """(expression with parseInt(...), target) of the loop that turns the list until its checksum fits, or None"""
    for m in re.finditer(rf"\}}\s*\)?\s*\(\s*{re.escape(table.name)}\s*,", blob):
        close = _close(blob, blob.index("(", m.start()), 2000)
        start = max(blob.rfind("(function", 0, m.start()), blob.rfind("!function", 0, m.start()))
        body = blob[start:m.start()]
        if close < 0 or start < 0 or len(body) > 20_000:
            continue
        target = _quiet(_split(blob[blob.index("(", m.start()) + 1:close])[1], {}, tables)
        expr = re.search(rf"(?:const|let|var)\s+({_NAME})\s*=\s*([^;]*?parseInt\([^;]*);", body)
        if target is not None and expr:
            return expr.group(2), target
        if target is not None and re.search(r"while\s*\(\s*--", body):       # version 0 to 2: a fixed number of turns
            return None, target
    return None


def _turn(blob, table, readers, tables):
    found = _checksum(blob, table, readers, tables)
    if not found:
        return
    expr, target = found
    if expr is None:
        k = int(target) % len(table.strings)
        table.strings = table.strings[k:] + table.strings[:k]
        return
    calls, text, i = [], "", 0
    for m in re.finditer(r"parseInt\(", expr):
        end = _close(expr, m.end() - 1)
        inner = re.match(rf"\s*({_NAME})\s*\(", expr[m.end():end])
        if end < 0 or not inner or inner.group(1) not in readers:
            return
        args = expr[m.end() + inner.end():expr.rindex(")", 0, end)]
        calls.append((inner.group(1), [_quiet(a, {}, tables) for a in _split(args)]))
        text += expr[i:m.start()] + f"(P{len(calls) - 1})"
        i = end + 1
    text += expr[i:]
    first = table.strings
    for k in range(len(first)):
        table.strings, table.memo = first[k:] + first[:k], {}
        try:
            nums = {f"P{n}": _parse_int(_call(table, readers, tables, name, args)) for n, (name, args) in enumerate(calls)}
            if _value(text, nums, tables) == target:
                return
        except _Unknown:
            continue
    table.strings, table.memo, table.decoders = first, {}, {}           # not understood: leave the file as it is


_WORD = re.compile(rf"({_NAME})\s*\(")
_NOT_BEFORE_INDEX = re.compile(r"(?:^|[^\w$.])(?:return|case|in|of|typeof|delete|void|new|throw|else|do|yield|await|default)\s*$")


def decode_string_tables(blob):
    """The code with every readable call of a string decoder replaced by its string."""
    if "push" not in blob and "=function(){return" not in blob or not re.search(r"0x[0-9a-f]", blob):
        return blob
    changed = False
    if not (_ARRAY_FN.search(blob) or _ARRAY_VAR.search(blob)):
        return blob
    before, blob = blob, tidy(blob)             # the decoder itself is written in pieces: 'abcde'+'fghij', 0x1f+-0x3
    for table in list(_tables(blob))[:20]:
        spans = list(_find_decoders(blob, table))
        if not spans:
            continue
        tables = {}
        for m in _CONST_OBJ.finditer(blob):
            tables[m.group(1)] = {} if m.group(1) in tables else {
                k: int(v, 16) if v[:2].lower() == "0x" else int(v) for k, v in re.findall(rf"({_NAME})['\"]?\s*:\s*(0[xX][0-9a-fA-F]+|\d+)", m.group(2))}
        readers = _readers(blob, table)
        _turn(blob, table, readers, tables)
        if not table.decoders:
            continue
        out, i = [], 0
        for m in _WORD.finditer(blob):
            if m.start() < i or m.group(1) not in readers or blob[m.start() - 1:m.start()] in (".", "$") or blob[max(0, m.start() - 9):m.start()].endswith("function "):
                continue
            end = _close(blob, m.end() - 1, 5000)
            if end < 0:
                continue
            try:
                s = _call(table, readers, tables, m.group(1), [_quiet(a, {}, tables) for a in _split(blob[m.end():end])])
            except _Unknown:
                continue
            out.append(blob[i:m.start()] + json.dumps(s))
            i = end + 1
        if out:
            blob, changed = "".join(out) + blob[i:], True
    return _restore_objects(tidy(blob)) if changed else before


_EMPTY_OBJ = re.compile(rf"(?<![\w$.])({_NAME})\s*=\s*\{{\}}\s*([;,])\s*(?=\1\.)")
_TEXT_MEMBER = re.compile(rf'"({_NAME})"\s*:\s*("(?:[^"\\\n]|\\.)*")(?=\s*[,}}])')

def _restore_objects(blob):
    """"transformObjectKeys" fills objects line by line, "controlFlowFlattening" moves the texts of a function into an object."""
    out, i = [], 0
    for m in _EMPTY_OBJ.finditer(blob):                 # a={};a.x="/y";a.z=1; -> a={"x":"/y","z":1};
        if m.start() < i:
            continue
        name, end, at, parts = m.group(1), m.group(2), m.end(), []
        first = re.compile(rf"{re.escape(name)}\.({_NAME})\s*=(?!=)")
        while len(parts) < 500:
            k = first.match(blob, at)
            if not k:
                break
            j = k.end()
            while j < len(blob) and blob[j] not in ";," and j - k.end() < 20_000:
                if blob[j] in "\"'`":
                    j = _skip(blob, j)
                elif blob[j] in "([{":
                    j = _close(blob, j, 20_000) + 1
                    if not j:
                        break
                elif blob[j] in ")]}":
                    break
                else:
                    j += 1
            if not j or j >= len(blob) or blob[j] != end or re.search(rf"(?<![\w$]){re.escape(name)}(?![\w$])", blob[k.end():j]):
                break
            parts.append(f'"{k.group(1)}":{blob[k.end():j]}')
            at = j + 1
        if parts:
            out.append(blob[i:m.start()] + name + "={" + ",".join(parts) + "}" + end)
            i = at
    blob = "".join(out) + blob[i:]
    count, texts = {}, {}
    for m in re.finditer(r"(?<![\w$.])(_0x[0-9a-f]+)\s*=(?!=)\s*(\{)?", blob):
        count[m.group(1)] = count.get(m.group(1), 0) + 1
        end = _close(blob, m.end() - 1, 200_000) if m.group(2) else -1
        if end > 0:
            texts[m.group(1)] = dict(_TEXT_MEMBER.findall(blob, m.end(), end))
    texts = {n: t for n, t in texts.items() if t and count[n] == 1}
    if not texts:
        return blob
    return re.sub(rf"(?<![\w$.])(_0x[0-9a-f]+)\.({_NAME})(?![\w$])(?!\s*(?:=(?!=)|\+\+|--|[+\-*/|&]=))",
                  lambda m: texts.get(m.group(1), {}).get(m.group(2)) or m.group(0), blob)


_SUM = re.compile(r"(?<=[(,=\[?:<>])((?:\s*-?\s*\d+(?:\.\d+)?\s*[+\-*])+\s*-?\s*\d+(?:\.\d+)?)(?=\s*[),;\]:}?])")

def _add_up(m):
    if m.string[m.end():m.end() + 1] == "]" and re.fullmatch(r"\d-\d", m.group(1)):        # /[0-9]/
        return m.group(0)
    try:
        v = _arith(ast.parse(m.group(1).strip(), mode="eval").body)
        return str(int(v)) if v == int(v) else m.group(0)
    except (_Unknown, SyntaxError, ValueError, OverflowError):
        return m.group(0)

_TOKENS = re.compile(r"""(?P<s>"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*')|(?P<t>`)|(?P<x>(?<![\w$.])0[xX][0-9a-fA-F]+\b)""", re.S)
_QUOTED = r'"[^"\\\n]*(?:\\.[^"\\\n]*)*"'
# Every string is consumed, added or not: starting again at each \" inside a long one took seconds.
_ADDED = re.compile(rf'{_QUOTED}(?:\s*\+\s*{_QUOTED}(?!\s*[.(\[]))*', re.S)
_PLUS = re.compile(rf'({_QUOTED})\s*\+?\s*', re.S)
_MEMBER = re.compile(rf'(?<=[\w$)\]"])\[("{_NAME}")\]')


def tidy(blob):
    """Obfuscators write a["b"] for a.b, 0x2f for 47 and 'a'+'b' for 'ab'."""
    out, code, i = [], [], 0            # sums are added up between the strings, never inside
    for m in _TOKENS.finditer(blob):
        if m.start() < i:
            continue
        code.append(blob[i:m.start()])
        i = m.end()
        if m.group("x"):
            code.append(str(int(m.group(0), 16)))
            continue
        out.append(_SUM.sub(_add_up, "".join(code)))
        code = []
        if m.group("t"):
            i = _skip(blob, m.start())
            out.append(blob[m.start():i])
        else:
            out.append(json.dumps(unescape(m.group(0)[1:-1]), ensure_ascii=False).replace("\u2028", "\\u2028").replace("\u2029", "\\u2029"))
    blob = "".join(out) + _SUM.sub(_add_up, "".join(code) + blob[i:])
    blob = _ADDED.sub(lambda m: '"' + "".join(x[1:-1] for x in _PLUS.findall(m.group(0))) + '"', blob)
    return _MEMBER.sub(lambda m: m.group(0) if _NOT_BEFORE_INDEX.search(blob[max(0, m.start() - 12):m.start()]) else "." + m.group(1)[1:-1], blob)


_CACHE, _LOCK = OrderedDict(), threading.Lock()


def readable(content):
    """What the analysis reads instead of the file. The stages ask for the same files one after the other."""
    if not content:
        return ""
    if "eval(" not in content and "0x" not in content and "(atob(" not in content:
        return plain_escapes(content)
    key = hashlib.blake2b(content.encode("utf-8", "replace"), digest_size=16).digest()
    with _LOCK:
        if key in _CACHE:
            _CACHE.move_to_end(key)
            return _CACHE[key]
    text = unwrap_eval_modules(content)
    try:
        text = decode_string_tables(text)
    except Exception:
        from core.logger import log_exception
        log_exception("js_readable: string table not decoded, the file is analysed as it is")
    text = plain_escapes(text)
    with _LOCK:
        _CACHE[key] = text
        while len(_CACHE) > 1 and sum(map(len, _CACHE.values())) > 60_000_000:
            _CACHE.popitem(last=False)
    return text


_LEFT_CALL = re.compile(r"\b_0x[0-9a-f]{2,}\(\s*(?:-?\s*(?:0x[0-9a-f]+|\d+)|['\"])", re.I)         # _0x4f2a(0x1b3)
_LEFT_KEY = re.compile(r"\[\s*[\w$]{1,12}\(\s*-?\s*(?:0x[0-9a-f]+|\d+)\s*(?:,[^()\[\]]{0,24})?\)\s*\]", re.I)   # x[a(271)]
_RUNS_TEXT = re.compile(r"(?<![\w$.])(?:eval|Function|execScript)\s*\(|\.constructor\s*\(|\[\s*['\"]constructor['\"]\s*\]\s*\(")
_LONG_TEXT = re.compile(r"\"((?:[^\"\\\n]|\\.){1500,})\"|'((?:[^'\\\n]|\\.){1500,})'|`((?:[^`\\]|\\.){1500,})`")


def unreadable(content):
    """Why the addresses in this file cannot be read, or "": "symbols" (JSFuck, AAEncode), "strings" (the strings come from a
    decoder that readable() does not know) or "packed" (the code itself is a coded text that runs through eval)."""
    if not content or len(content) < 1000:
        return ""
    if "\uff9f\u03c9\uff9f" in content or sum(map(str.isalnum, content[:200_000])) < 0.12 * len(content[:200_000]):
        return "symbols"
    blob = readable(content)
    size = len(blob) / 1000
    for left in (_LEFT_CALL, _LEFT_KEY):
        n = sum(1 for _ in left.finditer(blob))
        if n >= 15 and n / size >= 1.5:
            return "strings"
    if _RUNS_TEXT.search(blob):
        coded = [t for m in _LONG_TEXT.finditer(blob) if (t := m[1] or m[2] or m[3]) and t.count(" ") < len(t) / 60]
        if sum(map(len, coded)) >= 0.8 * len(blob):         # the rest is the small decoder; tables of ordinary libraries are less
            return "packed"
    return ""
