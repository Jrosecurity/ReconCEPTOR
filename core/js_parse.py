"""Small, dependency-free JS helpers shared by the JS modules.

Not a full JS parser. It understands exactly the constructs where regex guessing was wrong:
  * the chunk-filename expression webpack emits (evaluated, not guessed)
  * whether the right-hand side of a DOM sink is a constant
"""
import base64
import re

_TOK = re.compile(
    r"""\s+|/\*.*?\*/|//[^\n]*"""
    r"""|(?P<str>"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')"""
    r"""|(?P<tpl>`(?:[^`\\]|\\.)*`)"""
    r"""|(?P<num>\d+(?:\.\d+)?(?:[eE]\+?\d+)?)"""
    r"""|(?P<id>[A-Za-z_$][\w$]*)"""
    r"""|(?P<op>===|==|=>|\|\||[-+(){}\[\]?:,;.!=&|<>*/%])""", re.S)

_ESC = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v", "0": "\0"}


def unescape(s):
    def rep(m):
        g = m.group(1)
        if g[0] in "ux" and len(g) > 1:
            return chr(int(g[1:].strip("{}"), 16))
        return _ESC.get(g, g)
    try:
        return re.sub(r"\\(u\{[0-9a-fA-F]{1,6}\}|u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|.)", rep, s, flags=re.S)
    except (ValueError, OverflowError):
        return s


_ATOB = re.compile(r"""\batob\(\s*(['"`])([A-Za-z0-9+/]{6,2000}={0,2})\1\s*\)""")
_PLAIN = re.compile(r"(?<!\\)(\\\\?)(?:u00(2[fF6]|3[dD])|x(2[fF]))")


def _plain_atob(m):
    try:
        text = base64.b64decode(m.group(2) + "=" * (-len(m.group(2)) % 4)).decode("ascii")
    except ValueError:
        return m.group(0)
    return '"' + text + '"' if re.fullmatch(r"[ !#-&(-\[\]-_a-~]+", text) else m.group(0)


def plain_escapes(s):
    """\\u002F, \\x2F, \\u0026 and \\u003D (server-side JSON, Nuxt state, Go) as readable characters. A slash
    becomes \\/ so that a regex literal keeps its end. Also for JSON inside a string (\\\\u002F).
    atob("L2FwaQ==") becomes "/api"."""
    if "atob(" in s:
        s = _ATOB.sub(_plain_atob, s)
    if "\\u00" not in s and "\\x2" not in s:
        return s
    return _PLAIN.sub(lambda m: {"2f": "\\/" if len(m.group(1)) == 1 else "/", "26": "&",
                                 "3d": "="}[(m.group(2) or m.group(3)).lower()], s)


def num_key(s):
    """JS property name of a numeric literal: 4e3 -> '4000', 007-safe, 1.0 -> '1'."""
    f = float(s)
    if f in (float("inf"), float("-inf")):      # 1e999
        return "Infinity"
    return str(int(f)) if f == int(f) else repr(f)


class _Bad(Exception):
    pass


class _Tokens:
    def __init__(self, text, pos, limit):
        self.text, self.pos, self.end = text, pos, min(len(text), pos + limit)
        self.buf = []

    def peek(self, k=0):
        while len(self.buf) <= k:
            if self.pos >= self.end:
                self.buf.append(("eof", ""))
                continue
            m = _TOK.match(self.text, self.pos, self.end)
            if not m:
                raise _Bad()
            self.pos = m.end()
            if m.lastgroup:
                self.buf.append((m.lastgroup, m.group()))
        return self.buf[k]

    def next(self):
        t = self.peek()
        self.buf.pop(0)
        return t

    def take(self, op):
        if self.peek() == ("op", op):
            self.buf.pop(0)
            return True
        return False

    def need(self, op):
        if not self.take(op):
            raise _Bad()


# AST: ("s", text) ("p",) param ("pp",) publicPath ("+",a,b) ("|",a,b) ("?",c,a,b) ("=",a,b) ("m",dict,key)
def _ternary(t, prm):
    c = _or(t, prm)
    if t.take("?"):
        a = _ternary(t, prm)
        t.need(":")
        return ("?", c, a, _ternary(t, prm))
    return c


def _or(t, prm):
    a = _eq(t, prm)
    while t.take("||"):
        a = ("|", a, _eq(t, prm))
    return a


def _eq(t, prm):
    a = _add(t, prm)
    while t.peek() in (("op", "==="), ("op", "==")):
        t.next()
        a = ("=", a, _add(t, prm))
    return a


def _add(t, prm):
    a = _prim(t, prm)
    while t.take("+"):
        a = ("+", a, _prim(t, prm))
    return a


def _template(raw, prm):
    node, i, body = ("s", ""), 0, raw[1:-1]
    for m in re.finditer(r"\$\{((?:[^{}]|\{[^{}]*\})*)\}", body):
        node = ("+", node, ("s", unescape(body[i:m.start()])))
        sub = _Tokens(m.group(1), 0, len(m.group(1)))
        node = ("+", node, _ternary(sub, prm))
        if sub.peek()[0] != "eof":
            raise _Bad()
        i = m.end()
    return ("+", node, ("s", unescape(body[i:])))


def _prim(t, prm):
    kind, val = t.next()
    if kind == "str":
        return ("s", unescape(val[1:-1]))
    if kind == "num":
        return ("s", num_key(val))
    if kind == "tpl":
        return _template(val, prm)
    if kind == "id":
        if t.take("."):
            if t.next() == ("id", "p"):
                return ("pp",)
            raise _Bad()
        if val != prm:
            raise _Bad()
        return ("p",)
    if (kind, val) == ("op", "("):
        n = _ternary(t, prm)
        t.need(")")
        if t.peek() == ("op", "["):
            raise _Bad()
        return n
    if (kind, val) == ("op", "{"):
        d = {}
        while not t.take("}"):
            k, v = t.next()
            if k == "str":
                key = unescape(v[1:-1])
            elif k == "num":
                key = num_key(v)
            elif k == "id":
                key = v
            else:
                raise _Bad()
            t.need(":")
            k, v = t.next()
            if k == "str" or (k == "tpl" and "${" not in v):
                d[key] = unescape(v[1:-1])
            elif k == "num":
                d[key] = num_key(v)
            else:
                raise _Bad()
            if not t.take(","):
                t.need("}")
                break
        # `({..})[e]`: the wrapping paren belongs to the map
        closed = 0
        while t.peek() == ("op", ")") and t.peek(1) in (("op", "["), ("op", ")")):
            t.next()
            closed += 1
        t.need("[")
        key = _ternary(t, prm)
        t.need("]")
        node = ("m", d, key)
        for _ in range(closed):
            t.buf.insert(0, ("op", ")"))
        return node
    raise _Bad()


def _ev(n, cid):
    k = n[0]
    if k == "s":
        return n[1]
    if k == "p":
        return cid
    if k == "pp":
        return ""
    if k == "+":
        a, b = _ev(n[1], cid), _ev(n[2], cid)
        return None if a is None or b is None else a + b
    if k == "|":
        return _ev(n[1], cid) or _ev(n[2], cid)
    if k == "=":
        return "1" if _ev(n[1], cid) == _ev(n[2], cid) else ""
    if k == "?":
        return _ev(n[2] if _ev(n[1], cid) else n[3], cid)
    return n[1].get(_ev(n[2], cid))


def _ids(n, out):
    if n[0] == "m":
        if n[2] == ("p",):
            out.update(n[1])
    elif n[0] == "=":
        if n[1] == ("p",) and n[2][0] == "s":
            out.add(n[2][1])
        elif n[2] == ("p",) and n[1][0] == "s":
            out.add(n[1][1])
    for c in n[1:]:
        if isinstance(c, tuple):
            _ids(c, out)


_ID = r"[A-Za-z_$][\w$]*"
_CHUNK_FN = re.compile(
    r"\.u\s*=\s*(?:function\s*\(\s*(?P<a>" + _ID + r")\s*\)\s*(?P<ab>\{)"
    r"|\(?\s*(?P<b>" + _ID + r")\s*\)?\s*=>\s*(?P<bb>\{)?)"
    # webpack 4: function s(e){return i.p+"static/js/"+...}
    r"|function\s*" + r"(?:" + _ID + r")?\s*\(\s*(?P<c>" + _ID + r")\s*\)\s*(?P<cb>\{)(?=\s*return\s+" + _ID + r"\.p\s*\+)")
# webpack 1-3: script.src=o.p+"static/js/"+e+"."+{0:"aa",1:"bb"}[e]+".js"
_CHUNK_SRC = re.compile(r"\.src\s*=\s*(?=" + _ID + r"\.p\s*\+)")
_MAP_KEY = re.compile(r"\}\s*\[\s*(" + _ID + r")\s*\]")
_LOAD_CALL = re.compile(r"(?<![\w$])" + _ID + r"\.e\(\s*(?:(\d+(?:[eE]\d+)?)|\"([^\"\\]{1,120})\"|'([^'\\]{1,120})')\s*\)")


def _body(t, prm):
    """`{ if(1===e)return"a"; return X }` -> nested ternary."""
    if t.take(";"):
        return _body(t, prm)
    kind, val = t.next()
    if (kind, val) == ("id", "return"):
        return _ternary(t, prm)
    if (kind, val) == ("id", "if"):
        t.need("(")
        c = _ternary(t, prm)
        t.need(")")
        br = t.take("{")
        if t.next() != ("id", "return"):
            raise _Bad()
        a = _ternary(t, prm)
        t.take(";")
        if br:
            t.need("}")
        return ("?", c, a, _body(t, prm))
    raise _Bad()


def loaded_chunk_ids(content):
    return {num_key(a) if a else (b or c) for a, b, c in _LOAD_CALL.findall(content)}


def webpack_chunk_files(content, extra_ids=(), limit=5000):
    """Evaluate every chunk-filename function. Returns (files, understood)."""
    out, understood, called = {}, False, None
    if extra_ids is not None and not isinstance(extra_ids, (set, frozenset)):
        extra_ids = set(extra_ids)
    makers = [(m.end(), m.group("a") or m.group("b") or m.group("c"), bool(m.group("ab") or m.group("bb") or m.group("cb")))
              for m in _CHUNK_FN.finditer(content)]
    for m in _CHUNK_SRC.finditer(content):
        key = _MAP_KEY.search(content, m.end(), m.end() + 400_000)
        if key:
            makers.append((m.end(), key.group(1), False))
    for start, prm, block in makers:
        t = _Tokens(content, start, 400_000)
        try:
            ast = _body(t, prm) if block else _ternary(t, prm)
        except (_Bad, RecursionError):
            continue
        ids = set()
        _ids(ast, ids)
        if called is None:
            called = loaded_chunk_ids(content)
        # An id that a mandatory hash map does not know evaluates to None and is dropped below.
        ids |= called | set(extra_ids)
        ok = False
        for cid in ids:
            f = _ev(ast, cid)
            if f and re.search(r"\.(?:m|c)?js(?:$|\?)", f):
                out[f] = cid
                ok = True
                if len(out) >= limit:
                    return list(out), True
        understood = understood or ok
    return list(out), understood


# ---------------------------------------------------------------- constant values
_CONST = re.compile(
    r"""\s*(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|`(?:[^`\\$]|\\.|\$(?!\{))*`)"""
    r"""(?:\s*(?=[;,)}\]]|$)|[ \t]*\n(?!\s*(?:[+.\[(`?*/%&|,\-]|$)))""", re.S)


def is_constant_rhs(blob, pos):
    return bool(_CONST.match(blob, pos))
