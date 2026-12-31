"""Dependency-free JS lexer + scope analysis + string evaluator.

Answers one question: which strings can this expression produce? Unknown parts become "{}".
It is deliberately not a full parser: anything it does not understand evaluates to "{}".
"""
import bisect
import json
import posixpath
import base64
import re
from array import array

from core.js_parse import num_key, unescape

_WS = re.compile(r"(?:\s+|/\*.*?\*/|//[^\n\r]*|<!--[^\n\r]*)+", re.S)
_TOK = re.compile(
    r"""(?P<i>[A-Za-z_$\u00aa-\uffff#][\w$\u00aa-\uffff]*)"""
    r"""|(?P<s>"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*')"""
    r"""|(?P<n>0[xXbBoO][\da-fA-F]+n?|(?:\d[\d_]*(?:\.\d*)?|\.\d+)(?:[eE][+\-]?\d+)?n?)"""
    r"""|(?P<o>=>|\.\.\.|===|!==|\*\*=?|&&=?|\|\|=?|\?\?=?|\?\.(?!\d)|\+\+|--|[+\-*/%&|^]=|[=!<>]=|<<|>>|.)""", re.S)
_REGEX = re.compile(r"/(?![*/])(?:[^\\/\[\n]|\\.|\[(?:[^\]\\\n]|\\.)*\])+/[a-z]*")
_CHUNK = re.compile(r"(?:[^`\\$]+|\\.|\$(?!\{))*", re.S)
_KW_BEFORE_EXPR = frozenset("return typeof case in of delete void throw new else do instanceof yield await default".split())
_CONTROL = frozenset("if for while switch with".split())
_STMT = frozenset("var let const return if for while import export throw try switch do break continue else case".split())
_WORD_OPS = frozenset(("in", "of", "instanceof", "as"))
_OPEN, _CLOSE = {"(": ")", "[": "]", "{": "}", "${": "}", "`(": "`)"}, frozenset((")", "]", "}", "`)"))
_ASSIGN_OPS = frozenset(("=", "+=", "||=", "??=", "&&=", "++", "--", "-="))
_START_AFTER = frozenset(("(", ",", "=", ":", "?", "[", "{", "}", ";", "=>", "&&", "||", "??", "!", "...", "+=", "${", ")",
                          "||=", "??=", "&&="))
_COND_BEFORE = frozenset(("&&", "||", "??", "?", ":", ")", "else"))
_KEEP_CALLS = frozenset(("trim", "toString", "valueOf", "trimEnd", "trimStart", "normalize"))
_PASS_FN = frozenset(("String", "encodeURI", "encodeURIComponent", "decodeURIComponent", "URL", "Request"))
_REQ_FN = frozenset(("fetch", "$fetch", "axios", "Request", "WebSocket", "EventSource", "Worker", "SharedWorker", "sendBeacon",
                     "ajax", "getJSON", "importScripts"))
_REQ_VERB = frozenset(("get", "post", "put", "patch", "delete", "request", "head", "options"))
_ITER = frozenset(("map", "forEach", "flatMap"))
_BASE_KEYS = ("baseURL", "baseUrl", "prefixUrl")
_REQ_KEY = frozenset(("url", "uri", "endpoint", "baseURL", "baseUrl"))
_BASE_NAME = re.compile(r"(?i)(?:\w*_)?(?:api|base|backend|server|service|gateway|root|host|prefix)(?:_?(?:api|base|url|uri|path|host|root|prefix|"
                        r"endpoint))+(?:_\w*)?$|(?-i:API|BASE|BACKEND|GATEWAY)$")
_BASE_VALUE = re.compile(r"(?:https?://[\w.\-]+(?::\d+)?)?(?:/[\w.\-~]+){0,5}/?$")
_OPEN_PART = re.compile(r"\{\}(?:\.\w{1,5})?$")
_VERSION_PART = re.compile(r"v?\d+(?:\.\d+)+$|v\d+$", re.I)
_SIMPLE_REGEX = re.compile(r"/(\^?(?:(?:\\/|\[\\?/\])[+*?]?|[\w\-]|\\\.)+\$?)/(g?)$")       # /^\//, /\/+$/, /\//g, /\/api\/?$/
_HINT = re.compile(r"/[A-Za-z][\w\-]{1,30}(?:/[A-Za-z][\w\-]{1,30})?/?$")
# where a short address is a page, a pattern or the request itself, not a base URL
_NOT_BASE_KEY = frozenset(("path", "to", "href", "pathname", "redirect", "redirectTo", "route", "as", "from", "src", "action"))
_JSON_POINTER = ("instancePath", "dataPath", "schemaPath")
_HINT_KEY = frozenset(("root", "mount", "base", "prefix", "host", "server", "service", "endpoint", "useValue", "namespace"))
_NOT_BASE_CALL = _REQ_VERB | _REQ_FN | frozenset(("push", "navigate", "startsWith", "endsWith", "includes", "indexOf", "test", "match",
                                                  "require", "replace", "split", "assign", "pushState", "replaceState", "open"))
# bundlers write imported JSON as JSON.parse('{"apiBase":"/svc"}')
_PLAIN_TICK = re.compile(r"`(?:[^`\\$\n]|\\.|\$(?!\{))*`")
_JSON_TEXT = re.compile(r"""('(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*"|`(?:[^`\\$]|\\.)*`)\s*\)""", re.S)
_JSON_TOK = re.compile(r'''"((?:[^"\\]|\\.)*)"|([{}\[\],:])|(-?\d[\d.eE+\-]*)|(true|false|null)''')
UNKNOWN = "{}"
MAX_VALUES, MAX_CALLERS, MAX_LEN = 8, 400, 500


class _Stop(Exception):
    pass


def _is_general(g, x):
    """Is g = "/users/{}" the address x = "/users/me" with the last value left open? Not for versions: "/api/v1"."""
    a, b = g.split("?")[0].split("/"), x.split("?")[0].split("/")
    first = 4 if x[:4] == "http" else 2                     # one known part of the path comes before it
    return len(a) == len(b) and a != b and a[:first] == b[:first] and a[first - 1] not in ("", UNKNOWN) and all(
        p == q or q and _OPEN_PART.match(p) and not _VERSION_PART.match(q) for p, q in zip(a, b))


class JsEval:
    def __init__(self, blob):
        self.blob = blob
        self._lex()
        self._functions()
        self._scopes()
        self._memo, self._active, self._depth = {}, set(), 0
        self.loose, self._wide = False, {}  # loose: a default (id || "me", let page = 0) is one value of many
        self.general = {}                   # "/users/me" -> "/users/{}", when "me" is only a default
        self._strings = None
        self.found = None                   # every address of the file, kept by jsanalyzer
        self.bases = []                     # base URLs given by an expression: {baseURL: HOST + "/v2"}
        self.open_refs = set()              # (parent, name) of an unknown base: H.core.url + "/users" -> ("core", "url")
        self.hints = {}                     # short addresses that may be a base URL -> how likely (lower: more)
        self.named = {}                     # name -> {(parent, value)} of short addresses: {core: {url: "/svc"}}

    # ------------------------------------------------------------------ lexer
    def _lex(self):
        b, n, pos = self.blob, len(self.blob), 0
        K, V, P, names = [], [], array("L"), {}
        M, st = {}, []                       # bracket token -> matching token
        self._out, self._pos = (K, V), P

        def push(k, v, p):
            K.append(k)
            V.append(names.setdefault(v, v))
            P.append(p)
        ws, tok = _WS.match, _TOK.match
        while pos < n:
            m = ws(b, pos)
            if m:
                pos = m.end()
                if pos >= n:
                    break
            c = b[pos]
            if c in "'\"`" and V[-4:] == ["JSON", ".", "parse", "("] and b[pos + 1:pos + 2] in ("{", "["):
                m = _JSON_TEXT.match(b, pos)
                if m and m.end() - pos < 300_000 and self._json(push, st, M, unescape(m.group(1)[1:-1]), pos):
                    pos = m.end()
                    continue
            if c == "`":
                m = _PLAIN_TICK.match(b, pos)
                if m and (not V or K[-1] == "o" and V[-1] not in _CLOSE or K[-1] == "i" and V[-1] in _KW_BEFORE_EXPR):
                    push("s", m.group()[1:-1], pos)         # new bundlers write every "text" as `text`
                    pos = m.end()
                    continue
                st.append(len(V))
                push("o", "`(", pos)
                pos = self._chunk(push, st, M, V, pos + 1)
                continue
            if c == "/":
                pv, pk = (V[-1], K[-1]) if V else ("", "o")
                m = _REGEX.match(b, pos)
                if m:
                    operand = (pk in "snr" or (pk == "i" and pv not in _KW_BEFORE_EXPR) or pv in _CLOSE)
                    if not operand or (pv in (")", "}") and re.match(r"\.(?:test|exec)\(", b[m.end():m.end() + 6])):
                        push("r", "/", pos)
                        pos = m.end()
                        continue
            m = tok(b, pos)
            k, v = m.lastgroup, m.group()
            if k == "s":
                v = v[1:-1]
            elif k == "o":
                if v in _OPEN:
                    st.append(len(V))
                elif v in _CLOSE:
                    j = len(st) - 1
                    while j >= 0 and _OPEN[V[st[j]]] != v:
                        j -= 1
                    if j >= 0:
                        o = st[j]
                        del st[j:]
                        M[o] = len(V)
                        M[len(V)] = o
                        push(k, v, pos)
                        pos = m.end()
                        if V[o] == "${":
                            pos = self._chunk(push, st, M, V, pos)
                        continue
            push(k, v, pos)
            pos = m.end()
        for o in st:
            M[o] = len(V)
        for _ in range(3):
            push("o", "", n)
        self.K, self.V, self.P, self.M, self.n = K, V, P, M, len(V) - 3

    def _json(self, push, st, M, text, pos):
        """The tokens of the object in place of JSON.parse("...")."""
        try:
            json.loads(text)
        except (ValueError, RecursionError):
            return False
        K, V = self._out
        del K[-4:], V[-4:], self._pos[-4:]
        st.pop()
        inner = []
        for m in _JSON_TOK.finditer(text):
            kind = m.lastindex
            if kind == 2 and m.group() in "{[":
                inner.append(len(V))
            elif kind == 2 and m.group() in "}]":
                o = inner.pop()
                M[o], M[len(V)] = len(V), o
            push("soni"[kind - 1], m.group(kind), pos)
        return True

    def _chunk(self, push, st, M, V, pos):
        m = _CHUNK.match(self.blob, pos)
        push("c", m.group(), pos)
        pos = m.end()
        if self.blob.startswith("${", pos):
            st.append(len(V))
            push("o", "${", pos)
            return pos + 2
        if st and V[st[-1]] == "`(":
            o = st.pop()
            M[o] = len(V)
            M[len(V)] = o
        push("o", "`)", pos)
        return pos + 1

    def in_string(self, pos):
        """Is this offset inside a string/template/regex literal?"""
        i = bisect.bisect_right(self.P, pos) - 1
        return 0 <= i < self.n and self.K[i] in "scr" and (
            self.P[i] < pos < self.P[i] + len(self.V[i]) + (2 if self.K[i] == "s" else 0))

    def is_literal(self, pos):
        """Does a string or a template really start at this offset? Quotes inside a regex look like one."""
        i = bisect.bisect_left(self.P, pos)
        return i < self.n and self.P[i] == pos and (self.K[i] == "s" or self.V[i] == "`(")

    # ----------------------------------------------------------------- scopes
    def _expr_end(self, i):
        """Index of the token that terminates the assignment-expression starting at i."""
        K, V, M, n, first = self.K, self.V, self.M, self.n, i
        while i < n:
            v, k = V[i], K[i]
            if k == "o":
                if v in _OPEN:
                    i = M.get(i, n) + 1
                    continue
                if v in _CLOSE or v == "," or v == ";":
                    return i
            elif i > first and k in "isn" and v not in _WORD_OPS:
                pk, pv = K[i - 1], V[i - 1]          # two operands in a row: a new statement (ASI)
                if pk in "snr" or pv in _CLOSE or (pk == "i" and pv not in _KW_BEFORE_EXPR and pv not in
                                                   ("async", "function", "class", "extends", "get", "set", "static")):
                    return i
            i += 1
        return n

    def _functions(self):
        K, V, M, n = self.K, self.V, self.M, self.n
        self._objs = {}
        self.opens = opens = {}              # token -> [(kind, end, params, bound name)]
        self.class_body, self.class_at, self.class_scope = set(), {}, {}

        def bound(j):
            if V[j - 1] == "async":
                j -= 1
            if j >= 4 and V[j - 1] == "," and V[j - 2] == "0" and V[j - 3] == "," and K[j - 4] == "s" and V[j - 4]:
                return "@" + V[j - 4]        # webpack: d(exports, ["name", 0, (a, b) => ...])
            if j >= 4 and V[j - 1] == "(" and V[j - 2] in _ITER and V[j - 3] in (".", "?."):
                return "#%d" % (j - 4)       # ["users", "roles"].map(x => ...): x is each element
            return V[j - 2] if j >= 2 and V[j - 1] == "=" and K[j - 2] == "i" and V[j - 3] != "." else None
        for j in range(n):
            v = V[j]
            if v == "=>":
                a = M.get(j - 1, j - 1) if V[j - 1] == ")" else j - 1
                if a < 0:
                    continue
                prm = (a + 1, j - 1) if V[j - 1] == ")" else (a, j)
                end = M.get(j + 1, n) if V[j + 1] == "{" else self._expr_end(j + 1) - 1
                opens.setdefault(a, []).append(("F", end, prm, bound(a)))
            elif v == "(" and K[j] == "o" and j:
                m = M.get(j, n)
                if m + 1 >= n or V[m + 1] != "{":
                    if V[j - 1] == "for" and V[j - 2] != ".":
                        opens.setdefault(j, []).append(("B", self._expr_end(m + 1), None, None))
                    continue
                end, w = M.get(m + 1, n), V[j - 1]
                if w == "catch":
                    opens.setdefault(j, []).append(("B", end, (j + 1, m), None))
                elif w in _CONTROL:
                    opens.setdefault(j, []).append(("B", end, None, None))
                elif w == "function" or w == "*":
                    f = j - 1 - (w == "*")
                    opens.setdefault(j, []).append(("F", end, (j + 1, m), bound(f)))
                elif K[j - 1] in "isn" or w == "]":
                    opens.setdefault(j, []).append(("F", end, (j + 1, m), w if V[j - 2] in ("function", "*") else None))
            elif v == "class" and K[j] == "i" and V[j - 1] != ".":
                i = j + 1
                while i < n and V[i] != "{" and i < j + 60:
                    i = M.get(i, i) + 1 if V[i] in ("(", "[") else i + 1
                self.class_body.add(i)
                self.class_at[j] = i

    def _scopes(self):
        K, V, M, n, opens = self.K, self.V, self.M, self.n, self.opens
        self.par, self.kind, self.fn = par, kind, fn = [-1], ["F"], [0]
        self.names, self.fields, ends = [{}], [{}], [n]
        self.sc = sc = array("L", bytes(array("L").itemsize * (n + 3)))
        self.calls, self.modules, self.exports, self.mcalls, self.defaults = {}, {}, {}, {}, {}
        top, br, decl, done, pending, class_name = 0, [], {}, set(), [], None
        self.class_names = {}
        turbo = {}                          # module scope of Turbopack -> name of its context
        self.as_value = set()
        self.whole, cjs = {}, {}            # module.exports = <token>; module scope -> names of (module, exports)
        self.props = {}                     # name -> values assigned to that property of any object: App.root = "/svc"

        def declare(s, name, w=None, prm=None):
            b = self.names[s].setdefault(name, [[], None])
            if w:
                b[0].append(w)
            if prm:
                b[1] = prm

        def scope(kd, end):
            nonlocal top
            par.append(top)
            kind.append(kd)
            ends.append(end)
            self.names.append({})
            self.fields.append({})
            top = len(par) - 1
            fn.append(top if kd == "F" else fn[par[top]])

        def pattern(s, a, z):
            for i in range(a, z):
                if K[i] == "i" and V[i + 1] in (",", "}", "]", "=", ")") and V[i - 1] != ".":
                    declare(s, V[i], (i, None, "=", s, 0))
                    done.add(i)

        def declarator(i, kd):
            s = fn[top] if kd == "var" else top
            if K[i] == "i":
                done.add(i)
                if V[i + 1] == "=":
                    declare(s, V[i], (i, i + 2, "=", top, 0))
                elif V[i + 1] in ("of", "in"):
                    declare(s, V[i], (i, None, "=", top, 0))
                else:
                    declare(s, V[i])
            elif V[i] in ("{", "["):
                e = M.get(i, n)
                pattern(s, i, e)
                if V[i] == "{" and V[e + 1] == "=":
                    destructure(s, i, ("m", e + 2))

        def destructure(s, i, src):
            for key, at in self._object(i).items():
                if K[at] == "i" and at in done:
                    b = self.names[s][V[at]]
                    b[0][:] = [w for w in b[0] if w[0] != at]
                    if src[0] == "m":
                        b[0].append((at, ("m", src[1], key), "=", s, 0))
                    else:
                        b[1] = src + (key,)

        for j in range(n):
            while top and ends[top] < j:
                top = par[top]
            for kd, end, prm, name in opens.get(j, ()):
                scope(kd, end)
                key = j - 2 if V[j - 1] == ":" else j - 1
                if kd == "F" and (V[j - 1] == ":" or K[key] in "ns" or V[j - 1] == "function" and V[j - 2] == ":"):
                    if V[j - 1] == "function":
                        key = j - 3
                    if K[key] in "nsi":
                        self.modules.setdefault(num_key(V[key]) if K[key] == "n" and V[key][:2] not in ("0x", "0b", "0o")
                                                and not V[key].endswith("n") and "_" not in V[key] else V[key], top)
                        if prm:
                            cjs[top] = (V[prm[0]], V[prm[0] + 2] if prm[0] + 2 < prm[1] else None)
                            turbo[top] = V[prm[0]]
                elif kd == "F" and V[j - 1] == "," and K[j - 2] in "ns" and br and V[br[-1]] == "[" and V[br[-1] - 1] == "(" and V[br[-1] - 2] == "push":
                    key = j - 2                                         # Turbopack: push([script, 80573, 97599, a => {...}, ...])
                    while K[key] in "ns" and V[key + 1] == "," and V[key - 1] in (",", "["):
                        self.modules.setdefault(num_key(V[key]) if K[key] == "n" else V[key], top)
                        key -= 2
                    if prm:
                        turbo[top] = V[prm[0]]
                        if prm[0] + 4 < prm[1]:
                            cjs[top] = (V[prm[0] + 2], V[prm[0] + 4])
                outer = par[top]
                if kd == "F" and V[j - 1] == "constructor" and kind[outer] == "C":
                    name, outer = self.class_names.get(outer), par[outer]
                if prm:
                    i, idx = prm[0], 0
                    while i < prm[1]:
                        if V[i] == "...":
                            i += 1
                        if K[i] == "i":
                            dflt = (i, i + 2, "?=", top, 0) if V[i + 1] == "=" else None
                            declare(top, V[i], dflt, (name, idx, outer) if kd == "F" else (None, 0, 0))
                            done.add(i)
                        elif V[i] in ("{", "["):
                            pattern(top, i, M.get(i, n))
                            if kd == "F" and V[i] == "{":
                                destructure(top, i, (name, idx, outer))
                        i = self._expr_end(i) + 1
                        idx += 1
            sc[j] = top
            v, k = V[j], K[j]
            if k == "o":
                if v in _OPEN:
                    br.append(j)
                    if v == "{":
                        scope("C" if j in self.class_body else "B", M.get(j, n))
                        self.class_scope[j] = top
                        if j in self.class_body and class_name:
                            self.class_names[top], class_name = class_name, None
                elif v in _CLOSE:
                    while br and M.get(br[-1], n) <= j:
                        decl.pop(br.pop(), None)
                elif v == "," and decl:
                    kd = decl.get(br[-1] if br else -1)
                    if kd:
                        declarator(j + 1, kd)
                elif v == ";" and decl:
                    decl.pop(br[-1] if br else -1, None)
                continue
            if k != "i":
                continue
            pv, nv = V[j - 1] if j else "", V[j + 1]
            if pv == "." or pv == "?.":
                if K[j - 2] == "i" and (nv == "(" or nv == ")" and V[j + 2] == "(" and V[j - 3] == ","):
                    self.mcalls.setdefault(v, []).append((j, j + 1 if nv == "(" else j + 2))
                if v in _BASE_KEYS and nv == "=" and V[j - 2] == "defaults":
                    a = self._path_start(j - 4)
                    self.defaults["".join(V[a:j - 3])] = (j + 2, a)
                own = cjs.get(fn[top]) if nv == "=" and V[j - 3] not in (".", "?.") else None
                if own and v == "exports" and V[j - 2] == own[0]:
                    self.whole[fn[top]] = j + (2 if V[j + 3] != "=" else 4)
                elif own and V[j - 2] == own[1] and V[j + 2] != "void" and V[j + 3] not in ("=", "=>", ".") \
                        and V[self.M.get(j + 2, j) + 1] != "=>":
                    self.exports.setdefault(fn[top], {}).setdefault(v, j + 2)
                if nv == "=" and V[j - 2] != "this" and len(v) > 2:
                    self.props.setdefault(v, []).append(j + 2)
                if nv == "=" and V[j - 2] == "this":
                    s = top
                    while s > 0 and kind[s] != "C":
                        s = par[s]
                    self.fields[s].setdefault(v, []).append(j + 2)
                elif v == "d" and nv == "(" and V[j + 3] == "," and V[j + 4] in ("{", "["):
                    self.exports.setdefault(fn[top], {}).update(self._getters(
                        self._object(j + 4) if V[j + 4] == "{" else self._export_list(j + 4)))
                elif v == "d" and nv == "(" and V[j + 3] == "," and K[j + 4] == "s" and V[j + 5] == ",":        # webpack 4
                    self.exports.setdefault(fn[top], {}).update(self._getters({V[j + 4]: j + 6}))
                elif v == "s" and nv == "(" and V[j + 2] in ("{", "[") and turbo.get(fn[top]) == V[j - 2]:
                    given = self._getters(self._object(j + 2) if V[j + 2] == "{" else self._export_list(j + 2))
                    self.exports.setdefault(fn[top], {}).update(given)
                    of = M.get(j + 2, j) + 2                            # a.s([...], 80573): one of several modules in this function
                    if K[of] in "ns" and V[of - 1] == ",":
                        self.modules[num_key(V[of]) if K[of] == "n" else V[of]] = V[of]
                        self.exports[V[of]] = given
                continue
            if v in _STMT and nv != ":":
                enc = br[-1] if br else -1
                decl.pop(enc, None)
                if v in ("var", "let", "const") and (K[j + 1] == "i" or V[j + 1] in ("{", "[")):
                    decl[enc] = v
                    declarator(j + 1, v)
                continue
            if v == "class":
                class_name = nv if K[j + 1] == "i" and nv != "extends" else (V[j - 2] if pv == "=" else None)
            if (v == "function" or v == "class") and K[j + 1 + (nv == "*")] == "i":
                i = j + 1 + (nv == "*")
                if pv in ("", ";", "}", "{", ")", "async", "export", "default"):
                    declare(top, V[i], (i, j, "=", top, 0))
                done.add(i)
                continue
            if j in done:
                continue
            if nv == "(":
                self.calls.setdefault(v, []).append(j)
            elif nv in _ASSIGN_OPS and K[j + 1] == "o":
                enc = br[-1] if br else -1
                if enc in self.class_body:
                    self.fields[top].setdefault(v, []).append(j + 2)
                else:
                    cond = pv in _COND_BEFORE or (enc > 0 and V[enc] == "(" and V[enc - 1] in _COND_BEFORE)
                    pending.append((v, (j, j + 2 if nv not in ("++", "--", "-=") else None, nv, top, cond)))
        for name, w in pending:
            s = self._find(name, w[3])
            declare(0 if s is None else s, name, w)
        for m in self.names:
            for b in m.values():
                if len(b[0]) > 1:
                    b[0].sort(key=lambda w: w[0])

    def _find(self, name, s):
        while s >= 0:
            if name in self.names[s]:
                return s
            s = self.par[s]
        return None

    def _getters(self, found):
        """{name: function () { return x }} -> {name: x}; the short form () => x is understood where it is used"""
        V = self.V
        for name, i in found.items():
            j = i + (V[i] == "(")
            if V[j] == "function" and V[j + 1:j + 5] == ["(", ")", "{", "return"]:
                found[name] = j + 5
        return found

    def _export_list(self, i):
        """webpack >= 5.10x: ["name", getter, "other", 0, value, ...]"""
        out, end = {}, self.M.get(i, self.n)
        i += 1
        while i + 2 < end and self.K[i] == "s":
            name, i = self.V[i], i + 2
            if self.V[i] == "0" and self.V[i + 1] == ",":
                i += 2
                self.as_value.add(i)                # id => `/users/${id}` is the exported value itself, not a getter
            out[name] = i
            i = self._expr_end(i) + 1
        return out

    def _object(self, i):
        """{key: value-token} of the object literal at token i."""
        if i in self._objs:
            return self._objs[i]
        K, V, out, end = self.K, self.V, {}, self.M.get(i, self.n)
        self._objs[i] = out
        i += 1
        while i < end:
            if K[i] in "isn" and V[i + 1] == ":":
                key = V[i]
                if K[i] == "n":
                    try:
                        key = num_key(key)
                    except ValueError:
                        pass
                out[key] = i + 2
            elif K[i] == "i" and V[i + 1] in (",", "}"):
                out[V[i]] = i
            i = self._expr_end(i)
            i += 1 if i < self.n and V[i] == "," else (0 if i < end and K[i] != "o" else 1)
        return out

    # -------------------------------------------------------------- evaluator
    def _values_of(self, i):
        """Memoised value set of the expression starting at token i."""
        if i in self._memo:
            return self._memo[i]
        if i in self._active or self._depth > 40:
            return [UNKNOWN]
        self._active.add(i)
        try:
            r = self._member(self._values_of(i[1]), i[2]) if isinstance(i, tuple) else self._expr(i)[0]
        finally:
            self._active.discard(i)
        self._memo[i] = r
        return r

    def _name(self, name, j):
        s = self._find(name, self.sc[j])
        if s is None:
            return [UNKNOWN]
        writes, prm = self.names[s][name]
        vals = []
        if prm:
            vals = self._from_callers(prm) or ([UNKNOWN] if self.loose else [])
        if not writes:
            return vals or [UNKNOWN]
        here = self.fn[self.sc[j]]
        local = all(self.fn[w[3]] == here for w in writes)
        reach = [w for w in writes if w[0] < j] if local else writes
        for tok, ex, op, wsc, cond in (reach or writes)[-40:]:
            new = self._values_of(ex) if ex is not None else [UNKNOWN]
            if op == "+=":
                new = self._cat(vals or [UNKNOWN], new) if local else [UNKNOWN]
            if op in ("?=", "||=", "??=", "&&=") or cond or not local or not self._encloses(wsc, self.sc[j]):
                vals = self._merge(vals, new)
            else:
                vals = new
        return vals or [UNKNOWN]

    def _encloses(self, a, s):
        while s >= 0:
            if s == a:
                return True
            s = self.par[s]
        return False

    def _elements(self, end):
        """Values of the items of the array whose expression ends at token `end`."""
        K, V, key = self.K, self.V, ("#", end)
        if key in self._memo:
            return self._memo[key]
        if key in self._active or self._depth > 40:
            return []
        self._active.add(key)
        try:
            if V[end] == "]":
                a = self.M.get(end, end)
                arrs = [("arr", a)] if K[a - 1] == "o" and V[a - 1] not in (")", "]", "?.") or not a else []
            elif K[end] == "i":
                a = self._path_start(end)
                arrs, i = self._prim(a)
                while i < end:
                    arrs, i = self._member(arrs, V[i + 1]), i + 2
            else:
                arrs = []
            out = []
            for x in arrs:
                if isinstance(x, tuple) and x[0] == "arr":
                    i, stop = x[1] + 1, self.M.get(x[1], self.n)
                    while i < stop and len(out) < MAX_CALLERS:
                        if V[i] != "...":
                            out = self._merge(out, self._values_of(i), MAX_CALLERS)
                        i = self._expr_end(i) + 1
        finally:
            self._active.discard(key)
        self._memo[key] = out
        return out

    def _from_callers(self, prm):
        if len(prm) == 4:
            if prm[3] in _JSON_POINTER:      # ajv validators: JSON pointers, not URLs
                return []
            r = self._from_callers(prm[:3])
            return self._member(r, prm[3]) if r else []
        name, idx, outer = prm
        if not name:
            return []
        key = ("p", name, idx, outer)
        if key in self._memo:
            return self._memo[key]
        if key in self._active or self._depth > 40:
            return []
        if name[0] == "#":
            return self._elements(int(name[1:])) if idx == 0 else []
        exported = name[0] == "@"
        target, out = outer if exported else self._find(name, outer), []
        if target is None:
            return []
        self._active.add(key)
        try:
            sites = [c + 1 for c in self.calls.get(name, ())[:MAX_CALLERS] if self._find(name, self.sc[c]) == target]
            if exported:
                sites = [o for c, o in self.mcalls.get(name[1:], ())[:MAX_CALLERS]
                         if ("mod", self.fn[target]) in self._name(self.V[c - 2], c - 2)]
            for exp, at in () if exported else self.exports.get(self.fn[target], {}).items():
                at += 2 if self.V[at] == "(" and self.V[at + 2] == "=>" else 0
                at += 1 if self.V[at] == ")" else 0
                at += 1 if self.V[at] == "=>" else 0
                if self.V[at] == name:
                    for c, o in self.mcalls.get(exp, ())[:MAX_CALLERS]:
                        if ("mod", self.fn[target]) in self._name(self.V[c - 2], c - 2):
                            sites.append(o)
            for o in sites:
                i, k, end = o + 1, 0, self.M.get(o, self.n)
                while k < idx and i < end:
                    i, k = self._expr_end(i) + 1, k + 1
                if i < end and self.V[i] != "...":
                    out = self._merge(out, self._values_of(i), MAX_CALLERS)
        finally:
            self._active.discard(key)
        self._memo[key] = out
        return out

    @staticmethod
    def _merge(a, b, cap=None):
        out = list(a)
        seen = set(out)
        for x in b:
            if x not in seen:
                seen.add(x)
                out.append(x)
        return out[:cap or max(MAX_VALUES, len(a), len(b))]

    @staticmethod
    def _cat(a, b):
        if len(a) * len(b) > max(MAX_VALUES, len(a), len(b)):
            if len(a) >= len(b):
                b = [UNKNOWN]
            else:
                a = [UNKNOWN]
        out = []
        for x in a:
            for y in b:
                s = (x if isinstance(x, str) else UNKNOWN) + (y if isinstance(y, str) else UNKNOWN)
                out.append(s[:MAX_LEN].replace("{}{}", "{}"))
        return out

    def _expr(self, i):
        self._depth += 1
        if self._depth > 60:
            self._depth -= 1
            raise _Stop()
        try:
            V = self.V
            if self.K[i] == "i" and V[i] == "class" and i in self.class_at:
                return [("cls", self.class_at[i])], self.M.get(self.class_at[i], self.n) + 1
            if self.K[i] == "i" and V[i + 1] == "=>" or V[i] == "(" and V[self.M.get(i, self.n) + 1] == "=>" \
                    or V[i] in ("function", "async", "class") and self.K[i] == "i":        # not typeof x == "function"
                return [("fn", i)], self._expr_end(i)
            start = i
            a, i = self._add(i)
            while True:
                v = V[i]
                if v in ("||", "??"):
                    known = UNKNOWN not in a and self._decide(start, i) is True         # o.base || "/default", and o.base is given
                    b, i = self._add(i + 1)
                    a = a if known else self._merge([x for x in a if x != UNKNOWN or self.loose], b)
                elif v == "&&":
                    a, i = self._add(i + 1)
                elif v == "?":
                    pick = self._decide(start, i)
                    a, i = self._expr(i + 1)
                    if V[i] != ":":
                        return [UNKNOWN], self._expr_end(i)
                    b, i = self._expr(i + 1)
                    return self._merge(a, b) if pick is None else a if pick else b, i
                elif self.K[i] == "o" and v and v not in _CLOSE and v not in (",", ";", ":", "=>", "=") and v not in _OPEN \
                        or v in ("in", "instanceof"):
                    _, i = self._add(i + 1)
                    a = [UNKNOWN]
                elif v == "=" and self.K[i] == "o":
                    return self._expr(i + 1)
                else:
                    return a, i
        finally:
            self._depth -= 1

    def _decide(self, _i, _end):
        """True or False when the condition at i.._end is certain."""
        return None

    def _add(self, i):
        a, i = self._unary(i)
        while self.V[i] == "+" and self.K[i] == "o":
            b, i = self._unary(i + 1)
            a = self._cat(a, b)
        return a, i

    def _unary(self, i):
        v, k = self.V[i], self.K[i]
        if k == "o" and v in ("!", "-", "+", "~", "++", "--") or k == "i" and v in ("typeof", "void", "delete"):
            return [UNKNOWN], self._unary(i + 1)[1]
        if k == "i" and v in ("await", "new", "yield"):
            return self._unary(i + 1)
        return self._postfix(*self._prim(i))

    def _prim(self, i):
        K, V, M, k, v = self.K, self.V, self.M, self.K[i], self.V[i]
        if k == "s":
            return [unescape(v) if "\\" in v else v], i + 1
        if k == "n":
            return [UNKNOWN if self.loose else v], i + 1
        if k == "i":
            if v == "this":
                return [("this", i)], i + 1
            if v in ("function", "class", "async"):
                return [("fn", i)], self._expr_end(i)
            if V[i + 1] == "(" and v == "atob" and i + 2 < M.get(i + 1, self.n):
                return [self._decoded(x) for x in self._values_of(i + 2)], M.get(i + 1, self.n) + 1
            if V[i + 1] == "(" and v in _PASS_FN:
                end = M.get(i + 1, self.n)
                r = self._values_of(i + 2) if i + 2 < end else [UNKNOWN]
                nxt = self._expr_end(i + 2)
                if v == "URL" and nxt + 1 < end:            # new URL("users/list", "https://api.x.com/v2/")
                    b = self._values_of(nxt + 1)
                    r = [self._relative_to(x, b[0]) for x in r]
                return [x if isinstance(x, str) else UNKNOWN for x in r], end + 1
            if V[i + 1] == "(" and K[i + 2] in "ns" and M.get(i + 1) == i + 3:
                key = V[i + 2]
                try:
                    key = num_key(key) if K[i + 2] == "n" else key
                except ValueError:
                    pass
                if self.modules.get(key) in self.whole:
                    return self._values_of(self.whole[self.modules[key]]), i + 4
                if self.modules.get(key) in self.exports:
                    return [("mod", self.modules[key])], i + 4
            if V[i + 1] == "." and V[i + 2] in ("i", "r") and V[i + 3] == "(" and K[i + 4] in "ns" and M.get(i + 3) == i + 5:
                key = V[i + 4]
                try:
                    key = num_key(key) if K[i + 4] == "n" else key
                except ValueError:
                    pass
                if self.modules.get(key) in self.whole:
                    return self._values_of(self.whole[self.modules[key]]), i + 6
                if self.modules.get(key) in self.exports:
                    return [("mod", self.modules[key])], i + 6
            return self._name(v, i), i + 1
        if v == "`(":
            end, out, i = M.get(i, self.n), [""], i + 1
            while i < end:
                if K[i] == "c":
                    if V[i]:
                        out = self._cat(out, [unescape(V[i]) if "\\" in V[i] else V[i]])
                    i += 1
                elif V[i] == "${":
                    out = self._cat(out, self._values_of(i + 1))
                    i = M.get(i, self.n) + 1
                else:
                    raise _Stop()
            return out, end + 1
        if v == "(":
            end, i, r = M.get(i, self.n), i + 1, [UNKNOWN]
            while i < end:
                r = self._values_of(i)
                i = self._expr_end(i) + 1
            return r, end + 1
        if v == "[":
            return [("arr", i)], M.get(i, self.n) + 1
        if v == "{":
            return [("obj", i)], M.get(i, self.n) + 1
        if k == "r":
            return [UNKNOWN], i + 1
        raise _Stop()

    @staticmethod
    def _decoded(x):
        try:
            text = base64.b64decode(x + "=" * (-len(x) % 4), validate=True).decode("ascii")
            return text if text.isprintable() else UNKNOWN
        except (TypeError, ValueError):
            return UNKNOWN

    @staticmethod
    def _relative_to(x, base):
        m = re.match(r"([a-z]+://[^/?#]+|\{\})(/[^?#]*)?", base) if isinstance(base, str) else None
        if not m or not isinstance(x, str) or x == UNKNOWN or re.match(r"[a-z][a-z+.\-]*:|//", x, re.I):
            return x
        path = x if x.startswith("/") else posixpath.normpath((m.group(2) or "/").rpartition("/")[0] + "/" + x)
        return m.group(1) + path + ("/" if x.endswith("/") and not path.endswith("/") else "")

    def _member(self, base, name):
        out = []
        for x in base:
            i = None
            if isinstance(x, tuple):
                if x[0] == "obj":
                    i = self._object(x[1]).get(name)
                elif x[0] == "mod":
                    i = self.exports[x[1]].get(name)
                    if i is not None and i not in self.as_value and (self.V[i + 1] == "=>" or self.V[i] == "(" and self.V[i + 2] == "=>"):
                        i += 2 if self.V[i + 1] == "=>" else 3
                elif x[0] == "cls":
                    for f in self.fields[self.class_scope.get(x[1], 0)].get(name, ())[:4]:
                        out = self._merge(out, self._values_of(f))
                elif x[0] == "this":
                    s = self.sc[x[1]]
                    while s > 0 and self.kind[s] != "C":
                        s = self.par[s]
                    for f in self.fields[s].get(name, ())[:4]:
                        out = self._merge(out, self._values_of(f))
            if i is not None:
                out = self._merge(out, self._values_of(i))
        if not out and len(self.props.get(name, ())) in (1, 2, 3):
            for f in self.props[name]:
                out = self._merge(out, [x for x in self._values_of(f) if isinstance(x, tuple) or "/" in x])
        return out or [UNKNOWN]

    def _path_start(self, i):
        while i >= 2 and self.V[i - 1] in (".", "?.") and self.K[i - 2] == "i":
            i -= 2
        return i

    def _bases(self, a, stop):
        """Base URLs of the HTTP client written as tokens a..stop (axios.create({baseURL}), ky.extend, ...)."""
        v, i = self._prim(a)
        while i < stop and self.V[i] in (".", "?.") and self.K[i + 1] == "i":
            v, i = self._member(v, self.V[i + 1]), i + 2
        out = []
        for x in v:
            if isinstance(x, tuple) and x[0] == "inst":
                out = self._merge(out, self._values_of(x[1]))
        d = self.defaults.get("".join(self.V[a:stop]))
        if not out and d and self._find(self.V[a], self.sc[a]) == self._find(self.V[d[1]], self.sc[d[1]]):
            out = self._values_of(d[0])
        return [b for b in out if isinstance(b, str) and b not in ("", UNKNOWN)]

    def _client(self, o):
        """Token of baseURL when the call at '(' o is given an object literal that has one."""
        if self.V[o + 1] == "{":
            cfg = self._object(o + 1)
            for k in _BASE_KEYS:
                if k in cfg:
                    return cfg[k]
        return None

    def _args(self, o):
        i, end, out = o + 1, self.M.get(o, self.n), []
        while i < end:
            out.append([x if isinstance(x, str) else UNKNOWN for x in self._values_of(i)])
            i = self._expr_end(i) + 1
        return out

    def _postfix(self, a, i):
        K, V, M = self.K, self.V, self.M
        while True:
            v = V[i]
            if K[i] != "o":
                return a, i
            if v in (".", "?.") and K[i + 1] == "i":
                name = V[i + 1]
                if V[i + 2] != "(":
                    a, i = self._member(a, name), i + 2
                    continue
                o, i = i + 2, M.get(i + 2, self.n) + 1
                base = self._client(o)
                if base is not None:
                    a = [("inst", base)]
                elif name == "concat" and all(isinstance(x, str) for x in a):
                    for x in self._args(o):
                        a = self._cat(a, x)
                elif name == "join" and a and isinstance(a[0], tuple) and a[0][0] == "arr":
                    sep = (self._args(o) or [[","]])[0][0]
                    out = None
                    for x in self._args(a[0][1]):
                        out = x if out is None else self._cat(self._cat(out, [sep]), x)
                    a = out or [""]
                elif name in ("replace", "replaceAll") and all(isinstance(x, str) for x in a):
                    ar = self._args(o)
                    if len(ar) == 2 and K[o + 1] == "s":
                        a = self._merge([], [x.replace(ar[0][0], ar[1][0], 1 if name == "replace" else -1) for x in a])
                    elif len(ar) == 2 and K[o + 1] == "r":
                        rx = _REGEX.match(self.blob, self.P[o + 1])
                        rx = rx and _SIMPLE_REGEX.match(rx.group())
                        if rx:
                            a = self._merge([], [re.sub(rx.group(1), lambda _m: ar[1][0], x, count=0 if rx.group(2) else 1)
                                                 for x in a])
                elif name == "freeze":
                    a = self._values_of(o + 1)
                elif name not in _KEEP_CALLS:
                    a = [UNKNOWN]
            elif v == "[" or v == "?." and V[i + 1] == "[":
                i += v == "?."
                end = M.get(i, self.n)
                if K[i + 1] == "s" and end == i + 2:
                    a = self._member(a, V[i + 1])
                else:           # ROUTES[name] where every caller passes a known name
                    keys = [x for x in self._values_of(i + 1) if isinstance(x, str) and x != UNKNOWN] if K[i + 1] == "i" else []
                    of, a = a, []
                    for x in keys[:MAX_VALUES]:
                        a = self._merge(a, [y for y in self._member(of, x) if y != UNKNOWN])
                    a = a or [UNKNOWN]
                i = end + 1
            elif v in ("(", "`(") or v == "?." and V[i + 1] == "(":
                i += v == "?."
                base = self._client(i) if V[i] == "(" else None
                if base is not None:
                    a = [("inst", base)]
                elif V[i] == "`(":            # url`/a/${b}`
                    a = [x if x.startswith(("/", "http")) else UNKNOWN for x in self._prim(i)[0]]
                else:
                    a = [UNKNOWN]
                i = M.get(i, self.n) + 1
            elif v in ("++", "--"):
                a, i = [UNKNOWN], i + 1
            else:
                return a, i

    # ----------------------------------------------------------------- public
    def get(self, name, pos):
        """The single constant string `name` holds at this offset, else None."""
        i = min(bisect.bisect_left(self.P, pos), self.n)
        try:
            r = self._name(name, i)
        except (_Stop, RecursionError, ValueError, IndexError):
            return None
        finally:
            self._depth = 0
        return r[0] if len(r) == 1 and isinstance(r[0], str) and "{}" not in r[0] else None

    def path_values(self, dotted, limit=5):
        """Strings that the reference `a.b.c` (or `*.b.c`) evaluates to where the file uses it."""
        out, tail = [], dotted.split(".")
        for n, m in enumerate(re.finditer(r"(?<![\w$])" + re.escape(dotted) + r"(?![\w$])", self.blob)):
            if n >= limit:
                break
            i = bisect.bisect_left(self.P, m.start())
            stop = i + 2 * len(tail) - 1
            if stop > self.n or self.K[i] != "i":
                continue
            try:
                i = self._path_start(i)
                v, i = self._prim(i)
                while i < stop and self.V[i] in (".", "?."):
                    v, i = self._member(v, self.V[i + 1]), i + 2
                out = self._merge(out, [x for x in v if isinstance(x, str) and x != UNKNOWN])
            except (_Stop, RecursionError, ValueError, IndexError):
                continue
            finally:
                self._depth = 0
                self._active.clear()
        return out

    def _is_candidate(self, j):
        K, V, M, k, v = self.K, self.V, self.M, self.K[j], self.V[j]
        if k == "s":
            return V[j + 1] == "+" or V[j + 1] == "." and V[j + 2] == "concat"
        if v == "`(":
            return V[j + 2] == "${" or V[M.get(j, self.n) + 1 if j in M else self.n] == "+"
        if v == "[":
            e = M.get(j, self.n)
            return e + 2 < self.n and V[e + 1] == "." and V[e + 2] == "join"
        if v == "(":
            e = M.get(j, self.n)
            return e < self.n and V[e + 1] == "+"
        if k != "i":
            return False
        i = j + 1
        for _ in range(8):
            if V[i] in (".", "?."):
                i += 2
            elif V[i] in ("(", "["):
                i = M.get(i, self.n) + 1
            else:
                break
            if i >= self.n:
                return False
        return V[i] == "+" and K[i] == "o"

    def strings(self, limit=20000):
        if self._strings is None:
            self._strings = self._build_strings(limit)
        return self._strings

    def _build_strings(self, limit):
        """(offset, text, is_request_argument) for every built string that contains a slash."""
        K, V, n, out, seen = self.K, self.V, self.n, [], set()
        clients = set()                     # c = got.extend({prefixUrl: ...}); c("users")
        for j in range(n):
            if V[j] in ("create", "extend", "defaults") and V[j + 1] == "(" and V[j - 1] == "." and self._client(j + 1) is not None:
                a = self._path_start(j)
                if V[a - 1] == "=" and K[a - 2] == "i":
                    clients.add(V[a - 2])

        def lead(i):
            """The reference with which a built address starts."""
            if V[i] == "`(" and V[i + 1] == "" and V[i + 2] == "${":
                i += 3
            path = [V[i]] if K[i] == "i" else []
            while path and V[i + 1] in (".", "?.") and K[i + 2] == "i":
                i += 2
                path.append(V[i])
            if path and len(path[-1]) > 2 and V[i + 1] in ("+", "}") and "location" not in path:
                self.open_refs.add((path[-2] if len(path) > 1 else "", path[-1]))

        def base_at(i):
            try:
                vals = self._values_of(i)
            except (_Stop, RecursionError, ValueError, IndexError):
                return
            finally:
                self._depth = 0
                self._active.clear()
            for x in vals:
                x = re.sub(r"^\{\}(?=/)", "", x) if isinstance(x, str) else ""
                if len(x) > 1 and _BASE_VALUE.match(x) and "/" in x and x not in self.bases:
                    self.bases.append(x)
        opened = []

        def values(i, whole, base):
            try:
                vals = self._values_of(i) if whole else self._add(i)[0]
            except (_Stop, RecursionError, ValueError, IndexError):
                return []
            finally:
                self._depth = 0
                self._active.clear()
            return [base.rstrip("/") + "/" + x.lstrip("/") if base and isinstance(x, str) and x != UNKNOWN
                    and not re.match(r"[a-z]+://|//", x) else x for x in vals]

        def run(i, req, whole, base=None):
            vals = values(i, whole, base)
            fixed = [x for x in vals if isinstance(x, str) and x[:1] in "/h" and x.count("/") > 1 and x not in self.general]
            if fixed:
                self.loose, self._memo, self._wide = True, self._wide, self._memo       # its values are remembered apart
                try:
                    wide = [g for g in values(i, whole, base) if isinstance(g, str) and UNKNOWN in g and g not in vals]
                except Exception:                           # an extra: it never costs what is already found
                    wide = []
                finally:
                    self.loose, self._memo, self._wide = False, self._wide, self._memo
                for x in fixed:
                    g = next((g for g in wide if _is_general(g, x)), None)
                    if g:
                        self.general[x] = g
            for x in vals:
                if isinstance(x, str) and x.startswith("{}/") and not base:
                    lead(i)
                if isinstance(x, str) and "/" in x and (x, req) not in seen:
                    seen.add((x, req))
                    out.append((self.P[i], x, req))
        for j in range(n):
            if len(out) >= limit:
                break
            k, v = K[j], V[j]
            if (k == "s" or k == "c" and V[j + 1] == "${") and v[:1] == "/" and _HINT.match(v):
                p, q = V[j - 1] if j else "", V[j + 1]
                if not (p in (":", "=") and V[j - 2] in _NOT_BASE_KEY or p == "(" and V[j - 2] in _NOT_BASE_CALL
                        or p in ("==", "===", "!=", "!==") or q in ("==", "===", ":")
                        or p == "+" and q != "+"):          # added behind something: the end of an address, not its start
                    rank = 0 if k == "c" or q in ("+", ".") else 1 if p in ("=", "=>", "return", "||", "??", "[", "?") \
                        or p == ":" and (V[j - 2] in _HINT_KEY or _BASE_NAME.match(V[j - 2])) else 2
                    self.hints[v] = min(rank, self.hints.get(v, 9))
            elif k == "s" and V[j - 1] == ":" and V[j - 2] == "namespace" and _HINT.match("/" + v):     # Ember: "api/v1"
                self.hints.setdefault("/" + v, 2)
            if k == "o":
                if v == "{":
                    opened.append(j)
                elif v == "}" and opened and self.M.get(opened[-1], n) <= j:
                    opened.pop()
            elif k in "is" and V[j + 1] in (":", "=") and K[j + 1] == "o" and j + 2 < n:
                if K[j + 2] == "s":
                    if len(v) > 2 and len(V[j + 2]) > 1 and "/" in V[j + 2] and _BASE_VALUE.match(V[j + 2]):
                        o = opened[-1] if opened else 0
                        o -= 2 if V[o - 1] == "(" and V[o - 2] == "freeze" else 0
                        o -= 2 if o > 3 and V[o] == "freeze" and V[o - 1] == "." else 0
                        parent = V[o - 2] if o > 1 and V[o - 1] in (":", "=") and K[o - 2] in "is" else ""
                        self.named.setdefault(v, set()).add((parent, V[j + 2]))
                elif _BASE_NAME.match(v) and len(self.bases) < 20:
                    base_at(j + 2)
            elif v in ("setBaseURL", "setBaseUrl", "setBasePath") and V[j + 1] == "(":
                base_at(j + 2)
            if k == "i" and V[j + 1] == "(" and j + 2 < n:
                if v in clients and V[j - 1] != ".":
                    try:
                        for b in self._bases(j, j + 1):
                            run(j + 2, True, True, b)
                    except (_Stop, RecursionError, ValueError, IndexError):
                        pass
                if v in _REQ_VERB and V[j - 1] in (".", "?.") and K[j - 2] == "i":
                    try:
                        a = self._path_start(j - 2)
                        for b in self._bases(a, j - 1):
                            run(j + 2, True, True, b)
                    except (_Stop, RecursionError, ValueError, IndexError):
                        pass
                if v in _REQ_FN or v in _REQ_VERB and V[j - 1] in (".", "?."):
                    if K[j + 2] == "i" and v not in _REQ_VERB or K[j + 2] == "o" and V[j + 2] in ("(", "`(") \
                            or K[j + 2] == "s" and V[j + 3] == "+":
                        run(j + 2, True, True)
                elif v == "open" and V[j - 1] == "." and V[j + 3] == ",":
                    run(j + 4, True, True)
            elif k == "i" and v in _REQ_KEY and V[j + 1] == ":" and V[j - 1] in ("{", ",") \
                    and (K[j + 2] == "i" or V[j + 2] == "`(" or V[j + 3] == "+"):
                run(j + 2, True, True)
            elif v == "query" and k == "i" and V[j + 1] == ":":         # RTK Query: query: id => `users/${id}`
                i = self.M.get(j + 2, n) + 1 if V[j + 2] == "(" else j + 3
                if V[i] == "=>" and (K[i + 1] == "s" or V[i + 1] == "`("):
                    run(i + 1, True, True)
            if (k in "si" or v in ("`(", "[", "(")) and k != "c":
                p = V[j - 1] if j else ";"
                if (p in _START_AFTER and K[j - 1] == "o" or not j or K[j - 1] == "i" and (p in _KW_BEFORE_EXPR or v == "`(")) \
                        and self._is_candidate(j) and not (p == ":" and V[j - 2] in _JSON_POINTER):
                    run(j, False, False)
        return out
