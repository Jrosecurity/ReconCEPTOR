"""Follows a request address back through functions, classes and objects.

js_eval answers "which strings can this expression produce?" inside one function. Here a request in a wrapper
(fetch(this.base + path)) is evaluated once for every way the wrapper is reached: call sites, instances, loops.
No library or framework is named; whatever cannot be known stays "{}". Work is limited by steps, never by time.
"""
import re

from core.js_parse import num_key
from core.js_eval import (JsEval, UNKNOWN, MAX_LEN, MAX_VALUES, _BASE_KEYS, _BASE_VALUE, _CLOSE, _KEEP_CALLS, _KW_BEFORE_EXPR, _OPEN,
                          _REGEX, _REQ_FN, _REQ_VERB, _SIMPLE_REGEX, _Stop, _PASS_FN)

_RELATIVE = re.compile(r"[A-Za-z][\w\-.]*(?:/[\w\-.~]+)*/?(?:\?[^\s'\"]*)?$")
WORD_ADDRESS = re.compile(r"[A-Za-z][\w\-]{1,40}(?:\.(?:php|json|aspx?|jsp|do|action|cgi|xml))?(?:\?[^\s'\"]*)?$")
ROUTE_TABLE = re.compile(r"(?:^|[_.]|(?<=[a-z]))(?i:apis?|routes?|endpoints?|urls?|uris?|paths?)(?=$|[_.]|[A-Z])")       # ENDPOINTS.CLAIM, apiRoutes.claim
_BASE_LIKE = re.compile(r"(?i)[\w$]*(?:url|uri|endpoint|host|api|base|root|prefix|server|gateway|backend|origin)_?$")
_LABELS = frozenset(("type", "kind", "tagName", "nodeName", "displayName", "code", "message", "event", "status", "state", "mode", "method", "role",
                     "label", "title", "className", "locale", "lang"))
_GLOBAL = frozenset(("window", "self", "globalThis", "global", "top", "parent", "this", "$", "jQuery"))
_ANSWER = frozenset(("then", "catch", "finally", "subscribe", "pipe", "json", "text", "done", "fail", "toPromise", "success", "unwrap"))
_HTTP_NAMES = frozenset(("axios", "$", "jQuery", "http", "$http", "httpClient", "ky", "superagent", "ajax", "request", "$axios"))
STEPS_FILE, MAX_SITES, DEPTH = 400_000, 1500, 9
# x.get(...) calls every method named get, so most callers of a method in a big file are none. (callers by name, go on where the work
# for one request ran out): the nearest callers first, then all of them, then once more with more patience
ROUNDS = (3, False), (1 << 30, False), (12, True)
TURNS, TURN = 2, 20_000                                      # of a function that calls itself with something else each time; work for them
LATE = 60_000                                                # for all requests in code that leads back to itself
STEPS = (20_000, 100_000, 300_000), (5_000, 30_000, 100_000), (3_000, 30_000, 100_000)      # work for one request, by kind and turn
_CLIENT_KEYS = _BASE_KEYS + ("prefix", "baseUri", "baseURI", "basePath", "base", "root", "host", "server", "endpoint", "uri", "url")
_URL_KEYS = ("url", "uri", "endpoint", "path")
_GLUED = re.compile(r"[^/{}?=&]\{\}/|/\{\}[^/{}?&#]")
_LOOP_FN = frozenset(("map", "forEach", "flatMap", "filter", "some", "every", "find"))
_COMMON = frozenset(("get", "set", "call", "apply", "bind", "then", "push", "map", "forEach", "filter", "reduce", "join", "next", "add",
                     "on", "emit", "has", "delete", "test", "exec", "keys", "values", "toString", "constructor", "render", "create",
                     "init", "run", "start", "update", "remove", "data", "value", "default", "find", "open", "send", "close"))
_URL_PARTS = {"origin": 1, "protocol": 2, "host": 3, "hostname": 4, "port": 5, "pathname": 6, "href": 0, "search": 0, "hash": 0}
_TESTS = frozenset(("startsWith", "endsWith", "includes"))
_STMT_WORDS = frozenset(("return", "typeof", "void", "new", "await"))
_BESIDE = ("url", "uri", "path", "baseURL", "baseUrl", "endpoint", "host", "pathname", "href", "method")
_PUT = ("set", "provide", "register", "constant", "value", "bind", "singleton")
_SAME = frozenset(("defineProperty", "defineProperties", "freeze", "seal", "preventExtensions"))      # Object.*: give back what they get
_MERGE = frozenset(("__assign", "assign", "extend", "merge", "defaults", "defaultsDeep", "assignIn"))
_REGISTER = ("constant", "value", "factory", "service")     # module.constant("API", x), module.factory("Task", function () {...})
_TAKE = frozenset(("get", "inject", "resolve", "use", "make"))
_VM_KEYS = ("data", "props", "computed", "methods", "state", "defaults")
_PLACEHOLDER = re.compile(r"\{[\w.\-]+\}|\$\{[^{}]*\}")
_ROUTE = re.compile(r"(?:GET|POST|PUT|PATCH|DELETE|HEAD) (/[\w\-./{}:*$@]*)$")
_HEADER = re.compile(r"(?i)(?:content-\w+|accept(?:-\w+)?|authorization|set-cookie|cookie|location|link|etag|x-[\w\-]+)$")
_LOCAL = re.compile(r"https?://localhost(?::\d+)?(?:/\{\})*/?$")                    # the stand-in inside axios
_MIME = re.compile(r"/?(?:application/(?:json|xml|x-[\w\-]+|octet-stream|pdf|javascript)|text/(?:html|xml|plain|css|javascript)|multipart/form-data)$")
_TWICE = re.compile(r"(?<=/)((?:[\w\-.]+/)+[\w\-.]+)\1(?=/|$)")          # base = f(base) read twice: "env/masterenv/master"
_STORES = frozenset(("Map", "WeakMap", "Set", "URLSearchParams", "Headers", "FormData"))
_METHODS = frozenset(("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"))
_WORDY = re.compile(r"[A-Za-z]{2}")


class _Budget(Exception):
    pass


class Flow(JsEval):
    def __init__(self, js):
        self.__dict__.update(js.__dict__)               # the same tokens and scopes
        self._memo, self._active, self._depth, self.cut, self.guessed = {}, set(), 0, False, False
        self.envs, self._ids, self.env = [{}], {frozenset(): 0}, 0
        self.anys = set()                                   # functions taken with the arguments of all their callers
        # Code that leads back to itself has no end. There is no fixed amount for a file: it goes on as long as new addresses come,
        # and stops when this much work in a row (more for bigger files) brought none.
        self.most = self.idle = int(STEPS_FILE * max(1, self.n / 250_000))
        self.short = False                                  # stopped that way
        self.settle, self._new_at = 0, {}
        self.turns, self.circle, self._running, self._circled, self._itself = 0, False, set(), set(), set()
        self.out, self.far, self.unfinished = [], False, False
        self.single, self.both, self._talks = {}, set(), None        # one-word addresses: {word: offset}, see words()
        self._written, self._ends, self._window, self._held = None, None, None, {}
        self.tight, self._looking, self._looped, self.partly = False, set(), set(), False
        self.asks_by_name = False                           # fetch(n.A.CLAIM), and n.A is not in this file
        self.near, self.patient = ROUNDS[0]
        self.needs, self.home, self.steps, self._limit = set(), frozenset(), 0, self.most
        self._ents, self._site_memo, self._cut, self._recv, self._fields_of = {}, {}, {}, None, {}
        self._args_by_name = self._stored = self._via = None
        self._way_memo, self._made, self._short, self._kids, self._defs = {}, None, None, None, None
        self._tables()

    # ----------------------------------------------------------------- tables
    def _tables(self):
        K, V, M, n, sc, par, kind = self.K, self.V, self.M, self.n, self.sc, self.par, self.kind
        self.arrow, self.params, self.start, self.at_scope, self.inner = set(), {}, {}, {}, {}
        self.returns, self.supers, self.classes, self.pat, self.method = {}, {}, {}, {}, {}
        self._new_of = self._class_by_ctor = self._packs = None
        self._backs = {}
        self._now, self._paths, self._own_name = {}, {}, {}
        self.rest, self.sub, self.kept, self.selfs, self.beside = {}, {}, {}, {}, {}
        for j in range(2, n):
            if V[j] == "this" and V[j - 1] == "=" and K[j - 2] == "i" and V[j + 1] in (",", ";", "}", "") and V[j - 3] not in (".", "?."):
                self.selfs[(self._find(V[j - 2], sc[j - 2]), V[j - 2])] = j           # var self = this
        self.own, self.alias, self.obj_this = {}, {}, {}
        for a, lst in self.opens.items():
            for kd, _end, prm, _name in lst:
                if kd != "F":
                    continue
                s = sc[a]
                while s > 0 and kind[s] != "F":
                    s = par[s]
                self.at_scope[a] = s
                st = a
                if V[a + 1] == "=>" or V[a] == "(" and V[M.get(a, n) + 1] == "=>":
                    self.arrow.add(s)
                    b = (M.get(a, n) + 1 if V[a] == "(" else a + 1) + 1
                    if V[b] != "{":
                        self.returns.setdefault(s, []).append((b, False))
                    st -= V[a - 1] == "async"
                else:
                    f = a - 1
                    f -= K[f] == "i" and V[f] != "function" and V[f - 1] in ("function", "*")
                    f -= V[f] == "*" and V[f - 1] == "function"
                    if V[f] == "function":
                        st = f - (V[f - 1] == "async")
                        self.at_scope[f] = s
                    if V[f] == "function" and self._this_passed(f, M.get(M.get(a, n) + 1, n)):
                        self.arrow.add(s)
                        self.inner[s] = "arguments" in V[max(0, f - 7):f]
                self.at_scope[st] = s
                self.start[s] = st
                self.params[s] = p = {}
                i, idx = prm
                if i < idx:
                    end, idx = idx, 0
                    while i < end:
                        rest = V[i] == "..."
                        self._pattern(i + rest, (), lambda at, path, dflt, x=idx, r=rest: p.setdefault(V[at], (x, path, r, dflt)))
                        i, idx = self._expr_end(i) + 1, idx + 1
        for s, prm in self.params.items():
            for x, (_i, path, *_r) in prm.items():
                if path and isinstance(path[-1], str):
                    self.alias.setdefault(path[-1], set()).add((x, s))
        opened, self.mcalls = [], {k: list(v) for k, v in self.mcalls.items()}
        for j in range(3, n):                               # useApi().get(...), (a ?? b).get(...), list[0].get(...)
            if K[j] == "i" and V[j - 1] in (".", "?.") and K[j - 1] == "o" and V[j - 2] in _CLOSE and K[j - 2] == "o":
                if V[j + 1] == "(" or V[j + 1] == "?." and V[j + 2] == "(":
                    self.mcalls.setdefault(V[j], []).append((j, j + 1 if V[j + 1] == "(" else j + 2))
        for j in range(n):
            v, k = V[j], K[j]
            if k == "o":
                if v in ("{", "["):
                    e = M.get(j, n)
                    if V[e + 1] == "=" and V[j - 1] in ("const", "let", "var", ",", "(", ";", "}", "{", ")"):
                        self._pattern(j, (), lambda at, path, dflt, src=e + 2: self._bound(at, src, path, dflt))
                    opened.append(j)
                elif v in ("}", "]"):
                    while opened and M.get(opened[-1], n) <= j:
                        opened.pop()
                elif v == "=" and K[j - 1] == "i" and K[j + 1] == "i" and V[j - 2] not in (".", "?."):
                    i, end = j + 1, min(self._expr_end(j + 1), j + 60)
                    while i < end:                           # x = mod && mod.load || y
                        if K[i] == "i" and V[i - 1] in ("=", "||", "??", "&&"):
                            while V[i + 1] in (".", "?.") and K[i + 2] == "i":
                                i += 2
                            if V[i + 1] in (",", ";", "}", ")", "", ":", "||", "??", "&&") or K[i + 1] == "i":
                                self.alias.setdefault(V[i], set()).add((V[j - 1], self._find(V[j - 1], sc[j - 1])))
                        i = M.get(i, i) + 1 if K[i] == "o" and V[i] in _OPEN else i + 1
                continue
            if k != "i":
                continue
            nv = V[j + 1]
            if v == "return" and V[j - 1] != "." and nv not in (";", "}", ":"):
                self.returns.setdefault(self.fn[sc[j]], []).append((j + 1, True))
            elif v == "for" and nv == "(" and V[j - 1] != ".":
                i = j + 2 + (V[j + 2] in ("const", "let", "var"))
                e = M.get(i, i) + 1 if V[i] in ("{", "[") else i + 1
                if V[e] in ("of", "in"):
                    loop = (sc[j + 1], e + 1, V[e] == "in")
                    self.method[-1 - loop[0]] = loop
                    self._pattern(i, (), lambda at, path, dflt, lp=loop: self._bound(at, ("loop", lp[0]), path, dflt))
            elif v == "class" and j in self.class_at:
                self._class(j)
            elif v == "arguments" and nv == "[" and V[j - 1] == "=" and V[j - 2] == "]":       # list[i - 1] = arguments[i]
                a = M.get(j - 2, 1)
                if K[a - 1] == "i":
                    self.rest[(self._find(V[a - 1], sc[a - 1]), V[a - 1])] = (self._plain(sc[j]), int(V[j - 3]) if K[j - 3] == "n"
                                                                             and V[j - 3].isdigit() and V[j - 4] == "-" else 0)
            elif v == "super" and nv == "(":
                s = sc[j]
                while s > 0 and kind[s] != "C":
                    s = par[s]
                self.supers.setdefault(s, j + 1)
            elif v == "this" and nv == ".":
                if V[j + 3] in ("=", "+=") and K[j + 3] == "o":
                    self.own.setdefault(self._plain(sc[j]), {}).setdefault(V[j + 2], []).append(j + 4)
                elif V[j + 3] == "." and V[j + 5] == "=":                  # this.config.endpoint = e
                    self.sub.setdefault((self._plain(sc[j]), V[j + 2]), []).append((V[j + 4], j + 6))
                elif V[j + 3] == "[" and V[M.get(j + 3, n) + 1] == "=":     # this.services[name] = new Service(name)
                    self.kept.setdefault((self.fn[sc[j]], "this", V[j + 2]), []).append(M.get(j + 3, n) + 2)
            elif nv == "." and K[j + 2] == "i" and V[j - 1] not in (".", "?.") and (V[j + 3] in ("=", "+=", "[") and K[j + 3] == "o"
                                                                                  or V[j + 3] == "." and V[j + 5] == "="):
                self._write_beside(j)
            elif nv == "[" and V[j - 1] not in (".", "?.") and V[M.get(j + 1, n) + 1] == "=":
                self.kept.setdefault((self.fn[sc[j]], "", v), []).append(M.get(j + 1, n) + 2)
            elif v == "prototype" and V[j - 1] == "." and K[j - 2] == "i":
                c = self._old_class(V[j - 2], j - 2)
                if c and nv == "." and V[j + 3] == "=":
                    c["m"].setdefault(V[j + 2], ("v", j + 4))
                    self._method_of(j + 4, c["id"])
                elif c and nv == "=" and V[j + 2] == "{":
                    for key, (kd, at) in self._entries(j + 2)[0].items():
                        c["m"].setdefault(key, (kd, at))
                        self._method_of(at, c["id"])
            elif v == "key" and nv == ":" and K[j + 2] == "s" and V[j + 4] in ("value", "get") and V[j + 5:j + 7] == [":", "function"] and V[j - 1] == "{":
                o = opened[-2] if len(opened) > 1 else 0             # helper(C, [{key: "list", value: function () {...}}])
                c = self._list_class(o)
                if c:
                    c["m"].setdefault(V[j + 2], ("v", j + 6) if V[j + 4] == "value" else ("g", j + 7 + (K[j + 7] == "i")))
                    self._method_of(j + 6, c["id"])
        for j in range(1, n):                                   # x = class y {...}, new function e() {...}: known inside only
            if V[j] in ("function", "class") and K[j] == "i" and V[j - 1] not in ("", ";", "}", "{", ")", "async", "export", "default", "."):
                i = j + 1 + (V[j + 1] == "*")
                s = self.at_scope.get(j) if V[j] == "function" else self.class_scope.get(self.class_at.get(j))
                if s and K[i] == "i" and V[i] != "extends" and V[i] not in self.names[s]:
                    self.names[s][V[i]] = [[(i, j, "=", s, 0)], None]
        self._private_names()
        self._injected_names()
        self.ctors = {c["ctor"] for c in self.classes.values()}
        self.bare_new = {}
        for j in range(1, n):
            if V[j - 1] == "new" and K[j] == "i" and V[j + 1] not in ("(", ".", "?."):
                self.bare_new.setdefault(V[j], []).append(j)
        for a, s in list(self.at_scope.items()):
            if s not in self.arrow and self.start.get(s) is not None and V[a] in ("(", "function", "async"):
                st = self.start[s]
                if st == a or V[a] == "(" and V[st] == "(":
                    o = self._literal_with(st)
                    if o is not None:
                        self.obj_this[s] = o

    def _private_names(self):
        """#name, written by compilers as helper(this, name, "f") with name = new WeakMap; also Object.assign(this, options)."""
        K, V, sc = self.K, self.V, self.sc
        self.secret, self.taken = {}, {}                   # call paren -> (field, function token or None); function -> options tokens
        weak = {(self._find(V[j - 2], sc[j - 2]), V[j - 2]): V[j + 1] for j in range(3, self.n)
                if V[j] == "new" and V[j - 1] == "=" and V[j + 1] in ("WeakMap", "WeakSet") and K[j - 2] == "i"}
        for o in range(2, self.n if weak else 0):
            if V[o] != "(" or K[o] != "o" or K[o + 1] != "i" or V[o + 2] not in (",", ")"):
                continue
            direct = V[o - 1] in ("get", "set") and V[o - 2] == "." and K[o - 3] == "i"         # name.set(this, value)
            at = o - 3 if direct else o + 3
            key = (self._find(V[at], sc[at]), V[at]) if K[at] == "i" and (direct or V[at + 1] in (",", ")") and V[o + 2] == ",") else None
            if key not in weak:
                continue
            toks, name = self._arg_tokens(o), "#%s@%s" % (V[at], key[0])
            if direct:
                toks = [toks[0], at] + toks[1:]
            kind = next((V[x] for x in toks[2:4] if K[x] == "s" and V[x] in ("f", "m", "a")), "")
            value = toks[2] if len(toks) > 2 and V[toks[2]] != kind else None
            if value is not None and weak[key] == "WeakMap":
                if V[value] != "void" and (V[o + 1] == "this" or (self._find(V[o + 1], sc[o + 1]), V[o + 1]) in self.selfs):
                    self.own.setdefault(self._plain(sc[o]), {}).setdefault(name, []).append(value)
            elif value is not None or kind and len(toks) > 3:
                self.secret[o] = name, value if value is not None else toks[3], kind == "a" or not kind and V[self.M.get(o, o) + 1] != "."
            else:
                self.secret[o] = name, None, False
        for o, c in ((o, c) for c, o in self.mcalls.get("assign", ())):
            if V[o + 1] == "this" and V[c - 2] == "Object":
                self.taken.setdefault(self._plain(sc[o]), []).extend(self._arg_tokens(o)[1:])

    def _injected_names(self):
        """Parameters that get their value by name: ["$http", "API", function (h, u) {...}], Svc.$inject = ["$http", "API"],
        factory("Task", function ($http, API) {...}); and where each name is registered."""
        K, V, M = self.K, self.V, self.M
        self.by_name, self.registry = {}, {}                # function -> names of its parameters; name -> [(kind, token)]
        for kind in _REGISTER + ("controller", "directive", "filter"):
            for _c, o in self.mcalls.get(kind, ()):
                if K[o + 1] == "s" and V[o + 2] == "," and M.get(o, 0) == self._expr_end(o + 3):
                    at = o + 3
                    if kind in _REGISTER:
                        self.registry.setdefault(V[o + 1], []).append((kind, at))
                    listed = [] if V[at] != "[" or K[at] != "o" else self._arg_tokens(at)
                    f = self.at_scope.get(listed[-1] if listed else at)
                    if f and all(K[x] == "s" for x in listed[:-1]):
                        order = sorted(self.params.get(f, {}).items(), key=lambda x: x[1][0])
                        self.by_name[f] = [V[x] for x in listed[:-1]] or [x for x, prm in order if not prm[1]]
        for j in range(2, self.n if self.registry or "$inject" in V else 0):
            if V[j] == "$inject" and V[j + 1] == "=" and V[j + 2] == "[" and V[j - 1] == "." and K[j - 2] == "i":
                s, names = self._find(V[j - 2], self.sc[j]), self._arg_tokens(j + 2)
                for w in self.names[s][V[j - 2]][0] if s is not None else ():
                    c = self.classes.get(self.class_scope.get(self.class_at.get(w[1]))) if isinstance(w[1], int) else None
                    f = c["ctor"] if c else self.at_scope.get(w[1])
                    if f and all(K[x] == "s" for x in names):
                        self.by_name[f] = [V[x] for x in names]
            elif V[j] == "[" and K[j] == "o" and K[j + 1] == "s" and V[j + 2] == "," and V[M.get(j, 0) - 1] == "}":      # controller: ["api", function (a) {...}]
                listed = self._arg_tokens(j)
                f = self.at_scope.get(listed[-1])
                if f and all(K[x] == "s" for x in listed[:-1]):
                    self.by_name.setdefault(f, [V[x] for x in listed[:-1]])
        for kind, at in [x for r in self.registry.values() for x in r if x[0] == "service"]:
            f = self._registered(at)
            f = self.at_scope.get(f[0][1]) if f and f[0][0] == "fn" else None
            if f and -f not in self.classes:
                self.classes[-f] = {"id": -f, "at": self.start[f], "ext": None, "m": {}, "static": {}, "ctor": f, "super": None}
                self.method[f] = -f

    def _registered(self, at):
        """What stands at a registration: the last entry of ["$http", function (h) {...}], or the value itself."""
        if self.V[at] == "[" and self.K[at] == "o":
            at = (self._arg_tokens(at) or [at])[-1]
        return [x for x in self._at(at, 0) if isinstance(x, tuple)]

    def _supplied(self, name):
        out = []
        for kind, at in self.registry.get(name, ())[:3]:
            if kind in ("constant", "value"):
                out = self._merge(out, self._at(at, 0))
                continue
            for f in self._registered(at)[:2]:
                if kind == "service" and f[0] in ("fn", "cls"):
                    out = self._merge(out, [("ins", f, (), ())])
                elif f[0] == "fn":
                    out = self._merge(out, self._call(f, ()))
        return [x for x in out if x != UNKNOWN]

    def _write_beside(self, j):
        """o.url = "/x" for a variable o, and self.x = ... where self is this."""
        V = self.V
        key = (self._find(V[j], self.sc[j]), V[j])
        if key in self.selfs:
            s = self._plain(self.sc[self.selfs[key]])
            if V[j + 3] in ("=", "+="):
                self.own.setdefault(s, {}).setdefault(V[j + 2], []).append(j + 4)
            elif V[j + 3] == ".":
                self.sub.setdefault((s, V[j + 2]), []).append((V[j + 4], j + 6))
        elif V[j + 3] in ("=", "+=") and key[0] is not None:
            self.beside.setdefault(key, {}).setdefault(V[j + 2], []).append(j + 4)

    def _this_passed(self, st, end):
        V, M = self.V, self.M
        if V[end + 1] == "." and V[end + 2] == "bind" and V[end + 4] == "this":
            return True
        i = st - 1
        for _ in range(12):                                 # the arguments before it
            if V[i] == "this" and V[i - 1] in ("(", ",") and V[i + 1] == ",":
                return True
            if V[i] not in (",", "void", "0", "null", "Promise", "this", "arguments") or i <= 0:
                break
            i -= 1
        return V[end + 1] == "," and V[end + 2] == "this" and V[end + 3] == ")"

    def _bound(self, at, src, path, dflt):
        self.pat[at] = (src, path, dflt)
        if path and isinstance(path[-1], str):
            self.alias.setdefault(path[-1], set()).add((self.V[at], self._find(self.V[at], self.sc[at])))

    def _pattern(self, i, path, add):
        """Calls add(token, path, default) for every name bound by the pattern at i."""
        K, V, M = self.K, self.V, self.M
        if K[i] == "i":
            add(i, path, i + 2 if V[i + 1] == "=" else None)
        elif V[i] in ("{", "[") and len(path) < 4:
            end, k, arr = M.get(i, self.n), 0, V[i] == "["
            i += 1
            while i < end:
                if arr:
                    if V[i] == ",":
                        i, k = i + 1, k + 1
                        continue
                    if V[i] != "...":
                        self._pattern(i, path + (k,), add)
                elif K[i] in "isn" and V[i + 1] == ":":
                    self._pattern(i + 2, path + (V[i],), add)
                elif K[i] == "i" and V[i + 1] in (",", "}", "="):
                    add(i, path + (V[i],), i + 2 if V[i + 1] == "=" else None)
                elif V[i] == "..." and K[i + 1] == "i":
                    add(i + 1, path, None)
                i, k = self._expr_end(i) + 1, k + 1

    def _plain(self, s):
        """The function that decides what `this` is in scope s."""
        while s > 0 and (self.kind[s] != "F" or s in self.arrow):
            if self.kind[s] == "C":
                return s
            s = self.par[s]
        return s

    def _method_of(self, at, cid):
        s = self.at_scope.get(at)
        if s is not None:
            self.method[s] = cid

    def _literal_with(self, st):
        """The object literal in which the function at st is a member."""
        V, M = self.V, self.M
        if V[st] == "(":
            i = st - 2 if V[st - 1] not in ("]",) else M.get(st - 1, 1) - 1
        elif V[st - 1] == ":":
            i = st - 3 if V[st - 2] != "]" else M.get(st - 2, 1) - 1
        else:
            return None
        for _ in range(400):
            if i <= 0 or V[i] == "{":
                break
            if V[i] in _CLOSE:
                i = M.get(i, 0)
            elif V[i] in _OPEN or V[i] == ";":
                return None
            i -= 1
        return i if i > 0 and V[i] == "{" and i not in self.class_body else None

    def _class(self, j):
        K, V, M, n = self.K, self.V, self.M, self.n
        b = self.class_at[j]
        s = self.class_scope.get(b)
        if s is None:
            return
        ext = next((i + 1 for i in range(j + 1, min(b, j + 3)) if V[i] == "extends"), None)
        c = self.classes[s] = {"id": s, "at": j, "ext": ext, "m": {}, "static": {}, "ctor": None, "super": None}
        i, end, last = b + 1, M.get(b, n), b
        while i < end:
            i = last = max(i, last + 1)                     # always forward, whatever the code looks like
            if V[i] in (";", ","):
                i += 1
                continue
            into, kd = c["m"], "m"
            if V[i] == "static" and V[i + 1] == "{":            # static { this.url = "/api" }
                e = M.get(i + 1, n)
                for k in range(i + 2, e - 3):
                    if V[k] == "this" and K[k] == "i" and V[k + 1] == "." and V[k + 3] == "=" and K[k + 3] == "o":
                        c["static"].setdefault(V[k + 2], ("v", k + 4))
                i = e + 1
                continue
            if V[i] == "static" and V[i + 1] not in ("(", "=", ";"):
                into, i = c["static"], i + 1
            while V[i] in ("async", "get", "set", "*") and V[i + 1] not in ("(", "=", ";", "}"):
                kd, i = {"get": "g", "set": "s"}.get(V[i], kd), i + 1
            if V[i] == "[":
                i = M.get(i, n) + 1
                key = None
            else:
                key, i = V[i], i + 1
            if V[i] == "(":
                if key == "constructor" and into is c["m"]:
                    c["ctor"] = self.at_scope.get(i)
                elif key and kd != "s":
                    into.setdefault(key, (kd, i))
                if into is c["static"] and i in self.at_scope:
                    self.method[self.at_scope[i]] = ("static", s)
                i = M.get(i, n) + 1
                if V[i] == "{":                                 # M leads back from a "}": never follow it here
                    i = M.get(i, n) + 1
            elif V[i] == "=":
                if key:
                    into.setdefault(key, ("v", i + 1))
                i = self._expr_end(i + 1)
            elif V[i] == "{":
                i = M.get(i, n) + 1

    def _old_class(self, name, j):
        """function C() { this.x = ... } with C.prototype.m = ...  (code compiled for old browsers)"""
        s = self._find(name, self.sc[j])
        if s is None:
            return None
        for w in self.names[s][name][0]:
            f = self.at_scope.get(w[1]) if isinstance(w[1], int) else None
            if f:
                cid = -f
                if cid not in self.classes:
                    self.classes[cid] = {"id": cid, "at": self.start[f], "ext": None, "m": {}, "static": {}, "ctor": f, "super": None}
                    self.method[f] = cid
                    self._old_parent(self.classes[cid], name, f)
                return self.classes[cid]
        return None

    def _list_class(self, o):
        """The class whose methods are in the list at o: helper(C, [...]), helper(C.prototype, [...]), e = [...], helper(t.prototype, e)"""
        K, V = self.K, self.V
        if V[o - 1] == "," and V[o - 3] in ("(", ","):
            return self._old_class(V[o - 2], o - 2)
        at = o - 4 if V[o - 3:o] == [".", "prototype", ","] else 0
        if V[o - 1] == "=" and K[o - 2] == "i":
            e = self.M.get(o, self.n)
            at = next((i - 2 for i in range(e + 1, min(e + 20, self.n - 3)) if V[i - 1:i + 3] == [".", "prototype", ",", V[o - 2]] and V[i + 3] in (",", ")")), 0)
        if at < 1 or K[at] != "i":
            return None
        s = self._find(V[at], self.sc[at])                  # t = C
        writes = [w[1] for w in self.names[s].get(V[at], ((), 0))[0] if isinstance(w[1], int)] if s is not None else ()
        if len(writes) == 1 and K[writes[0]] == "i" and V[writes[0]] not in ("function", "class", "new") and V[writes[0] + 1] in (",", ";", ")", "}"):
            at = writes[0]
        return self._old_class(V[at], at)

    def _old_parent(self, c, name, f):
        """helper(C, Parent) next to the constructor; Parent.call(this, args) inside it."""
        K, V, M, n = self.K, self.V, self.M, self.n
        a = self.start[f]
        end = M.get(M.get(next((x for x in range(a, a + 6) if V[x] == "("), a), n) + 1, n)
        for i in range(end + 1, min(end + 160, n)):
            if V[i] == name and V[i - 1] == "(" and K[i - 2] in "io" and V[i + 1] == "," and K[i + 2] == "i" and V[i + 3] in (")", ","):
                c["ext"] = i + 2
                break
        for i in range(a, end):
            if V[i] == "call" and V[i - 1] == "." and V[i + 1] == "(" and V[i + 2] == "this" and self.fn[self.sc[i]] == f:
                c["super"] = (i + 1, 1)
                break
            if V[i] == "(" and V[i + 1:i + 3] == ["this", ","] and K[i + 3] == "i" and V[i + 4:i + 6] == [",", "["]:
                c["super"] = (i + 5, 0)
                break

    def _entries(self, i):
        """({key: (kind, token)}, [spread tokens], [(key token, kind, token)]) of the object literal at i."""
        if i in self._ents:
            return self._ents[i]
        K, V, M, end = self.K, self.V, self.M, self.M.get(i, self.n)
        named, spread, computed = {}, [], []
        self._ents[i] = named, spread, computed
        i += 1
        while i < end:
            kd = "m"
            if V[i] == "..." and K[i] == "o":
                spread.append(i + 1)
            else:
                while V[i] in ("async", "get", "set", "*") and V[i + 1] not in (":", ",", "(", "}"):
                    kd, i = {"get": "g", "set": "s"}.get(V[i], kd), i + 1
                if V[i] == "[" and K[i] == "o":
                    e = M.get(i, end)
                    if V[e + 1] == ":":
                        computed.append((i + 1, "v", e + 2))
                    elif V[e + 1] == "(":
                        computed.append((i + 1, kd, e + 1))
                elif K[i] in "isn":
                    if V[i + 1] == ":":
                        named[V[i]] = ("v", i + 2)
                    elif V[i + 1] == "(" and kd != "s":
                        named.setdefault(V[i], (kd, i + 1))
                    elif V[i + 1] in (",", "}"):
                        named[V[i]] = ("v", i)
            e = self._expr_end(i)
            i = e + 1 if e > i or V[e] == "," else i + 1
        return named, spread, computed

    # ------------------------------------------------------------ environments
    def _intern(self, d):
        key = frozenset(d.items())
        if key not in self._ids:
            self._ids[key] = len(self.envs)
            self.envs.append(d)
        return self._ids[key]

    def _bind(self, env, *more):
        d = dict(self.envs[env])
        d.update(more)
        return self._intern(d)

    def _chain(self, s):
        """Scopes around s, and the classes compiled to functions they belong to."""
        out = set()
        while s > 0:
            out.add(s)
            m = self.method.get(s)
            if isinstance(m, int):
                out.add(m)
            s = self.par[s]
        return out

    def _only(self, env, s):
        """The part of env that code in scope s can see."""
        if not env:
            return 0
        key = (env, s)
        if key not in self._cut:
            ch = self._chain(s)
            self._cut[key] = self._intern({k: v for k, v in self.envs[env].items() if k in ch})
        return self._cut[key]

    def _tick(self, n=1):
        """Everything that can call itself counts its work here."""
        self.steps += n
        if self.steps > self._limit:
            raise _Budget()

    def _shared(self, make, room=20_000):
        """make() for a table the whole file uses: the share of the request that happens to ask first does not cut it short."""
        was, self._limit = self._limit, max(self._limit, self.steps + room)
        try:
            return make()
        finally:
            self._limit = was

    def _values_of(self, i):
        tok = i[1] if isinstance(i, tuple) else i
        env = self._only(self.env, self.sc[tok])
        key = (i, env)
        special = self._now and any(lo <= tok < hi for v in self._now.values() for _x, lo, hi, _m in v)
        for r, needs, anys, room in () if special else self._memo.get(key, ()):
            if room <= self._depth and needs <= self.home and not anys & self.home:     # worked out for the same question
                self.needs |= needs
                self.anys |= anys
                self.cut = self.cut or room > 0
                return r
        if key in self._active or self._depth > 38:
            self.cut = True                                     # missing for lack of depth or inside itself: good for this question only
            return [UNKNOWN]
        self._tick()
        self._active.add(key)
        before, self.needs, was, self.env = self.needs, set(), self.env, env
        others, self.anys = self.anys, set()
        outer, self.cut = self.cut, False
        try:
            r = self._member(self._values_of(tok), i[2]) if isinstance(i, tuple) else self._expr(i)[0]
        except _Stop:
            r = [UNKNOWN]
        finally:
            self._active.discard(key)
            mine, self.needs, self.env = self.needs, before, was
            free, self.anys = self.anys, others
            cut, self.cut = self.cut, self.cut or outer
        self.needs |= mine
        self.anys |= free
        mine, free = frozenset(mine), frozenset(free)           # an older answer to the same question needed more room: never used again
        self._memo[key] = [(r, mine, free, self._depth if cut else 0)] + [x for x in self._memo.get(key, ()) if x[1] != mine or x[2] != free]
        return r

    def _seq(self, i):
        e = self._expr_end(i)
        while self.V[e] == "," and self.K[e] == "o":
            i = e + 1
            e = self._expr_end(i)
        return self._values_of(i)

    def _cat(self, a, b):
        """All combinations; of too many the ones that say most are kept."""
        if len(a) * len(b) > MAX_VALUES:
            def worth(x):
                return (0 if not isinstance(x, str) or x == UNKNOWN else 2 if x[:4] == "http" or x[:1] == "/" else 1) if len(x) else 1
            a, b = sorted(a, key=worth, reverse=True), sorted(b, key=worth, reverse=True)
            while len(a) * len(b) > 2 * MAX_VALUES:
                if len(a) >= len(b):
                    a = a[:-1]
                else:
                    b = b[:-1]
        out = []
        for x in a:
            for y in b:
                x1, y1 = x if isinstance(x, str) else UNKNOWN, y if isinstance(y, str) else UNKNOWN
                out.append((x1 + y1)[:MAX_LEN].replace("{}{}", "{}"))
        return self._merge([], out)

    def _tag(self, vals):
        return [x + (self.env,) if isinstance(x, tuple) and len(x) == 2 and x[0] in ("fn", "arr", "obj", "cls") else x for x in vals]

    def _expr(self, i):
        if self.V[i] in ("function", "async") and self.K[i] == "i":
            r, e = self._prim(i)
            if self.V[e] == "(":
                return self._postfix(r, e)
        r, e = super()._expr(i)
        return self._tag(r), e

    def _unary(self, i):
        if self.V[i] == "!" and self.K[i + 1] == "n" and self.V[i + 1] in "01":
            return [("bool", self.V[i + 1] == "0")], i + 2
        if self.V[i] == "new" and self.K[i] == "i":
            r, e = super()._unary(i)
            return [("ins", x, None, ()) if isinstance(x, tuple) and x[0] == "cls" else x for x in r], e
        return super()._unary(i)

    def _prim(self, i):
        if self.K[i] == "i" and self.V[i] in ("this", "super"):
            return self._this(i), i + 1
        if self.K[i] == "i" and self.V[i] == "class" and i in self.class_at:
            return [("cls", self.class_at[i], self.env)], self.M.get(self.class_at[i], self.n) + 1
        if self.K[i] == "i" and (self.V[i] == "function" or self.V[i] == "async" and self.V[i + 1] == "function"):
            a = next((x for x in range(i, min(i + 6, len(self.V))) if self.V[x] == "("), i)       # function (e) {...}(x) is called at once
            return [("fn", i, self.env)], self.M.get(self.M.get(a, i) + 1, self._expr_end(i) - 1) + 1
        r, e = super()._prim(i)
        return self._tag(r), e

    # ------------------------------------------------------------------ names
    def _name(self, name, j):
        vals = self._name_of(name, j)
        for lo, hi, text in self._endings().get(name, ()):          # base.endsWith("/api") && (url = `${base}v2/${path}`)
            s = self._find(name, self.sc[j]) if lo <= j < hi else None
            if s is not None and s == self._find(name, self.sc[lo - 1]) and not any(         # not changed since: b = b.slice(0, -4)
                    lo <= w[0] < j and not (isinstance(w[1], int) and w[1] <= j < self._expr_end(w[1])) for w in self.names[s][name][0]):
                fit = [x for x in vals if isinstance(x, str) and x.endswith(text)]
                return self._merge(fit, [UNKNOWN + text]) if UNKNOWN in vals or "" in vals else fit or vals
        return vals

    def _endings(self):
        """{name: [(from, to, text)]}: between these tokens the text ends with this, the code has just checked it."""
        if self._ends is None:
            self._ends, V, K, i = {}, self.V, self.K, 0
            while True:
                try:
                    i = V.index("endsWith", i + 1)
                except ValueError:
                    break
                if i + 5 >= self.n or V[i - 1] not in (".", "?.") or K[i - 2] != "i" or V[i - 3] in (".", "?.", "!") or V[i + 1] != "(":
                    continue
                text, e = self._text(i + 2)
                if not text or V[e] != ")" or not re.search(r"\w", text):
                    continue
                at, e, asks = e + 1, e + 1, 0
                if V[at] == ")" and V[i - 4] == "if" and V[i - 3] == "(":
                    at = e = at + 1
                    e = self.M.get(at, at) if V[at] == "{" else self._expr_end(at)
                elif V[at] in ("&&", "?"):
                    while e < self.n:
                        if K[e] == "o":
                            if V[e] in _OPEN:
                                e = self.M.get(e, self.n)
                            elif V[e] == "?":
                                asks += 1
                            elif V[e] == ":" and asks > 1:
                                asks -= 1
                            elif V[e] in _CLOSE or V[e] in ("||", "??", ",", ";", ":"):
                                break
                        e += 1
                    e = min(e, self._expr_end(at + 1))
                if e > at:
                    self._ends.setdefault(V[i - 2], []).append((at, e, text))
        return self._ends

    def _text(self, i):
        """(text, token after it) of "text" or `text`, (None, i) for anything else"""
        if self.K[i] == "s":
            return self.V[i], i + 1
        if self.V[i] == "`(" and self.K[i + 1] == "c" and self.V[i + 2] == "`)":
            return self.V[i + 1], i + 3
        return None, i

    def _name_of(self, name, j):
        s = self._find(name, self.sc[j])
        if name == "arguments" and s is None:
            return self._param(self._plain(self.sc[j]), (0, (), True, None))
        if s is None:
            return [("net",)] if name == "fetch" else [("bool", name == "true")] if name in ("true", "false") else self._of_window(name)
        if (s, name) in self.rest:
            f, k = self.rest[(s, name)]
            return self._param(f, (k, (), True, None))
        writes, _ = self.names[s][name]
        p, vals, known = self.params.get(s, {}).get(name), [], False
        if p:
            vals = self._param(s, p)
            known = any(x != UNKNOWN for x in vals)
        here = self.fn[self.sc[j]]
        local = all(self.fn[w[3]] == here for w in writes)
        for x, lo, hi, mark in self._now.get((s, name), ())[-1:]:
            if lo <= j < hi:
                self.needs.add(mark)
                return [x]
        reach = [w for w in writes if w[0] < j and not (isinstance(w[1], int) and w[1] <= j < self._expr_end(w[1]))] if local else writes
        if local and reach:
            path = self._path
            if self.fn[s] != here:                          # lives longer than one call: the cases of a compiled async function run in turn
                def path(t):
                    return [q for q in self._path(t) if self.V[q] not in ("case", "default")]
            vals = self._after((s, name), vals or [UNKNOWN], [(w, path(w[0])) for w in reach[-16:]], 0, path(j), p)
        for tok, ex, op, wsc, cond in ([] if local and reach else reach or ([] if p else writes))[-12:]:
            if p and op == "?=":
                if known:
                    continue
                new = self._values_of(ex)
            elif tok in self.pat:
                new = self._from_pattern(*self.pat[tok])
            elif ex is not None:
                new = self._values_of(ex) if op != "+=" else [UNKNOWN]
            elif not p:
                new = [UNKNOWN]
            else:
                continue
            vals = self._merge([x for x in vals if x != UNKNOWN], new)
        if (s, name) in self.beside and self.K[j] == "i":
            vals = self._with_writes(vals or [UNKNOWN], self.beside[(s, name)], j)
        return vals or [UNKNOWN]

    def _path(self, tok):
        """The conditions token tok stands under inside its function, outermost first; each is the token before the block."""
        if tok in self._paths:
            return self._paths[tok]
        K, V, M, out, i = self.K, self.V, self.M, [], tok
        low = self.start.get(self.fn[self.sc[tok]], 0)
        while i > low:
            j, last = i - 1, None
            while j > low and not (K[j] == "o" and V[j] in _OPEN):           # back to the start of the block
                if K[j] == "o" and V[j] in _CLOSE:
                    if V[j] == ")" and last is None and V[M.get(j, 1) - 1] in ("if", "for", "while"):
                        last = j
                    if V[j] == "}" and last is None and V[M.get(j, 1) - 1] in (")", "else", "try", "finally", ";", "{", "}"):
                        last = -1                                            # the statement before this one
                    j = M.get(j, 1) - 1
                    continue
                if last is None:
                    if V[j] == "else" and K[j] == "i" or V[j] == "?" and K[j] == "o":
                        last = j
                    elif V[j] == ":" and K[j] == "o" and self._question(j, low):
                        last = j
                    elif V[j] == ";":
                        last = -1
                if V[j] in ("case", "default") and K[j] == "i" and (last is None or last < 0) and self._is_switch(j):
                    last = j
                    break
                j -= 1
            if last is not None and last > 0:
                out.append(last)
            while j > low and not (K[j] == "o" and V[j] in _OPEN):
                j = M.get(j, 1) - 1 if K[j] == "o" and V[j] in _CLOSE else j - 1
            if j <= low:
                break
            b = V[j - 1]
            if V[j] == "{" and (b == "else" or b == ")" and V[M.get(j - 1, 1) - 1] in ("if", "for", "while", "catch")) \
                    or V[j] == "(" and K[j - 1] == "o" and (b in ("&&", "||", "??", "?") or b == ":" and self._question(j - 1, low)):
                out.append(j - 1)
                if b in ("else", ")", "?", ":"):                             # its own statement is this condition
                    i = M.get(j - 1, 1) if b == ")" else j - 1
                    if b in ("?", ":"):
                        i = self._question(j - 1, low) or i
                    continue
            i = j
        self._paths[tok] = out[::-1]
        return self._paths[tok]

    def _question(self, i, low):
        """The ? of the : or ? at i, or 0."""
        K, V, M, deep = self.K, self.V, self.M, 0
        if V[i] == "?":
            return i
        for _ in range(400):
            i -= 1
            if i <= low:
                return 0
            if K[i] != "o" and V[i] not in ("case", "default"):
                continue
            v = V[i]
            if v in _CLOSE and K[i] == "o":
                i = M.get(i, 1)
            elif v == ":" and K[i] == "o":
                deep += 1
            elif v == "?" and K[i] == "o":
                if not deep:
                    return i
                deep -= 1
            elif v in (";", "case", "default") or v in _OPEN and K[i] == "o":
                return 0
        return 0

    def _is_switch(self, j):
        K, V, M = self.K, self.V, self.M
        while j > 0 and not (K[j] == "o" and V[j] in _OPEN):
            j = M.get(j, 1) - 1 if K[j] == "o" and V[j] in _CLOSE else j - 1
        return V[j] == "{" and V[j - 1] == ")" and V[M.get(j - 1, 1) - 1] == "switch"

    def _other_of(self, q, old, end):
        """True when condition q is the else (or the next case) of condition old, whose last token is end."""
        V, M = self.V, self.M
        if V[q] in ("case", "default"):
            return V[old] in ("case", "default")
        if V[q] == ":":
            return self._question(q, 0) == old
        if V[q] == ")" and V[M.get(q, 1) - 2] == "else":
            q = M.get(q, 1) - 2
        elif V[q] != "else":
            return False
        b = q - 1 - (V[q - 1] == ";")
        return b == (M.get(old + 1, -9) if V[old + 1] in ("(", "{") else -9) or end - 1 <= b <= end

    def _after(self, key, vals, writes, d, reader, p):
        """Values of a variable after these writes: branches are kept apart, conditions that are certain are respected."""
        i, rest, acc, old, end = 0, None, [], None, 0
        while i < len(writes):
            w, path = writes[i]
            if len(path) <= d:
                vals, old, i = self._write(key, vals, w, p), None, i + 1
                continue
            q, k = path[d], i
            while k < len(writes) and len(writes[k][1]) > d and writes[k][1][d] == q:
                k += 1
            group, i = writes[i:k], k
            other = old is not None and self._other_of(q, old, end)
            last = group[-1][0][1]
            stop = self._expr_end(last) if isinstance(last, int) else group[-1][0][0] + 1
            if len(reader) > d and reader[d] != q and self._other_of(reader[d], q, stop):
                continue                                                     # the reader is in the other branch
            if not other:
                rest, acc = vals, []
            yes, no = self._split(key, rest, q)
            if len(reader) > d and reader[d] == q:
                vals, old = self._after(key, yes or rest, group, d + 1, reader, p), None
                continue
            if yes:
                acc = self._merge(acc, self._after(key, yes, group, d + 1, reader, p))
            rest, old, end = [] if self.V[q] in ("else", ":", "default") else no, q, stop
            vals = self._merge([x for x in rest if x != UNKNOWN], acc) or [UNKNOWN]
        return vals

    def _write(self, key, vals, w, p):
        tok, ex, op, *_ = w
        known = [x for x in vals if x != UNKNOWN]
        if tok in self.pat and op != "?=":
            return self._from_pattern(*self.pat[tok])
        if ex is None:
            return vals if p else [UNKNOWN]
        if op == "?=" and known:
            return vals
        if not isinstance(ex, int):
            return self._values_of(ex)
        end = self._expr_end(ex)
        if ex not in self._own_name:
            self._own_name[ex] = any(self.V[i] == key[1] and self.K[i] == "i" and self.V[i - 1] not in (".", "?.")
                                     and self._find(key[1], self.sc[i]) == key[0] for i in range(ex, min(end, ex + 300)))
        if self._own_name[ex] and known:
            new = []
            for x in vals:
                y = self._with(key, x, ex, end, lambda: self._values_of(ex))
                new = self._merge(new, self._cat([x], y) if op == "+=" else y)
        else:
            new = self._values_of(ex)
            if op == "+=":
                new = self._cat(vals, new)
        return self._merge(known, new) if op in ("||=", "??=") else new

    def _with(self, key, x, lo, hi, ask):
        """ask() while the variable is x in the tokens lo..hi."""
        mark = -100 - lo
        self._now.setdefault(key, []).append((x, lo, hi, mark))
        try:
            return ask()
        finally:
            self._now[key].pop()
            if not self._now[key]:
                del self._now[key]
            self.needs.discard(mark)

    def _test(self, q):
        """(first token, end, negated) of the condition before the block that follows token q, or None."""
        V, M = self.V, self.M
        if V[q] == ")":
            lo = M.get(q, 1) + 1
            return (lo, q, False) if V[lo - 2] == "if" else None
        if V[q] not in ("&&", "||", "?"):
            return None
        lo, hi = self._chain_start(q - 1), q
        if V[lo - 1] in ("===", "==", "!==", "!="):
            lo = self._chain_start(lo - 2)
            lo -= V[lo - 1] == "void"
        while V[lo - 1] == "!":
            lo -= 1
        if V[lo - 1] in ("&&", "||", "??", "+", "===", "==", "!==", "!=", "<", ">", ".") or V[lo] in _STMT_WORDS and V[lo] != "void":
            return None
        return lo, hi, V[q] == "||"

    def _split(self, key, vals, q):
        """The values for which condition q can hold, and those for which it can fail."""
        t = self._test(q)
        if not t:
            return vals, vals
        lo, hi, flip = t
        yes, no = [], []
        for x in vals:
            r = self._with(key, x, lo, hi, lambda: self._decide(lo, hi))
            if flip and r is not None:
                r = not r
            if r is not False:
                yes.append(x)
            if r is not True:
                no.append(x)
        return yes, no

    def _chain_start(self, i):
        """First token of a.b(...).c that ends at i."""
        for _ in range(12):
            if self.V[i] in (")", "]") and self.K[i] == "o":
                i = self.M.get(i, 1)
                if self.V[i - 1] in (")", "]") or self.K[i - 1] == "i" and self.V[i - 1] not in _STMT_WORDS and not self._command(i - 1):
                    i -= 1
                    continue
                return i
            i = self._path_start(i)
            if self.V[i - 1] in (".", "?.") and self.V[i - 2] in (")", "]"):
                i -= 2
                continue
            return i
        return i

    def _given(self, i, end):
        """Values of the plain expression i..end when they are certain: it starts at a parameter of this call,
        at a variable being worked out, or it is a property of an object that is known completely."""
        if self.K[i] != "i" or self._chain_start(end - 1) != i or self.V[end - 1] == ")":
            return ()
        s = self._find(self.V[i], self.sc[i])
        if (s, self.V[i]) not in self._now and (self.envs[self.env].get(s) is None or self.V[i] not in self.params.get(s, {})):
            if s is None or self.V[i + 1] != "." or i + 3 != end or len(self.names[s].get(self.V[i], ((), 0))[0]) != 1:
                return ()
            r = self._values_of(i) if self._expr_end(i) == i + 1 else self._name(self.V[i], i)
            r = self._sure(r[0], self.V[i + 2]) if len(r) == 1 else None
            return r if r and all(x != UNKNOWN for x in r) else ()
        self.guessed = False
        try:
            r, e = self._postfix(*self._prim(i), stop=end)
        except _Stop:
            return ()
        return r if e == end and not self.guessed and all(x != UNKNOWN for x in r) else ()

    def _lacks(self, x, name):
        """x is an object written out in full, and has no such property."""
        if isinstance(x, tuple) and x[0] == "any":                          # assign({}, {host: ...})
            return any(self._lacks(v, name) for v in x[1]) and all(self._sure(v, name) == [] for v in x[1])
        return isinstance(x, tuple) and x[0] in ("obj", "mix") and (x[0] == "mix" or bool(self._entries(x[1])[0])) and self._sure(x, name) == []

    def _sure(self, x, name):
        """Values of x.name; [] when x certainly has no such property, None when that is not certain."""
        if not isinstance(x, tuple) or self._depth > 30:
            return None
        if x[0] == "rec":
            return [v for k, v in x[1] if k == name][-1:]
        key = x[0] == "obj" and (x[1], x[2], name)
        if key in self._looking:                            # e = {...e, ...t}: e is made of itself
            if self.tight:
                return None
            raise RecursionError                            # costs a lot of work: when the other requests are done
        if key:
            self._looking.add(key)
        try:
            return self._surely(x, name)
        finally:
            self._looking.discard(key)

    def _surely(self, x, name):
        if x[0] == "mix":
            for v in reversed(x[1]):
                r = self._sure(v, name)
                if r is None or r:
                    return r
            return []
        if x[0] != "obj":
            return None
        named, spread, computed = self._entries(x[1])
        if computed:
            return None
        for i in reversed(spread):
            if name in named and named[name][1] > i:
                break
            v = self._at(i, x[2])
            r = self._sure(v[0], name) if len(v) == 1 else None
            if r is None or r:
                return r
        return self._entry(named[name], x, x[2]) if name in named else []

    def _nothing(self, i, end):
        """x === void 0, null == x, x == null, void 0 !== x: True or False when it is certain whether x was given."""
        V = self.V
        for v, w in ((("void", "0"), ("===", "==", "!==", "!=")), (("null",), ("==", "!=")), (("undefined",), ("===", "==", "!==", "!="))):
            k = len(v)
            if tuple(V[i:i + k]) == v and V[i + k] in w:
                a, b, op = i + k + 1, end, V[i + k]
            elif tuple(V[end - k:end]) == v and V[end - k - 1] in w:
                a, b, op = i, end - k - 1, V[end - k - 1]
            else:
                continue
            if self.K[a] != "i" or self._chain_start(b - 1) != a or V[b - 1] == ")":
                return None
            return op[0] == "!" if self._given(a, b) else op[0] != "!" if self._absent(a, b) else None
        return None

    def _absent(self, a, b):
        """A parameter for which this call has no argument, and no default."""
        s = self._find(self.V[a], self.sc[a])
        p = self.params.get(s, {}).get(self.V[a])
        if b == a + 3 and self.V[a + 1] == "." and self.K[a] == "i":         # options.url of {host: ...}
            of = self._name(self.V[a], a)
            return bool(of) and all(self._lacks(x, self.V[a + 2]) for x in of)
        if b != a + 1 or not p or p[1] or p[2] or any(w[2] == "?=" or w[0] < a for w in self.names[s][self.V[a]][0]):
            return False
        e = self.envs[self.env].get(self._plain(s) if self.inner.get(s) else s)
        return bool(e) and e[0] is not None and p[0] >= len(e[0])

    def _decide(self, i, end):
        """x.startsWith("/"), x.endsWith("/"), x.includes("?"), x === "text" and x itself, where x is known text."""
        V, M, flip = self.V, self.M, False
        while V[i] == "!" and self.K[i] == "o":
            i, flip = i + 1, not flip
        r = self._nothing(i, end)
        if r is not None:
            return r != flip
        for a, b, lit in ((i, end - 2, end - 1), (i + 2, end, i)):
            if b > a and self.K[lit] == "s" and V[end - 2 if lit > a else i + 1] in ("===", "==", "!==", "!="):
                r = self._given(a, b)
                hit = {(x == V[lit]) != (V[end - 2 if lit > a else i + 1][0] == "!") for x in r}
                return hit.pop() if len(hit) == 1 and not flip and all(isinstance(x, str) and UNKNOWN not in x for x in r) else None
        if V[end - 1] != ")":
            hit = {x[1] if x[0:1] == ("bool",) else bool(x) for x in self._given(i, end)}
            return hit.pop() != flip if len(hit) == 1 else flip if self.K[i] == "i" and self._absent(i, end) else None
        o = M.get(end - 1, 0)
        if V[end - 1] != ")" or V[o - 1] not in _TESTS or V[o - 2] not in (".", "?.") or self.K[o + 1] != "s" or V[o + 2] != ")" \
                or o - 2 <= i or self._chain_start(o - 3) != i:
            return None
        what, name, out = V[o + 1], V[o - 1], set()
        try:
            r, e = self._postfix(*self._prim(i), stop=o - 2)
        except _Stop:
            return None
        if e != o - 2:
            return None
        for x in r:
            if not isinstance(x, str):
                return None
            hit = x.startswith(what) if name == "startsWith" else x.endswith(what) if name == "endsWith" else what in x
            open_end = x[:2] == UNKNOWN if name == "startsWith" else x[-2:] == UNKNOWN if name == "endsWith" else UNKNOWN in x
            if not hit and open_end:
                return None
            out.add(hit)
        return out.pop() != flip if len(out) == 1 else None

    def _with_writes(self, vals, writes, j):
        """The value of o after o.url = "/x"; of a URL after u.pathname = "/x"."""
        here, more = self.fn[self.sc[j]], []
        for k in _BESIDE:
            for w in writes.get(k, ())[:4]:
                if self.fn[self.sc[w]] != here or w < j and not w <= j < self._expr_end(w):
                    more += [(k, self.V[w - 1], y) for y in self._values_of(w) if y != UNKNOWN]
        for k, op, y in more:
            if k == "pathname" and isinstance(y, str):
                new = []
                for x in vals:
                    m = re.match(r"((?:https?://[^/?#]*|\{\})?)([^?#]*)", x) if isinstance(x, str) else None
                    if m:
                        new.append(m.group(1) + (m.group(2).rstrip("/") if op == "+=" else "") + ("" if y[:1] in "/{" else "/") + y)
                vals = self._merge([x for x in vals if not isinstance(x, str) or op == "+="], new)
            elif k == "href" and op == "=":
                vals = [y]
        rec = tuple((k, y) for k, op, y in more if k != "pathname" and op == "=")
        return [("mix", (x, ("rec", rec))) if isinstance(x, tuple) and x[0] in ("obj", "mix") else x for x in vals] if rec else vals

    def _from_pattern(self, src, path, dflt):
        if isinstance(src, tuple):                          # for (const [name, path] of ...)
            b = self.envs[self.env].get(src[1])
            if b is None and src[1] in self.home:
                self.needs.add(src[1])
                return [UNKNOWN]
            if b is None:                                   # a loop inside a function that is worked out as a whole
                self.anys.add(src[1])
                loop = self.method.get(-1 - src[1])
                r = [y for v in self._values_of(loop[1]) if isinstance(v, tuple)
                     for y in (list(self._entries(v[1])[0]) if loop[2] and v[0] == "obj" else self._items(v))[:MAX_VALUES]] \
                    if loop and loop[0] == src[1] else []
                r = self._merge([], r) or [UNKNOWN]
            else:
                r = list(b[0][0]) if b[0] else [UNKNOWN]
        else:
            r = self._values_of(src)
        for key in path:
            r = self._member(r, key)
        if dflt is not None and all(x == UNKNOWN for x in r):
            r = self._values_of(dflt)
        return r

    def _param(self, s, p):
        if self.inner.get(s):
            return self._param(self._plain(s), p)
        idx, path, rest, dflt = p
        names = self.by_name.get(s)
        if names and idx < len(names) and names[idx] in self.registry and not path and not rest:
            r = self._supplied(names[idx])
            if r:
                return r
        b = self.envs[self.env].get(s)
        if b is None:
            if s in self.home:
                self.needs.add(s)
                return [UNKNOWN]
            self.anys.add(s)
            return self._any_caller(s, p)
        if b[0] is None:
            return [UNKNOWN]
        if rest:
            return [("list", tuple(a[0] if a else UNKNOWN for a in b[0][idx:]))]
        r = list(b[0][idx]) if idx < len(b[0]) else [UNKNOWN]
        for key in path:
            r = self._member(r, key)
        if dflt is not None and all(x == UNKNOWN for x in r):               # ({path = "api"}) => ...
            r = self._values_of(dflt)
        return r

    def _any_caller(self, s, p):
        """setBase(x) { base = x }: the value does not depend on who asks."""
        key = ("any", s) + p[:3]
        if key in self._memo:
            return self._memo[key]
        if key in self._active or self._depth > 30 or p[2]:
            self.cut = self.cut or not p[2]
            return [UNKNOWN]
        self._active.add(key)
        out, was, home, outer, above = [], self.env, self.home, (self.needs, self.anys), self.cut
        self.home, self.needs, self.anys, self.cut = frozenset(), set(), set(), False
        try:
            for kd, o, *_ in self._sites(s)[:12]:
                if kd == "call":
                    toks = self._arg_tokens(o)
                    if p[0] < len(toks) and self.V[toks[p[0]]] != "...":
                        self.env = 0
                        r = self._values_of(toks[p[0]])
                        for k in p[1]:
                            r = self._member(r, k)
                        out = self._merge(out, [x for x in r if x != UNKNOWN])
        finally:
            self._active.discard(key)
            self.env, self.home = was, home
            self.needs, self.anys = outer
            cut, self.cut = self.cut, self.cut or above
        if not cut:
            self._memo[key] = out or [UNKNOWN]
        return out or [UNKNOWN]

    def _this(self, j):
        s, env = self.sc[j], self.envs[self.env]
        while s > 0:
            if self.kind[s] == "C":
                return self._instance(s)
            if self.kind[s] == "F" and s not in self.arrow:
                b = env.get(s)
                if b and b[1] is not None:
                    return [b[1]]
                if b is None and s not in self.ctors:
                    if s in self.home:
                        m = self.method.get(s) if not self.kind[self.par[s]] == "C" else self.par[s]
                        if isinstance(m, int) and self._sites(m):            # which object it is: every new X(...) tells, no call is needed
                            return self._instance(m)
                        self.needs.add(s)
                        return [UNKNOWN]
                    self.anys.add(s)
                m = self.method.get(s)
                if isinstance(m, tuple):
                    return [("cls", self.class_at[self.classes[m[1]]["at"]], self.env)]
                if m is not None:
                    return self._instance(m)
                if self.kind[self.par[s]] == "C":
                    return self._instance(self.par[s])
                o = self.obj_this.get(s)
                return [("vm", o, self.env)] if o is not None else [UNKNOWN]
            s = self.par[s]
        return [UNKNOWN]

    def _instance(self, cid):
        b = self.envs[self.env].get(cid)
        if b is not None:
            return [b]
        if cid in self.home:
            self.needs.add(cid)
            return [UNKNOWN]
        self.anys.add(cid)
        c = self.classes.get(cid)
        return [("ins", self._class_value(c), None, ())] if c else [UNKNOWN]

    def _class_value(self, c, env=0):
        return ("cls", self.class_at[c["at"]] if c["id"] > 0 else c["id"], env)

    def _class_of(self, x):
        """The class record of a ("cls", ...) or constructor function value."""
        if x[0] == "cls":
            return self.classes.get(x[1] if x[1] < 0 else self.class_scope.get(x[1]))
        if x[0] == "fn":
            return self.classes.get(-self.at_scope.get(x[1], 0) or None)
        return None

    # ---------------------------------------------------------------- members
    def _member(self, base, name):
        out = []
        for x in base:
            if isinstance(x, tuple):
                r = self._get(x, name)
                if r:
                    out = self._merge(out, r)
            elif name in _URL_PARTS and x[:4] == "http":                                   # new URL(path, base).pathname
                m = re.match(r"((https?:)//(([^/?#:]*)(?::([^/?#]*))?))([^?#]*)", x)
                if m:
                    out = self._merge(out, [x if name == "href" else m.group(_URL_PARTS[name]) or ("/" if name == "pathname" else "")
                                            if name in _URL_PARTS and _URL_PARTS[name] else ""])
        if not out and isinstance(name, str) and len(self.props.get(name, ())) in (1, 2, 3) and not (base and all(self._lacks(x, name) for x in base)):
            was, self.env, self.guessed = self.env, 0, True
            for f in self.props[name]:
                out = self._merge(out, [x for x in self._values_of(f) if isinstance(x, tuple) or "/" in x])
            self.env = was
        return out or [UNKNOWN]

    def _at(self, i, env):
        was, self.env = self.env, env
        try:
            return self._values_of(i)
        finally:
            self.env = was

    def _entry(self, e, x, env):
        kd, at = e
        if kd == "v":
            return self._at(at, env)
        f = ("fn", at, env)
        return self._call(f, (), x) if kd == "g" else [f]

    def _get(self, x, name):
        key = (x[:3], name) if x[0] in ("obj", "vm") else None
        if self._depth > 45 or key and key in self._active:             # {...a} inside a itself
            self.cut = True
            return []
        self._tick()
        self._depth += 1
        if key:
            self._active.add(key)
        try:
            return self._get2(x, name)
        finally:
            self._depth -= 1
            self._active.discard(key)

    def _get2(self, x, name):
        t = x[0]
        if t in ("obj", "vm"):
            named, spread, computed = self._entries(x[1])
            if name in named:
                late = [i for i in spread if i > named[name][1]]             # {host: "x", ...options}
                r = next((r for r in ([y for v in self._at(i, x[2]) if isinstance(v, tuple) for y in self._get(v, name) or () if y != UNKNOWN]
                                      for i in reversed(late)) if r), None)
                return r or self._entry(named[name], x if t == "obj" else None, x[2])
            for key, kd, at in computed:
                if name in self._at(key, x[2]):
                    return self._entry((kd, at), x, x[2])
            for i in reversed(spread):
                r = [y for v in self._at(i, x[2]) if isinstance(v, tuple) for y in self._get(v, name) or ()]
                if r:
                    return r
            return self._view_model(x, name) if t == "vm" else []
        if t == "rec":
            return [v for k, v in x[1] if k == name][-4:]
        if t == "mix":
            for v in reversed(x[1]):
                r = self._get(v, name) if isinstance(v, tuple) else None
                if r and r != [UNKNOWN]:
                    return r
            return []
        if t == "any":                                                      # defaults(a, b): merged, but unknown which one wins
            return self._merge([], [y for v in x[1] if isinstance(v, tuple) for y in self._get(v, name) or () if y != UNKNOWN])
        if t == "ins":
            return self._field(x, name)
        if t == "cls" or t == "fn":
            c = self._class_of(x)
            for _ in range(5):
                if not c:
                    return []
                if name in c["static"]:
                    return self._entry(c["static"][name], x, x[2])
                c = self._parent(c, x[2])
            return []
        if t == "mod":
            i = self.exports[x[1]].get(name)
            if i is None:
                return [x] if name == "default" else []
            if i not in self.as_value and (self.V[i + 1] == "=>" or self.V[i] == "(" and self.V[i + 2] == "=>"):
                i += 2 if self.V[i + 1] == "=>" else 3
            return self._at(i, 0)
        if t in ("list", "arr") and (isinstance(name, int) or str(name).isdigit()):
            items = self._items(x)
            return [items[int(name)]] if int(name) < len(items) else []
        if t == "inst":                                                     # client.defaults.baseURL
            return [b for b in x[1] if isinstance(b, str)] if name in _BASE_KEYS else [x]
        return []

    def _view_model(self, x, name):
        """this.name in {data() { return {name: ...} }, methods: {f() { this.name }}} and this.name = ... beside it."""
        o, out = x[1], []
        key = ("vm", o)
        if key not in self._fields_of:
            f = self._fields_of[key] = {}
            for s, lit in self.obj_this.items():
                if lit == o:
                    for k, v in self.own.get(s, {}).items():
                        f.setdefault(k, []).extend(v)
        for i in self._fields_of[key].get(name, ())[:4]:
            out = self._merge(out, self._at(i, self._open(x[2], self.fn[self.sc[i]])))
        if out:
            return out
        lits = [o]
        if self.V[o - 1] == ":":
            up = self._literal_with(o)
            if up is not None:
                lits.append(up)
        for lit in lits:
            named = self._entries(lit)[0]
            if lit != o and name in named:
                return self._entry(named[name], None, x[2])
            for k in _VM_KEYS:
                if k in named and k != name:
                    kd, at = named[k]
                    v = self._entry(named[k], None, x[2])
                    v = [z for y in v for z in (self._call(y, (), None) if isinstance(y, tuple) and y[0] == "fn" else [y])]
                    r = [y for z in v if isinstance(z, tuple) and z[0] in ("obj", "mix") for y in self._get(z, name) or ()]
                    if r:
                        return [z for y in r for z in (self._call(y, (), x) if k == "computed" and isinstance(y, tuple)
                                                       and y[0] == "fn" else [y])]
        return []

    def _open(self, env, s):
        """env in which nothing is known about the caller of s."""
        return env if s in self.envs[env] else self._bind(env, (s, (None, None)))

    def _parent(self, c, env):
        if c["ext"] is None:
            return None
        for v in self._at(c["ext"], env):
            p = self._class_of(v) if isinstance(v, tuple) else None
            if p and p is not c:
                return p
        return None

    def _field(self, ins, name):
        cv, args, over = ins[1], ins[2], ins[3]
        c, out = self._class_of(cv), []
        pushed = [v for f, op, v in over if f == name and op == "+"]
        for f, op, v in reversed(over):
            if f == name and op == "=":
                return list(v)
        for _ in range(6):
            if not c:
                break
            env = self._bind(cv[2], (c["id"], ins))
            ctor = c["ctor"]
            cenv = self._bind(env, (ctor, (args, ins))) if ctor else env
            for t in self.taken.get(ctor, ()) if ctor else ():               # Object.assign(this, options)
                r = [y for x in self._at(t, cenv) if isinstance(x, tuple) and x[0] in ("obj", "mix", "any", "rec", "inst") for y in self._get(x, name) or ()
                     if y not in (UNKNOWN, "") and not (isinstance(y, tuple) and y[0] == "inst")]
                if r:
                    return r
            e = c["m"].get(name)
            if e:
                return self._entry(e, ins, env) if e[0] != "v" or c["id"] > 0 else [
                    ("fn", y[1], env) if isinstance(y, tuple) and y[0] == "fn" else y for y in self._at(e[1], env)]
            writes = self._writes(c).get(name, ())
            first = [w for w in writes if ctor and self.fn[self.sc[w]] == ctor or self._inside(w, ctor)]
            for part in (first, [w for w in writes if w not in first]):
                for w in part[:6]:
                    new = [x for x in self._at(w, cenv if part is first else env) if x not in (UNKNOWN, "")]
                    out = self._merge(out, self._cat(out, new) if self.V[w - 1] == "+=" and out and new else new)
                if out:
                    break
            deep = [(f, y) for f, w in self._deep(c).get(name, ())[:20] for y in self._at(w, cenv if self._inside(w, ctor) else env) if y != UNKNOWN]
            deep += [(f[len(name) + 1:], y) for f, _op, v in over if f.startswith(name + ".") for y in v]
            if deep:                                        # this.config = {}; this.config.endpoint = e
                out = [("mix", tuple(x for x in out if isinstance(x, tuple))[:1] + (("rec", tuple(deep)),))]
            if out:
                break
            up, nargs = self._parent(c, cv[2]), args
            if ctor:
                o, skip = (self.supers[c["id"]], 0) if c["id"] in self.supers else c["super"] or (None, 0)
                nargs = self._args_at(o, cenv)[skip:] if o else None
            c, args = up, nargs
        if pushed and out:
            return [("list", tuple(self._items(out[0])) + tuple(y for v in pushed for y in v))] if isinstance(out[0], tuple) else out
        return out

    def _scopes(self, c):
        """The functions in which `this` is an instance of c."""
        if c["id"] > 0:
            return [s for s in self.start if self.par[s] == c["id"]]
        return [c["ctor"]] + [s for s, m in self.method.items() if m == c["id"] and s != c["ctor"]]

    def _writes(self, c):
        key = ("writes", c["id"])
        if key not in self._fields_of:
            f = self._fields_of[key] = {k: list(v) for k, v in self.fields[c["id"]].items()} if c["id"] > 0 else {}
            for s in self._scopes(c):
                for k, v in self.own.get(s, {}).items():
                    f[k] = sorted(set(f.get(k, []) + v))
        return self._fields_of[key]

    def _deep(self, c):
        key = ("deep", c["id"])
        if key not in self._fields_of:
            f, own = {}, set(self._scopes(c))
            for (s, k), v in self.sub.items():
                if s in own:
                    f.setdefault(k, []).extend(v)
            self._fields_of[key] = f
        return self._fields_of[key]

    def _inside(self, tok, s):
        x = self.sc[tok]
        while s and x > 0:
            if x == s:
                return True
            x = self.par[x]
        return False

    def _items(self, x, cap=200):
        """The elements of an array value, one value each."""
        if x[0] == "list":
            return list(x[1])[:cap]
        if self._depth > 45:
            return []
        self._tick()
        self._depth += 1
        try:
            return self._items2(x, cap)
        finally:
            self._depth -= 1

    def _items2(self, x, cap):
        out = []
        if x[0] == "arr":
            i, end = x[1] + 1, self.M.get(x[1], self.n)
            while i < end and len(out) < cap:
                if self.V[i] == "...":
                    r = self._at(i + 1, x[2])
                    out += self._items(r[0], cap) if isinstance(r[0], tuple) else [UNKNOWN]
                else:
                    out.append((self._at(i, x[2]) or [UNKNOWN])[0])
                i = self._expr_end(i) + 1
        return out

    # ------------------------------------------------------------------ calls
    def _arg_tokens(self, o):
        i, end, out = o + 1, self.M.get(o, self.n), []
        while i < end and len(out) < 12:
            out.append(i)
            i = self._expr_end(i) + 1
        return out

    def _args_at(self, o, env=None):
        was = self.env
        if env is not None:
            self.env = env
        try:
            out = []
            for i in self._arg_tokens(o):
                if self.V[i] == "...":
                    r = self._values_of(i + 1)
                    out += [(y,) for y in self._items(r[0], 12)] if isinstance(r[0], tuple) else [(UNKNOWN,)]
                else:
                    out.append(tuple(self._values_of(i)[:MAX_VALUES]))
            return tuple(out)
        finally:
            self.env = was

    def _call(self, f, args, this=None):
        s = self.at_scope.get(f[1])
        if s is None or self._depth > 34:
            self.cut = self.cut or s is not None
            return [UNKNOWN]
        self._tick()
        more = [(s, (args, this))]
        if isinstance(this, tuple) and this[0] == "ins":
            m = self.method.get(s)
            cid = m if isinstance(m, int) else self.par[s] if self.kind[self.par[s]] == "C" else None
            if cid:
                more.append((cid, this))
        was, out = self.env, []
        self.env = self._bind(f[2], *more)
        self._depth += 1
        try:
            n = 0
            for r, statement in self.returns.get(s, ())[:40]:
                sure = True
                for q in self._path(r - 1) if statement else ():
                    t = self._test(q)
                    y = self._decide(t[0], t[1]) if t else None
                    if y is not None and t[2]:
                        y = not y
                    sure = None if y is None and sure else sure if y else False
                    if y is False:
                        break
                if sure is False:
                    continue                                                    # this branch is not taken
                out = self._merge(out, [x for x in (self._seq(r) if statement else self._values_of(r)) if x != UNKNOWN])
                n += 1
                if sure or n >= 8:
                    break
            if isinstance(this, tuple) and this[0] == "ins" and any(x == this for x in out):
                out = [self._changed(this, s) if x == this else x for x in out]
        finally:
            self.env = was
            self._depth -= 1
        return out or [UNKNOWN]

    def _results(self, s):
        """What the body of an async function compiled to a generator returns (return [2, value] in __generator)."""
        self._tick()
        if self._depth > 34 or ("results", s, self.env) in self._active:
            return [UNKNOWN]
        key = ("results", s, self.env)
        self._active.add(key)
        self._depth += 1
        out = []
        try:
            for r, statement in self.returns.get(s, ())[-40:]:
                if self.V[r] == "[" and self.K[r + 1] == "n":
                    if self.V[r + 1] != "2" or self.V[r + 2] != ",":
                        continue
                    r += 3
                out = self._merge(out, [x for x in (self._seq(r) if statement else self._values_of(r)) if x != UNKNOWN])
        finally:
            self._depth -= 1
            self._active.discard(key)
        return out or [UNKNOWN]

    def _sent(self, o):
        """x = state.sent(): the value of the return [4, value] before it."""
        V = self.V
        for i in range(o, max(3, o - 600), -1):
            if V[i] == "," and V[i - 1] == "4" and V[i - 2] == "[" and V[i - 3] == "return":
                return self._values_of(i + 1)
        return [UNKNOWN]

    def _changed(self, ins, s):
        """add(x) { this.parts.push(x); return this }: the instance after the call."""
        V, over = self.V, list(ins[3])
        a = self.start[s]
        for i in range(a, min(a + 300, self.n)):
            if V[i] == "this" and V[i + 1] == "." and self._inside(i, s):
                if V[i + 3:i + 6] == [".", "push", "("]:
                    over.append((V[i + 2], "+", tuple(x[0] for x in self._args_at(i + 5))))
                elif V[i + 3] == "=" and self.K[i + 3] == "o":
                    over.append((V[i + 2], "=", tuple(self._values_of(i + 4))))
                elif V[i + 3] == "." and V[i + 5] == "=":
                    over.append((V[i + 2] + "." + V[i + 4], "=", tuple(self._values_of(i + 6))))
        return ins[:3] + (tuple(over[-12:]),)

    def _base_of(self, args):
        """Base address in the arguments of a call that creates an HTTP client."""
        if not args:
            return None
        for x in args[0]:
            if isinstance(x, tuple) and x[0] in ("obj", "mix"):
                for k in _CLIENT_KEYS:
                    r = [y for y in self._get(x, k) or () if isinstance(y, str) and "/" in y and (       # "{}/v3" is location.origin + "/v3"
                        y[:4] == "http" or _BASE_VALUE.match(y[2:] if y[:3] == UNKNOWN + "/" and len(y) > 4 else y))]
                    if r:
                        return tuple(r)
            elif isinstance(x, str) and re.match(r"https?://[\w.\-]+", x):
                return (x,)
        return None

    def _apply(self, a, o, this=None):
        if o in self.secret:
            name, f, getter = self.secret[o]
            of = self._values_of(o + 1)
            r = self._values_of(f) if f else self._member(of, name)
            return [y for x in r for y in self._call(x, (), of[0] if of else None)] if getter and r and r[0][0] == "fn" else r
        out, args = [], None
        last = self.M.get(o, o) - 1
        if self.V[last] == "}" and self.V[o + 1] == "this":         # helper(this, ..., function () {...}): its result
            f = next((x for x in self._arg_tokens(o)[1:] if self.at_scope.get(x) in self.inner), None)
            if f is not None:
                return self._results(self.at_scope[f])
        if o in self._packed():
            return [("pack", self._packs[o])]
        if o in self._makers():
            b = self._base_of(self._args_at(o))
            out = [("inst", b)] if b else []
        if a == [("same",)]:
            args = self._args_at(o)
            return list(args[0]) if args else [UNKNOWN]
        for f in a:
            if isinstance(f, tuple) and f[0] == "pack":
                out = self._merge(out, self._at(self.whole[f[1]], 0) if f[1] in self.whole else [("mod", f[1])])
        for f in a:
            if isinstance(f, tuple) and f[0] in ("fn", "cls"):
                args = self._args_at(o) if args is None else args
                c = self._class_of(f)
                if c and (f[0] == "cls" or c["ctor"] and self.V[self._head(o - 1) - 1] == "new"):
                    out.append(("ins", f, args, ()))
                elif f[0] == "fn":
                    r = self._call(f, args, this)
                    given = [x[0] for x in args or () if x and isinstance(x[0], tuple) and x[0][0] in ("obj", "mix", "rec", "any")]
                    if len(given) > 1 and all(x == UNKNOWN or isinstance(x, tuple) and x[0] in ("obj", "mix", "list", "arr") for x in r):
                        r = [("mix", (("any", tuple(given)),) + tuple(x for x in r[:1] if x != UNKNOWN))]     # defaults(options, {...})
                    out = self._merge(out, r)
        if not any(isinstance(x, tuple) and x[0] in ("ins", "inst", "fn", "cls", "mod") or isinstance(x, str) and x != UNKNOWN for x in out):
            out = self._modules_in(o) or out                                 # __toESM(require_x())
        if not out:
            b = self._base_of(self._args_at(o))
            out = [("inst", b)] if b else [UNKNOWN]
        return out

    def _modules_in(self, o):
        return [x for a in self._args_at(o) for x in a if isinstance(x, tuple) and x[0] in ("mod", "cls")][-2:] if self._packed() else []

    def _makers(self):
        """Calls that get an options object with a base address: create({baseURL}), new Client({prefix}), defaults({baseUrl})."""
        if self._made is None:
            K, V, self._made = self.K, self.V, set()
            for o in range(1, self.n):
                if V[o] == "(" and K[o] == "o" and (K[o - 1] == "i" and not self._command(o - 1) or V[o - 1] == ")"):
                    v = V[o - 1]
                    if V[o + 1] == "{" and v not in _REQ_FN and v not in _REQ_VERB:
                        if any(k in self._entries(o + 1)[0] for k in _CLIENT_KEYS):
                            self._made.add(o)
                    elif v in ("create", "extend", "defaults") and V[o - 2] == "." and K[o + 1] == "i" and V[o + 2] in (")", ","):
                        self._made.add(o)
                    elif K[o + 1] == "s" and V[o + 1][:4] == "http" and V[self._head(o - 1) - 1] == "=":
                        self._made.add(o)
                    elif K[o + 1] in "si" and V[self._head(o - 1) - 1] == "new" and v not in _PASS_FN:
                        self._made.add(o)
        return self._made

    def _clients(self):
        """Names that hold a client: c in c = create({baseURL: ...}), and the clients made from it."""
        names, todo = {}, [o for o in self._makers()]
        while todo and len(names) < 60:
            o = todo.pop()
            h = self._head(o - 1)
            h -= self.V[h - 1] in ("new", "await")
            if self.V[h - 1] != "=" or self.K[h - 2] != "i" or self.V[h - 3] in (".", "?."):
                continue
            x = self.V[h - 2]
            key = (x, self._find(x, self.sc[h - 2]))
            if key in names:
                continue
            try:
                self.env, self._limit = 0, self.steps + 2000
                if any(isinstance(v, tuple) and v[0] == "inst" for v in self._name(x, self.M.get(o, o) + 1)):
                    names[key] = h - 2
            except (_Budget, _Stop, RecursionError):
                self._active.clear()
            self._depth = 0
        return names

    def _strings_only(self, a):
        return bool(a) and all(isinstance(x, str) for x in a) and any(x != UNKNOWN for x in a)

    def _method(self, a, name, o):
        V, K = self.V, self.K
        if name == "sent" and V[o + 1] == ")":
            return self._sent(o)
        if name in _MERGE:
            given = tuple(x[0] for x in self._args_at(o) if x and isinstance(x[0], tuple) and x[0][0] in ("obj", "mix", "rec", "any"))
            if len(given) > 1 and V[o - 3:o - 1] != ["Object", "."]:
                return [("any", given)]
        if name == "parse" and V[o + 1:o + 5] == ["JSON", ".", "stringify", "("]:       # a copy
            return self._values_of(o + 5)
        if V[o - 3] == "Promise" and V[o - 2] == "." and name == "resolve":
            return list((self._args_at(o) or ((UNKNOWN,),))[0])
        if V[o - 3] == "String" and V[o - 2] == "." and name in ("fromCharCode", "fromCodePoint"):
            codes = [num_key(V[i]) if K[i] == "n" else "" for i in range(o + 1, self.M.get(o, o)) if V[i] != ","]
            return ["".join(chr(int(c)) for c in codes)] if codes and all(c.isdigit() and int(c) < 0x110000 for c in codes) else [UNKNOWN]
        if V[o - 3] == "Object" and V[o - 2] == ".":
            args = self._args_at(o)
            first = args[0][0] if args and args[0] else UNKNOWN
            if name == "assign":
                return [("mix", tuple(x[0] for x in args if x))]
            if name in ("entries", "keys", "values") and isinstance(first, tuple):
                if first[0] != "obj":
                    return [UNKNOWN]
                out = []
                for k, e in list(self._entries(first[1])[0].items())[:60]:
                    out.append(k if name == "keys" else (self._entry(e, first, first[2]) or [UNKNOWN])[0])
                    if name == "entries":
                        out[-1] = ("list", (k, out[-1]))
                return [("list", tuple(out))]
            if name == "fromEntries" and isinstance(first, tuple):
                pairs = [self._items(x, 3) for x in self._items(first) if isinstance(x, tuple) and x[0] in ("arr", "list")]
                return [("rec", tuple((x[0], x[1]) for x in pairs if len(x) > 1 and isinstance(x[0], str)))]
            return list(args[0]) if (name in _SAME or name == "create") and args else [UNKNOWN]
        if self._strings_only(a) or name == "concat" and a == [UNKNOWN] and K[self._head(o - 1)] == "s":       # "".concat(base).concat("/x")
            r = self._string_method(a, name, o)
            if r is not None:
                return r
        lists = [x for x in a if isinstance(x, tuple) and x[0] in ("arr", "list")]
        if lists:
            r = self._list_method(lists[0], name, o)
            if r is not None:
                return r
        out = []
        for x in a:
            f = self._member([x], name)
            if isinstance(x, tuple) and x[0] == "inst" and name not in _REQ_VERB:
                out = self._merge(out, [("inst", self._base_of(self._args_at(o)) or x[1])])
            elif isinstance(x, tuple) and x[0] == "fn" and name in ("call", "apply", "bind"):
                args = self._args_at(o)
                this = args[0][0] if args and isinstance(args[0][0], tuple) else None
                out = self._merge(out, [x] if name == "bind" else self._call(x, self._handed(name, args, o), this))
            elif any(isinstance(y, tuple) and y[0] in ("fn", "cls") for y in f):
                out = self._merge(out, self._apply(f, o, x if isinstance(x, tuple) else None))
        if any(x != UNKNOWN for x in out):
            return out
        if name in _TAKE and self._fixed(o + 1) and self._expr_end(o + 1) == self.M.get(o):
            for at in self._kept().get(self._fixed(o + 1), ())[:3]:
                out = self._merge(out, [x for x in self._at(at, 0) if isinstance(x, tuple)])
            if out:
                return out
        inst = [x for x in a if isinstance(x, tuple) and x[0] == "inst"]
        if name in _MERGE and not inst:
            given = tuple(x[0] for x in self._args_at(o) if x and isinstance(x[0], tuple) and x[0][0] not in ("fn", "cls", "bool"))
            if given:
                return [given[-1]] if len(given) == 1 else [("any", given)]
        args = self._args_at(o) if name not in _REQ_VERB else ()
        b = self._base_of(args) if args and isinstance(args[0][0] if args[0] else None, tuple) else None
        if b:
            return [("inst", b)]
        if name == "then" and args and isinstance(args[0][0], tuple) and args[0][0][0] == "fn":
            return self._call(args[0][0], (tuple(a),))
        return inst or self._modules_in(o) or [UNKNOWN]

    def _fixed(self, i):
        """The text of "name" or `name`."""
        if self.K[i] == "s":
            return self.V[i]
        return self.V[i + 1] if self.V[i] == "`(" and self.K[i + 1] == "c" and self.V[i + 2] == "`)" else None

    def _of_window(self, name):
        """CONFIG after window.CONFIG = {...}"""
        if self._window is None:
            self._window, K, V = {}, self.K, self.V
            for j in range(self.n - 4):
                if V[j] in ("window", "self", "globalThis") and K[j] == "i" and V[j - 1] not in (".", "?."):
                    i = j + 3 if V[j + 1] == "." else j + 4 if V[j + 1] == "[" and K[j + 2] == "s" and V[j + 3] == "]" else 0
                    if i and V[i] == "=" and K[i] == "o":
                        self._window.setdefault(V[j + 2], []).append(i + 1)
        out, at = [], self._window.get(name, ())
        for i in at if len(at) < 4 else ():
            out = self._merge(out, [x for x in self._at(i, 0) if x != UNKNOWN])
        return out or [UNKNOWN]

    def _handed(self, name, args, o):
        """Arguments the function gets from f.call(this, a, b) or f.apply(this, list)."""
        if name == "call":
            return args[1:]
        t = self._arg_tokens(o)[1:]
        if t and self.K[t[0]] == "i" and self.V[t[0] + 1] == ")":           # f.apply(this, arguments): all values of each argument, not one
            i, s = t[0], self._find(self.V[t[0]], self.sc[t[0]])
            writes = self.names[s].get(self.V[i], ((), 0))[0] if s is not None else ()
            i = writes[0][1] if len(writes) == 1 and isinstance(writes[0][1], int) else i          # var n = arguments; f.apply(e, n)
            b = self.envs[self.env].get(self._plain(self.sc[i])) if self.V[i] == "arguments" else None
            if b and b[0] is not None and all(isinstance(x, tuple) for x in b[0]):
                return tuple(b[0])
        return tuple((y,) for x in (args[1][:1] if len(args) > 1 else ()) if isinstance(x, tuple) for y in self._items(x, 12))

    def _kept(self):
        """Values put away under a fixed name: set("api", x), provide("api", x), register("api", x)."""
        if self._stored is None:
            self._stored, V = {}, self.V
            for name in _PUT:
                for _c, o in self.mcalls.get(name, ()):
                    e = self._expr_end(o + 1)
                    if self._fixed(o + 1) and V[e] == ",":
                        self._stored.setdefault(self._fixed(o + 1), []).append(e + 1)
        return self._stored

    def _string_method(self, a, name, o):
        if name in _KEEP_CALLS:
            return a
        if name == "concat":
            for x in self._args_at(o):
                a = self._cat(a, list(x))
            return a
        if name in ("toLowerCase", "toUpperCase"):
            return [x if UNKNOWN in x else getattr(x, "lower" if name == "toLowerCase" else "upper")() for x in a]
        if name in ("substring", "slice", "substr"):
            ar = [x[0] if len(x) == 1 and isinstance(x[0], str) and re.fullmatch(r"-?\d+", x[0]) else None for x in self._args_at(o)]
            if self.V[o + 1] == "-" and self.K[o + 2] == "n" and ar:
                ar[0] = "-" + self.V[o + 2]
            if ar and self.V[self._expr_end(o + 1) + 1] == "-" and len(ar) > 1 and self.V[self._expr_end(o + 1) + 2].isdigit():
                ar[1] = "-" + self.V[self._expr_end(o + 1) + 2]
            if not ar or ar[0] is None:
                return [UNKNOWN]
            k, e = int(ar[0]), int(ar[1]) if len(ar) > 1 and ar[1] is not None else None
            if len(ar) > 1 and e is None:                                   # x.slice(0, end) with an unknown end: often a trailing "/"
                return a if k == 0 else [UNKNOWN]
            if name == "slice" and (k, e) == (0, -1):       # url.endsWith("/") ? url.slice(0, -1) : url
                return self._merge([], [x if x[:1] == "/" and x[-1].isalnum() or x.endswith(UNKNOWN) else x[:-1] for x in a]) or [""]
            if name == "substr" and e is not None:
                e += k
            return self._merge([], [x[k:e] if UNKNOWN not in x else x[k:] if 0 <= k and e is None and UNKNOWN not in x[:k + 1]
                                    else x[:e] if k == 0 and e is not None and (UNKNOWN not in x[e:] if e < 0 else UNKNOWN not in x[:e + 1])
                                    else x if k == 0 else UNKNOWN for x in a]) or [""]
        if name in ("indexOf", "lastIndexOf"):
            ar, out = self._args_at(o), []
            if len(ar) != 1 or len(ar[0]) != 1 or not isinstance(ar[0][0], str) or UNKNOWN in ar[0][0]:
                return [UNKNOWN]
            for x in a:
                k = x.find(ar[0][0]) if name == "indexOf" else x.rfind(ar[0][0])
                out.append(str(k) if UNKNOWN not in (x[:k + 1] if k >= 0 and name == "indexOf" else x[k:] if k >= 0 else x) else UNKNOWN)
            return self._merge([], out)
        if name == "split":
            s = self._args_at(o)
            if s and s[0][0] == "" and UNKNOWN not in a[0] and len(a[0]) <= 400:       # letter by letter: text written backwards
                return [("list", tuple(a[0]))]
            return [("list", tuple(a[0].split(s[0][0])))] if s and isinstance(s[0][0], str) and s[0][0] not in ("", UNKNOWN) else [UNKNOWN]
        if name in ("replace", "replaceAll"):
            ar = self._args_at(o)
            if len(ar) != 2:
                return a
            old, new = ar[0][0], ar[1][0] if isinstance(ar[1][0], str) else None
            if self.K[o + 1] == "r":
                rx = _REGEX.match(self.blob, self.P[o + 1])
                rx = rx and _SIMPLE_REGEX.match(rx.group())
                if rx and new is not None:
                    return self._merge([], [re.sub(rx.group(1), lambda _m: new, x, count=0 if rx.group(2) else 1) for x in a])
            elif isinstance(old, str) and old not in ("", UNKNOWN) and new is not None:
                return self._merge([], [x.replace(old, new, 1 if name == "replace" else -1) for x in a])
            return a
        return None

    def _list_method(self, x, name, o):
        if name in ("filter", "slice", "sort", "reverse", "flat"):
            items = tuple(self._items(x, 400))
            return [("list", items[::-1] if name == "reverse" else items)]
        if name == "concat":
            more = [y for v in self._args_at(o) for y in (self._items(v[0]) if isinstance(v[0], tuple) and v[0][0] in ("arr", "list") else [v[0]])]
            return [("list", tuple(self._items(x) + more))]
        if name == "join":
            sep = self._args_at(o)
            sep, out = sep[0][0] if sep and isinstance(sep[0][0], str) else ",", None
            letters = self._items(x, 400)
            if len(letters) > 20 and all(isinstance(y, str) and y != UNKNOWN for y in letters):
                return [sep.join(letters)]
            for y in self._items(x)[:20]:
                y = [y if isinstance(y, str) else UNKNOWN]
                out = y if out is None else self._cat(self._cat(out, [sep]), y)
            return out or [""]
        if name in ("map", "flatMap", "reduce"):
            args = self._args_at(o)
            f = args[0][0] if args else None
            if not (isinstance(f, tuple) and f[0] == "fn"):
                return [UNKNOWN]
            if name != "reduce":
                return [("list", tuple(self._call(f, ((y,), (UNKNOWN,)))[0] for y in self._items(x)[:40]))]
            acc = args[1] if len(args) > 1 else (UNKNOWN,)
            for y in self._items(x)[:12]:
                acc = tuple(self._call(f, (acc, (y,), (UNKNOWN,)))[:2])
            return list(acc)
        return None

    def _postfix(self, a, i, stop=None):
        K, V, M = self.K, self.V, self.M
        self._recv = None
        while i != stop:
            v = V[i]
            if K[i] != "o":
                break
            if v in (".", "?.") and K[i + 1] == "i":
                if V[i + 2] != "(" or i + 2 == stop:
                    recv, a, i = a, self._member(a, V[i + 1]), i + 2
                    if a == [UNKNOWN] and V[i - 1] == "fetch":
                        a = [("net",)]
                    elif V[i - 1] in _SAME and V[i - 3] == "Object":
                        a = [("same",)]
                    self._recv = recv
                    continue
                a, i = self._method(a, V[i + 1], i + 2), M.get(i + 2, self.n) + 1
            elif v == "[" or v == "?." and V[i + 1] == "[":
                i += v == "?."
                end, of = M.get(i, self.n), a
                if K[i + 1] == "n" and V[i + 2] == "]" and V[i + 1].isdigit() and all(isinstance(x, str) and UNKNOWN not in x for x in a):
                    a, i = [x[int(V[i + 1]):][:1] for x in a], end + 1       # path[0]
                    self._recv = of
                    continue
                keys = [V[i + 1]] if K[i + 1] in "sn" and end == i + 2 else [
                    x for x in self._values_of(i + 1) if isinstance(x, str) and x != UNKNOWN]
                a = []
                for x in keys[:MAX_VALUES]:
                    a = self._merge(a, [y for y in self._member(of, x) if y != UNKNOWN])
                own = "this" if V[i - 2] in (".", "?.") and V[i - 3] == "this" else "" if V[i - 2] not in (".", "?.") else None
                for w in self.kept.get((self.fn[self.sc[i]], own, V[i - 1]), ())[:3] if not a else ():
                    a = self._merge(a, [y for y in self._values_of(w) if y != UNKNOWN])
                for x in of if not a and not keys else ():                    # nodes[turn], HOSTS[env]: every possible one
                    if isinstance(x, tuple) and x[0] in ("arr", "list"):
                        a = self._merge(a, [y for y in self._items(x)[:MAX_VALUES] if y != UNKNOWN])
                    elif isinstance(x, tuple) and x[0] == "obj" and len(self._entries(x[1])[0]) <= MAX_VALUES:
                        a = self._merge(a, [y for e in self._entries(x[1])[0].values() if e[0] == "v" for y in self._at(e[1], x[2]) if y != UNKNOWN])
                a, i = a or [UNKNOWN], end + 1
                self._recv = of
                continue
            elif v == "(" or v == "?." and V[i + 1] == "(":
                i += v == "?."
                if i == stop:
                    break
                a, i = self._apply(a, i), M.get(i, self.n) + 1
            elif v == "`(":                                                  # path`users/${id}`
                a = [x if x.startswith(("/", "http")) or re.fullmatch(r"[\w\-.]+(?:/(?:[\w\-.]+|\{\}))+/?", x) else UNKNOWN for x in self._prim(i)[0]]
                i = M.get(i, self.n) + 1
            elif v in ("++", "--"):
                a, i = [UNKNOWN], i + 1
            else:
                break
            self._recv = None
        return a, i

    # -------------------------------------------------------------- call sites
    def _head(self, k):
        """First token of the call or member expression that ends at token k."""
        K, V, M = self.K, self.V, self.M
        while k > 0:
            if V[k] in _CLOSE and K[k] == "o":
                k = M.get(k, k)
                if K[k - 1] == "i" and not self._command(k - 1) or V[k - 1] in _CLOSE and K[k - 1] == "o":
                    k -= 1
                    continue
                if V[k - 1] == "?.":
                    k -= 2
                    continue
                return k
            if V[k - 1] in (".", "?.") and K[k - 1] == "o":
                k -= 2
                continue
            return k
        return 0

    def _callee(self, o):
        """(values of the function called at o, values of its receiver)"""
        a = self._head(o - 1)
        try:
            v, i = self._prim(a)
            v, i = self._postfix(v, i, o)
        except _Stop:
            return [UNKNOWN], None
        return v, self._recv

    def _target(self, o, via):
        """_callee; for f.call(...) it is f."""
        if via and self.V[o - 3] == ")":
            return self._postfix(*self._prim(self._head(o - 3)), o - 2)[0], None
        return (self._values_of(o - 3), None) if via else self._callee(o)

    def _sites(self, g):
        if g not in self._site_memo:
            self._site_memo[g] = []
            try:
                self._site_memo[g] = self._shared(lambda: self._find_sites(g))
            except _Budget:
                del self._site_memo[g]
                raise
        return self._site_memo[g]

    def _command(self, k):
        """return, delete, new, ... in front of an expression, not the name in api.delete(x)"""
        return self.V[k] in _KW_BEFORE_EXPR and self.V[k - 1] not in (".", "?.")

    def _refs(self, st, end):
        """How the function or class written at st..end can be called: names, properties, or directly."""
        K, V, M = self.K, self.V, self.M
        out, p = [], V[st - 1]
        if p in ("??", "||", "?", ":", "&&") and K[st - 1] == "o" and not (p == ":" and K[st - 2] in "is" and V[st - 3] in ("{", ",")):
            i = st - 1
            for _ in range(80):
                if K[i] == "o" and V[i] in _CLOSE:
                    i = M.get(i, 1) - 1
                elif K[i] == "o" and V[i] in ("(", "[", "{", ",", ";", "=", "=>") or V[i] == "return" or i <= 1 \
                        or V[i] == ":" and K[i - 1] in "is" and V[i - 2] in ("{", ","):
                    break
                else:
                    i -= 1
            st, p = i + 1, V[i]
            end = self._expr_end(st)
        if V[end] == "(" and K[end] == "o" and V[st] != "(":
            out.append(("o", end))
        if V[st] == "(" and (K[st - 1] in "isn" and p != "async" and (p not in _KW_BEFORE_EXPR or V[M.get(st, 0) + 1] == "{") or p == "]"):
            return [("p", p)] if p != "]" else []           # name(...) {...} in a class or an object
        j = st + (V[st] == "async")
        if V[j] in ("function", "class"):
            j += 1 + (V[j + 1] == "*")
            if K[j] == "i" and V[j] != "extends":
                own = self.at_scope.get(st) if V[j - 1] != "class" else self.class_scope.get(self.class_at.get(st))
                out.append(("v", V[j], own if own and V[j] in self.names[own] and [w[0] for w in self.names[own][V[j]][0]] == [j]
                            else self._find(V[j], self.sc[st])))
        if p == "=" and K[st - 2] == "i":
            out.append(("p", V[st - 2]) if V[st - 3] in (".", "?.") else ("v", V[st - 2], self._find(V[st - 2], self.sc[st - 2])))
        elif p == ":" and K[st - 2] in "is":
            listed = V[st - 2] == "value" and V[st - 3] == "," and K[st - 4] == "s" and V[st - 6:st - 4] == ["key", ":"]       # {key: "put", value: function ...}
            out.append(("p", V[st - 4 if listed else st - 2]))
        elif p in ("return", "=>"):
            out.append(("ret", self.fn[self.sc[st - 1]]))
        elif p in ("(", ","):
            i, k = st - 1, 0
            for _ in range(600):
                if i <= 0 or V[i] in _OPEN or V[i] == ";" and K[i] == "o":
                    break
                if V[i] == "return" and K[i] == "i":                        # return a(), (x, y) => ...
                    if V[end] in (";", "}"):
                        out.append(("ret", self.fn[self.sc[i]]))
                    return out
                if V[i] in _CLOSE:
                    i = M.get(i, 0)
                k += V[i] == "," and K[i] == "o"
                i -= 1
            if V[i] == "(":
                if K[i - 1] == "i" and not self._command(i - 1) or V[i - 1] in (")", "]"):
                    out.append(("arg", i, k))
                else:
                    while V[i - 1] == "(" and V[M.get(i, self.n) + 1] == ")":
                        i -= 1
                    e = M.get(i, self.n)
                    if V[e + 1] == "(":
                        out.append(("o", e + 1))
                    elif V[e + 1] == "." and V[e + 2] in ("apply", "call") and V[e + 3] == "(":        # (e = ..., function () {...}).apply(this, arguments)
                        out.append(("via", e + 3))
                    elif V[i - 1] in ("return", "=>") and V[end] == ")":
                        out.append(("ret", self.fn[self.sc[i + 1]]))
                    elif V[i - 1] == "=" and K[i - 2] == "i":
                        out.append(("p", V[i - 2]) if V[i - 3] == "." else ("v", V[i - 2], self._find(V[i - 2], self.sc[i - 2])))
        return out

    def _find_sites(self, g):
        K, V, M = self.K, self.V, self.M
        loop = self.method.get(-1 - g) if g > 0 and self.kind[g] == "B" else None
        if isinstance(loop, tuple) and loop[0] == g:
            return [("items", loop[1], None, loop[2])]
        if g in self.classes:
            todo, seen, refs = [g], set(), []
            while todo and len(seen) < 80:
                c = todo.pop()
                if c not in seen:
                    seen.add(c)
                    st = self.classes[c]["at"]
                    refs += self._refs(st, self._expr_end(st) if V[st] != "class" else M.get(self.class_at[st], self.n) + 1)
                    todo += self._children().get(c, ())
        elif g in self.start:
            st = self.start[g]
            a = st if V[st] == "(" else next((x for x in range(st, st + 6) if V[x] == "("), st)
            b = M.get(a, a) + 1 if V[a] == "(" else st + 1
            b += V[b] == "=>"
            refs = self._refs(st, M.get(b, self.n) + 1 if V[b] == "{" else self._expr_end(b))
        else:
            return []
        out, done = [], set()
        refs += [("o", o) for c in (seen if g in self.classes else ()) for o in self._news().get(c, ())]

        def call(o):
            if o not in done and len(out) < MAX_SITES:
                done.add(o)
                out.append(("call", o))

        def named(name, scope):
            for c in self.bare_new.get(name, ()) if g in self.classes else ():
                if scope is None or self._find(name, self.sc[c]) == scope:
                    out.append(("new", c))
            for c in self.calls.get(name, ()):
                if scope is None or self._find(name, self.sc[c]) == scope:
                    call(c + 1)
            for c, o in self._handers().get(name, ()):
                if scope is None or self._find(name, self.sc[c]) == scope:
                    out.append(("via", o))
        todo = list(refs)
        for r in todo:                                      # grows while it runs
            if len(todo) > 80:
                break
            if r[0] == "o":
                call(r[1])
            elif r[0] == "via":
                out.append(r)
            elif r[0] == "v":
                named(r[1], r[2])
                for x in self.alias.get(r[1], ()):
                    if self._find(r[1], x[1] or 0) in (r[2], None):
                        named(*x)
                m = self.fn[r[2]] if r[2] is not None else -1
                for exp, at in self.exports.get(m, {}).items():
                    at += 2 if V[at] == "(" and V[at + 2] == "=>" else 0
                    at += 1 if V[at] == ")" else 0
                    at += 1 if V[at] == "=>" else 0
                    if V[at] == r[1]:
                        todo.append(("p", exp))
                for i in self._passed().get(r[1], ()):
                    if self._find(r[1], self.sc[i]) == r[2]:
                        todo += [x for x in self._refs(i, i + 1) if x[0] == "arg"]
                for i in self._shorthand().get(r[1], ()):
                    if self._find(r[1], self.sc[i]) == r[2]:
                        todo.append(("p", V[i]) if V[i - 1] != ":" else ("p", V[i - 2]))
            elif r[0] == "p":
                here = self.start.get(g) or self.classes.get(g, {"at": 0})["at"]
                sure, rest = self._sorted_calls(g, self.mcalls.get(r[1], ()))
                self.far = self.far or len(rest) > self.near
                for _c, o in sure + sorted(rest, key=lambda x: abs(x[1] - here))[:self.near]:
                    call(o)
                for x in self.alias.get(r[1], ()):
                    named(*x)
            elif r[0] == "ret" and r[1] > 0:
                for kd, o, *_ in self._sites(r[1])[:200]:
                    if kd != "call":
                        continue
                    e = M.get(o, self.n) + 1
                    if V[e] == "(":
                        call(e)
                        continue
                    if V[e] == "." and V[e + 1] in ("apply", "call") and V[e + 2] == "(":        # asyncToGenerator(function (t) {...}).apply(this, arguments)
                        out.append(("via", e + 2))
                        continue
                    if V[e] == "." and V[e + 1] == "then" and V[e + 2] == "(":
                        s = self.at_scope.get(e + 3)
                        for name, prm in self.params.get(s, {}).items():
                            if prm[0] == 0 and not prm[1]:
                                named(name, s)
                        continue
                    h = self._head(o - 1)
                    h -= V[h - 1] in ("new", "await")
                    todo += self._refs(h, e)
            elif r[0] == "arg":
                o, k = r[1], r[2]
                if V[o - 1] in _LOOP_FN and V[o - 2] in (".", "?.") and k == 0:
                    out.append(("items", self._head(o - 1), o - 2, False))
                    continue
                if V[o - 1] == "then" and V[o - 2] in (".", "?.") and k == 0:
                    out.append(("then", self._head(o - 1), o - 2))
                    continue
                self.env, was = 0, self.env
                try:
                    to = self._callee(o)[0]
                    fs = [f for f in to if isinstance(f, tuple) and f[0] == "fn"][:2]
                    same = to == [("same",)] and not k or any(self._hands_back(f, k) for f in fs)
                finally:
                    self.env = was
                if same:                                    # x = named((a) => ..., "x"): the call is the function itself
                    h = self._head(o - 1)
                    todo += [x for x in self._refs(h, M.get(o, self.n) + 1) if x not in todo]
                if k and not fs:                            # useSWR("/users", fetcher): fetcher gets the key
                    out.append(("pass", o))
                for f in fs:                                # f(cb) { cb("/users") }
                    s = self.at_scope.get(f[1])
                    for name, (idx, path, rest, _) in self.params.get(s, {}).items():
                        if idx == k and not path and not rest:
                            named(name, s)
        return out

    def _hands_back(self, f, k):
        """True for a function that returns its argument k as it is: (f, name) => Object.defineProperty(f, "name", {value: name})."""
        key = f[1], k
        if key not in self._backs:
            self._backs[key] = False                        # asked again while it runs: no
            try:
                self._backs[key] = ("probe",) in self._call(f, ((UNKNOWN,),) * k + ((("probe",),),))
            except (_Budget, _Stop, RecursionError):
                del self._backs[key]                        # cut off is no answer
                raise
        return self._backs[key]

    def _packed(self):
        """name = wrap((exports, module) => {...}) or wrap({"file.js"(exports, module) {...}}): modules kept as functions by bundlers.
        {'(' of the wrap call: scope of the function}"""
        if self._packs is None:
            self._packs, K, V, M, first, second = {}, self.K, self.V, self.M, {}, {}
            for s, st in self.start.items():
                o = st - 1 if V[st - 1] == "(" else st - 3 if K[st - 1] == "s" and V[st - 2] == "{" and V[st - 3] == "(" else 0
                if not o or K[o - 1] != "i" or V[o - 2] != "=" or not 0 < len(self.params.get(s, {})) < 3:
                    continue
                if V[self._expr_end(o + 1)] == ")":
                    self._packs[o] = s
                    for name, prm in self.params[s].items():
                        if not prm[1]:
                            (second if prm[0] else first)[(s, name)] = s
            found = set()
            for j in range(1, self.n - 4) if self._packs else ():
                if K[j] != "i" or V[j - 1] in (".", "?."):
                    continue
                if V[j + 1] == "." and V[j + 3] == "=" and K[j + 3] == "o":
                    key = (self._find(V[j], self.sc[j]), V[j])
                    if key in first and V[j + 4] != "void" and V[j + 2] != "__esModule":
                        self.exports.setdefault(key[0], {})[V[j + 2]] = j + 4
                        found.add(key[0])
                    elif key in second and V[j + 2] == "exports":
                        self.whole[key[0]] = j + 4
                        found.add(key[0])
                elif V[j] == "Object" and V[j + 2] == "defineProperty" and V[j + 3] == "(" and K[j + 6] == "s" and V[j + 8] == "{":
                    key, get = (self._find(V[j + 4], self.sc[j]), V[j + 4]), self._entries(j + 8)[0].get("get")
                    back = self.returns.get(self.at_scope.get(get[1]), ()) if get and key in first else ()
                    if back:
                        self.exports.setdefault(key[0], {}).setdefault(V[j + 6], back[0][0])
                        found.add(key[0])
            self._packs = {o: s for o, s in self._packs.items() if s in found}
        return self._packs

    def _class_with(self):
        """The class by its constructor."""
        if self._class_by_ctor is None:
            self._class_by_ctor = {c["ctor"]: i for i, c in self.classes.items() if c["ctor"]}
        return self._class_by_ctor

    def _news(self):
        """The '(' of every new X(...) by the class it creates."""
        if self._new_of is None:
            self._new_of, K, V, M = {}, self.K, self.V, self.M
            was = self.env, self.home, self.needs, self.anys, self._limit, self._active, self._depth
            self.env, self.home, self.needs, self.anys, self._active = 0, frozenset(), set(), set(), set()
            begin, top = self.steps, self.steps + 40_000
            for j in range(1, self.n):
                if V[j] != "new" or K[j] != "i" or V[j - 1] == ".":
                    continue
                o = j + 1
                if V[o] == "(":
                    o = M.get(o, o) + 1
                elif V[o] == "class":                       # new class {...}("/svc")
                    while o < self.n and V[o] != "{":
                        o = M.get(o, o) + 1 if V[o] == "(" else o + 1
                    o = M.get(o, o) + 1
                    if o >= self.n:
                        continue
                while V[o] in (".", "?.") or K[o] == "i" and V[o - 1] in ("new", ".", "?.") or V[o] == "[":
                    o = M.get(o, o) + 1 if V[o] == "[" else o + 1
                if V[o] != "(" or K[j + 1] == "i" and V[j + 1] in ("Error", "Map", "Set", "Promise", "Date", "URL", "Headers", "TypeError"):
                    continue
                self._limit, self._depth = min(top, self.steps + 1500), 0
                try:
                    v, i = self._prim(j + 1)
                    for f in self._postfix(v, i, o)[0]:
                        c = self._class_of(f) if isinstance(f, tuple) else None
                        if c:
                            self._new_of.setdefault(c["id"], []).append(o)
                            self._new_at[o] = j
                except (_Budget, _Stop, RecursionError):
                    self._active.clear()
            self.env, self.home, self.needs, self.anys, self._limit, self._active, self._depth = was
            self._limit += self.steps - begin               # done once for the whole file: not at the cost of this request
            self.most += self.steps - begin
        return self._new_of

    def _sorted_calls(self, g, calls):
        """(calls that certainly mean the method g, the others): api.get(x) after const api = new Api(...), this.get(x) in the
        class itself. A big file has hundreds of other x.get(...), and they must not use up the work before it comes to these."""
        cid = self.method.get(g)
        if not isinstance(cid, int):
            cid = self.par[g] if g > 0 and self.kind[self.par[g]] == "C" else None
        if cid not in self.classes or len(calls) < 2:
            return [], calls
        K, V = self.K, self.V
        if cid not in self._held:
            names, todo, seen = self._held.setdefault(cid, set()), [cid], set()
            while todo and len(seen) < 40:
                c = todo.pop()
                if c in seen:
                    continue
                seen.add(c)
                todo += self._children().get(c, ())
                for o in self._news().get(c, ()):
                    h = self._new_at[o]
                    if V[h - 1] == "=" and K[h - 2] == "i" and V[h - 3] not in (".", "?."):
                        names.add((V[h - 2], self._find(V[h - 2], self.sc[h - 2])))
        names, sure, rest = self._held[cid], [], []
        plain = {n for n, _s in names}
        for x in calls:
            i = x[0] - 2                                    # the receiver, if it is one word
            one = K[i] == "i" and V[i - 1] not in (".", "?.")
            good = one and (V[i] == "this" and cid in self._chain(self.sc[i]) or V[i] in plain and (V[i], self._find(V[i], self.sc[i])) in names)
            (sure if good else rest).append(x)
        return sure, rest

    def _handers(self):
        """f.call(...) and f.apply(...) by the name of f."""
        if self._via is None:
            self._via = {}
            for v in ("call", "apply"):
                for c, o in self.mcalls.get(v, ()):
                    if self.K[c - 2] == "i" and self.V[c - 3] not in (".", "?."):
                        self._via.setdefault(self.V[c - 2], []).append((c - 2, o))
        return self._via

    def _passed(self):
        if self._args_by_name is None:
            self._args_by_name, K, V = {}, self.K, self.V
            for i in range(1, self.n):
                if K[i] == "i" and V[i - 1] in ("(", ",") and V[i + 1] in (")", ","):
                    self._args_by_name.setdefault(V[i], []).append(i)
        return self._args_by_name

    def _shorthand(self):
        """{list} or {list: list}: a function put into an object under a name."""
        if self._short is None:
            self._short, K, V = {}, self.K, self.V
            for i in range(1, self.n):
                if K[i] == "i" and V[i + 1] in (",", "}") and (V[i - 1] in ("{", ",") or V[i - 1] == ":" and K[i - 2] in "is") \
                        and i not in self.pat:
                    self._short.setdefault(V[i], []).append(i)
        return self._short

    def _children(self):
        if self._kids is None:
            self._kids, was = {}, self.env
            self.env = 0
            for c in list(self.classes.values()):
                try:
                    p = self._shared(lambda: self._parent(c, 0), 2_000)
                except (_Budget, _Stop, RecursionError):
                    p = None
                if p:
                    self._kids.setdefault(p["id"], []).append(c["id"])
            self.env = was
        return self._kids

    # ------------------------------------------------------- all ways to reach
    def _force(self, v, deep=2):
        """Evaluate inside an argument now: its values belong to this call."""
        if isinstance(v, tuple) and deep:
            if v[0] == "obj":
                named, spread, _ = self._entries(v[1])
                for kd, at in list(named.values())[:25]:
                    if kd == "v":
                        for x in self._at(at, v[2]):
                            self._force(x, deep - 1)
                for i in spread:
                    self._at(i, v[2])
            elif v[0] == "mix":
                for x in v[1]:
                    self._force(x, deep - 1)
            elif v[0] in ("arr", "list"):
                self._items(v, 20)

    def _asked(self, what, env, home):
        self._tick(3)
        was, old, self.env, self.home, self.needs = self.env, (self.home, self.needs), env, home, set()
        try:
            what()
            return [g for g in self.needs if g in home and g not in self.envs[env]]
        finally:
            self.env, (self.home, self.needs) = was, old

    def _same(self, a, b):
        """False when a and b are objects written at different places."""
        if a is None or b is None or a == b:
            return True
        if a[0] != "ins" or b[0] != "ins" or a[1][:2] != b[1][:2]:
            return False
        for x, y in zip(a[2] or (), b[2] or ()):
            p, q = ({v if isinstance(v, str) else v[:2] if v[0] != "ins" else v[1][:2] for v in w if isinstance(v, (str, tuple))} for w in (x, y))
            if p and q and not p & q:
                return False
        return True

    def _close(self, what, env, home, depth, seen):
        """Environments in which everything `what` evaluates is bound."""
        todo = self._asked(what, env, home)
        if not todo or depth <= 0:
            yield env
            return
        g, found = max(todo, key=abs), False
        for delta in self._ways(g, env, depth):
            if g > 0 and any(k in self.classes and not self._same(self.envs[env].get(k), v) for k, v in delta.items()):
                continue                                                   # a call on another object
            e = self._intern({**self.envs[env], **delta})
            found = True
            if e not in seen:
                seen.add(e)
                yield from self._close(what, e, home, depth, seen)     # ends: every step binds one more function
        if not found:
            c = self.classes.get(g)
            e = self._bind(env, (g, ("ins", self._class_value(c), None, ()) if c else (None, None)))
            yield from self._close(what, e, home, depth, seen)

    def _ways(self, g, env, depth):
        """What a call of g binds, one entry for each different set of arguments."""
        key, depth = (g, self._only(env, g if g > 0 else -g)), min(depth - 1, DEPTH - 1)
        if g in self.classes:                               # how an object was made does not depend on the way to the request
            depth = DEPTH - 1
        old = self._way_memo.get(key)
        if key in self._running:                               # it calls itself: with what is known of it so far
            self.circle = True
            self._itself.add(key)
            return old[1]
        if self.settle and old is not None and old[1]:      # what was found before the work ran out are real calls as well
            return old[1]
        if old is None or old[0] < depth or old[2] is not None:
            at = old[2] or 0 if old is not None and old[0] >= depth else 0                 # the work ran out there last time: go on
            out, left = {self._intern(w): True for w in (old[1] if at else ())}, at
            self._way_memo[key] = 9, old[1] if old else [], None
            outer, self.circle = self.circle, False
            self._running.add(key)
            try:
                cid = self._class_with().get(g) if not at else None
                for w in self._ways(cid, env, depth) if cid else ():             # a constructor runs once for every new X(...)
                    ins = w.get(cid)
                    if ins and ins[0] == "ins" and ins[2] is not None:
                        out[self._intern({**self.envs[key[1]], **w, g: (ins[2], ins)})] = True
                for left, site in enumerate(self._sites(g) if at or not out else ()):
                    if left < at:
                        continue
                    for e in self._enter(g, site, key[1], depth):
                        out[e] = True
                    if len(out) >= MAX_SITES:
                        break
                left = None
                for _turn in range(self.turns if key in self._itself else 0):
                    had = len(out)                          # function walk(dir) { ...; walk(dir + "/sub") }: the next turn begins
                    self._way_memo[key] = 9, [self.envs[e] for e in out], None              # with what this one brought
                    for k in self._circled - self._running:
                        self._way_memo.pop(k, None)
                    for site in self._sites(g):
                        for e in self._enter(g, site, key[1], depth):
                            out[e] = True
                    if not had < len(out) < MAX_SITES:      # the same again: no later turn can bring anything else
                        break
            except RecursionError:
                left = None
                self._looped.add(key)                       # not all of them: once more when the other requests are done
                raise
            except BaseException as e:
                self.unfinished = self.unfinished or isinstance(e, _Budget)
                if not (self.patient and isinstance(e, _Budget)):
                    left = None                         # what is known by now has to do
                raise
            finally:
                self._way_memo[key] = depth, [self.envs[e] for e in out], left
                self._running.discard(key)
                if self.circle:
                    self._circled.add(key)
                self.circle = self.circle or outer
        self.partly = self.partly or key in self._looped
        self.circle = self.circle or key in self._circled
        return self._way_memo[key][1]

    def _enter(self, g, site, env, depth):
        if site[0] == "items":
            _, a, stop, keys = site
            home = frozenset(self._chain(self.sc[a]))

            def arrays():
                if stop is None:
                    return self._values_of(a)
                v, i = self._prim(a)
                return self._postfix(v, i, stop)[0]
            for es in self._close(arrays, self._only(env, self.sc[a]), home, min(depth, 3), set()):
                was, self.env = self.env, es
                try:
                    vals = [v for v in arrays() if isinstance(v, tuple)]
                    items = [y for v in vals for y in (list(self._entries(v[1])[0]) if keys and v[0] == "obj" else self._items(v))]
                finally:
                    self.env = was
                for y in items[:200]:
                    yield self._bind(env, (g, (((y,), (UNKNOWN,)), None)))
            return
        if site[0] == "then":
            _, a, stop = site

            def before():
                v, i = self._prim(a)
                v = self._postfix(v, i, stop)[0]
                for y in v:
                    self._force(y)
                return v
            for es in self._close(before, self._only(env, self.sc[a]), frozenset(self._chain(self.sc[a])), min(depth, 3), set()):
                was, self.env = self.env, es
                try:
                    v = before()
                finally:
                    self.env = was
                if any(x != UNKNOWN for x in v):
                    yield self._bind(env, (g, ((tuple(v),), None)))
            return
        o = site[1]
        via = site[0] == "via" and self.V[o - 1]
        home = frozenset(self._chain(self.sc[o]))
        if site[0] == "new":
            for v in self._at(o, self._only(env, self.sc[o])):
                c = self._class_of(v) if isinstance(v, tuple) else None
                for _ in range(6):
                    if c and c["id"] == g:
                        yield self._bind(env, (g, ("ins", v, (), ())))
                    c = self._parent(c, v[2]) if c else None
            return

        def look():
            v, _ = self._target(o, via)
            for x in self._args_at(o):
                for y in x:
                    self._force(y)
            return v
        if site[0] == "pass":
            def first():
                x = self._args_at(o)[:1]
                for y in x[0] if x else ():
                    self._force(y)
                return [z for y in (x[0] if x else ()) for z in (self._call(y, ()) if isinstance(y, tuple) and y[0] == "fn" else [y])]
            for es in self._close(first, self._only(env, self.sc[o]), home, depth, set()):
                was, self.env = self.env, es
                try:
                    v = first()
                finally:
                    self.env = was
                if any(isinstance(y, tuple) or "/" in y for y in v):
                    yield self._bind(env, (g, ((tuple(v),), None)))
            return

        def right(vals):
            """Can this call reach g?"""
            known = [f for f in vals if isinstance(f, tuple) and f[0] in ("fn", "cls")]
            if g in self.classes:
                return bool(known)
            return any(self.at_scope.get(f[1]) == g for f in known) if known else bool(via) or self._loose(g, o)

        def reach():
            """First only what is called; the arguments of the right calls afterwards."""
            common = not via and self.V[o - 2] in (".", "?.") and (self.V[o - 1] in _COMMON or self.V[o - 1] in _REQ_VERB)
            for e in self._close(lambda: self._target(o, via)[0], self._only(env, self.sc[o]), home, min(depth, 2) if common else depth, set()):
                was, self.env = self.env, e
                try:
                    good = right(self._target(o, via)[0])
                finally:
                    self.env = was
                if good:
                    yield from self._close(look, e, home, depth, set())
        n = 0
        for es in reach():
            n += 1
            if n > MAX_SITES:
                break
            was, self.env = self.env, es
            try:
                vals, recv = self._target(o, via)
                args = self._args_at(o)
                if via:
                    recv, args = args[0] if args else None, self._handed(via, args, o)
            finally:
                self.env = was
            known = [f for f in vals if isinstance(f, tuple) and f[0] in ("fn", "cls")]
            if g in self.classes:
                for f in known:
                    c = self._class_of(f)
                    for _ in range(6):
                        if not c:
                            break
                        if c["id"] == g:
                            yield self._bind(env, (g, ("ins", f, args, ())))
                            break
                        c = self._parent(c, f[2])
                continue
            hit = [f for f in known if self.at_scope.get(f[1]) == g]
            recv = next((r for r in recv or () if isinstance(r, tuple) and r[0] in ("ins", "obj", "mix")), None)
            if hit:
                d = dict(self.envs[hit[0][2]])
                d.update(self.envs[env])
                d[g] = (args, recv)
                m = self.method.get(g)
                cid = m if isinstance(m, int) else self.par[g] if self.kind[self.par[g]] == "C" else None
                if cid and recv and recv[0] == "ins":
                    d[cid] = recv
                yield self._intern(d)
            elif not known and (via or self._loose(g, o)):
                yield self._bind(env, (g, (args, None)))

    def _loose(self, g, o):
        """The receiver is unknown (injected, or from another file): a rare method name is enough."""
        name = self.V[o - 1]
        if self.V[o - 2] not in (".", "?."):
            return self.K[o - 1] == "i"
        if name in _COMMON or name in _REQ_VERB or len(name) < 3:
            return False
        if self._defs is None:
            self._defs = {}
            for s, st in self.start.items():
                for r in self._refs(st, self.n):
                    if r[0] == "p":
                        self._defs[r[1]] = self._defs.get(r[1], 0) + 1
        return self._defs.get(name, 0) <= 2

    # ----------------------------------------------------------------- result
    def _holder(self, i):
        """Where the expression around token i goes: ("arg", paren, number), ("p", property), ("v", name, scope) or None."""
        K, V, M = self.K, self.V, self.M
        for _ in range(60):
            p = V[i - 1]
            if K[i - 1] == "o" and p in _CLOSE:
                i = M.get(i - 1, 1)
            elif K[i - 1] == "o" and p in ("(", ",", ";", "{", "=>", "["):
                break
            elif p == "=" and K[i - 1] == "o":
                return next((r for r in self._refs(i, i) if r[0] in "pv"), None)
            elif p == ":" and K[i - 2] in "is" and V[i - 3] in ("{", ","):
                return "p", V[i - 2]
            else:
                i -= 1
            if i <= 1:
                return None
        return next((r for r in self._refs(i, i) if r[0] == "arg"), None) if V[i - 1] in ("(", ",") else None

    def _carriers(self, names):
        """Adds to names the variables and parameters that hold fetch; returns the properties that hold it."""
        K, V, props, done = self.K, self.V, set(), set()
        self._limit = self.steps + 20_000
        for _ in range(4):
            before, texts = (len(names), len(props)), {x for x, _s in names}
            for j in range(1, self.n):
                if K[j] != "i" or j in done or V[j + 1] in ("(", "=", ":") or V[j + 1] == "." and V[j + 2] != "bind":
                    continue
                if V[j - 1] in (".", "?."):
                    if V[j] != "fetch" and V[j] not in props:
                        continue
                elif V[j] not in texts or (V[j], self._find(V[j], self.sc[j])) not in names:
                    continue
                done.add(j)
                h = self._holder(j)
                if h and h[0] == "p" and h[1] not in _COMMON and h[1] not in _REQ_VERB:
                    props.add(h[1])
                elif h and h[0] == "v":
                    names.add(h[1:])
                elif h and h[0] != "p" and not self._command(h[1] - 1):
                    try:
                        fs = [f for f in self._callee(h[1])[0] if isinstance(f, tuple) and f[0] in ("fn", "cls")]
                    except (_Budget, _Stop, RecursionError):
                        fs = []
                        self._active.clear()
                    self.env = self._depth = 0
                    for f in fs[:3]:
                        c = self._class_of(f)
                        s = c["ctor"] if c else self.at_scope.get(f[1])
                        names |= {(x, s) for x, prm in self.params.get(s, {}).items() if prm[0] == h[2] and not prm[1]}
            for s, prm in self.params.items():
                names |= {(x, s) for x, (_i, path, *_r) in prm.items() if path and path[-1] in props}
            names |= {(V[at], self._find(V[at], self.sc[at])) for at, (_s, path, _d) in self.pat.items() if path and path[-1] in props}
            if before == (len(names), len(props)):
                break
        return props - {"fetch"}

    def _sinks(self):
        """(call paren, argument number, receiver range or None) of everything that looks like a request."""
        K, V, M = self.K, self.V, self.M
        done = set()
        for name, scope in self._clients():
            for j in self.calls.get(name, ()):
                if self._find(name, self.sc[j]) == scope and V[j + 2] != ")":
                    done.add(j + 1)
                    yield j + 1, 0, ("self", j)
            for v, uses in self.mcalls.items():
                for j, o in uses if v not in ("create", "extend", "defaults", "use") else ():
                    if V[j - 2] == name and V[j - 3] not in (".", "?.") and self._find(name, self.sc[j]) == scope and V[o + 1] != ")":
                        done.add(o)
                        yield o, 0, j - 1
        for name, scope in self._unbased() - set(self._clients()):          # c = ofetch.create({baseURL: window.CFG.root}); c("claims")
            for j in self.calls.get(name, ()):
                if self._find(name, self.sc[j]) == scope and V[j + 2] != ")" and j + 1 not in done:
                    done.add(j + 1)
                    yield j + 1, 0, ("self", j)
        named = {"fetch": {("fetch", None)}, "Request": {("Request", None)}}     # f = window.fetch, {Request: R = Request}
        for j in range(3, self.n):
            if K[j] == "i" and V[j] in named and V[j - 1] in (".", "=", ":", "||", "??") and V[j + 1] in (",", ";", ")", "}", "||", "??", "="):
                at = [j - 2 if V[j - 1] == "=" else self._head(j) - 2] + ([j + 2] if V[j + 1] == ":" else [])
                named[V[j]] |= {(V[x], self._find(V[x], self.sc[x])) for x in at if K[x] == "i" and V[x + 1] == "="}
        for at, (_src, path, _d) in self.pat.items():
            if path and path[-1] in named:
                named[path[-1]].add((V[at], self._find(V[at], self.sc[at])))
        for s, prm in self.params.items():
            for x, (_i, path, *_r) in prm.items():
                if path and path[-1] in named:
                    named[path[-1]].add((x, s))
        asks, fetchers = named["Request"], named["fetch"]
        props = self._carriers(fetchers)

        def among(j, names):
            return V[j] in {x for x, _s in names} and (V[j], self._find(V[j], self.sc[j])) in names
        for c in self.classes.values():
            if c["ext"] is not None and among(c["ext"], asks):                  # class R extends Request
                asks |= {(V[x], self._find(V[x], self.sc[x])) for x in (c["at"] + 1, c["at"] - 2) if K[x] == "i" and V[x] != "extends"}
        for j in range(2, self.n):
            if V[j] == "(" and V[j - 2] == "new" and V[j + 1] != ")" and (V[j - 1] == "EventSource" or among(j - 1, asks)):
                yield j, 0, None

        def asking(o):
            """{url: ..., method: ...}"""
            named = self._entries(o)[0]
            return any(x in named for x in _URL_KEYS) and any(x in named for x in ("method", "type", "verb", "httpMethod"))
        hidden = {k for f in self.own.values() for k, at in f.items() if k[0] == "#" and any("fetch" in V[t:self._expr_end(t)] for t in at)}
        ready = {(V[j - 2], self._find(V[j - 2], self.sc[j - 2])) for j in range(3, self.n)      # y = {url: ..., method: ...}; send(y)
                 if V[j] == "{" and V[j - 1] == "=" and K[j - 2] == "i" and V[j - 3] not in (".", "?.") and asking(j)}
        stores = {(V[j - 2], self._find(V[j - 2], self.sc[j - 2])) for j in range(3, self.n)
                  if V[j] == "new" and V[j - 1] == "=" and V[j + 1] in _STORES and K[j - 2] == "i" and V[j - 3] not in (".", "?.")}
        done |= {o for v in ("get", "delete") if stores for c, o in self.mcalls.get(v, ())            # const seen = new Map; seen.get(x)
                 if V[c - 3] not in (".", "?.") and (V[c - 2], self._find(V[c - 2], self.sc[c - 2])) in stores}
        for j in range(4, self.n):                                          # call(api.post, "/orders", data), call([api, api.post], "/orders")
            if K[j] == "i" and V[j] in _REQ_VERB and V[j - 1] == "." and V[j + 1] in (",", "]"):
                h = self._head(j)
                o = h - 1 if V[j + 1] == "," else h - 4 if V[h - 3] == "[" and V[h - 1] == "," and V[j + 2] == "," else 0
                if o > 0 and V[o] == "(" and K[o] == "o" and (K[o - 1] == "i" and V[o - 1] not in _KW_BEFORE_EXPR or V[o - 1] == ")"):
                    yield o, 1, j - 1
        for j in range(self.n):
            if K[j] == "i" and V[j + 1] == "(" and V[j - 1] not in (".", "?.", "function", "new") and V[j + 2] != ")" and among(j, fetchers):
                yield j + 1, 0, None
            elif V[j] == "call" and K[j] == "i" and V[j + 1] == "(" and V[j - 1] == "." and (
                    V[j - 2] == "fetch" or self.secret.get(M.get(j - 2, 0), ("",))[0] in hidden or V[j - 2] == ")" and "fetch" in V[max(M.get(j - 2, 0), j - 30):j - 2]):
                yield j + 1, 1, None                                        # (own ?? this.fetch).call(ctx, url)
            elif K[j] == "i" and V[j] in props and V[j + 1] == "(" and V[j - 1] in (".", "?.") and V[j + 2] != ")":
                yield j + 1, 0, None                                        # this.transport(url)
            elif K[j] == "i" and V[j + 1] == "(" and V[j + 2] != ")":
                v, member = V[j], V[j - 1] in (".", "?.")
                if v == "open" and member:
                    yield j + 1, 1, None
                elif v in _REQ_FN and V[j - 1] not in ("function", "new", "get"):
                    yield j + 1, 0, None
                elif V[j + 2] == "{" and (v not in _REQ_VERB or not member):          # anything({url: ..., method: ...})
                    if asking(j + 2):
                        yield j + 1, 0, None
                elif (v in _REQ_VERB or v == "load") and member and j + 1 not in done:
                    yield j + 1, 0, j - 1
                elif ready and V[j + 3] in (")", ",") and v not in _REQ_VERB and v not in _KW_BEFORE_EXPR and among(j + 2, ready) \
                        and v not in ("if", "for", "while", "switch", "function", "catch"):
                    yield j + 1, 0, None
                elif self._like_fetch(j + 1):
                    yield j + 1, 0, ("shape", j)
            elif K[j] == "o" and V[j] in (")", "]") and V[j + 1] == "(" and (self._like_fetch(j + 1) or V[j] == ")" and V[j + 2] == "{" and asking(j + 2)):
                yield j + 1, 0, None                                        # (0, n.A)({url: ..., method: ...})
            elif ready and K[j] == "o" and V[j] == ")" and V[j + 1] == "(" and V[j + 3] in (")", ",") and among(j + 2, ready):
                yield j + 1, 0, None                                        # (0, m.default)(y)
            elif K[j] == "o" and V[j] == ")" and V[j + 1] == "(" and V[j - 1] in _REQ_FN and V[j + 2] != ")":
                yield j + 1, 0, None                                        # (this.fetchApi || fetch)(url)
            elif V[j] == "]" and V[j + 1] == "(" and K[j] == "o" and V[self.M.get(j, 0) - 1] not in ("(", "=", ",") \
                    and K[self.M.get(j, 1) - 1] == "i":                      # client[method](url)
                yield j + 1, 0, self.M.get(j, 0)

    def _like_fetch(self, o):
        """send(url, {method: "POST", ...}), whatever its name is."""
        if self.K[o + 1] in "nr" or self.V[o + 1] in ("{", "[", "(", "function", ")") and self.K[o + 1] != "s":
            return False
        toks = self._arg_tokens(o)
        if len(toks) < 2 or self.V[toks[1]] != "{" or "method" not in self.V[toks[1]:toks[1] + 400]:
            return False
        e = self._entries(toks[1])[0].get("method")
        return bool(e) and e[0] == "v" and (self.V[e[1]].upper() in _METHODS if self.K[e[1]] == "s" else self.K[e[1]] == "i")

    def _client_like(self, o, dot):
        """Written like a request: the receiver is a client, or the address is there."""
        a, end = o + 1, self._expr_end(o + 1)
        if any(self.K[i] in "sc" and "/" in self.V[i] for i in range(a, min(end, a + 40))):
            return True
        if self.K[dot - 1] == "i" and self.V[dot - 2] not in (".", "?."):        # t.get(x), and elsewhere t.post(y)
            name, s = self.V[dot - 1], self._find(self.V[dot - 1], self.sc[dot - 1])
            if any(self.V[c - 2] == name and self.V[c - 3] not in (".", "?.") and self._find(name, self.sc[c - 2]) == s
                   for v in ("post", "put", "patch") for c, _o in self.mcalls.get(v, ())):
                return s is not None
        if self.V[o - 1] in ("request", "post", "put", "patch") or self.V[self._expr_end(o + 1)] == "," and self.V[o - 1] != "set":
            return True                                     # no Map has these, and Map.get(x) takes one argument
        self._limit = self.steps + 1500
        try:
            v, i = self._prim(self._head(dot - 1))
            return any(isinstance(x, tuple) and x[0] == "inst" for x in self._postfix(v, i, dot)[0])
        except (_Budget, _Stop, RecursionError, ValueError, IndexError, KeyError):
            return False
        finally:
            self.env, self._depth = 0, 0
            self._active.clear()

    def _is_fn(self, i):
        """A callback, not function (e) {...}(x)."""
        if self.V[i] == "class":
            return True
        return self.V[i] in ("function", "async") and self.V[self._prim(i)[1]] != "("

    def _filled(self, x, at):
        """The route x with the values of the object literal at `at`."""
        self._limit = self.steps + 500
        try:
            for key in re.findall(r"\{(\w+)\}", x):
                v = [v for v in self._get(("obj", at, 0), key) or () if isinstance(v, str) and re.fullmatch(r"[\w.\-]+", v) and v != UNKNOWN]
                x = x.replace("{" + key + "}", v[0]) if v else x
        except (_Budget, _Stop, RecursionError):
            self._active.clear()
        self.env = self._depth = 0
        return x

    def _routes(self, seen, out):
        """["GET /users/{id}"]: tables of routes; they belong to the base address when the file has only one."""
        found = [(i, m.group(1)) for i in range(self.n) if self.K[i] == "s" for m in [_ROUTE.match(self.V[i])] if m]
        used, bases = [], []
        for i, x in found:
            if self.V[i - 1] == "(" and self.V[i + 1:i + 3] == [",", "{"]:   # request("GET /orgs/{org}/teams", {org: "x"})
                used.append((i, self._filled(x, i + 2)))
        for i, x in found:                                                   # {list: ["GET /orgs/{org}/teams"]}, api.list({org: "x"})
            name = self.V[i - 3] if self.V[i - 1] == "[" and self.V[i - 2] == ":" else ""
            for _c, o in self.mcalls.get(name, ())[:20] if name not in _COMMON else ():
                used.append((i, self._filled(x, o + 1) if self.V[o + 1] == "{" else x))
        found = used or found
        for i in range(1, self.n):
            if self.V[i] in _BASE_KEYS and self.K[i] in "is" and self.V[i + 1] in (":", "=") and self.K[i + 2] == "s":
                b = self.V[i + 2]
                if b[:4] == "http" and not _LOCAL.match(b):
                    bases = self._merge(bases, [b])
        for i, x in found[:300]:
            x = re.sub(r"/:[a-zA-Z]\w*", "/{}", _PLACEHOLDER.sub(UNKNOWN, x))
            for b in bases if 0 < len(bases) < 5 else [""]:
                if b.rstrip("/") + x not in seen:
                    seen.add(b.rstrip("/") + x)
                    out.append((self.P[i], b.rstrip("/") + x))

    @staticmethod
    def _finished(b, x):
        """The address x below the base b, without what only looks like text."""
        x = re.sub(r"^(?:GET|POST|PUT|PATCH|DELETE|HEAD) (?=/)", "", _PLACEHOLDER.sub(UNKNOWN, x).replace("{}{}", "{}"))
        if b and x != UNKNOWN and not re.match(r"[a-z]+://|//|\{\}", x):
            x = b.rstrip("/") + "/" + x.lstrip("/")
        x = re.sub(r"^(https://[^/:?#]+):443(?=/|$)|^(http://[^/:?#]+):80(?=/|$)", lambda m: m.group(1) or m.group(2), x)
        x = re.sub(r"^\{\}://\{\}(?::\{\})?/", "/", x)                      # the host is chosen while the page runs
        x = re.sub(r"^(https?://)\{\}(?::\{\})?@", r"\1", x)
        if "?" in x:
            x = re.sub(r"([?&])utf8=%[^&]*(?:&|(?=\{\})|$)", r"\1", x.replace("??", "?"))      # the tick mark of the qs library
        x = re.sub(r"[?&][{}=&\[\]]*$", "", x)                             # a query of which nothing is known
        x = re.sub(r"^\{\}//(?=[\w\-]+\.)", "//", x)                     # location.protocol + "//api.x.com"
        if x[:2] == "//" and not re.match(r"//[\w\-{}]+(?:\.[\w\-{}]+)+(?::\d+)?(?:/|$)", x):
            x = re.sub(r"^//+(?:\{\}(?=/))?/*", "/", x)                   # no host: "//2/abtests", "//{}/users"
        x = x[:2] + re.sub(r"(?<!:)//+", "/", x[2:])
        return _TWICE.sub(r"\1", x) if len(x) < 300 else x

    def requests(self):
        """[(offset, address)] of the requests this file can make."""
        out, seen, plain, second = self.out, set(), [False], []      # self.out: what is known so far, if this is cut off
        one = {self.P[d[0]]: d for d in self.defaults.values()}
        single = next(iter(one.values()))[0] if len(one) == 1 else None
        rounds = [], [], []                                 # fetch(...), client.get(...), map.get(...) that only looks like it
        for x in self._sinks():
            toks = self._arg_tokens(x[0])
            if len(toks) > x[1] and self.K[toks[x[1]]] not in "nr" and not self._is_fn(toks[x[1]]):
                rounds[0 if x[2] is None else 1 if not isinstance(x[2], int) or self._client_like(x[0], x[2]) else 2].append(x + (toks[x[1]],))
        optional = set()
        for s, names in self.by_name.items():               # $resource("/tasks/:id", {...}, {done: {url: "/tasks/:id/done"}})
            for x, (i, *_r) in self.params.get(s, {}).items() if "$resource" in names else ():
                for j in self.calls.get(x, ()) if i < len(names) and names[i] == "$resource" else ():
                    toks = self._arg_tokens(j + 1) if self._find(x, self.sc[j]) == s else ()
                    rounds[0].extend((j + 1, 0, None, t) for t in toks[:1])
                    optional.update(toks[:1])
                    for kd, at in self._entries(toks[2])[0].values() if len(toks) > 2 and self.V[toks[2]] == "{" else ():
                        if kd == "v" and self.V[at] == "{" and "url" in self._entries(at)[0]:
                            rounds[0].append((j + 1, 0, None, at))
        left = [(x, n, k) for n, part in enumerate(rounds) for x in part for k in (0,)]
        work, self._turning = self.idle, {}
        for near, patient in ROUNDS:
            if (near, patient) != (self.near, self.patient):
                if not (self.unfinished if patient else self.far):
                    continue                                # nothing was left out
                self.near, self.patient, self.unfinished = near, patient, False
                self._memo, self._site_memo, self._way_memo, self._backs = {}, {}, {}, {}
                self._looped.clear()
                self._circled.clear()
                self._itself.clear()
            self.most = self.steps + work                   # far callers never use up the work for the near ones
            self._follow(list(left), out, seen, second, plain, single, optional)
        if self._turning:                               # functions that call themselves: after all the others
            self.turns, idle, self.idle, self.most = TURNS, self.idle, TURN, self.steps + TURN
            for key in self._circled:
                self._way_memo.pop(key, None)
            self._circled.clear()
            try:
                self._follow(list(self._turning.values()), out, seen, second, plain, single, optional)
            finally:
                self.turns, self.idle = 0, idle
        self._routes(seen, out)
        ends = "\n".join(x for _, x in out) + "\n"
        out = [(p, x) for p, x in out if x[0] in "/{" or x[:4] == "http" or "/" + x + "\n" not in ends]
        for p, x in second:
            if x not in seen and x.rstrip("/") + "\n" not in ends:
                seen.add(x)
                out.append((p, x))
        return out

    def _unbased(self):
        """{(name, scope)} of clients whose base address is written there but not known: c = X.create({baseURL: window.CFG.root})"""
        V, out = self.V, set()
        for _c, o in self.mcalls.get("create", ()):
            if V[o + 1] == "{" and any(k in self._entries(o + 1)[0] for k in _BASE_KEYS + ("prefix",)):
                h = self._head(o - 1)
                if V[h - 1] == "=" and self.K[h - 2] == "i" and V[h - 3] not in (".", "?."):
                    out.add((V[h - 2], self._find(V[h - 2], self.sc[h - 2])))
        return out

    def _made_by_create(self, j):
        """c in c = axios.create({...})"""
        V = self.V
        if self.K[j] != "i" or V[j - 1] in (".", "?."):
            return False
        s = self._find(V[j], self.sc[j])
        return any(V[h - 1] == "=" and V[h - 2] == V[j] and self._find(V[j], self.sc[h - 2]) == s
                   for o in [o for _c, o in self.mcalls.get("create", ())] + [c + 1 for c in self.calls.get("create", ())]
                   if V[o + 1] == "{" and any(k in self._entries(o + 1)[0] for k in ("baseURL", "baseUrl", "prefixUrl", "prefix", "timeout", "headers", "withCredentials", "retry"))
                   for h in (self._head(o - 1),))

    def words(self):
        """[(offset, "users")] of requests for one bare word whose base is not known: fetch("health"), client.get("users")."""
        out = {}
        for o, k, dot in self._sinks():
            toks = self._arg_tokens(o)
            if len(toks) <= k:
                continue
            at = toks[k]
            if self.V[at] == "{" and self.K[at] == "o":
                e = next((e for e in map(self._entries(at)[0].get, _URL_KEYS) if e), None)
                if not e or e[0] != "v" or not self._sure_object(o, dot, at):
                    continue
                at = e[1]
            elif not self._sure_call(o, k, dot, False):
                continue
            text, end = self._text(at)
            if text and self.V[end] in (",", ")", "}") and WORD_ADDRESS.match(text):
                out.setdefault(text, self.P[at])
        for x, p in self.single.items():
            out.setdefault(x, p)
        return [(p, x) for x, p in out.items() if x not in _METHODS and x != "OPTIONS"]

    # "claim" may be an address, an event, a key, a label. It counts only where the code itself shows that it is requested.
    def _sure_call(self, o, k, dot, any_client=True):
        """Is the argument k of the call at o an address, whatever it looks like? any_client: also n.Z.post("claim")."""
        K, V = self.K, self.V
        if k and V[o - 1] == "open":                        # xhr.open("POST", x), not window.open(x, "name")
            a = self._arg_tokens(o)[0]
            e = self._expr_end(a) - 1
            how = self._text(a)[0]
            return how.upper() in _METHODS if how is not None else K[e] == "i" and bool(re.search(r"(?i)(?:method|type|verb)$", V[e]))
        if isinstance(dot, tuple) and dot[0] == "shape" or dot is None and V[o - 1] not in _REQ_FN and V[self._arg_tokens(o)[-1]] == "{":
            return self._sure_shape(o)
        if k == 1 and isinstance(dot, int) and dot > o:     # call(api.post, "claim", data) of redux-saga
            named = V[o - 1] == "call" or V[o - 1] == ")" and V[o - 2] == "call"           # show(e.post, "title") is something else
            text = self._text(self._arg_tokens(o)[k])[0]
            return named or self._made_by_create(dot - 1) or "post" in self._clients_by_use().get(self._receiver(dot), ()) \
                or V[dot + 1] in ("post", "put", "patch") and text is not None and "/" in text
        if V[o - 1] == "fetch" and V[o - 2] in (".", "?.") and V[o - 3] not in _GLOBAL:       # boxes.fetch("moov") of a library
            return self._answered(o) or V[self._head(o - 1) - 1] == "="
        if not isinstance(dot, int):
            return True
        if V[dot - 1] in _HTTP_NAMES or self._made_by_create(dot - 1):
            return True
        if not any_client or V[dot] not in (".", "?."):
            return False
        i, names = o + 1, ""
        while V[o - 1] in _REQ_VERB and K[i] == "i" and V[i + 1] == "." and K[i + 2] == "i":
            i, names = i + 2, names + V[i] + "."
        if names and ROUTE_TABLE.search(names[:-1]):        # x.get(ENDPOINTS.CLAIM)
            return True
        talks = self._clients_by_use().get(self._receiver(dot), ())
        if V[o - 1] in ("post", "patch"):                   # no Map has these, but an event bus can
            return "address" in talks or self._answered(o)
        return V[o - 1] in _REQ_VERB and "post" in talks

    def _is_label(self, x):
        """Everywhere in this file the word is the type, the status, the title of something: {type: "DOMElement"}"""
        if self._written is None:
            self._written = {}
            for i in range(self.n):
                text = self._text(i)[0]
                if text and WORD_ADDRESS.match(text):
                    self._written.setdefault(text, []).append(self.V[i - 1] in (":", "=") and self.K[i - 2] in "is" and self.V[i - 2] in _LABELS)
        return all(self._written.get(x, (False,)))

    def _sure_shape(self, o):
        """send("claim", {method: "POST"}), not new ApiError("canceled", {url: u, method: m})"""
        if self.V[self._head(o - 1) - 1] == "new" or re.search(r"(?:^super|Error|Exception)$", self.V[o - 1]):
            return False
        for at in self._arg_tokens(o)[1:]:
            have = self._entries(at)[0] if self.V[at] == "{" and self.K[at] == "o" else {}
            if "method" in have:
                return not any(x in have for x in ("url", "uri", "status", "code"))
        return False

    def _sure_object(self, o, dot, at):
        """{url: "claim", method: "POST"}, not {path: "email", type: "required"}"""
        K, V = self.K, self.V
        have = self._entries(at)[0]
        key = next((x for x in _URL_KEYS if x in have), None)
        how = next((have[x] for x in ("method", "httpMethod", "verb", "type") if x in have), None)
        if how and how[0] == "v" and K[how[1]] == "s":
            return V[how[1]].upper() in _METHODS
        if key not in ("url", "uri"):
            return False
        return V[o - 1] in _REQ_FN or isinstance(dot, int) and V[dot - 1] in _HTTP_NAMES \
            or bool(how) and any(x in have for x in ("method", "httpMethod"))

    def _receiver(self, dot):
        """What the method behind `dot` is called on, the same for every place where it is the same: n.Z"""
        h = self._head(dot - 1)
        return tuple(self.V[h:dot]), self._find(self.V[h], self.sc[h]) if self.K[h] == "i" and self.V[h] != "this" else None

    def _answered(self, o):
        """Does somebody wait for the answer of this call, or hand it on?"""
        V = self.V
        e, h = self.M.get(o, self.n), self._head(o - 1)
        if V[e + 1] in (".", "?.") and V[e + 2] in _ANSWER or V[h - 1] in ("await", "yield", "return", "=>"):
            return True
        return V[h - 1] == "," and V[h - 2] == "4" and V[h - 3] == "["          # await in the code that TypeScript writes: [4, x.post()]

    def _clients_by_use(self):
        """{receiver: {"address", "post"}}: it is asked for something with a slash; it posts, and that is no event."""
        if self._talks is None:
            self._talks = {}
            for v in ("post", "patch", "get", "put", "delete", "request"):
                for c, o in self.mcalls.get(v, ()):
                    a, end = o + 1, min(self._expr_end(o + 1), o + 12)
                    slash = any(self.K[i] in "sc" and self.V[i][:1] == "/" or self.K[i] == "s" and self.V[i][:4] == "http" for i in range(a, end))
                    if slash or v in ("post", "patch") and self.K[a] in "sco" and self._answered(o):
                        self._talks.setdefault(self._receiver(c - 1), set()).update((["address"] if slash else []) + (["post"] if v in ("post", "patch") else []))
        return self._talks

    def _slashed(self, x, tok):
        """"{}orders/7" -> "{}/orders/7": the base ends with a slash in API_URL + "orders/" + id"""
        if x[:2] == UNKNOWN and x[2:3].isalpha() and _RELATIVE.match(x[2:].replace(UNKNOWN, "0")) and self._behind_base(tok):
            return UNKNOWN + "/" + x[2:]
        return x

    def _behind_base(self, tok):
        """apiUrl + "claim", `${env.API_URL}claim`: an unknown base in front of a path"""
        K, V = self.K, self.V
        a, sep = (tok + 3, "}") if V[tok] == "`(" and V[tok + 1] == "" and V[tok + 2] == "${" else (tok, "+")
        if V[tok:tok + 4] == ["", ".", "concat", "("]:      # "".concat(apiUrl, "claim")
            a, sep = tok + 4, V[self._expr_end(tok + 4)]

        def last(i):
            while K[i] == "i" and V[i + 1] in (".", "?.") and K[i + 2] == "i":
                i += 2
            return i

        def named(a, i):                                    # config.apiUrl, window.__CFG__.main
            return bool(_BASE_LIKE.match(V[i])) or i > a + 2 and V[a] in ("window", "globalThis", "self") and V[a + 2] != "location"
        i = last(a)
        if K[i] != "i" or V[i + 1] != sep:
            return False
        if not named(a, i) and i == a:                      # const l = window.__CFG__.main; fetch(l + "claims")
            s = self._find(V[a], self.sc[a])
            writes = self.names[s].get(V[a], ((), 0))[0] if s is not None else ()
            if len(writes) != 1 or not isinstance(writes[0][1], int):
                return False
            a = writes[0][1]
            i = last(a)
            return K[i] == "i" and i > a and i + 1 == self._expr_end(a) and named(a, i)
        return named(a, i)

    def _follow(self, left, out, seen, second, plain, single, optional):
        """Adds the addresses of the requests in `left`, as far as the callers up to self.near tell them."""
        late, again, cut = [], [], []                                  # code that leads back to itself: with what the others left over
        for at, ((o, _k, dot, tok), kind, turn) in enumerate(left):      # grows: what was not finished gets more work in the next turn
            if self.steps >= self.most and (turn or self.near > ROUNDS[0][0] or self.tight):      # every request gets its first turn
                self.short = True
                cut += [x for x in left[at:] if x[2]]
                break
            home = frozenset(self._chain(self.sc[o]))
            self._limit = min(self.most, self.steps + STEPS[kind][turn])
            had, self.partly, self.circle = len(out), False, False
            word, alone, based = [], set(), set()

            def address():
                bases, res, path_only = [""], [], False
                plain[0] = False
                if isinstance(dot, tuple) and dot[0] == "shape":
                    plain[0] = any(isinstance(f, tuple) and f[0] in ("fn", "cls") for f in self._callee(o)[0])
                elif isinstance(dot, tuple):
                    bases = [b for x in self._name(self.V[dot[1]], dot[1]) if isinstance(x, tuple) and x[0] == "inst" for b in x[1]] or [""]
                elif dot is not None:
                    v, i = self._prim(self._head(dot - 1))
                    of = self._postfix(v, i, dot)[0]
                    bases = [b for x in of if isinstance(x, tuple) and x[0] == "inst" for b in x[1]] or [""]
                    own = dot < o and any(isinstance(f, tuple) and f[0] in ("fn", "cls") for f in self._callee(o)[0])
                    plain[0] = own and bases == [""]
                    path_only = own and self.V[o - 1] not in _REQ_VERB          # pb.collection("posts") is no request
                    if plain[0]:                            # new Api({baseURL}).get("/x")
                        bases = next((r for r in ([b for x in of if isinstance(x, tuple) and x[0] == "ins" for b in self._get(x, key) or ()
                                                   if isinstance(b, str) and b[:4] == "http"] for key in _BASE_KEYS) if r), bases)
                        path_only = True
                guess = bases == [""] and single is not None and self.V[o - 1] != "fetch"
                if guess:
                    bases = [b for b in self._at(single, 0) if isinstance(b, str)] or [""]
                asked = self._values_of(tok)
                sure = self._sure_call(o, _k, dot)
                known = sure or bases != [""] and not guess             # what is not known here may be a word of another file
                self.asks_by_name = self.asks_by_name or any(isinstance(x, str) and UNKNOWN in x and (known or x.startswith(("/", "http"))) for x in asked)
                if bases != [""] and any(isinstance(x, tuple) and x[0] == "fn" for x in asked):      # client.request(() => ({path}))
                    asked = [y for x in asked for y in (self._call(x, ()) if isinstance(x, tuple) and x[0] == "fn" else [x])]
                for x in asked:
                    if isinstance(x, tuple) and x[0] in ("obj", "mix", "any", "rec"):
                        own = next((r for r in ([y for y in self._get(x, key) or () if isinstance(y, str) and y != UNKNOWN]
                                                for key in _BASE_KEYS) if r), None)
                        if x[0] == "obj" and self._sure_object(o, dot, x[1]):
                            e = next((e for e in map(self._entries(x[1])[0].get, ("url", "uri")) if e), None)
                            self.asks_by_name = self.asks_by_name or bool(e) and e[0] == "v" and any(
                                isinstance(y, str) and UNKNOWN in y for y in self._values_of(e[1]))
                        for key in _URL_KEYS:
                            u = [y for y in self._get(x, key) or () if isinstance(y, str)]
                            if x[0] == "obj" and any(y[:2] == UNKNOWN and y[2:3].isalpha() for y in u):
                                at = self._entries(x[1])[0].get(key)
                                u = [self._slashed(y, at[1]) for y in u] if at and at[0] == "v" else u
                            if u:
                                res += [(b, y) for b in own or bases for y in u]
                                if (guess or bases == [""]) and not own and x[0] == "obj" and self._sure_object(o, dot, x[1]):
                                    word.extend(y for y in u if WORD_ADDRESS.match(y))
                                break
                    elif isinstance(x, str) and not _HEADER.match(x):
                        x = self._slashed(x, tok)
                        known = x.startswith(("/", "http", UNKNOWN + "/"))
                        if path_only and not known:
                            continue
                        if (bases == [""] or guess) and sure and WORD_ADDRESS.match(x):
                            word.append(x)
                        if known or bases != [""] and not guess or ("/" in x or "?" in x or sure) and guess or dot is None or sure and "/" in x:
                            res += [(b, x) for b in bases]
                return res
            try:
                for env in self._close(address, 0, home, DEPTH, set()):
                    self.env, self.home = env, home
                    del word[:]
                    found = address()
                    for x in word if not plain[0] else ():           # of an own function the request inside of it is followed
                        if self._is_label(x):
                            continue
                        self.single.setdefault(x, self.P[o])
                        if any(b for b, _x in found):
                            self.both.add(x)                        # the base is only a guess
                        alone.add(x)
                    based.update(x for b, x in found if b and x not in word)
                    for b, x in found:
                        x = self._finished(b, x)
                        if tok in optional and re.search(r"/:\w+$", x):       # Task.query(): the address without :id
                            left_out = re.sub(r"(?:/:\w+)+$", "", x)
                            if _WORDY.search(left_out) and left_out not in seen:
                                seen.add(left_out)
                                out.append((self.P[o], left_out))
                        if self.turns and _GLUED.search(x):     # "/files{}/sub/sub": a later turn of something unknown
                            continue
                        if "/" in x and _WORDY.search(x) and x not in seen and not _LOCAL.match(x) and not _MIME.match(x):
                            if plain[0]:            # the wrapper is in this file; its own request is followed as well
                                second.append((self.P[o], x))
                                continue
                            seen.add(x)
                            out.append((self.P[o], x))
            except _Budget:
                if turn + 1 < len(STEPS[kind]) and not self.settle:
                    left.append(((o, _k, dot, tok), kind, turn + 1))
                else:
                    self.short = True
                    cut.append(((o, _k, dot, tok), kind, 0))
            except RecursionError:
                late.append(((o, _k, dot, tok), kind, 0))
            except (_Stop, ValueError, IndexError, KeyError):
                pass
            finally:
                if self.partly and not self.tight:
                    again.append(((o, _k, dot, tok), kind, 0))
                if self.circle and not self.turns:
                    self._turning[o, tok] = (o, _k, dot, tok), kind, 0
                if len(out) > had:
                    self.most = max(self.most, self.steps + self.idle)
                self.both |= alone - based              # this client has no known base, whatever another one asks for with its base
                self.env, self.home, self._depth = 0, frozenset(), 0
                self._now.clear()
                self._active.clear()
        late += [x for x in again if x not in late]
        if late and not self.tight:
            most, idle, self.tight = self.most, self.idle, True
            for key in self._looped:
                self._way_memo.pop(key, None)
            self._looped.clear()
            self.most, self.idle = min(most, self.steps + LATE), LATE
            try:
                self._follow(late, out, seen, second, plain, single, optional)
            finally:
                self.most, self.idle, self.tight = max(most, self.most), idle, False
        if cut and self.patient and self.settle < 2:         # the callers known by now, instead of nothing
            most, was, self.settle = self.most, self.settle, self.settle + 1
            self.most = self.steps + LATE
            try:
                self._follow([(x[0], 2, 1) for x in cut], out, seen, second, plain, single, optional)
            finally:
                self.most, self.settle = max(most, self.most), was
