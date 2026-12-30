"""What one file of a bundle gives to another: `const u = n(4711); fetch(u.ROOT + "/orders")`.

The start file of a site holds the base address or the HTTP client, the lazy chunks only ask for its module. Each file is
evaluated alone, so the exported texts, clients and address tables are written down as a few lines of code, which are added to
the files that ask for them. Works for webpack modules (by id) and for ES modules (by file).
"""
import json
import re

from core.js_eval import UNKNOWN
from core.js_flow import WORD_ADDRESS, Flow
from core.js_parse import num_key
from core.normalizer import safe_urljoin

STEPS, MAX_CODE, MAX_EXPORTS = 60_000, 6_000, 3_000
_TEXT = re.compile(r"[\x20-\x7e]{1,300}$")
_NO_ADDRESS = re.compile(r"[\s<>\\]|^(?:application|text|multipart|image|audio|video|font|\*)/|^@|://localhost\b|www\.w3\.org")


def _code(flow, x, depth=0, words=False):
    """A value as JavaScript, or None if it says nothing about addresses. words: "claim" could be one."""
    if isinstance(x, str):
        if words and WORD_ADDRESS.match(x):
            return json.dumps(x)
        return json.dumps(x) if x != UNKNOWN and "/" in x and _TEXT.match(x) and not _NO_ADDRESS.search(x) else None
    if x[0] == "inst":
        base = next((b for b in x[1] if isinstance(b, str) and b != UNKNOWN), None)
        return f"create({{baseURL:{json.dumps(base)}}})" if base else None
    if x[0] == "obj" and depth < 3:
        out = []
        for k in list(flow._entries(x[1])[0])[:200]:
            v = _one(flow, flow._get(x, k) or (), depth + 1, words)
            if v:
                out.append(f"{json.dumps(str(k))}:{v}")
        return "{" + ",".join(out) + "}" if out else None
    if x[0] == "fn":                    # id => `/team/${id}/member`
        r = [y for y in flow._call(x, ((UNKNOWN,),) * 3) or () if isinstance(y, str)]
        v = _code(flow, r[0]) if len(r) == 1 and r[0].startswith(("/", "http")) else None
        return f"function(){{return {v}}}" if v else None
    return None


def _one(flow, vals, depth=0, words=False):
    vals = [v for v in vals if v != UNKNOWN]
    return _code(flow, vals[0], depth, words) if len(vals) == 1 else None


def _es_exports(js):
    """{exported name: token of its value} of `export {a as b}` and `export const a = ...`"""
    K, V, out = js.K, js.V, {}
    for j in range(js.n):
        if V[j] != "export" or K[j] != "i" or V[j - 1] in (".", "?.") and j:
            continue
        if V[j + 1] == "{" and V[js.M.get(j + 1, j) + 1] != "from":
            i, end = j + 2, js.M.get(j + 1, j)
            while i < end:
                if V[i + 1] == "as":
                    out[V[i + 2]] = i
                    i += 2
                else:
                    out[V[i]] = i
                i += 2
        elif V[j + 1] in ("const", "let", "var") and V[j + 3] == "=":
            out[V[j + 2]] = j + 4
        elif V[j + 1] == "default" and V[j + 2] not in ("function", "class", "async"):
            out["default"] = j + 2
    return out


def given(js, source):
    """({module: {export: code}}, the same with single words) that other files can use. A module is a webpack id or the
    address of an ES module. The words are for files that ask for an address by a name they do not know."""
    flow, out, wide, count, size = Flow(js), {}, {}, 0, 0
    es = _es_exports(js)
    todo = [(k, name, None, name) for k, m in js.modules.items() if m in js.exports for name in js.exports[m]]
    todo += [(source, name, at, None) for name, at in es.items()]
    todo += [(k, "", js.whole[m], None) for k, m in js.modules.items() if m in js.whole]
    for key, name, at, member in todo[:MAX_EXPORTS]:
        flow.most = flow.steps + STEPS // 20
        flow._limit = flow.most
        try:
            vals = flow._get(("mod", js.modules[key]), member) if member else flow._at(at, 0)
            code = _one(flow, vals)
            more = _one(flow, vals, words=True) if size < 400_000 else None
        except Exception:               # too much work for one value, or a form the evaluator does not know
            continue
        if more and more != code and len(more) <= MAX_CODE:
            wide.setdefault(str(key), {})[name] = more
            size += len(more)
        if code and len(code) <= MAX_CODE:
            out.setdefault(str(key), {})[name] = code
            count += len(code)
            if count > 400_000:
                break
    return out, wide


def asked(js, source):
    """{module: [(exported name, local name)] or None} of the modules that are not in this file."""
    K, V, M, out = js.K, js.V, js.M, {}
    if js.modules:
        for i in range(js.n - 3):
            if V[i + 1] == "(" and K[i] == "i" and K[i + 2] in "ns" and M.get(i + 1) == i + 3 \
                    and (V[i - 1] not in (".", "?.", "function") or V[i] in ("i", "r") and K[i - 2] == "i"):
                try:
                    key = num_key(V[i + 2]) if K[i + 2] == "n" else V[i + 2]
                except ValueError:
                    continue
                if key not in js.modules and key != "":
                    out[str(key)] = None
    for j in range(js.n):
        if V[j] != "import" or K[j] != "i" or V[j + 1] in ("(", ".") or j and V[j - 1] in (".", "?."):
            continue
        i, names = j + 1, []
        while i < js.n and K[i] != "s" and V[i] != ";" and i < j + 2000:
            if V[i] == "{":
                e, end = i + 1, M.get(i, i)
                while e < end:
                    if V[e + 1] == "as":
                        names.append((V[e], V[e + 2]))
                        e += 2
                    else:
                        names.append((V[e], V[e]))
                    e += 2
                i = end
            elif V[i] == "*" and V[i + 1] == "as":
                names.append(("*", V[i + 2]))
                i += 2
            elif K[i] == "i" and V[i] != "from":
                names.append(("default", V[i]))
            i += 1
        if i < js.n and K[i] == "s" and names and V[i][:1] in "./h":
            out.setdefault(safe_urljoin(source, V[i]), []).extend(names)
    return out


def link_code(wants, known):
    """The lines that define what `wants` asks for: ("" if nothing of it is known)."""
    mods, names = [], []
    for key, local in wants.items():
        have = known.get(key)
        if not have:
            continue
        if local is None:
            body = f"t.exports={have['']}" if "" in have else \
                "n.d(e,{" + ",".join(f"{json.dumps(k)}:()=>({v})" for k, v in have.items()) + "})"
            mods.append(f"{json.dumps(key) if not key.isdigit() else key}:function(t,e,n){{{body}}}")
            continue
        for exp, name in local:
            if exp == "*":
                names.append(f"const {name}={{" + ",".join(f"{json.dumps(k)}:{v}" for k, v in have.items()) + "};")
            elif exp in have:
                names.append(f"const {name}={have[exp]};")
    return "\n;" + "".join(names) + ("(self.webpackChunk=self.webpackChunk||[]).push([[0],{" + ",".join(mods) + "}]);" if mods else "") \
        if mods or names else ""
