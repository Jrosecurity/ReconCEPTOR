"""Random single page applications with known answers. (run_lab.py --mixed)

Written by mixed_src/gen.py, built with real bundlers, then run once in a pretended browser that wrote down every request:
what is expected here was not written by hand and does not come from the scanner either. How to make new ones: mixed_src/README.md.

EXPECT[host] = {(method, path with {} for one variable segment): how the application asks for it}.
Anything else reported as live on these hosts is wrong.
"""
import json
import os
import re
import zipfile

APEX = "acmelab.com"
JSON = {"Content-Type": "application/json"}
HTML = {"Content-Type": "text/html; charset=utf-8"}
KINDS = ("404", "start page", "strict", "login")         # what the server says to an address that does not exist, or to the wrong method

SITES, EXPECT, _ROUTES = {}, {}, {}
with zipfile.ZipFile(os.environ.get("LAB_MIXED") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "mixed.zip")) as _z:
    for _n in sorted(_z.namelist()):
        _seed, _rest = _n.split("/", 1)
        SITES.setdefault(_seed, {})[_rest] = _z.read(_n).decode("utf-8").replace(f"r{_seed}.rndlab.com", f"x{_seed}.{APEX}")
for _i, (_seed, _files) in enumerate(SITES.items()):
    _h = f"x{_seed}.{APEX}"
    _files["site"], _files["kind"] = json.loads(_files.pop("site.json")), KINDS[_i % len(KINDS)]
    EXPECT[_h] = {}
    for _a in json.loads(_files.pop("answers.json")):       # GET first: that is how one address with two methods is asked
        _key = next((k for k in EXPECT[_h] if k[1] == _a["path"]), None)
        if _key is None or _key[0] != "GET" and _a["method"] == "GET":
            EXPECT[_h].pop(_key, None)
            EXPECT[_h][(_a["method"], _a["path"])] = f"{_files['site']['build']}, {_a['kind']}, {_files['kind']}"
    _ROUTES[_h] = {}
    for _m, _p in EXPECT[_h]:
        _ROUTES[_h][_p] = _m, re.compile("/".join("[^/]+" if x == "{}" else re.escape(x) for x in _p.split("/")) + "/?")
HOSTS = {h: ("127.0.1.%d" % (1 + i), True, False) for i, h in enumerate(EXPECT)}


def matches(host, path):
    """The expected (method, path) of this address: the one with the fewest variable parts."""
    hits = [(p.count("{}"), m, p) for p, (m, rx) in _ROUTES.get(host, {}).items() if rx.fullmatch(path)]
    return min(hits)[1:] if hits else None


def site(host):
    files = SITES[host.split(".")[0][1:]]
    kind, info = files["kind"], files["site"]
    js = {"/assets/" + n.split("/")[-1]: x for n, x in files.items() if n not in ("site", "kind")}
    page = (f"<!doctype html><html><head><title>{host.split('.')[0]}</title><script>window.__CFG__={json.dumps(info['page'])}</script>"
            f'<script {"" if "webpack" in info["build"] else "type=module "}src="/assets/{info["entry"]}"></script></head><body><div id=app></div>{"app " * 40}</body></html>')

    def answer(m, path, q, h, body):
        if path in js:
            return 200, {"Content-Type": "application/javascript"}, js[path]
        if path == "/":
            return 200, HTML, page
        hit = matches(host, path)
        if not hit:
            return (200, HTML, page) if kind == "start page" and m in ("GET", "HEAD") else (404, JSON, '{"error":"no such route"}')
        if m == "OPTIONS":
            return 204, {"Allow": hit[0] + ", OPTIONS"}, ""
        if m != hit[0] and (m, hit[0]) != ("HEAD", "GET"):
            return (404, JSON, '{"error":"no such route"}') if kind == "strict" else (405, {**JSON, "Allow": hit[0]}, '{"error":"method not allowed"}')
        if kind == "login":
            return 401, JSON, '{"error":"login required"}'
        return 200, JSON, json.dumps({"ok": True, "path": path})
    return answer
