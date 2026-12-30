"""Many hosts behind one target: which host does a path from a JS file belong to? (run_lab.py --multi)

EXPECT[host] = {(method, path): what makes it hard}. Anything else reported as live on these hosts is wrong.
"""
import json
import re

APEX = "acmelab.com"
JSON = {"Content-Type": "application/json"}
HTML = {"Content-Type": "text/html; charset=utf-8"}
H = lambda name: f"{name}.{APEX}"

EXPECT = {
    H("panel"): {("GET", "/ajax/panel/list"): "script on a CDN host, path of the page that loads it",
                 ("POST", "/ajax/panel/save"): "the same, POST only",
                 ("GET", "/ajax/panel/lazy"): "chunk loaded by a script on the CDN host"},
    H("gw"): {("GET", "/svc/members/all"): "base address in the page, script on a CDN host",
              ("GET", "/api/v5/shipments"): "the script's own host answers 401 to everything",
              ("GET", "/api/v5/invoices"): "the script's own host answers 200 + the start page to everything"},
    H("app1"): {("GET", "/ajax/who"): "the same file on two hosts"},
    H("app2"): {("GET", "/ajax/who"): "the same file on two hosts", ("GET", "/ajax/only2"): "the same file on two hosts, path on the second only"},
    H("backend"): {("GET", "/rates/today"): "single page app, path on a host that no script names"},
    H("partner"): {("GET", "/feed/daily"): "complete address"},
    H("wall"): {}, H("spa"): {}, H("echo"): {}, H("cdnx"): {}, H("old"): {},
}
MAIN = "4f5e6d7c8b9a0f1e2d3c"
FILES = {
    H("cdnx"): {
        "/a/panel.11aa22bb33cc44dd55ee.js":
            'const C=window.CFG;fetch("/ajax/panel/list").then(r=>r.json());const s=b=>fetch("/ajax/panel/save",{method:"POST",body:b});'
            'fetch(C.api+"/members/all");const l=()=>import("./lazy.99ff88ee77dd66cc55bb.js");fetch("/ajax/panel/removed");',
        "/a/lazy.99ff88ee77dd66cc55bb.js": 'export const z=()=>fetch("/ajax/panel/lazy").then(r=>r.json());'},
    H("app1"): {}, H("app2"): {},
    H("wall"): {"/js/wall.js": 'const a=()=>fetch("/api/v5/shipments").then(r=>r.json());a();'},
    H("spa"): {"/js/spa.js": 'const a=()=>fetch("/rates/today").then(r=>r.json());a();const b=()=>fetch("/api/v5/invoices").then(r=>r.json());b();'},
    H("echo"): {"/js/echo.js": 'const a=()=>fetch("/ajax/ghost").then(r=>r.json());a();fetch("/api/v5/nothing");'},
}
for _h in ("app1", "app2"):
    FILES[H(_h)][f"/assets/main.{MAIN}.js"] = ('fetch("/ajax/who");fetch("/ajax/only2");fetch("https://partner.acmelab.com/feed/daily");'
                                             'fetch("https://partner.acmelab.com/ajax/who");')
PAGES = {
    H("panel"): '<script>window.CFG={api:"https://gw.acmelab.com/svc"};</script><script src="https://cdnx.acmelab.com/a/panel.11aa22bb33cc44dd55ee.js"></script>',
    H("app1"): f'<script src="/assets/main.{MAIN}.js"></script>', H("app2"): f'<script src="/assets/main.{MAIN}.js"></script>',
    H("wall"): '<script src="/js/wall.js"></script>', H("spa"): '<script src="/js/spa.js"></script>', H("echo"): '<script src="/js/echo.js"></script>',
}
HOSTS = {h: ("127.0.0.%d" % (60 + i), True, False) for i, h in enumerate(EXPECT)}


def matches(host, path):
    return next((k for k in EXPECT.get(host, {}) if k[1] == path), None)


def site(host):
    page = f"<!doctype html><html><head><title>{host.split('.')[0]}</title>{PAGES.get(host, '')}</head><body><div id=app></div>{'text ' * 40}</body></html>"

    def answer(m, path, q, h, body):
        js = FILES.get(host, {}).get(path)
        if js is not None:
            return 200, {"Content-Type": "application/javascript"}, js
        if host == H("old"):
            return 301, {"Location": f"https://{H('panel')}{path}"}, ""
        if path == "/" and host in PAGES:
            return 200, HTML, page
        want = matches(host, path)
        if want:
            if m not in (want[0], "HEAD", "OPTIONS"):
                return 405, {**JSON, "Allow": want[0]}, '{"error":"method not allowed"}'
            return 200, JSON, json.dumps({"host": host, "path": path, "rows": [len(host)] * 3})
        if host == H("wall"):
            return 401, JSON, '{"error":"unauthorized"}'
        if host == H("spa"):
            return 200, HTML, page
        if host == H("echo"):
            return 200, JSON, json.dumps({"status": "ok", "path": re.sub(r"\W", "", path)})
        return 404, JSON, '{"error":"no such route"}'
    return answer
