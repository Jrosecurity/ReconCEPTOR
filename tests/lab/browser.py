"""Addresses that no file contains: only a page that runs in a browser asks for them (run_lab.py --browser, needs katana + Chrome).

EXPECT[host] = {(method, path): what makes it hard}. Anything else reported as live on these hosts is wrong.
"""
import base64
import json

APEX = "acmelab.com"
JSON = {"Content-Type": "application/json", "Access-Control-Allow-Origin": "*"}
HTML = {"Content-Type": "text/html; charset=utf-8"}
H = lambda name: f"{name}.{APEX}"

EXPECT = {
    H("rt"): {("GET", "/boot.json"): "written in the script", ("GET", "/rt/alpha"): "path comes from the server", ("GET", "/rt/beta"): "path comes from the server",
              ("POST", "/rt/save"): "the same, POST only", ("POST", "/rt/quiet"): "the same, but GET and OPTIONS say 404",
              ("GET", "/rt/late/list"): "in a file whose name comes from the server",
              ("GET", "/rt/late/never-called"): "in that file, but the page does not call it",
              ("GET", "/rt/widget/list"): "in a file on a CDN host whose name comes from the server; belongs to the page"},
    H("rtapi"): {("GET", "/v9/items"): "host and path come from the server"},
    H("lock"): {("GET", "/lk/secret/list"): "in code that only its own decoder can read"},
    H("rtcdn"): {}, H("rtall"): {("GET", "/boot.json"): "written in the script; the host answers 200 to everything"},
}
UNREADABLE = {f"https://{H('lock')}/js/lock.js"}
_hidden = ('var api={list:function(){return fetch("/lk/secret/list").then(function(r){return r.json()})}};api.list();'
           + "".join(f"function helper{i}(a,b){{return a*{i}+b}}" for i in range(60)))
_coded = base64.b64encode(bytes(c ^ 91 for c in _hidden.encode())).decode()
FILES = {
    H("rt"): {
        "/js/app.js": 'fetch("/boot.json").then(r=>r.json()).then(c=>{for(const n of c.names)fetch(c.root+"/"+n);for(const n of ["save","quiet"])fetch(c.root+"/"+n,{method:"POST",body:"{}"});'
                      'fetch(c.host+c.items);for(const f of c.files){const s=document.createElement("script");s.src=f;document.body.append(s)}});',
        "/late/k3x9.js": 'fetch("/rt/late/list");function later(){return fetch("/rt/late/never-called")}window.later=later;'},
    H("rtcdn"): {"/w/w7q2.js": 'window.widget=function(){return fetch("/rt/widget/list")};'},
    H("rtall"): {"/js/all.js": 'fetch("/boot.json").then(r=>r.json()).then(c=>fetch(c.root+"/ghost"));'},
    H("lock"): {"/js/lock.js": f'var d="{_coded}",k=91;eval(atob(d).split("").map(function(c){{return String.fromCharCode(c.charCodeAt(0)^k)}}).join(""));'},
}
BOOT = {
    H("rt"): {"root": "/rt", "names": ["alpha", "beta", "removed"], "host": f"https://{H('rtapi')}", "items": "/v9/items",
              "files": ["/late/k3x9.js", f"https://{H('rtcdn')}/w/w7q2.js"]},
    H("rtall"): {"root": "/zz"},
}
PAGES = {H("rt"): "/js/app.js", H("rtall"): "/js/all.js", H("lock"): "/js/lock.js"}
HOSTS = {h: ("127.0.0.%d" % (90 + i), True, False) for i, h in enumerate(EXPECT)}


def matches(host, path):
    return next((k for k in EXPECT.get(host, {}) if k[1] == path), None)


def site(host):
    page = (f"<!doctype html><html><head><title>{host.split('.')[0]}</title></head><body><div id=app></div>{'text ' * 40}"
            f"<script src=\"{PAGES.get(host, '')}\"></script></body></html>")

    def answer(m, path, q, h, body):
        js = FILES.get(host, {}).get(path)
        if js is not None:
            return 200, {"Content-Type": "application/javascript"}, js
        if path == "/" and host in PAGES:
            return 200, HTML, page
        if path == "/boot.json" and host in BOOT:
            return 200, JSON, json.dumps(BOOT[host])
        want = matches(host, path)
        if want and not (path == "/rt/quiet" and m != "POST"):
            if m not in (want[0], "HEAD", "OPTIONS"):
                return 405, {**JSON, "Allow": want[0]}, '{"error":"method not allowed"}'
            return 200, JSON, json.dumps({"host": host, "path": path, "rows": [len(path)] * 3})
        if host == H("rtall"):
            return 200, JSON, '{"status":"ok"}'
        return 404, JSON, '{"error":"no such route"}'
    return answer
