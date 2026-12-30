"""Fake target for end-to-end tests: DNS + HTTP + HTTPS on loopback addresses, with a known set of endpoints.

Runs inside a private network namespace (see run_lab.py), so nothing here can reach the internet and nothing
outside can reach it. Every request is written to a log, so that tests can also check what was NOT sent.
"""
import importlib
import json
import os
import socket
import ssl
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

hard = importlib.import_module(os.environ.get("LAB_SET") or "hard")       # the hosts of hard.py or multi.py

APEX = "acmelab.com"
HARD = os.environ.get("LAB_HARD") == "1"        # only those hosts are in crt.sh
# host -> (address, has https, has http)
HOSTS = {
    APEX: ("127.0.0.10", True, True), "www." + APEX: ("127.0.0.10", True, True),
    "api." + APEX: ("127.0.0.11", True, True),          # JSON API, 404 at "/"
    "legacy." + APEX: ("127.0.0.12", False, True),      # port 80 only
    "auth." + APEX: ("127.0.0.13", True, False),        # login wall: every path goes to /login
    "slow." + APEX: ("127.0.0.14", True, False),        # answers after 7 seconds
    "static." + APEX: ("127.0.0.15", True, False),      # asset host
    "err." + APEX: ("127.0.0.16", True, False),         # 200 + plain text "key=value" for unknown paths
    "limit." + APEX: ("127.0.0.17", True, False),       # 429 above 25 requests per second
    "waf." + APEX: ("127.0.0.18", True, False),         # 403 page of a firewall for everything
    "empty." + APEX: ("127.0.0.19", True, False),       # 200 without a body at "/"
    "shop." + APEX: ("127.0.0.22", True, True),         # the start page itself holds the code
    "crt.sh": ("127.0.0.20", True, True), "web.archive.org": ("127.0.0.20", True, True),
    "oast.lab": ("127.0.0.21", True, True),
    "acme-ghost.github.io": ("127.0.0.30", True, True),
}
HOSTS.update(hard.HOSTS)
CNAMES = {"ghost." + APEX: "ghost-alias.partner.net", "ghost-alias.partner.net": "acme-ghost.github.io",
          "gone." + APEX: "acme-gone.partner.net"}      # the last one does not exist: dangling
LOG, LOCK = [], threading.Lock()
SESSION = {"alive": True}
RATE = []
HERE = os.path.dirname(os.path.abspath(__file__))

# ------------------------------------------------------------------ JavaScript of the application
RUNTIME = ('!function(){"use strict";var e={},t={};function r(n){var o=t[n];if(void 0!==o)return o.exports;var a=t[n]={exports:{}};'
           'return e[n](a,a.exports,r),a.exports}r.m=e,r.u=function(e){return"static/js/"+({12:"admin",34:"billing"}[e]||e)+"."+'
           '{12:"aaaa1111",34:"bbbb2222",56:"cccc3333"}[e]+".chunk.js"},r.miniCssF=function(e){},r.p="/",'
           'r.e=function(e){return Promise.all([])};self.webpackChunkapp=self.webpackChunkapp||[]}();')
MAIN = r'''"use strict";(self.webpackChunkapp=self.webpackChunkapp||[]).push([[179],{1001:function(e,t,r){
var n=r(9669),o=r.n(n);const i=o().create({baseURL:window.__ENV__.API_URL+"/v1",timeout:1e4});
fetch("https://api.acmelab.com/v1/status").then(e=>e.json());
const a=e=>i.get("users",{params:e}),s=e=>i.get(`/users/${e}`),l=e=>i.post("/orders",e),c=e=>i.post("/auth/login",e),u=()=>i.post("/auth/logout");
var d="/api/internal";fetch(d+"/metrics");
const f={apiBase:"https://api.acmelab.com/v1"};fetch(`${f.apiBase}/reports/daily`);
i.get("/old/removed");i.get("/flaky");i.get("/crash");
function p(e,t){var r=new XMLHttpRequest;r.open(e,t),r.send()}p("GET","/api/internal/xhr-status");
$.ajax({url:"/api/internal/legacy.php",type:"POST",data:{a:1}});
const m=new WebSocket("wss://api.acmelab.com/ws/live");
fetch("https://slow.acmelab.com/v2/export/summary");fetch("https://slow.acmelab.com/v2/export/gone");
fetch("https://auth.acmelab.com/oauth/userinfo");
const h=[{path:"/dashboard",component:A},{path:"/settings/profile",component:B},{path:"/users/:id",component:C}];
const g=new Map;g.get("/not/an/endpoint");
["alpha","beta","gamma"].forEach(e=>fetch("https://limit.acmelab.com/v1/feed/"+e));
fetch("https://limit.acmelab.com/v1/feed/nothing");
i.delete("/users/7/delete");r.e(12).then(r.bind(r,2002));r.e(34);r.e(56);
}}]);
//# sourceMappingURL=main.8d7e6f5a.js.map
'''
MAIN_MAP = json.dumps({"version": 3, "file": "main.8d7e6f5a.js", "mappings": "AAAA", "names": [],
                       "sources": ["webpack://app/./src/flags.ts", "webpack://app/./node_modules/react/index.js"],
                       "sourcesContent": ['import {api} from "./client";\nexport const flags = () => fetch("https://api.acmelab.com/v1/beta/feature-flags");\n',
                                          'module.exports = {}']})
ADMIN = ('"use strict";(self.webpackChunkapp=self.webpackChunkapp||[]).push([[12],{2002:function(e,t,r){'
         'const n="https://api.acmelab.com/v1/admin";fetch(n+"/audit-log");fetch(n+"/never-built");}}]);')
BILLING = ('"use strict";(self.webpackChunkapp=self.webpackChunkapp||[]).push([[34],{3003:function(e,t,r){'
           'const n={wait:"Just a moment...",ok:"OK"};fetch("https://api.acmelab.com/v1/billing/invoices?page=1");}}]);')
CHUNK56 = ('"use strict";(self.webpackChunkapp=self.webpackChunkapp||[]).push([[56],{4004:function(e,t,r){'
           'const q=r(5);q.user.byId.useQuery({id:1});const l=httpBatchLink({url:"/api/trpc"});'
           'fetch("/api/trpc/user.byId?batch=1");}}]);')
APP2 = ('import{a as e}from"./shared-1a2b3c4d.js";const t="/api/internal";export async function n(q){return fetch(t+"/search?q="+q)}'
        'const r=()=>import("./Settings-9f8e7d6c.js");')
SHARED = 'export const a=e=>fetch("/api/internal/version");'
SETTINGS = 'const s=async()=>{await fetch("/api/internal/preferences")};export{s as default};\n//# sourceMappingURL=Settings-9f8e7d6c.js.map'
SETTINGS_MAP = ")]}'\n" + json.dumps({"version": 3, "mappings": "AAAA", "sources": ["../src/Settings.vue"],
                                      "sourcesContent": ['const save = () => fetch("/api/internal/preferences/audit")']})


def big_bundle():
    """About 1.5 MB of ordinary minified code with one request at the very end."""
    out = ['"use strict";(()=>{var e={']
    for i in range(9000):
        out.append(f'{i}:(e,t,n)=>{{n.d(t,{{Z:()=>r}});var o=n({(i * 7) % 9000});function r(e){{const{{id:t,label:n="x{i}"}}=e;'
                   f'return o.jsx("div",{{className:"c-"+t,children:n.length>{i % 13}?n:null}})}}}},')
    out.append('};const b="https://api.acmelab.com/v1/bulk";fetch(b+"/end-of-bundle")})();')
    return "".join(out)


INDEX = ('<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Acme Portal</title>'
         '<script>window.__ENV__={API_URL:"https://api.acmelab.com",SENTRY:""}</script>'
         '<script defer src="/static/js/runtime.3f2a1b9c.js"></script><script defer src="/static/js/main.8d7e6f5a.js"></script>'
         '<script defer src="/static/js/vendor.0badcafe.js"></script>'
         '<script type="module" src="https://static.acmelab.com/assets/index-7a6b5c4d.js"></script></head>'
         '<body><div id="root"></div></body></html>')
ASSETS = {
    "/static/js/runtime.3f2a1b9c.js": RUNTIME, "/static/js/main.8d7e6f5a.js": MAIN, "/static/js/main.8d7e6f5a.js.map": MAIN_MAP,
    "/static/js/admin.aaaa1111.chunk.js": ADMIN, "/static/js/billing.bbbb2222.chunk.js": BILLING,
    "/static/js/56.cccc3333.chunk.js": CHUNK56, "/static/js/vendor.0badcafe.js": big_bundle(),
}
STATIC_ASSETS = {"/assets/index-7a6b5c4d.js": APP2, "/assets/shared-1a2b3c4d.js": SHARED, "/assets/Settings-9f8e7d6c.js": SETTINGS,
                 "/assets/Settings-9f8e7d6c.js.map": SETTINGS_MAP}

OPENAPI = {"openapi": "3.0.0", "info": {"title": "Acme", "version": "1"}, "servers": [{"url": "https://api.acmelab.com/v1"}],
           "paths": {"/tenants/{tid}": {"parameters": [{"$ref": "#/components/parameters/Tid"}],
                                        "get": {"operationId": "getTenant", "responses": {}}},
                     "/exports": {"post": {"operationId": "makeExport", "deprecated": True, "responses": {}}}},
           "components": {"parameters": {"Tid": {"name": "tid", "in": "path", "required": True, "schema": {"type": "string"}}}}}


def j(status, obj, **hdrs):
    return status, {"Content-Type": "application/json", **{k.replace("_", "-"): v for k, v in hdrs.items()}}, json.dumps(obj)


def html(status, text, **hdrs):
    return status, {"Content-Type": "text/html; charset=utf-8", **{k.replace("_", "-"): v for k, v in hdrs.items()}}, text


def text(status, body, ctype="text/plain"):
    return status, {"Content-Type": ctype}, body


# ------------------------------------------------------------------ hosts
def www(m, path, q, h, body):
    if path in ASSETS:
        return text(200, ASSETS[path], "application/json" if path.endswith(".map") else "application/javascript")
    if path.startswith("/api/internal"):
        name = path[len("/api/internal"):].strip("/")
        if name in ("metrics", "xhr-status", "search", "version", "preferences", "preferences/audit"):
            return j(200, {"ok": True, "name": name})
        if name == "legacy.php":
            return j(200, {"ok": True}) if m == "POST" else j(405, {"error": "method not allowed"}, Allow="POST")
        return j(404, {"error": "no route"})
    if path.startswith("/api/trpc"):
        return j(401, {"error": {"json": {"message": "UNAUTHORIZED", "code": -32001}}}) if path == "/api/trpc/user.byId" else \
            j(404, {"error": {"json": {"message": "No procedure on path", "code": -32004}}})
    if path == "/robots.txt":
        return text(200, "User-agent: *\nDisallow: /partner-area/\n")
    if path == "/partner-area" or path == "/partner-area/":
        return html(200, "<html><head><title>Partner area</title></head><body>" + "partner login " * 40 + "</body></html>")
    if path.startswith("/static/"):
        return text(404, "not found")
    return html(200, INDEX)                     # the shell of the application for every other path


def api(m, path, q, h, body):
    origin = h.get("Origin")
    cors = {"Access-Control-Allow-Origin": origin, "Access-Control-Allow-Credentials": "true"} if origin else {}
    authed = "sid=good" in (h.get("Cookie") or "") and SESSION["alive"]

    def out(r):
        r[1].update(cors)
        return r
    post_only = {"/v1/orders", "/v1/auth/login", "/v1/auth/logout", "/v1/exports"}
    if path in ("/v1/auth/logout", "/v1/users/7/delete") and "sid=good" in (h.get("Cookie") or "") and m in ("GET", "POST", "DELETE"):
        if path.endswith("logout"):
            SESSION["alive"] = False            # the kind of server that also logs out on GET
        return out(j(200, {"done": True}))
    if m == "OPTIONS":
        if path in post_only:
            return out((204, {"Allow": "POST, OPTIONS"}, ""))
        return out(j(404, {"error": "route not found"}))
    if path == "/v1/orders":
        return out(j(405, {"error": "method not allowed"}, Allow="POST"))
    if path == "/v1/status":
        return out(j(200, {"status": "up"}))
    if path == "/v1/users":
        return out(j(200, [{"id": 7}]) if authed else j(401, {"error": "login required"}))
    if path.startswith("/v1/users/") and path.count("/") == 3:
        return out(j(404, {"error": "user does not exist", "hint": "check the numeric id of the user"}))
    if path == "/v1/reports/daily":
        return out(j(200, {"rows": []}))
    if path == "/v1/flaky":
        return out(html(502, "<html><h1>502 Bad Gateway</h1></html>"))
    if path == "/v1/crash":
        return out(j(500, {"error": "NullPointerException"}))
    if path == "/v1/beta/feature-flags":
        return out(j(200, {"flags": {}}))
    if path == "/v1/admin/audit-log":
        return out(j(403, {"error": "admins only"}))
    if path == "/v1/billing/invoices":
        return out(j(200, {"items": []}))
    if path == "/v1/bulk/end-of-bundle":
        return out(j(200, {"bulk": 1}))
    if path == "/ws/live":
        return out((426, {"Upgrade": "websocket", "Content-Type": "text/plain"}, "Upgrade Required"))
    if path == "/openapi.json":
        return out(j(200, OPENAPI))
    if path.startswith("/v1/tenants/"):
        return out(j(403, {"error": "tenant mismatch"}))
    if path == "/graphql":
        if m == "POST" and "__schema" in (body or ""):
            return out(j(200, {"data": {"__schema": {"queryType": {"name": "Query"}, "mutationType": {"name": "Mutation"}, "types": [
                {"name": "Query", "kind": "OBJECT", "fields": [{"name": "me"}]}]}}}))
        if m == "POST":
            return out(j(200, {"data": {"__typename": "Query"}}))
        return out(j(400, {"errors": [{"message": "Must provide query string."}]}))
    if path == "/v1/archive/list":
        return out(j(200, {"archive": []}))
    return out(j(404, {"error": "route not found"}))


def legacy(m, path, q, h, body):
    if path == "/":
        return html(200, "<html><head><title>Legacy intranet</title></head><body><script>var u='/cgi/report.php?id=1';"
                         "fetch(u);</script>" + "legacy " * 30 + "</body></html>", Server="Apache/2.2.15")
    if path == "/cgi/report.php":
        return j(200, {"report": 1})
    if path == "/.env":
        return text(200, "APP_KEY=base64:abcdefabcdef\nDB_PASSWORD=hunter2hunter2\n")
    if path == "/.git/config":
        return text(200, "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = git@x:y.git\n")
    if path == "/robots.txt":
        return text(200, "User-agent: *\nDisallow: /secret-panel/\nDisallow: /not-there/\n")
    if path.rstrip("/") == "/secret-panel":
        return html(200, "<html><head><title>Secret panel</title></head><body>" + "panel " * 60 + "</body></html>")
    if path == "/backup/old.sql":
        return text(200, "CREATE TABLE users (id int);")
    if path == "/graphql" and m == "POST":
        return j(200, {"data": {"__schema": {"queryType": {"name": "Query"}, "types": [{"name": "Query", "kind": "OBJECT"}]}}})
    return html(404, "<html><head><title>404 Not Found</title></head><body><h1>Not Found</h1></body></html>")


def auth(m, path, q, h, body):
    if path == "/login":
        return html(200, "<html><head><title>Sign in</title></head><body><form><input type=password name=password></form></body></html>")
    return 302, {"Location": "/login"}, ""


def slow(m, path, q, h, body):
    time.sleep(float(os.environ.get("LAB_SLOW", "7")))
    return j(200, {"summary": 1}) if path == "/v2/export/summary" else j(404, {"error": "nothing here"})


def static(m, path, q, h, body):
    if path in STATIC_ASSETS:
        return text(200, STATIC_ASSETS[path], "application/json" if path.endswith(".map") else "text/javascript")
    return 404, {"Content-Type": "application/xml"}, "<Error><Code>NoSuchKey</Code></Error>"


def err(m, path, q, h, body):
    if path == "/":
        return html(200, "<html><head><title>Status</title></head><body>" + "all good " * 20 + "</body></html>")
    return text(200, f"error=resource_missing\nrequest_id=88213\nservice=edge\nsupport=help@{APEX}\n")


def limit(m, path, q, h, body):
    now = time.monotonic()
    with LOCK:
        RATE[:] = [x for x in RATE if now - x < 1.0]
        RATE.append(now)
        over = len(RATE) > 25
    if over:
        return j(429, {"error": "slow down"}, Retry_After="1")
    return j(200, {"feed": path[-5:]}) if path in ("/v1/feed/alpha", "/v1/feed/beta", "/v1/feed/gamma") else j(404, {"error": "unknown feed"})


def waf(m, path, q, h, body):
    return html(403, "<html><head><title>Attention Required! | Cloudflare</title></head><body>Sorry, you have been blocked</body></html>",
                cf_ray="1234-IST", Server="cloudflare")


def empty(m, path, q, h, body):
    if path == "/":
        return 200, {}, ""
    return j(200, {"ping": 1}) if path == "/ping" else (404, {}, "")


def shop(m, path, q, h, body):
    if path == "/":
        return html(200, "<html><head><title>Shop</title></head><body><script>async function load(){const r=await "
                         "fetch('/cart/summary');return r.json()}load()</script>" + "shop " * 40 + "</body></html>")
    return j(200, {"items": []}) if path == "/cart/summary" else j(404, {"error": "nothing here"})


def world(m, path, q, h, body):
    """crt.sh and web.archive.org"""
    host = h.get("Host", "")
    if host.startswith("crt.sh"):
        names = list(hard.HOSTS) if HARD else [x for x in list(HOSTS) + list(CNAMES) if x.endswith(APEX) and x not in hard.HOSTS] + ["old-dead." + APEX]
        return j(200, [{"name_value": n, "common_name": n, "issuer_name": "x", "id": i} for i, n in enumerate(names)])
    if path.startswith("/cdx/search") and not HARD:
        rows = ["http://legacy.acmelab.com/backup/old.sql", "https://api.acmelab.com/v1/archive/list?debug=1",
                "https://api.acmelab.com/v1/users/7/delete?action=delete", "https://api.acmelab.com/v1/auth/logout?next=/admin/",
                "https://api.acmelab.com/v1/config/long-gone.json"]
        if (q.get("output") or [""])[0] == "json":
            return j(200, [["original"]] + [[r] for r in rows])
        return text(200, "\n".join(rows))
    return j(404, {})


def ghost(m, path, q, h, body):
    return html(404, "<html><title>Site not found</title><body><p>There isn't a GitHub Pages site here.</p></body></html>")


SITES = {APEX: www, "www." + APEX: www, "api." + APEX: api, "legacy." + APEX: legacy, "auth." + APEX: auth, "slow." + APEX: slow,
         "static." + APEX: static, "err." + APEX: err, "limit." + APEX: limit, "waf." + APEX: waf, "empty." + APEX: empty, "shop." + APEX: shop,
         "crt.sh": world, "web.archive.org": world, "ghost." + APEX: ghost, "acme-ghost.github.io": ghost,
         **{h: hard.site(h) for h in hard.HOSTS}}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version, sys_version = "nginx/1.25.3", ""

    def log_message(self, *a):
        pass

    def handle_one(self):
        host = (self.headers.get("Host") or "").split(":")[0].lower()
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode("utf-8", "replace") if n else ""
        parts = urlsplit(self.path)
        with LOCK:
            LOG.append({"t": time.time(), "m": self.command, "host": host, "path": self.path, "tls": bool(self.server.tls),
                        "cookie": self.headers.get("Cookie") or ""})
        site = SITES.get(host)
        try:
            st, hd, out = site(self.command, parts.path, parse_qs(parts.query), self.headers, body) if site else j(421, {"error": "unknown host"})
        except Exception as e:                  # a mistake in the lab must be visible
            st, hd, out = 599, {}, repr(e)
        raw = out.encode("utf-8")
        self.send_response(st)
        for k, v in hd.items():
            if v is not None and k != "Server":
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(raw)

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_HEAD = do_PROPFIND = handle_one


class Server(ThreadingHTTPServer):
    daemon_threads, tls, request_queue_size = True, False, 256

    def handle_error(self, request, client_address):
        pass


def dns_server():
    import dns.flags
    import dns.message
    import dns.rcode
    import dns.rdatatype
    import dns.rrset
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 53))

    def answer(data, addr):
        q = dns.message.from_wire(data)
        r = dns.message.make_response(q)
        r.flags |= dns.flags.RA
        name, kind = q.question[0].name.to_text().rstrip(".").lower(), q.question[0].rdtype
        known, cur = False, name
        while cur in CNAMES:
            known = True
            r.answer.append(dns.rrset.from_text(cur + ".", 60, "IN", "CNAME", CNAMES[cur] + "."))
            if kind == dns.rdatatype.CNAME:
                break
            cur = CNAMES[cur]
        if cur in HOSTS:
            known = True
            if kind == dns.rdatatype.A:
                r.answer.append(dns.rrset.from_text(cur + ".", 60, "IN", "A", HOSTS[cur][0]))
        if name == APEX and kind == dns.rdatatype.TXT:
            r.answer.append(dns.rrset.from_text(name + ".", 60, "IN", "TXT", '"v=spf1 mx/24 include:_spf.google.com -all"',
                                                '"atlassian-domain-verification=abc123"'))
        if not known or (cur != name and cur not in HOSTS and kind != dns.rdatatype.CNAME):
            r.set_rcode(dns.rcode.NXDOMAIN)
        s.sendto(r.to_wire(), addr)
    while True:
        data, addr = s.recvfrom(4096)
        try:
            answer(data, addr)
        except Exception as e:
            print("dns:", repr(e), file=sys.stderr)


def start(tmp):
    crt, key = os.path.join(tmp, "lab.crt"), os.path.join(tmp, "lab.key")
    names = ",".join("DNS:" + h for h in HOSTS) + f",DNS:*.{APEX}"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", crt, "-days", "2",
                    "-subj", f"/CN={APEX}", "-addext", "subjectAltName=" + names], check=True, capture_output=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)
    threading.Thread(target=dns_server, daemon=True).start()
    for ip, https, http in sorted(set(HOSTS.values())):
        for port in ([443] if https else []) + ([80] if http else []):
            srv = Server((ip, port), Handler)
            if port == 443:
                srv.tls = True
                srv.socket = ctx.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=False)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
