"""JavaScript forms that hide addresses: obfuscators, packers, bundler modules, values from other files, HTML attributes."""
import base64
import collections
import os
import re
import sys
import threading
import time
import zipfile

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lab"))
import hard  # noqa: E402
from core import js_link  # noqa: E402
from core.js_eval import JsEval  # noqa: E402
from core.js_flow import Flow  # noqa: E402
from core.js_readable import readable  # noqa: E402
from core.js_refs import code_in_attributes  # noqa: E402
from core.normalizer import page_origins, source_file  # noqa: E402
from modules.active import jsanalyzer as J  # noqa: E402

FORMS = zipfile.ZipFile(os.path.join(os.path.dirname(os.path.abspath(__file__)), "lab", "forms.zip"))
OBF = sorted(n for n in FORMS.namelist() if n.startswith("obf/"))
WANT = [p for _m, p in hard.EXPECT["ob.acmelab.com"] if p.startswith(("/ob/", "/bo/"))]


def asked(code):
    return [x for _pos, x in Flow(JsEval(readable(code))).requests()]


def named(code):
    return {x[1] for x in J._built_strings(J._js_model(readable(code)))}


def has(found, path):
    rx = re.compile("/?" + re.escape(path.lstrip("/")).replace(r"\{\}", "[^/]+") + r"(?:[/?#].*)?$")
    return any(rx.search(x) for x in found)


def analyse(files):
    F = collections.defaultdict(list)
    F.update(bases=set(), base_hints={}, open_paths={}, base_refs=set(), base_names={}, files=set(), hashes={}, ext_infra=set(),
             pages={}, moved=set(), given={}, needs={}, link_size=0, unreadable={})
    lock = threading.Lock()
    for name, code in files.items():
        J._analyze(code, "https://h.test/" + name, F, lock)
    J._link_files(F, lock)
    return {x[0] for k in ("endpoint", "param_endpoint") for x in F[k]}, F


@pytest.mark.parametrize("name", OBF)
def test_obfuscated_with_every_setting(name):
    found = named(FORMS.read(name).decode())
    missing = [p for p in WANT if not has(found, p)]
    # the strongest setting of the old version wraps one JSON text twice
    assert missing == ([] if name != "obf/old_high.js" else ["/ob/jsonparse/x"])


def test_ordinary_code_is_not_changed():
    for name in FORMS.namelist():
        if not name.startswith("obf/"):
            code = FORMS.read(name).decode()
            from core.js_readable import decode_string_tables
            assert decode_string_tables(code) == code


PACKED = r"""eval(function(p,a,c,k,e,d){e=function(c){return c};while(c--){if(k[c]){p=p.replace(new RegExp('\\b'+e(c)+'\\b','g'),k[c])}}return p}('0 1=\'/2/3\';4(1+\'/5\');',6,6,'var|base|packed|v1|fetch|list'.split('|'),0,{}))"""


@pytest.mark.parametrize("code,path", [
    (PACKED, "/packed/v1/list"),
    ('eval(atob("%s"))' % base64.b64encode(PACKED.encode()).decode(), "/packed/v1/list"),
    ('new Function(atob("%s"))();' % base64.b64encode(b'fetch("/enc/two")').decode(), "/enc/two"),
    ('eval(unescape("%66%65%74%63%68%28%22%2f%65%6e%63%22%29"))', "/enc"),
    ('fetch("tset/esrever/".split("").reverse().join(""))', "/reverse/test"),
    ("fetch(String.fromCharCode(47,99,111,100,101,115))", "/codes"),
    ('const a=()=>fetch(atob("L2I2NC9yZXBvcnQ="))', "/b64/report"),
    ('const p=async()=>{const b=await Promise.resolve("/w");return fetch(b+"/result")}', "/w/result"),
])
def test_hidden_text(code, path):
    assert path in asked(code)


MODULES = {
    "webpack 4": ('(window.webpackJsonp=window.webpackJsonp||[]).push([[0],{12:function(e,t,n){"use strict";n.d(t,"a",(function(){return r}));n.d(t,"b",function(){return h});'
                  'var r="/m";var h=x.a.create({baseURL:"/m/ax"})}', '13:function(e,t,n){var o=n(12);fetch(o.a+"/users");o.b.get("/list")}}]);'),
    "webpack 5": ('(self.webpackChunk=self.webpackChunk||[]).push([[0],{12:(e,t,n)=>{n.d(t,{a:()=>r,b:()=>h});const r="/m",h=x.a.create({baseURL:"/m/ax"})}',
                  '13:(e,t,n)=>{var o=n(12);fetch(o.a+"/users");o.b.get("/list")}}]);'),
    "next.js": ('(self.webpackChunk_N_E=self.webpackChunk_N_E||[]).push([[0],{12:function(e,t,n){"use strict";n.d(t,{a:function(){return r},b:function(){return h}});'
                'let r="/m",h=x.a.create({baseURL:"/m/ax"})}', '13:function(e,t,n){let o=n(12);fetch(o.a+"/users");o.b.get("/list")}}]);'),
    "turbopack": ('(globalThis.TURBOPACK||(globalThis.TURBOPACK=[])).push([void 0,12,e=>{"use strict";e.s(["a",0,"/m","b",()=>h],12);let h=x.a.create({baseURL:"/m/ax"})}',
                  '13,e=>{"use strict";var o=e.i(12);fetch(o.a+"/users");o.b.get("/list")}]);'),
}


@pytest.mark.parametrize("name", MODULES)
def test_modules_in_one_file_and_in_two(name):
    first, second = MODULES[name]
    whole = asked(first + "," + second)
    assert "/m/users" in whole and "/m/ax/list" in whole
    head = first[:first.index("{12:") + 1] if "{12:" in first else first[:first.index("12,")]
    found, _F = analyse({"main.js": first + ("}]);" if "{12:" in first else "]);"), "chunk.js": head + second})
    assert {"/m/users", "/m/ax/list"} <= found


def test_es_modules_of_two_files():
    found, _F = analyse({
        "client.js": 'const r="/es",h=x.create({baseURL:"/es/ax"});export{r as a,h as b};export default{u:"/es/d"};',
        "use.js": 'import q,{a as k,b as m}from"./client.js";import*as n from"./client.js";fetch(k+"/users");m.get("/list");fetch(n.a+"/star");fetch(q.u+"/def")'})
    assert {"/es/users", "/es/ax/list", "/es/star", "/es/d/def"} <= found


def test_same_number_in_two_bundles_is_not_guessed():
    a = '(self.webpackChunk=self.webpackChunk||[]).push([[0],{12:(e,t,n)=>{n.d(t,{a:()=>r});const r="/one"}}]);'
    found, _F = analyse({"a.js": a, "b.js": a.replace("/one", "/two"), "c.js": a[:a.index("12:")] + '13:(e,t,n)=>{var o=n(12);fetch(o.a+"/users")}}]);'})
    assert not {"/one/users", "/two/users"} & found


@pytest.mark.parametrize("build", ["nt", "nw"])
def test_real_next_builds(build):
    """nt: Turbopack, nw: webpack; the address and the axios client live in modules of their own"""
    found, F = analyse({n.split("/")[-1]: FORMS.read(n).decode() for n in FORMS.namelist() if n.startswith(build + "/")})
    for p in ("/orders", "/team/{}/member", "/cfg/heroes", "/ax/items", "/lazy/one", "/ax/lazy/two", "/ax/pages/router", "/pages/plain"):
        assert has(found, f"/{build}{p}"), p


def test_route_tables():
    code = r'''const Ziggy={"routes":{"a":{"uri":"api\/users\/{user}\/x","methods":["GET"]}}};fos.Router.setData({"routes":{"u":{"tokens":[["text","/edit"],["variable","/","[^/]++","id",true],["text","/api/teams"]]}}})'''
    assert J._route_tables(code) == ["/api/users/{}/x", "/api/teams/{}/edit"]


def test_addresses_in_html_attributes():
    code = code_in_attributes('''<form action="/form/submit" method="post"><div hx-get="/htmx/rows" data-url='/attr/data'></div><a href="/about">x</a>
      <a href="/api/v1/export?x=1&amp;y=2">x</a><button onclick="fetch(&quot;/on/click&quot;)"></button><i data-href="{{ url }}"></i><img src="/a.png">''')
    assert set(asked(code)) == {"/form/submit", "/htmx/rows", "/attr/data", "/api/v1/export?x=1&y=2", "/on/click"}


def test_pages_of_a_script():
    got = page_origins(["js_page=https://cdn.x.com/a.js|https://panel.x.com", "js_page=https://cdn.x.com/a.js|https://app.x.com", "js_file=x"])
    assert got == {"https://cdn.x.com/a.js": ["https://panel.x.com", "https://app.x.com"]}
    assert source_file("[dyn] https://cdn.x.com/a.js (source)") == "https://cdn.x.com/a.js"
    assert js_link.link_code({"9": None}, {}) == ""


@pytest.mark.parametrize("code,want", [
    ('fetch("health")', ["health"]),
    ('const c=axios.create({baseURL:w.API});c.get("users");c.post("orders",{})', ["users", "orders"]),
    ('$.get("status.php");this.http.get("me")', ["status.php", "me"]),
    ('const m=new Map();m.set("a",1);m.get("users");i18n.get("title");localStorage.get("token");r.headers.get("accept")', []),
])
def test_requests_for_one_word(code, want):
    assert sorted(x for _pos, x in Flow(JsEval(code)).words()) == sorted(want)


def test_cache_hit_words():
    from modules.active.cachedeceptor import _HIT_PATTERNS
    rx = _HIT_PATTERNS["x-cache"]
    assert rx.search("RefreshHit from cloudfront") and rx.search("HIT, MISS") and not rx.search("Miss from cloudfront")


@pytest.mark.parametrize("code,want,never", [
    ('axios.get("/invoices/latest.pdf");fetch("/files/all-users.zip")', {"/invoices/latest.pdf", "/files/all-users.zip"}, set()),
    ('var x={brochure:"/media/brochure.pdf",dump:"/old/site.tar.gz"}', {"/old/site.tar.gz"}, {"/media/brochure.pdf"}),
    ('var c="%s"' % base64.b64encode(b"/* reset styles of the page */ body{margin:0}").decode(), set(), None),
    ('var c="%s"' % base64.b64encode(b"// a worker\nself.onmessage=function(){fetch('/w/task')}").decode(), {"/w/task"}, None),
])
def test_documents_and_coded_texts(code, want, never):
    found, _F = analyse({"a.js": code})
    assert found == want if never is None else want <= found and not never & found


@pytest.mark.parametrize("code,n", [
    ('s="-----BEGIN RSA PRIVATE KEY-----\\n";s+=this.wordwrap(this.getPrivateBaseKeyB64())+"\\n";s+="-----END RSA PRIVATE KEY-----"', 0),   # jsencrypt
    ('k="-----BEGIN RSA PRIVATE KEY-----\\nMIIEowIBAAKCAQEA1c7+9z5Pad7OejecsQ0buTbTnhMDZWnJMGPKKkjDMSczNOFz\\nab"', 1),
    ('k="-----BEGIN PRIVATE KEY-----"+"MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj"', 1),
    ('k="-----BEGIN RSA PRIVATE KEY-----\\nProc-Type: 4,ENCRYPTED\\nDEK-Info: AES-128-CBC,0123456789ABCDEF\\n\\n%s"' % ("Ab3" * 16), 1),
    ('d.setPrivateKey("MIICXAIBAAKBgQ%s")' % ("Ab3+" * 60), 1),
    ('d.setPublicKey("MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQ%s")' % ("Ab3+" * 40), 0),
])
def test_private_keys_have_a_body(code, n):
    _found, F = analyse({"a.js": code})
    assert len([x for x in F["secret"] if x[0].startswith("Private Key")]) == n


def test_patterns_do_not_hang():
    start = "-----BEGIN PRIVATE KEY-----"
    texts = [start + "\\\\n" * 3000 + "!", start + "Abcd: x\\n" * 3000 + "!", (start + "\n") * 2000, "MII" * 20000, "a/" * 20000, "'//" * 20000]
    began = time.time()
    for text in texts:
        for _label, pat in J.HIGH_SECRETS:
            pat.search(text)
        J._has_own_address(text)
    assert time.time() - began < 5


def test_a_word_that_a_pattern_needs():
    groups = [getattr(J, g) for g in ("HIGH_SECRETS", "INFRA_PATTERNS", "DOM_XSS_SINKS", "CODE_EXEC_SINKS", "LOGIC_PATTERNS", "DEV_PATTERNS")]
    text = """AKIAABCDEFGHIJKLMNOP Glpat-x glpat-abcdefghijklmnopqrst HTTPS://A.VERCEL.APP http://x.dev.acme.com el.innerHTML=a; eval(x)
        "role":"boss" isAdmin( debug=true debugger backdoor 10.0.0.1 localhost:3000 https://x.sentry.io/1 s3://abc/def"""
    for g in groups:
        full = [(label, m.span()) for label, p in g for m in p.finditer(text)]
        assert full == [(label, m.span()) for label, p in J._possible(g, text.lower()) for m in p.finditer(text)]
    assert J._needed_text(re.compile(r"(?:ab|cd)?x{0,2}[pq]")) == "" and J._needed_text(re.compile(r"(?i)(?:FOO){2}b?")) == "foo"


class Rows:
    """A datastore that only knows h.test."""
    _scope_spec = None

    def __init__(self, *rows):
        self.meta = list(rows)

    def get_values(self, kind):
        return list(self.meta) if kind == "meta" else self.urls if kind == "url" else []

    def _host_in_scope(self, h):
        return h in ("h.test", "localhost") or h.endswith(".h.test")

    def add(self, _kind, value, _source):
        self.meta.append(value)
        return True

    def starting(self, *kinds):
        return [v for v in self.meta if v.startswith(kinds)]


def test_a_string_here_a_request_there():
    _found, F = analyse({"a.js": 'var t="/orders/list";', "b.js": 'function q(p){return fetch(p)}q("/orders/list")'})
    ds = Rows()
    J._store(F, ds, "h.test")
    assert ds.starting("js_joined=") == ["js_joined=https://h.test/a.js|/orders/list"]


def test_tracking_code_does_not_hide_addresses(site, progress):
    gtm = "(function(w,d){w.dataLayer=w.dataLayer||[];var j=d.createElement('script');j.src='https://www.googletagmanager.com/gtm.js?id=1';})(window,document);"
    page = f"""<script>{gtm}</script><script>var APP={{api:"/svc/short/base",intercomId:"abc"}};</script>
      <script>dataLayer.push({{event:"x"}});fetch("/svc/after/push");</script><script>gtag('config','G-1',{{'transport_url':'https://www.google-analytics.com/collect'}});var A="/svc/s1";</script>
      <script>window.settings={{"root":"/svc/settings/root","analytics":{{"segment.io":"k"}},"host":"https://api.h.test/v3/"}};{gtm}load("/svc/minified/cart");</script>"""
    ds = Rows()
    ds.urls = [site(lambda r: (200, {"Content-Type": "text/html"}, page) if r.path == "/" else (404, {}, "")) + "/"]
    J.run_js_analysis("localhost", ds, progress, map_guess=False)
    assert {v.rsplit("|", 1)[1] for v in ds.starting("js_endpoint=", "js_external=")} == {
        "/svc/short/base", "/svc/after/push", "/svc/s1", "/svc/settings/root", "https://api.h.test/v3/", "/svc/minified/cart"}


def test_deep_js_keeps_hosts_scope_and_long_addresses(progress, monkeypatch):
    from modules.active import deep_js as D
    router = 'import{createBrowserRouter}from"react-router";createBrowserRouter([{path:"/admin/panel",element:x}])'
    far = "https://h.test/" + "x" * 300 + "/app.js"
    files = {"https://h.test/a.js": 'new WebSocket("wss://ws.other.com/api/socket");fetch("/a/list"),x({url:u,method:"POST"})', far: 'fetch("/api/v2/far")',
             "https://a.h.test/r.js": router, "https://b.h.test/r.js": router, "https://h.test/broken.js": "BROKEN"}
    ds, seen, real = Rows(*("js_file=" + u for u in files)), [], D._extract_candidates_from_blob
    monkeypatch.setattr(D, "_fetch_js", lambda u, js_store=None: files[u])
    monkeypatch.setattr(D, "_extract_candidates_from_blob", lambda b, u: 1 / 0 if b == "BROKEN" else real(b, u))
    monkeypatch.setattr(D, "log_exception", seen.append)
    D.analyze_deep_js(ds, progress)
    assert ds.starting("js_external=") == ["js_external=1|https://h.test/a.js|wss://ws.other.com/api/socket"]
    assert any(v.split("|")[2:4] == [far, "/api/v2/far"] for v in ds.starting("js_candidate="))
    assert not any("method=POST" in v for v in ds.starting("js_candidate="))
    assert sorted(v.split("|")[1] for v in ds.starting("js_route=")) == ["https://a.h.test/r.js", "https://b.h.test/r.js"]
    assert len(seen) == 1


@pytest.mark.parametrize("short, code", [
    (True, 'fetch("/users");fetch(ROOT+"/users")'), (True, 'fetch(`${ROOT}/users`);axios.get("/users")'),
    (True, 'const R={list:"/users"};x.get(ROOT+"/users");y.post(R.list)'), (False, 'fetch(ROOT+"/users")'), (False, 'c.get("/users")')])
def test_a_short_address_next_to_the_completed_one(short, code):
    found, _F = analyse({"lib.js": 'export const ROOT="/admin";export const c=axios.create({baseURL:"/admin"});', "app.js": 'import{ROOT,c}from"./lib.js";' + code})
    assert "/admin/users" in found and ("/users" in found) == short


def test_sums_are_not_added_up_in_texts():
    from core.js_readable import tidy
    assert tidy('x("/api/report?days=1-7,14",`a,1-7,2`,/[0-9]/,b%2*3)') == 'x("/api/report?days=1-7,14",`a,1-7,2`,/[0-9]/,b%2*3)'
    assert tidy("g(0x5*-0x2+0xf,'a',0x1f-0x1)") == 'g(5,"a",30)'


def test_a_page_with_much_data_does_not_hang():
    from core.js_refs import code_in_attributes
    page = "<script type='application/json'>[" + '{"t":"a<b and c"},' * 20000 + "]</script><form action='/send' method='post'></form>"
    began = time.monotonic()
    assert "/send" in code_in_attributes(page) and time.monotonic() - began < 2
