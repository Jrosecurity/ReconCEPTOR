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


@pytest.mark.parametrize("code,want,never", [
    ("export const w=e=>request({url:'withdraw',method:'POST',data:e})",
     {"/withdraw"}, set()),
    ("$.ajax({url:'search',type:'POST',data:d})",
     {"/search"}, set()),
    ("$.ajax({url:'search.php'})",
     {"/search.php"}, set()),
    ("axios({url:'refund',method:'post'})",
     {"/refund"}, set()),
    ("axios.request({url:'refund'})",
     {"/refund"}, set()),
    ("var n=r(1);a.d=e=>(0,n.A)({url:'refund',method:'post',data:e})",
     {"/refund"}, set()),
    ("var n=r(1);function a(e){return Object(n.a)({url:'refund',method:'get',params:e})}",
     {"/refund"}, set()),
    ("var n=r(1);function a(e){return n.Z({url:'refund',method:e.m})}",
     {"/refund"}, set()),
    ("const q={url:'refund',method:'GET'};send(q)",
     {"/refund"}, set()),
    ("track({url:'home',type:'pageview'});load({url:'sprite',type:'image'})",
     set(), {"/home", "/sprite"}),
    ("err({path:'email',type:'required',message:'x'});new Schema({path:'name',method:'unique'})",
     set(), {"/email", "/name"}),
    ("var n=r(1);function a(e){return n.Z.post('claim',e)}",
     {"/claim"}, set()),
    ("var n=r(1);const a=async e=>{const t=await n.Z.post('claim',e);return t.data}",
     {"/claim"}, set()),
    ("var n=r(1);n.Z.post('claim',e).then(t=>x(t.data))",
     {"/claim"}, set()),
    ("var n=r(1);n.Z.get('/users/list').then(x);n.Z.post('claim',e);",
     {"/claim", "/users/list"}, set()),
    ("var n=r(1);function a(){return n.Z.post('claim',{})}function b(){return n.Z.get('wallets')}function c(){return n.Z.delete('session')}",
     {"/claim", "/session", "/wallets"}, set()),
    ("var n=r(1);n.Z.put('wallet',{a:1}).then(x);n.Z.post('claim',e).then(x)",
     {"/claim", "/wallet"}, set()),
    ("class A{claim(e){return this.api.post('claim',e)}list(){return this.api.get('ranking')}}",
     {"/claim", "/ranking"}, set()),
    ("const R={PAY:'pay-now',OUT:'cash-out'};fetch(R.PAY,{method:'POST'});axios.post(R.OUT)",
     {"/cash-out", "/pay-now"}, set()),
    ("function a(){let u='giveaway';return fetch(u)}",
     {"/giveaway"}, set()),
    ("const PAY='jackpot';axios.post(PAY,e)",
     {"/jackpot"}, set()),
    ("function a(t){let u='win';t&&(u='lose');return fetch(u)}",
     {"/lose", "/win"}, set()),
    ("function api(p,o){return fetch(p,o)}api('withdraw',{method:'POST'});api('deposit')",
     {"/deposit", "/withdraw"}, set()),
    ("class H{get(p){return fetch(p)}}const h=new H;h.get('wallets');const m=new Map;m.get('title');t.headers.get('accept')",
     {"/wallets"}, {"/accept", "/title"}),
    ("function a(e){return fetch(e.API_URL+'withdraw')}",
     {"/withdraw"}, set()),
    ("function a(e){return fetch(`${e.apiUrl}withdraw`)}",
     {"/withdraw"}, set()),
    ("function a(e,i){return fetch(e.apiUrl+'orders/'+i)}",
     {"/orders/{}"}, {"/{}orders/{}"}),
    ("function a(e,i){return axios.get(`${e.baseUrl}orders/${i}/pay`)}",
     {"/orders/{}/pay"}, {"/{}orders/{}/pay"}),
    ("function a(e){return fetch(e.name+'Suffix')}",
     set(), {"/Suffix"}),
    ("const s=new EventSource('stream')",
     {"/stream"}, set()),
    ("const s=new EventSource('feed/stream',{withCredentials:!0})",
     {"/feed/stream"}, set()),
    ("const s=new EventSource(e.base+'/live/'+i)",
     {"/live/{}"}, set()),
    ("axios.get('me');fetch('me')",
     {"/me"}, set()),
    ("var x=new XMLHttpRequest;x.open('POST','session')",
     {"/session"}, set()),
    ("const c=axios.create({baseURL:'/shop'});c.post('pay',e);const P={A:'cart'};c.get(P.A)",
     {"/shop/cart", "/shop/pay"}, {"/cart", "/pay"}),
    ("axios.defaults.baseURL='/svc';axios.post('login',e)",
     {"/svc/login"}, set()),
    ("const ENDPOINTS={A:'ranking',B:'claim'};this.svc.get(ENDPOINTS.A);t.put(ENDPOINTS.B,e)",
     {"/claim", "/ranking"}, set()),
    ("const H={TYPE:'content-type',ID:'x-request'};r.headers.get(H.TYPE);e.get(H.ID);cache.put(H.ID,1)",
     set(), {"/content-type", "/x-request"}),
    ("const l=t('checkout');i18n.get('title');z('jackpot');const E={A:'jackpot'}",
     set(), {"/checkout", "/jackpot", "/title"}),
    ("window.open(u,'popup');win.open('/help','helpwin');dialog.open(Cmp,'wide')",
     set(), {"/helpwin", "/popup", "/wide"}),
    ("db.put('sessionStore',{a:1});async()=>{await T.put('targetStore',{a:1})};lru.put('key1',v)",
     set(), {"/key1", "/sessionStore", "/targetStore"}),
    ("fd.delete('avatar');params.delete('page');const s=new Set;s.delete('abc');localStorage.getItem('session')",
     set(), {"/abc", "/avatar", "/page", "/session"}),
    ("class Bus{post(n,d){(this.l[n]||[]).forEach(f=>f(d))}}const b=new Bus;export const go=()=>b.post('opened',1)",
     set(), {"/opened"}),
    ("port.post('ready');worker.post('init',1);",
     set(), {"/init", "/ready"}),
    ("const k=e.get('WEBGL_lose_context');r.headers.get('content-type');q.get('utm_source')",
     set(), {"/WEBGL_lose_context", "/content-type", "/utm_source"}),
    ("function f(e){return e.get('name')}f(new FormData(x));f(new Map)",
     set(), {"/name"}),
    ("importScripts('worker.js');new Worker('worker.js')",
     set(), {"/worker.js"}),
    ("const a=_.get(o,'user');(0,l.get)(o,'user.name');yield (0,u.put)({type:'LOAD',url:'x'})",
     set(), {"/user"}),
    ("""class E1 extends Error{}const f=(e,u,m)=>Promise.reject(new E1("canceled",{status:e.status,url:u,method:m}))""", set(), {"/canceled"}),
    ("""function b(t){return{box:function(e){return t&&"function"==typeof t.fetch?n(t.fetch(e)):null}}}b(q).box("moov")""", set(), {"/moov"}),
    ("""class N{constructor(){this.type="DOMElement"}src(){return this.type}}async function du(e){return await fetch(e)}du(new N().src())""", set(), {"/DOMElement"}),
    ("""const r=[{path:"/auth/login",component:L}];axios.post("login",e)""", {"/login", "/auth/login"}, set()),
    ("""async function g(m){const r=api.fetch("users");await r;send("refund",{method:m});throw createError("failed",{method:m,url:u})}""", {"/users", "/refund"}, {"/failed"}),
    ("""class B{getApiUrl({url:T,isV2Api:j,server:P}){let F=(j?this.serverApiV2:this.server)||P||``,R=`${F}/${T}`;return j&&F.endsWith(`/api`)&&(R=`${F}v2/${T}`),R}
        async request(t,u,p=null,o={}){let c=this.getApiUrl({url:u,isV2Api:o.isV2Api,server:o.server});return raw(c,{method:t,body:p})}}
        class A extends B{sub(){return this.request(`post`,`push/subscribe`,null,{isV2Api:!0})}}""", {"/push/subscribe", "/apiv2/push/subscribe"}, {"/v2/push/subscribe"}),
    ("""function u(b,p){return b.endsWith("/api")?`${b}/${p}`:`${b}/api/${p}`}fetch(u(cfg.url,"users"))""", {"/api/users"}, set()),
    ("""function u(b,p){if(b.endsWith("/v1")){return fetch(b+"/"+p)}return fetch(b+"/v1/"+p)}u(c.url,"cats/list")""", {"/v1/cats/list"}, set()),
    ("""function u(b,p){b=b.endsWith("/api")?b.replace(/\\/api$/,""):b;return fetch(b+"/"+p)}u(c.url,"orders/x")""", {"/orders/x"}, {"/api/orders/x"}),
    ("""function u(b,p){return !b.endsWith("/api")&&(b+="/api"),fetch(b+"/"+p)}u(c.url,"orders/x")""", {"/api/orders/x"}, set()),
    ("""var x=new XMLHttpRequest;x.open(`POST`,`session`);axios.post(`claim`,e);request({url:`refund`,method:`POST`});t(`checkout`);m.get(`title`)""",
     {"/session", "/claim", "/refund"}, {"/checkout", "/title"}),
    ("""function u(b,p){if(b.endsWith("/api")){b=b.slice(0,-4);return fetch(b+"/"+p)}}u(c.url,"orders/x")""", {"/orders/x"}, {"/api/orders/x"}),
    ("""function u(b,p){
        b.endsWith("/api") && log(b)
        fetch(b + "/" + p)
    }u(c.url,"orders/x")""", {"/orders/x"}, {"/api/orders/x"}),
    ("""window.fetch("claim");this.$fetch("ranking",{method:"POST"});send("refund",{method:"POST",body:b})""", {"/claim", "/ranking", "/refund"}, set()),
    ("""const h=e=>r(e.API_BASE+"v2/me/token",{headers:t});function r(u,o){return fetch(u,o)}""", {"/v2/me/token"}, {"/{}v2/me/token"}),
])
def test_one_word_is_an_address_where_it_is_requested(code, want, never):
    """A word without a slash: an address in post("claim"), but not in t("claim"), map.get("claim"), window.open(u, "claim")."""
    found, _F = analyse({"a.js": "const D=1;" + code})
    assert want <= found and not never & found
    assert not [x for x in found if x.startswith("/{}")]


def test_a_word_from_another_file():
    a = "(self.webpackChunkx=self.webpackChunkx||[]).push([[1],{10:(e,t,r)=>{r.d(t,{A:()=>n});const n={PAY:'jackpot',HDR:'x-total'}}}])"
    b = "(self.webpackChunkx=self.webpackChunkx||[]).push([[2],{20:(e,t,r)=>{var n=r(10);function o(e){return fetch(n.A.PAY,{method:'POST'})}function i(e){return e.headers.get(n.A.HDR)}}}])"
    found, _F = analyse({"1.js": a, "2.js": b})
    assert "/jackpot" in found and "/x-total" not in found


def test_reconstruct_uses_the_value_of_a_constant(monkeypatch):
    from modules.active import deep_js_reconstruct as R

    class Store:
        def __init__(self, ref, code):
            self.rows, self.code = ["js_apibase=https://www.x.test/svc|" + SRC, f"js_candidate=low|http_dotted|{SRC}|[dotted-ref] {ref[1]}|{ref[0]}({ref[1]}) manual"], code

        def get_values(self, kind):
            return list(self.rows) if kind == "meta" else ["www.x.test"]

        def _host_in_scope(self, host):
            return host.endswith("x.test")

        def add(self, _kind, value, _src):
            self.rows.append(value)
            return True

        def get(self, _url):
            return self.code
    SRC = "https://www.x.test/a.js"

    class Quiet:
        def __getattr__(self, _name):
            return lambda *a, **k: None
    for ref, code, want in ((("axios.post", "PAYMENTS.PAY"), "const PAYMENTS={PAY:'jackpot'};axios.post(PAYMENTS.PAY,e)", "/svc/jackpot"),
                            ((".get", "ROUTES.RANK"), "const ROUTES={RANK:'ranking'};n.get(ROUTES.RANK)", "/svc/ranking"),
                            ((".get", "HDR.TYPE"), "const HDR={TYPE:'content-type'};r.headers.get(HDR.TYPE)", None)):
        ds = Store(ref, code)
        R.reconstruct_endpoints(ds, Quiet(), "x.test", threads=2, cross_verify=False, js_store=ds)
        got = [v.split("|")[1] for v in ds.rows if v.startswith("js_reconstructed=")]
        assert ("https://www.x.test" + want in got) if want else not any("content-type" in x for x in got)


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
