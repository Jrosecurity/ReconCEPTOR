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
from core import js_flow  # noqa: E402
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


# Found with random sites (tests/lab/mixed_src): the ways to write a client that the hand-written cases did not have.
_API = 'class Api{constructor(r){this.root=r}send(m,p,d){return fetch(this.root+p,{method:m,body:d})}%s(p){return this.send("X",p)}}const c=new Api("/gw/");'
_ES5 = ('function h(t){return(e=function(t){return fetch("/svc"+t,{method:"POST"})},function(){var t=this,n=arguments;return new Promise(function(r,o)'
        '{var i=e.apply(t,n);function a(t){s(i,r,o,a,u,"next",t)}a(void 0)})}).apply(this,arguments);var e}h("/teams/merge",{})')
_SWC = ('function A(e){return function(){var t=this,n=arguments;return new Promise(function(r,o){var i=e.apply(t,n)})}}'
        'function h(t){return A(function(t){return fetch("/svc"+t)}).apply(this,arguments)}h("/teams/merge",{})')
_CHUNK = "(self.webpackChunk=self.webpackChunk||[]).push([[%d],{%s}]);"
_DEFINE = 'function u(n,t){for(var e=0;e<t.length;e++){var r=t[e];r.writable=!0,Object.defineProperty(n,r.key,r)}}'
_LIST = '[{key:"send",value:function(n,t,e){return fetch(this.root+t,{method:n,body:e})}},{key:"get",value:function(n){return this.send("GET",n)}},{key:"put",value:function(n,t){return this.send("PUT",n,t)}}]'
_BABEL = _DEFINE + "var H=function(){function n(t){this.root=t}return u(n," + _LIST + '),n}();var o=new H("/rpc/v1/");'
_SWC_CLASS = _DEFINE + "var o=new(function(){function n(t){this.root=t}var t,e,r;return t=n,(e=" + _LIST + ')&&u(t.prototype,e),r&&u(t,r),n}())("".concat(window.location.origin,"/rpc/v1/"));'
_CALLS = 'function a(n){return o.put("teachers",n)}function b(n){return o.get("backups/".concat(n,"/calc"))}'


@pytest.mark.parametrize("files,want,never", [
    # a method called delete is no `delete x`
    ({"a": _API % "delete" + 'function a(i){return c.delete(`threads/${i}`)}'}, {"/gw/threads/{}"}, set()),
    ({"a": _API % "patch" + 'on("a",e=>{let r;return r=e.id?"drivers/split":`listings?page=${e.id}`,c.patch(r,e)})'}, {"/gw/drivers/split"}, set()),
    # the client is known, its base is location.origin + "/v3" or only in the page
    ({"a": 'const l=axios.create({baseURL:`${window.location.origin}/public/`,timeout:1});l({url:"/time.php",method:"patch"});l.get("lab/x")'},
     {"/public/time.php", "/public/lab/x"}, set()),
    ({"a": 'const l=ky.create({prefix:`${window.location.origin}/server/`,retry:0});l.post(`/addr.aspx?page=${e}`,{json:d}).json();l.get("lab/x").json()'},
     {"/server/lab/x"}, set()),
    ({"a": 'const l=window.__CFG__.root;fetch(l+"carts",{method:"POST"});$.ajax({url:l+"files/list",type:"PUT"});axios.get("".concat(l).concat("cards"))'},
     {"/carts", "/files/list", "/cards"}, set()),
    ({"a": 'function u(m,a){var x=new XMLHttpRequest;x.open(m,window.__CFG__.root2+a,!0);x.send()}u("GET","ajax_list.php");u("GET","wd/pin")'},
     {"/ajax_list.php", "/wd/pin"}, set()),
    ({"p": 'var G="getCoupons",C="carts/follow";export{G,C};',
      "q": 'import{G,C}from"./p.js";var c=o.create({baseURL:window.__CFG__.root,retry:0});async function a(){const d=C;return await c(d)}function b(){return c(G,{method:"DELETE"})}'},
     {"/carts/follow", "/getCoupons"}, set()),
    # redux-saga: the method is handed over, the address beside it
    ({"a": 'const l=axios.create({baseURL:"/svc/",timeout:1});function*s(a){yield call(l.post,"/orders",a);yield(0,E.call)(l.get,`/orders/${a.id}`);yield call([l,l.put],"items",a)}'},
     {"/svc/orders", "/svc/orders/{}", "/svc/items"}, set()),
    ({"a": 'const c=axios.create({baseURL:"",timeout:1});const call=(fn,...args)=>({run:()=>fn(...args)});async function a(i,d){return call(c.post,`couriers/${i}`,d).run()}'},
     {"/couriers/{}"}, set()),
    ({"a": 'function f(t){t.error&&t.error(t.request,"error");y(t.request,t.bad?"failed":"executed");show(e.post,"title");show(e.put,t.x?"left":"right")}'},
     set(), {"/error", "/failed", "/executed", "/title", "/left", "/right"}),
    # async functions compiled for old browsers
    ({"a": _ES5}, {"/svc/teams/merge"}, set()),
    ({"a": _SWC}, {"/svc/teams/merge"}, set()),
    # functions and words of another file
    ({"p": 'var i=t=>`passkeys/${t}`,p=t=>`/tenants/${t}/grades`,e="/svc/",w="gateway";export{i as f,p as g,e as e,w as w};',
      "q": 'import{f as a,g as b,e as c,w as d}from"./p.js";const q=(p,o={})=>fetch(c+p,o);q(a(x));fetch("/one"+b(y));q(`${d}/items/${z}`);q(d)'},
     {"/svc/passkeys/{}", "/one/tenants/{}/grades", "/svc/gateway/items/{}", "/svc/gateway"}, set()),
    ({"p": _CHUNK % (1, '9:(e,t,n)=>{n.d(t,["K",0,e=>`/refunds/${e}/publish`,"B",0,"/_svc/"])}'),
      "q": _CHUNK % (2, '8:(e,t,n)=>{var c=n(9);const l=axios.create({baseURL:c.B,timeout:1});function z(e){return l.put(c.K(e))}}')},
     {"/_svc/refunds/{}/publish"}, set()),
    # three files: the base address, the client, the requests
    ({"p": 'const B="/gate/v2";export{B as b};', "q": 'import{b as x}from"./p.js";const h=axios.create({baseURL:x,timeout:1});export{h as h};',
      "r": 'import{h as c}from"./q.js";c.get("/seats");c.post("tickets",d)'}, {"/gate/v2/seats", "/gate/v2/tickets"}, set()),
    # classes compiled for old browsers: helper(C, [{key: "put", value: function ...}]), helper(t.prototype, e) with t = C, e = [...]
    ({"a": _BABEL + _CALLS}, {"/rpc/v1/teachers", "/rpc/v1/backups/{}/calc"}, set()),
    ({"a": _SWC_CLASS + _CALLS}, {"/rpc/v1/teachers", "/rpc/v1/backups/{}/calc"}, set()),
    ({"a": _DEFINE + 'var H=function(){function n(){}return u(n,[{key:"base",get:function(){return"/svc/v4"}},{key:"list",value:function(){return fetch(this.base+"/items")}}]),n}();(new H).list()'},
     {"/svc/v4/items"}, set()),
    # both addresses of a condition go through f.apply(this, arguments)
    ({"a": _ES5.split('h("/teams')[0] + 'function b(e){return h(e?["","reports","calc"].join("/"):"/bas/rap")}'}, {"/svc/reports/calc", "/svc/bas/rap"}, set()),
    ({"a": 'var ot=rt().create({prefix:`${window.location.origin}/hub/`,retry:0});function a(){return ot.get("/getClinics").json()}'}, {"/hub/getClinics"}, set()),
    ({"a": 'var I="usage";var z=S.create({baseURL:window.__CFG__.root2,timeout:15e3});var W=(e,...t)=>({run:()=>e(...t)});function a(e){return W(z.get,`${I}/${e}/invoices`).run()}'},
     {"/usage/{}/invoices"}, set()),
    # the last word of the address is in another file
    ({"p": _CHUNK % (1, '527:(e,t,n)=>{n.d(t,["M",0,{stock_lock:{main:"stock_lock"},version:"3.14.0"}])}'),
      "q": _CHUNK % (2, '52:(e,n,t)=>{var r=t(527);function a(e,n,t){const a=new XMLHttpRequest;a.open(e,"/edge/"+n,!0),a.send()}function c(e){return a("GET",r.M.stock_lock.main,e=>render(e))}}')},
     {"/edge/stock_lock"}, {"/stock_lock", "/edge/3.14.0"}),
    # superagent: for (let m of ["GET", ...]) request[m] = u => new Request(m, u)
    ({"a": 'for(let t of["GET","HEAD","POST"])F.prototype[t.toLowerCase()]=function(e,r){return new S.Request(t,e)};fetch("GET")'}, set(), {"/GET", "/HEAD", "/POST"}),
])
def test_clients_of_random_sites(files, want, never):
    found, _F = analyse({k + ".js": v for k, v in files.items()})
    found = {x.replace("https://h.test", "") for x in found}
    assert want <= found and not never & found


_CFG_USER = ('const l=window.__CFG__.root21;fetch(l+"/claims/x");const c=axios.create({baseURL:window.__CFG__.root21,timeout:1});c.get("bids");'
             '$.ajax({url:l+"/bidsList"});')


@pytest.mark.parametrize("files,want,never", [
    # the page says where the API is, the file that it loads only names it
    ({" (inline)": 'window.__CFG__={"root21":"/_svc","root2":"/rest"};', "app.js": _CFG_USER}, {"/_svc/claims/x", "/_svc/bids", "/_svc/bidsList"}, {"/claims/x", "/bidsList"}),
    ({" (inline)": 'var CONFIG={api:"/svc"}', "app.js": 'fetch(CONFIG.api+"/items")'}, {"/svc/items"}, set()),
    ({"config.js": 'window.CONFIG={api:"/svc"}', "app.js": 'fetch(CONFIG.api+"/items")'}, {"/svc/items"}, set()),
    ({" (inline)": 'window.API_URL="/svc";', "app.js": 'fetch(API_URL+"/items");fetch(`${window.API_URL}/bids`)'}, {"/svc/items", "/svc/bids"}, set()),
    ({" (inline)": 'window.APP={env:{api:"https://api.h.test/v1"}}', "app.js": 'const b=window.APP.env.api;axios.create({baseURL:b}).get("/items")'},
     {"https://api.h.test/v1/items"}, set()),
    ({" (inline)": 'window.CONFIG={api:"/svc"}', "app.js": 'const u=window.CONFIG?.api??"/dflt";fetch(u+"/items")'}, {"/svc/items"}, set()),
    # a variable of the file itself has the same name
    ({" (inline)": 'var CONFIG={api:"/svc"}', "app.js": 'function f(){var CONFIG={api:"/own"};fetch(CONFIG.api+"/items")}f()'}, {"/own/items"}, {"/svc/items"}),
    ({"a.js": 'window.CFG={api:"/svc"};fetch(CFG.api+"/items")'}, {"/svc/items"}, set()),
])
def test_values_of_the_page(files, want, never):
    found, _F = analyse(files)
    assert want <= found and not never & found


def test_values_of_another_page_are_not_used():
    F = analyse({})[1]
    F["pages"] = {}
    for source, code in (("https://h.test/ (inline)", 'window.CONFIG={api:"/xen"}'), ("https://b.test/ (inline)", 'window.CONFIG={api:"/yen"}'),
                         ("https://h.test/app.js", 'fetch(CONFIG.api+"/items")')):
        J._analyze(code, source, F, threading.Lock())
    J._link_files(F, threading.Lock())
    found = {x[0] for x in F["endpoint"]}
    assert "/xen/items" in found and "/yen/items" not in found


def test_hosts_do_not_share_one_limit():
    urls = [f"https://h{h}.test/{i}.json" for h in range(50) for i in range(4)]
    some = J._some_of_each_host(urls, 3)
    assert len(some) == 150 and "https://h49.test/2.json" in some and "https://h0.test/3.json" not in some
    assert len(J._some_of_each_host(urls, 3, some)) == 0


def test_text_for_linking_has_a_limit_that_is_counted(monkeypatch):
    monkeypatch.setattr(J, "LINK_FILE", 100)
    F = {"link_size": 0}
    assert J._keep_text(F, "a", "x" * 90) and J._keep_text(F, "b", "x" * 101) is None and F["link_cut"] == 1
    monkeypatch.setattr(J, "LINK_TOTAL", 1)
    assert J._keep_text(F, "c", "y") is None and F["link_cut"] == 2 and J._keep_text(F, "a", "")


def test_code_is_followed_as_long_as_new_addresses_come(monkeypatch):
    code = "".join(f'function g{i}(x){{return fetch("/svc"+x+"/a{i}")}}function h{i}(x){{return g{i}(x)}}h{i}("/item{i}");' for i in range(40))
    want = {f"/svc/item{i}/a{i}" for i in range(40)}
    flow = J.Flow(J.JsEval(code))
    flow.requests()
    monkeypatch.setattr(js_flow, "STEPS_FILE", flow.steps // 4)
    found, F = analyse({"a.js": code})
    assert want <= found and not F.get("short")
    monkeypatch.setattr(js_flow, "STEPS_FILE", 5)
    assert analyse({"a.js": code})[1]["short"] == {"https://h.test/a.js"}


@pytest.mark.parametrize("code, want, wrong", [
    ('function m(i){fetch("/menu/"+i.url);i.kids.forEach(c=>m(c))}m({url:"home",kids:[]});', {"/menu/home"}, set()),
    ('function w(p,n){fetch("/files"+p);if(n)w(p+"/sub",n-1)}w("/root",2);',
     {"/files/root", "/files/root/sub", "/files/root/sub/sub"}, {"/files{}/sub/sub"}),
    ('function r(p,n){fetch("/svc/"+p);if(n>1)r(p,n-1);else if(n==1)r("orders/last",0)}r("orders/first",3);',
     {"/svc/orders/first", "/svc/orders/last"}, set()),
    ('function a(x){fetch("/a/"+x);b(x)}function b(x){fetch("/b/"+x);if(x!="two")a("two")}a("one");', {"/a/one", "/a/two", "/b/one", "/b/two"}, set()),
    ('var o={base:"/v7/"};function s(t){o={...o,...t};return fetch(o.base+"users/me")}s({x:1});s({base:"/v8/"});', {"/v7/users/me", "/v8/users/me"}, set()),
    ('var T=[{u:"x/one",k:[{u:"x/two",k:[{u:"x/three",k:[]}]}]}];function v(l){l.forEach(e=>{fetch("/t/"+e.u);v(e.k)})}v(T);',
     {"/t/x/one", "/t/x/two", "/t/x/three"}, set()),
])
def test_functions_that_call_themselves(code, want, wrong):
    """The same again brings nothing new, something else each time does."""
    found = {x for _pos, x in J.Flow(J.JsEval(code)).requests()}
    assert want <= found and not wrong & found


def test_localhost_stands_for_the_page():
    """socket.io: hostname || (typeof location < "u" ? location.hostname : "localhost")"""
    code = """class S{constructor(o){this.h=o.h||(typeof location<"u"?location.hostname:"localhost");this.s=o.s?"https":"https"}
      go(){return fetch(this.s+"://"+this.h+"/socket.io/")}}new S({}).go();fetch("http://localhost:3000/dev/x")"""
    found = analyse({"a.js": code})[0]
    assert "/socket.io/" in found and not any("localhost/" in x for x in found)
    assert J._is_no_address("//https://{}") and J._is_no_address("//https://{}//{}") and not J._is_no_address("//api.x.com/v1")


# ------------------------------------------------------------------ seen in the scan of a real target (1.4.4)
def test_names_that_are_no_files():
    """569 of 739 "missing" files of one scan were languages of moment.js and colours of an editor."""
    from core.js_refs import _named
    code = """var m={"./af":2786,"./af.js":2786,"./ar-dz.js":[41,9],"./b.js":"8f1a","monaco-editor/esm/vs/a/model.js":81234,"./z.js":"./src/z.js"};
      w.push({'gtm.start':1,event:'gtm.js'});c=["entity.name.function.js","constant.numeric.hex.js","meta.brace.round.js","punctuation.definition.block.js"];
      x={"./page.js":()=>import("./page-12.js")}"""
    assert _named(code) == {"./src/z.js", "./page-12.js"}


def test_files_that_look_like_names():
    from core.js_refs import _named
    code = """load("./keep.js");y=a?"./one.js":"./two.js";s="comment.service.js";t2="storage.service.js";n="/js/gtm.js";z=["./list.js","app.js"];
      q={src:"main.js",f:"./rel.js"};k={"app.js":"app.123.js"};u=["meta.data.js","support.chat.js"];v={file:'gtm.js'}"""
    assert _named(code) == {"./keep.js", "./one.js", "./two.js", "comment.service.js", "storage.service.js", "/js/gtm.js", "./list.js", "app.js",
                            "main.js", "./rel.js", "app.123.js", "meta.data.js", "support.chat.js", "gtm.js"}


def test_page_of_somebody_else(site, ds, progress):
    """"Log in with Facebook" leads to a page whose addresses and tokens are not those of the target."""
    from modules.active import jsanalyzer as J
    other = site(lambda r: (200, {"Content-Type": "text/html"}, "<html><script>var token='x';fetch('/checkpoint/start/');fetch('/zero/balance/list')</script></html>"))
    away = str(other).replace("localhost", "127.0.0.1")

    def answer(r):
        if r.path == "/login/social":
            return 302, {"Location": away + "/dialog"}, ""
        if r.path == "/moved":
            return 302, {"Location": "/here"}, ""
        if r.path == "/here":
            return 200, {"Content-Type": "text/html"}, "<html><script>fetch('/svc/own/after')</script></html>"
        return (200, {"Content-Type": "text/html"}, "<html><script>fetch('/svc/own/list')</script></html>") if r.path == "/" else (404, {}, "no")
    base = site(answer)
    ds.set_scope(["*.localhost"], "localhost")
    for u in ("/", "/login/social", "/moved"):
        ds.add("url", base + u, "t")
    J.run_js_analysis("localhost", ds, progress, map_guess=False)
    got = {v.split("|")[-1] for v in ds.get_values("meta") if v.startswith("js_endpoint=")}
    assert {"/svc/own/list", "/svc/own/after"} <= got and not {"/checkpoint/start/", "/zero/balance/list"} & got
    assert any("127.0.0.1" in str(x) for x in progress.said)


def _token(**claims):
    import base64
    import json
    part = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return part({"alg": "HS256", "typ": "JWT"}) + "." + part(claims) + "." + "c2lnbmF0dXJl"


def test_tokens_that_every_page_makes_anew(ds, tmp_path):
    from modules.active import jsanalyzer as J
    import collections
    F = collections.defaultdict(list, unreadable={}, ext_infra=set(), files=set(), moved=set(), hashes={}, pages={}, open_paths={}, base_names={}, base_hints={})
    F["secret"] = [("JWT", f"https://h.test/p{i} (inline)", _token(iss="desk", nonce=f"n{i}", iat=1000 + i)) for i in range(9)]
    F["secret"] += [("JWT", "https://h.test/app.js", _token(iss="desk", nonce="n", iat=1, role="admin")),
                    ("JWT", "https://h.test/a.js", _token(sub="1")), ("JWT", "https://h.test/b.js", _token(sub="2")),
                    ("JWT", "https://other.test/p (inline)", _token(iss="desk", nonce="z", iat=5))]
    J._store(F, ds, "h.test", str(tmp_path))
    got = [v for v in ds.get_values("meta") if v.startswith("js_secret=")]
    assert len(got) == 5 and sum("_js_tokens_same_kind.txt" in v for v in got) == 1
    assert len((tmp_path / "_js_tokens_same_kind.txt").read_text().splitlines()) == 8


def test_comments_and_addresses_that_repeat_themselves():
    from modules.active.analyzer import _is_junk_endpoint as junk
    assert all(map(junk, ("/*!sc*/", "/*%7C*/", "/access/login?return_to=/access/login?return_to=1&notice=2", "/a?x=1&to=/a?x=2")))
    assert not any(map(junk, ("/*", "/files/*", "/*/edit", "/access/login?return_to=", "/login?next=/admin?x=1", "/a?to=/ab?x=1")))
