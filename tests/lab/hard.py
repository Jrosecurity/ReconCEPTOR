"""Hard JavaScript: bundles made by real tools (hard.zip, source in hard_src/) and hand-written forms they do not make.

EXPECT[host] = {(method, path with {} for one variable segment): what makes it hard}
"""
import json
import os
import re
import zipfile

APEX = "acmelab.com"
_Z = zipfile.ZipFile(os.path.join(os.path.dirname(os.path.abspath(__file__)), "hard.zip"))
FILES = {n: _Z.read(n).decode("utf-8") for n in _Z.namelist() if n.endswith(".js")}

PLAIN = {       # also in the obfuscated build
    "/invoices": "constants of another file", "/team/list": "nested object of another file", "/team/{}/member": "function in an object",
    "/cfg/heroes": "default export", "/enum/audit": "TypeScript enum", "/enum/users": "TypeScript enum", "/join/{}/lines": "[..].join('/')",
    "/replace/{}/history": ".replace('{id}', id)", "/url/object": "new URL(path, base)", "/url/search": "URL + searchParams",
    "/tern/on": "ternary", "/tern/off": "ternary", "/switch/a": "switch", "/switch/b": "switch", "/acc/umulate": "u += ...",
    "/concat/{}/done": ".concat()", "/jsonparse/x": "JSON.parse('...')", "/defaults/list": "default parameter", "/spread/x": "object spread",
    "/table/one": "table of routes", "/mapped/red": "map + forEach", "/mapped/blue": "map + forEach", "/enc/{}/view": "encodeURIComponent",
    "/sse/stream": "EventSource", "/reverse/test": "reversed text", "/entries/a": "Object.entries", "/entries/b": "Object.entries",
    "/curry/one": "curried function", "/await/result": "await", "/b64/report": "atob", "/codes": "fromCharCode",
}
PLAIN_POST = {"/table/two": "table of routes", "/beacon/log": "sendBeacon"}
MORE = {"/ax/ping": "axios.create", "/svc/reports/all": "class with this.base", "/inherit/orders/load": "getter of a subclass",
        "/worker/job": "new Worker(new URL(...))", "/rtk/pets/{}/photos": "RTK Query, lazy chunk", "/ky/data": "ky.create, lazy chunk"}
MORE_POST = {"/ax/items/{}/archive": "axios.create", "/wrap/create": "request({path, method})", "/rtk/pets/new": "RTK mutation, lazy chunk",
             "/axobj/send": "axios({method, url}), lazy chunk"}


def _all(p, get, post):
    # written backwards in the source, so the prefix of the build is backwards as well
    return {**{("GET", ("/" + p[:0:-1] if k == "/reverse/test" else p) + k): v for k, v in get.items()}, **{("POST", p + k): v for k, v in post.items()}}


EXPECT = {**{f"{b}.{APEX}": _all("/" + b, {**PLAIN, **MORE}, {**PLAIN_POST, **MORE_POST}) for b in ("wp", "vi", "ev")},
          f"ob.{APEX}": {**_all("/ob", PLAIN, PLAIN_POST), **_all("/od", PLAIN, PLAIN_POST)}}
# both files hold these two as numbers and base64, with the prefix of the first one
for _k in ("/od/b64/report", "/od/codes"):
    del EXPECT[f"ob.{APEX}"]["GET", _k]

# ------------------------------------------------------------------ forms the bundlers above do not produce
MIX = {
    "/js/hex.js": (r'fetch("\x2f\x6d\x2f\x68\x65\x78\x2f\x6f\x6e\x65");fetch("\u002fm\u002funi\u002fone");', {"/m/hex/one": "\\x escapes", "/m/uni/one": "\\u escapes"}, {}),
    "/js/ng.js": ('const env={production:!0,apiUrl:"/m/ng"};class H{constructor(e){this.http=e;this.url=env.apiUrl+"/heroes"}getAll(){return this.http.get(this.url)}'
                  'one(e){return this.http.get(`${this.url}/${e}/profile`)}add(e){return this.http.post(this.url+"/add",e)}static{this.fac=function(e){return new(e||H)(I(C))}}}',
                  {"/m/ng/heroes": "Angular service", "/m/ng/heroes/{}/profile": "Angular service"}, {"/m/ng/heroes/add": "Angular service"}),
    "/js/vue.js": ('var c={created(){this.$http.get("/m/vue/items").then(()=>{});this.$axios.$post("/m/vue/save",{})},methods:{go(){this.$router.push("/m/vue/page")}}};',
                   {"/m/vue/items": "this.$http"}, {"/m/vue/save": "this.$axios.$post"}),
    "/js/jq.js": ('$.getJSON("/m/jq/json",f);$.post("/m/jq/post",{a:1});$("#x").load("/m/jq/part #y");$.ajaxSetup({});$.ajax("/m/jq/bare",{method:"GET"});',
                  {"/m/jq/json": "$.getJSON", "/m/jq/part": ".load('url #selector')", "/m/jq/bare": "$.ajax(url, options)"}, {"/m/jq/post": "$.post"}),
    "/js/axd.js": ('axios.defaults.baseURL="/m/axd";axios.get("ping");axios.request({url:"list",method:"get"});', {"/m/axd/ping": "axios.defaults.baseURL", "/m/axd/list": "axios.request"}, {}),
    "/js/gql.js": ('const l=new HttpLink({uri:"/m/apollo"});const w=createClient({url:"/m/urql"});', {}, {"/m/apollo": "Apollo HttpLink", "/m/urql": "urql"}),
    "/js/nav.js": ('function d(e){window.open("/m/nav/export.csv?id="+e)}function o(){location.href="/m/nav/sso"}', {"/m/nav/export.csv": "window.open", "/m/nav/sso": "location.href"}, {}),
    "/js/comment.js": ('// old: fetch("/m/comment/line")\n/* TODO remove: axios.get("/m/comment/block") */\nvar a=1;', {"/m/comment/line": "in a comment", "/m/comment/block": "in a comment"}, {}),
    "/js/conf.js": ('fetch("/m/config.json").then(e=>e.json()).then(e=>fetch(e.apiRoot+"/after-config"));', {"/m/config.json": "literal", "/m/late/after-config": "base inside a JSON file that is loaded first"}, {}),
    "/js/sw-reg.js": ('navigator.serviceWorker.register("/sw.js",{scope:"/"});', {"/m/sw/sync": "service worker"}, {}),
    "/js/old.js": ('var API=API||{};API.ROOT="/m/old";API.get=function(p,cb){var x=new XMLHttpRequest();x.open("GET",API.ROOT+p,true);x.onload=cb;x.send()};API.get("/users/active",f);'
                   'function U(b){this.b=b}U.prototype.list=function(){return $.get(this.b+"/proto")};new U(API.ROOT).list();',
                   {"/m/old/users/active": "namespace object, wrapper", "/m/old/proto": "prototype class"}, {}),
    "/js/tag.js": ('const r=String.raw`/m/raw/tag`;fetch(r);const v=3;fetch("/m/v"+v+"/num");fetch(`${`/m/nest`}/${["in","ner"].join("")}`);const {base:b,...z}={base:"/m/destr",q:1};fetch(b+"/x");'
                   'const p=new Map([["a","/m/map/a"]]);fetch(p.get("a"));fetch(["/m/idx/a","/m/idx/b"][+(1<2)]);',
                   {"/m/raw/tag": "String.raw", "/m/v3/num": "number in the path", "/m/nest/inner": "nested template", "/m/destr/x": "destructuring", "/m/map/a": "Map", "/m/idx/b": "index"}, {}),
    "/js/json.js": ('var s=JSON.parse(\'{"routes":[{"name":"r","uri":"m\\/json\\/route\\/{id}","methods":["GET"]}]}\');', {"/m/json/route/{}": "Laravel Ziggy routes"}, {}),
}
MIX_FILES = {k: v[0] for k, v in MIX.items()}
MIX_FILES["/sw.js"] = 'self.addEventListener("sync",e=>e.waitUntil(fetch("/m/sw/sync")));'
MIX_FILES["/_next/static/bld1/_buildManifest.js"] = ('self.__BUILD_MANIFEST=function(a){return{__rewrites:{afterFiles:[],beforeFiles:[],fallback:[]},"/":[a,"static/chunks/pages/index-1.js"],'
                                                    '"/m-team/[slug]":[a,"static/chunks/pages/m-team/[slug]-77aa.js"],sortedPages:["/","/_app","/m-team/[slug]"]}}("static/chunks/9-c0.js"),'
                                                    'self.__BUILD_MANIFEST_CB&&self.__BUILD_MANIFEST_CB();')
MIX_FILES["/_next/static/chunks/pages/m-team/[slug]-77aa.js"] = '(self.webpackChunk_N_E=self.webpackChunk_N_E||[]).push([[7],{7:function(e,t,n){fetch("/m/next/team-stats")}}]);'
MIX_FILES["/_next/static/chunks/9-c0.js"] = '(self.webpackChunk_N_E=self.webpackChunk_N_E||[]).push([[9],{9:function(e,t,n){fetch("/m/next/shared")}}]);'
MIX_PAGE = ('<!doctype html><html><head><title>Mix</title>' + "".join(f'<script src="{k}"></script>' for k in MIX) +
            '<script src="/_next/static/bld1/_buildManifest.js"></script><script id="__NEXT_DATA__" type="application/json">'
            '{"props":{"pageProps":{"feed":"/m/nextdata/feed"}},"buildId":"bld1"}</script></head><body><form action="/m/form/submit" method="post"></form>'
            '<div hx-get="/m/htmx/rows" data-url="/m/attr/data"></div>' + "mix " * 40 + "</body></html>")
EXPECT[f"mix.{APEX}"] = {
    **{("GET", p): why for _js, get, _post in MIX.values() for p, why in get.items()},
    **{("POST", p): why for _js, _get, post in MIX.values() for p, why in post.items()},
    ("GET", "/m/next/team-stats"): "chunk named only in the build manifest", ("GET", "/m/next/shared"): "chunk named only in the build manifest",
    ("GET", "/m/nextdata/feed"): "__NEXT_DATA__", ("POST", "/m/form/submit"): "form action", ("GET", "/m/htmx/rows"): "hx-get", ("GET", "/m/attr/data"): "data-url",
}

# ------------------------------------------------------------------ addresses without a slash: one word, or a base that ends with one
WORD = {
    "/js/opt.js": ('const w=e=>request({url:"withdraw",method:"POST",data:e});$.ajax({url:"search",data:q});var n=r(1);const c=e=>(0,n.A)({url:"refund",method:"post",data:e});'
                   'track({url:"home",type:"pageview"});err({path:"email",type:"required"});', {"/search": "$.ajax({url})"}, {"/withdraw": "request({url, method})", "/refund": "(0,n.A)({url, method})"}),
    "/js/min.js": ('var n=r(2);function a(e){return n.Z.post("claim",e)}function b(){return n.Z.get("wallets")}'
                   'const l=t("checkout"),m=new Map;m.get("title");db.put("targeting",{a:1});window.open(u,"popup");Promise.reject(new E1("canceled",{url:u,method:v}));',
                   {"/wallets": "n.Z.get, n.Z also posts"}, {"/claim": "n.Z.post"}),
    "/js/val.js": ('const R={PAY:"pay-now",TOP:"ranking"};axios.post(R.PAY,e);function g(){let u="giveaway";return fetch(u)}fetch(R.TOP);const s=new EventSource("stream");axios.get("me");',
                   {"/ranking": "table of words", "/giveaway": "variable", "/stream": "new EventSource", "/me": "two letters"}, {"/pay-now": "table of words"}),
    "/js/a.js": ("(self.webpackChunkx=self.webpackChunkx||[]).push([[1],{10:(e,t,r)=>{r.d(t,{A:()=>n});const n={BONUS:'bonus',HDR:'x-total'}}}])", {}, {}),
    "/js/b.js": ("(self.webpackChunkx=self.webpackChunkx||[]).push([[2],{20:(e,t,r)=>{var n=r(10);function o(e){return fetch(n.A.BONUS)}function i(e){return e.headers.get(n.A.HDR)}}}])",
                 {"/bonus": "table of words in another file"}, {}),
    "/js/base.js": ('const q=(e,i)=>fetch(e.apiUrl+"v2/me/"+i,{headers:h});q(window.CFG,"token");const o=(e,i)=>fetch(`${e.apiUrl}orders/${i}/pay`);', {"/core/v2/me/token": "unknown base that ends with a slash",
                    "/core/orders/{}/pay": "unknown base that ends with a slash"}, {}),
    "/js/tick.js": ("class B{getApiUrl({url:T,isV2Api:j,server:P}){let F=(j?this.serverApiV2:this.server)||P||``,R=`${F}/${T}`;return j&&F.endsWith(`/api`)&&(R=`${F}v2/${T}`),R}"
                    "async request(t,u,p=null,o={}){let c=this.getApiUrl({url:u,isV2Api:o.isV2Api,server:o.server});return raw(c,{method:t,body:p})}}"
                    "class A extends B{sub(){return this.request(`post`,`push/subscribe`,null,{isV2Api:!0})}gift(e){return axios.post(`gift`,e)}}",
                    {}, {"/apiv2/push/subscribe": "base.endsWith('/api'), all text in backticks", "/gift": "one word in backticks"}),
}
EXPECT[f"wd.{APEX}"] = {**{("GET", p): why for _js, get, _post in WORD.values() for p, why in get.items()},
                        **{("POST", p): why for _js, _get, post in WORD.values() for p, why in post.items()}}
SETS = {"mix": (MIX_FILES, MIX_PAGE), "wd": ({k: v[0] for k, v in WORD.items()}, "<!doctype html><html><head><title>Words</title><script>window.CFG={apiUrl:'/core/'}</script>" + "".join(
    f'<script src="{k}"></script>' for k in WORD) + "</head><body>" + "words " * 40 + "</body></html>")}
HOSTS = {h: ("127.0.0.%d" % (40 + i), True, True) for i, h in enumerate(EXPECT)}
_ROUTES = {h: [(m, re.compile(re.escape(p).replace(r"\{\}", "[^/]+") + "/?")) for m, p in e] for h, e in EXPECT.items()}
JSON = {"Content-Type": "application/json"}


def matches(host, path):
    """the expected (method, path) that this address belongs to, or None"""
    for (key, (_m, rx)) in zip(EXPECT.get(host, {}), _ROUTES.get(host, [])):
        if rx.fullmatch(path):
            return key
    return None


def site(host):
    b = host.split(".")[0]
    pages = {"wp": [n for n in FILES if n.startswith("wp/main")], "vi": [n for n in FILES if n.startswith("vi/main")],
             "ev": [n for n in FILES if n.startswith("ev/main")], "ob": ["ob/light.js", "ob/default.js"]}.get(b, [])
    page = SETS[b][1] if b in SETS else ("<!doctype html><html><head><title>" + b + "</title>" + "".join(
        f'<script {"type=module " if b == "vi" else ""}src="/assets/{n}"></script>' for n in pages) + "</head><body><div id=app></div>" + "app " * 40 + "</body></html>")

    def answer(m, path, q, h, body):
        js = SETS[b][0].get(path) if b in SETS else FILES.get(path[len("/assets/"):]) if path.startswith("/assets/") else None
        if js is not None:
            return 200, {"Content-Type": "application/javascript"}, js
        if path == "/":
            return 200, {"Content-Type": "text/html; charset=utf-8"}, page
        want = [r[0] for r in _ROUTES[host] if r[1].fullmatch(path)]
        if not want:
            return 404, JSON, '{"error":"no such route"}'
        if m not in want and m not in ("HEAD", "OPTIONS"):
            return 405, {**JSON, "Allow": want[0]}, '{"error":"method not allowed"}'
        if path == "/m/config.json":
            return 200, JSON, '{"apiRoot":"/m/late"}'
        return 200, JSON, json.dumps({"ok": True, "path": path})
    return answer
