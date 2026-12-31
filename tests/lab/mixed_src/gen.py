"""Random single-page applications: gen.py SEED OUTDIR. Writes src/ (ES modules), truth.js (calls everything) and site.json."""
import json, os, random, sys
NOUN = """orders invoices carts baskets coupons vouchers wallets payouts refunds ledgers deposits withdrawals tickets threads replies mentions
followers badges quests raffles auctions bids listings vendors shipments parcels couriers warehouses stock suppliers returns claims policies
quotes drivers trips stations tariffs meters readings alarms sensors devices firmware tenants seats licences members roles grants sessions
passkeys tokens webhooks jobs runs pipelines artifacts builds snapshots backups buckets files folders albums tracks playlists episodes
lessons courses quizzes exams grades students teachers clinics patients visits prescriptions lab-results rooms bookings guests menus dishes
siparisler faturalar musteriler raporlar odemeler kampanyalar urunler sepet hesaplar bayiler profile settings balance history summary
timeline feed inbox catalog search suggestions preferences addresses cards subscriptions plans usage limits audits exports imports""".split()
VERB = """create update cancel approve reject confirm verify resend redeem transfer publish archive restore clone merge split assign release
lock unlock sync refresh import export preview validate calculate estimate subscribe unsubscribe activate deactivate reset upload rotate
pin unpin follow unfollow spin draw bet topup checkout""".split()
ODD = ["{n}.php", "{n}.do", "{n}.aspx", "get{N}", "{n}_{v}", "{v}-{n}", "{n}List", "{v}{N}", "ajax_{n}.php", "{n}.json"]
PRE = ["bff", "gateway", "gw", "rest", "svc", "services", "core", "internal", "_svc", "backend", "edge", "platform", "rpc", "ajax", "data", "public",
       "store", "account", "m", "app-services", "webapi", "proxy", "v1", "v2", "v3", "hub", "server", "legacy", "portal"]


class Gen:
    def __init__(self, seed):
        self.r, self.seed, self.n = random.Random(seed), seed, 0
        self.consts, self.features, self.truth, self.page, self.used = [], [], [], [], set()

    def pick(self, *a):
        return self.r.choice(a[0] if len(a) == 1 else a)

    def name(self, p="f"):
        self.n += 1
        return f"{p}{self.n}"

    # ------------------------------------------------------------------ addresses
    def path(self, least=1):
        """list of segments; ("id",) is a variable one"""
        r = self.r
        while True:
            n, v = r.choice(NOUN), r.choice(VERB)
            if r.random() < .12:
                segs = [r.choice(ODD).format(n=n.replace("-", ""), N=n.replace("-", "").title(), v=v)]
            else:
                segs = [n]
                if r.random() < .5:
                    segs.append(("id",))
                    if r.random() < .55:
                        segs.append(r.choice(NOUN + VERB))
                        if r.random() < .25:
                            segs += [("sub",)]
                elif r.random() < .6:
                    segs.append(v)
            if r.random() < .15:
                segs.insert(0, r.choice(PRE))
            if len(segs) >= least and tuple(segs) not in self.used:
                self.used.add(tuple(segs))
                return segs

    def expr(self, segs, slash):
        """JavaScript for the address, in one of the ways people write it. The arguments are called id and sub."""
        r, lead = self.r, "/" if slash else ""
        var = [s[0] for s in segs if isinstance(s, tuple)]
        lit = lead + "/".join(segs) if not var else None
        tpl = lead + "/".join("${%s}" % s[0] if isinstance(s, tuple) else s for s in segs)
        up = "_".join("BY" if isinstance(s, tuple) else s.replace("-", "_").replace(".", "_").upper() for s in segs)
        if lit:
            k = r.choice(["lit", "lit", "lit", "const", "table", "nested", "local", "join", "section", "query", "enum", "default"])
            if k == "const":
                c = self.name(up + "_")
                self.consts.append(f'export const {c} = "{lit}";')
                return f"paths.{c}"
            if k in ("table", "enum"):
                c = self.name("Routes")
                other = "/".join(x for x in self.path() if isinstance(x, str))
                self.consts.append(f'export const {c} = {"Object.freeze(" if k == "enum" else ""}{{ {up}: "{lit}", TITLE: "{r.choice(NOUN).title()}" }}{")" if k == "enum" else ""};')
                return f"paths.{c}.{up}"
            if k == "nested":
                c = self.name("api")
                self.consts.append(f'export const {c} = {{ {segs[0].replace("-", "").replace(".", "")}: {{ main: "{lit}" }}, version: "3.{self.n}.0" }};')
                return f'paths.{c}.{segs[0].replace("-", "").replace(".", "")}.main'
            if k == "join" and len(segs) > 1:
                return "[" + ", ".join(f'"{x}"' for x in ([""] if slash else []) + segs) + '].join("/")'
            if k == "section" and len(segs) > 1:
                c = self.name("SECTION_")
                self.consts.append(f'export const {c} = "{lead}{segs[0]}";')
                return "`${paths.%s}/%s`" % (c, "/".join(segs[1:]))
            if k == "query":
                return "`%s?page=${id}&size=20`" % lit
            return f'"{lit}"'
        k = r.choice(["tpl", "tpl", "tpl", "concat", "builder", "replace", "encode", "section"])
        if k == "concat":
            out, text = [], lead
            for i, s in enumerate(segs):
                if isinstance(s, tuple):
                    out += [f'"{text}"', s[0]]
                    text = "/"
                else:
                    text += s + ("/" if i + 1 < len(segs) else "")
            if text != "/":
                out.append(f'"{text}"' if text.startswith("/") else f'"/{text}"')
            return " + ".join(out)
        if k == "builder":
            c = self.name("urlFor")
            self.consts.append("export const %s = (%s) => `%s`;" % (c, ", ".join(var), tpl))
            return f"paths.{c}({', '.join(var)})"
        if k == "replace":
            c = self.name("TPL_")
            self.consts.append('export const %s = "%s";' % (c, lead + "/".join(":" + s[0] if isinstance(s, tuple) else s for s in segs)))
            return f"paths.{c}" + "".join(f'.replace(":{v}", {v})' for v in var)
        if k == "encode":
            return "`%s`" % tpl.replace("${id}", "${encodeURIComponent(id)}")
        if k == "section" and isinstance(segs[0], str):
            c = self.name("ROOT_")
            self.consts.append(f'export const {c} = "{lead}{segs[0]}";')
            return "`${paths.%s}%s`" % (c, tpl[len(lead) + len(segs[0]):])
        return "`%s`" % tpl

    def base(self, end):
        """an expression for the base address; end: does it end with a slash"""
        r = self.r
        p = "/".join(r.sample(PRE, r.choice([1, 1, 2]))) if r.random() < .93 else "api"
        tail = "/" if end else ""
        k = r.choice(["lit", "lit", "const", "abs", "page", "origin", "env"] + ([] if end else ["none", "none"]))
        if k == "none":
            return '""'
        if k == "abs":
            return f'"https://{{{{HOST}}}}/{p}{tail}"'
        if k == "page":
            c = self.name("root")
            self.page.append((c, f"/{p}{tail}"))
            return f"window.__CFG__.{c}"
        if k == "origin":
            return "`${window.location.origin}/%s`" % (p + tail)
        if k == "const":
            c = self.name("BASE_")
            self.consts.append(f'export const {c} = "/{p}{tail}";')
            return f"paths.{c}"
        if k == "env":
            c = self.name("env")
            self.consts.append(f'export const {c} = {{ production: true, apiUrl: "/{p}{tail}", sentry: "" }};')
            return f"paths.{c}.apiUrl"
        return f'"/{p}{tail}"'

    # ------------------------------------------------------------------ clients: (module code, function(method, expr) -> code of a call, slash)
    def client(self):
        r = self.r
        slash = r.random() < .7
        n, base = self.name("client"), None
        kind = os.environ.get("KIND") or r.choice(["axios", "axios", "axiosobj", "fetchwrap", "fetchwrap", "methodwrap", "objwrap", "class", "ky", "ofetch", "superagent", "jquery", "xhr",
                         "service", "openapi", "crud", "direct", "saga", "query", "swr"])
        low = lambda m: "delete" if m == "DELETE" else m.lower()
        body = lambda m, x="data": f", {x}" if m not in ("GET", "DELETE") else ""
        if kind in ("axios", "axiosobj", "saga", "query", "crud"):
            base = self.base(r.random() < .3)
            head = f'import axios from "axios";\nimport * as paths from "./paths.js";\nexport const {n} = axios.create({{ baseURL: {base}, timeout: 15000, headers: {{ "X-Requested-With": "XMLHttpRequest" }} }});\n' \
                   f'{n}.interceptors.response.use((res) => res, (err) => {{ if (err.response && err.response.status === 401) {{ window.location.href = "/login"; }} return Promise.reject(err); }});'
            if kind == "axiosobj":
                return kind, n, head, lambda m, e: f'{n}({{ url: {e}, method: "{r.choice([m, m.lower()])}"{body(m, "data")} }})', slash
            if kind == "saga":
                head += f"\nexport const call = (fn, ...args) => ({{ type: \"CALL\", run: () => fn(...args) }});"
                return kind, n, head, lambda m, e: f"http.call({n}.{low(m)}, {e}{body(m)}).run()", slash
            if kind == "query":
                return kind, n, head, lambda m, e: f'({{ queryKey: ["{r.choice(NOUN)}", "{r.choice(NOUN)}"], queryFn: () => {n}.{low(m)}({e}{body(m)}).then((res) => res.data) }}).queryFn()', slash
            return kind, n, head, lambda m, e: f"{n}.{low(m)}({e}{body(m)}).then((res) => res.data)", slash
        if kind == "direct":
            base = self.base(not slash)
            return kind, n, f'import axios from "axios";\nimport * as paths from "./paths.js";\nexport const {n} = {base};\nexport {{ axios }};', \
                lambda m, e: r.choice([f"http.axios.{low(m)}({n} + {e}{body(m)})", "fetch(`${%s}${%s}`, { method: \"%s\"%s })" % (n, e, m, ", body: JSON.stringify(data)" if body(m) else ""),
                                       f'http.axios({{ method: "{m}", url: {n} + {e}{body(m)} }})']), slash
        base = self.base(not slash)
        top = 'import * as paths from "./paths.js";\n'
        if kind in ("fetchwrap", "swr"):
            code = f'const root = {base};\nexport async function {n}(path, options = {{}}) {{\n  const res = await fetch(root + path, {{ credentials: "include", ...options, headers: {{ "Content-Type": "application/json", ...options.headers }} }});\n' \
                   f'  if (!res.ok) throw new Error("Request failed: " + res.status);\n  return res.json();\n}}'
            if kind == "swr":
                code += f"\nexport const useData = (key, fetcher) => fetcher(key);"
                return kind, n, top + code, lambda m, e: f"http.useData({e}, (key) => {n}(key" + (")" if m == "GET" else f', {{ method: "{m}" }})') + ")", slash
            return kind, n, top + code, lambda m, e: f"{n}({e}" + (")" if m == "GET" else f', {{ method: "{m}"{", body: JSON.stringify(data)" if body(m) else ""} }})'), slash
        if kind == "methodwrap":
            return kind, n, top + f'const root = {base};\nexport function {n}(method, path, payload) {{\n  return fetch(`${{root}}${{path}}`, {{ method, body: payload ? JSON.stringify(payload) : undefined }}).then((res) => res.json());\n}}', \
                lambda m, e: f'{n}("{m}", {e}{body(m)})', slash
        if kind == "objwrap":
            key = r.choice(["endpoint", "path", "url", "route", "uri", "resource"])
            return kind + ":" + key, n, top + f'export async function {n}({{ {key}, method = "GET", data, headers = {{}} }}) {{\n  const res = await fetch({base} + {key}, {{ method, headers, body: data && JSON.stringify(data) }});\n  return res.json();\n}}', \
                lambda m, e: f"{n}({{ {key}: {e}" + ("" if m == "GET" else f', method: "{m}"') + (", data" if body(m) else "") + " })", slash
        if kind == "class":
            return kind, n, top + f'class HttpClient {{\n  constructor(root) {{ this.root = root; }}\n  send(method, path, data) {{ return fetch(this.root + path, {{ method, body: JSON.stringify(data) }}).then((res) => res.json()); }}\n' \
                f'  get(path) {{ return this.send("GET", path); }}\n  post(path, data) {{ return this.send("POST", path, data); }}\n  put(path, data) {{ return this.send("PUT", path, data); }}\n  patch(path, data) {{ return this.send("PATCH", path, data); }}\n' \
                f'  delete(path) {{ return this.send("DELETE", path); }}\n}}\nexport const {n} = new HttpClient({base});', lambda m, e: f"{n}.{low(m)}({e}{body(m)})", slash
        if kind == "ky":
            base = self.base(r.random() < .5)
            return kind, n, f'import ky from "ky";\n{top}export const {n} = ky.create({{ prefix: {base}, retry: 0 }});', \
                lambda m, e: f"{n}.{low(m)}({e}" + (", { json: data }" if body(m) else "") + ").json()", slash
        if kind == "ofetch":
            return kind, n, f'import {{ ofetch }} from "ofetch";\n{top}export const {n} = ofetch.create({{ baseURL: {base}, retry: 0 }});', \
                lambda m, e: f"{n}({e}" + (")" if m == "GET" else f', {{ method: "{m}"{", body: data" if body(m) else ""} }})'), slash
        if kind == "superagent":
            return kind, n, f'import request from "superagent";\n{top}export const {n} = {base};\nexport {{ request }};', \
                lambda m, e: f"http.request.{'del' if m == 'DELETE' else low(m)}({n} + {e})" + (".send(data)" if body(m) else "") + ".then((res) => res.body)", slash
        if kind == "jquery":
            return kind, n, top + f"export const {n} = {base};", \
                lambda m, e: r.choice([f'$.ajax({{ url: {n} + {e}, type: "{m}"{", data" if body(m) else ""}, dataType: "json" }})'] + ([f"$.getJSON({n} + {e})", f"$.get({n} + {e})"] if m == "GET" else [f"$.post({n} + {e}, data)"] if m == "POST" else [])), slash
        if kind == "xhr":
            return kind, n, top + f'export function {n}(verb, address, done, data) {{\n  const xhr = new XMLHttpRequest();\n  xhr.open(verb, {base} + address, true);\n  xhr.onload = () => done(JSON.parse(xhr.responseText));\n  xhr.send(data);\n}}', \
                lambda m, e: f'{n}("{m}", {e}, (res) => render(res){body(m)})', slash
        if kind == "service":
            return kind, n, top + f'class Service {{\n  constructor(http) {{ this.http = http; this.root = {base}; }}\n  fetchOne(path) {{ return this.http.get(`${{this.root}}${{path}}`); }}\n  save(path, data) {{ return this.http.post(`${{this.root}}${{path}}`, data); }}\n}}\n' \
                f'export const {n} = new Service(window.httpClient);', lambda m, e: f"{n}.fetchOne({e})" if m == "GET" else f"{n}.save({e}, data)", slash
        # openapi: generated client with {id} in the text
        return "openapi", n, top + f'export const OpenAPI = {{ BASE: {base}, VERSION: "1.0.{self.n}", WITH_CREDENTIALS: false }};\nconst getUrl = (config, options) => {{\n  const path = options.url.replace("{{api-version}}", config.VERSION).replace(/{{(.*?)}}/g, (all, group) => (options.path && options.path.hasOwnProperty(group) ? encodeURI(String(options.path[group])) : all));\n' \
            f'  return `${{config.BASE}}${{path}}`;\n}};\nexport const {n} = async (config, options) => {{\n  const res = await fetch(getUrl(config, options), {{ method: options.method, body: options.body && JSON.stringify(options.body) }});\n  return res.json();\n}};', None, slash

    def site(self):
        r, http, feats = self.r, [], []
        for i in range(r.randint(2, 4)):
            kind, n, code, call, slash = self.client()
            mod = f"client{i}.js"
            http.append((mod, code))
            fn = []
            for _ in range(r.randint(3, 7)):
                segs, f = self.path(), self.name("act")
                m = r.choice(["GET", "GET", "GET", "POST", "POST", "PUT", "PATCH", "DELETE"])
                if kind == "service":
                    m = r.choice(["GET", "POST"])
                if kind == "crud" and r.random() < .5 and isinstance(segs[0], str) and "." not in segs[0]:
                    one = ("/" if slash else "") + segs[0]
                    c = self.name("crud")
                    fn.append((f, "const %s = (name) => ({ list: () => %s.get(name), read: (id) => %s.get(`${name}/${id}`), add: (data) => %s.post(name, data), drop: (id) => %s.delete(`${name}/${id}`) });\n"
                               "const res%s = %s(\"%s\");\nexport function %s(id, sub, data) { res%s.list(); res%s.read(id); res%s.add(data); return res%s.drop(id); }" % (c, n, n, n, n, c, c, one, f, c, c, c, c), kind))
                    continue
                if kind == "openapi":
                    url = ("/" if slash else "") + "/".join("{%s}" % s[0] if isinstance(s, tuple) else s for s in segs)
                    var = [s[0] for s in segs if isinstance(s, tuple)]
                    code_ = f'export function {f}(id, sub, data) {{\n  return {n}(http.OpenAPI, {{ method: "{m}", url: "{url}"' + (f', path: {{ {", ".join(var)} }}' if var else "") + (', body: data, mediaType: "application/json"' if m in ("POST", "PUT", "PATCH") else "") + " });\n}"
                    fn.append((f, code_, kind))
                    continue
                e = self.expr(segs, slash)
                how = r.random()
                if how < .12:
                    code_ = f"export async function {f}(id, sub, data) {{\n  const address = {e};\n  const out = await {call(m, 'address')};\n  return out;\n}}"
                elif how < .2 and not [s for s in segs if isinstance(s, tuple)]:
                    e2 = self.expr([x for x in self.path() if isinstance(x, str)] or ["ping"], slash)
                    code_ = f"export function {f}(id, sub, data) {{\n  const address = id ? {e} : {e2};\n  return {call(m, 'address')};\n}}"
                    fn.append((f, code_, kind + "|both"))
                    continue
                else:
                    code_ = f"export {r.choice(['async function', 'function'])} {f}(id, sub, data) {{\n  return {call(m, e)};\n}}"
                fn.append((f, code_, kind))
            feats.append((f"feature{i}.js", mod, n, fn, kind))
        extra = self.oneoffs()
        return http, feats, extra

    def oneoffs(self):
        """single calls that need no client"""
        r, out = self.r, []
        full = lambda: "/" + "/".join([r.choice(PRE)] + [s for s in self.path() if isinstance(s, str)])
        pool = [lambda: f'navigator.sendBeacon("{full()}", JSON.stringify(data))', lambda: f'new EventSource("{full()}")', lambda: f'fetch(new Request("{full()}", {{ method: "POST" }}))',
                lambda: 'fetch(new URL("%s", window.location.origin))' % full(), lambda: 'fetch("%s?" + new URLSearchParams({ q: id }))' % full(),
                lambda: 'Promise.all(["%s", "%s"].map((x) => fetch(`%s/${x}`)))' % (*r.sample([n for n in NOUN if "-" not in n], 2), full()),
                lambda: 'import("axios").then((m) => m.default.get("%s"))' % full(), lambda: 'fetch("%s", { method: "PUT", body: data })' % full(),
                lambda: 'new WebSocket(`wss://${window.location.host}%s`)' % full(), lambda: '$("#box").load("%s")' % full()]
        for mk in r.sample(pool, 3):
            f = self.name("act")
            out.append((f, f"export function {f}(id, sub, data) {{\n  return {mk()};\n}}", "oneoff:" + mk().split("(")[0][:20]))
        return out


NOISE = '''
export const routes = [ { path: "/%(a)s", name: "%(a)s", view: "Home" }, { path: "/%(b)s/:slug", name: "%(b)s-detail", view: "Detail" } ];
export const t = (key, vars) => (window.I18N && window.I18N[key]) || key;
const bus = { handlers: new Map(), on(name, fn) { this.handlers.set(name, fn); }, emit(name, data) { const fn = this.handlers.get(name); fn && fn(data); }, post(name, data) { window.parent.postMessage({ name, data }, "*"); } };
const store = new Map([["%(c)s", 1], ["%(d)s", 2]]);
export function noise(el, data) {
  el.title = t("%(c)s"); el.dataset.label = t("%(d)s.title"); el.textContent = t("%(e)s/%(f)s");
  bus.on("%(v)s", (x) => render(x)); bus.emit("%(w)s", data); bus.post("%(x)s", data);
  localStorage.setItem("%(f)s", JSON.stringify(data)); const last = localStorage.getItem("cache/%(e)s"); store.get("%(c)s"); store.delete("%(d)s");
  const zone = data.zone || "Europe/Istanbul"; const zones = ["America/New_York", "Asia/Tokyo", "Africa/Cairo"]; const format = "DD/MM/YYYY"; const mime = "application/pdf"; const accept = "image/png,image/webp";
  el.className = "w-1/2 md:w-2/3 inset-x-0"; const unit = "km/h"; const none = "N/A"; const always = "24/7"; const either = "and/or";
  console.warn("Module ./src/%(a)s/index.js is deprecated, see https://reactjs.org/docs/%(b)s"); track("%(v)s", { type: "%(w)s", path: "%(x)s", method: "click" });
  schema({ path: "%(c)s", method: "required", message: "%(d)s" }); throwIf(new ValidationError("%(e)s", { status: 422, method: "%(v)s", field: "%(f)s" }));
  window.open(data.link, "%(b)s"); document.querySelector("%(a)s > a[href]"); el.style.background = "url(/static/img/%(c)s.png)"; const m = /^\\/%(d)s\\/(\\d+)/.exec(window.location.pathname);
  return [zone, zones, format, mime, accept, unit, none, always, either, last, m];
}
'''


def main(seed, out):
    g = Gen(seed)
    r = g.r
    http, feats, extra = g.site()
    src = os.path.join(out, "src")
    os.makedirs(src, exist_ok=True)
    w = lambda n, s: open(os.path.join(src, n), "w").write(s.replace("{{HOST}}", f"r{seed}.rndlab.com") + "\n")
    for n, c in http:
        w(n, c)
    for n, mod, client, fn, kind in feats:
        w(n, f'import * as paths from "./paths.js";\nimport * as http from "./{mod}";\nimport {{ {client} }} from "./{mod}";\n' + "\n".join(c for _f, c, _k in fn))
    w("extra.js", "\n".join(c for _f, c, _k in extra))
    w("paths.js", "\n".join(g.consts) + "\nexport const nothing = 0;")
    word = r.sample([n for n in NOUN if "-" not in n], 6)
    words = dict(zip("abcdef", word), **dict(zip("vwx", r.sample(VERB, 3))))
    w("noise.js", NOISE % words)
    lazy = [n for n, *_ in feats[1:] if r.random() < .5]
    lines = ['import { noise, routes, t } from "./noise.js";', 'import * as extra from "./extra.js";']
    lines += [f'import * as {n[:-3]} from "./{n}";' for n, *_ in feats if n not in lazy]
    lines.append('window.render = window.render || function (x) { document.getElementById("app").textContent = JSON.stringify(x); };')
    lines.append('const on = (id, fn) => { const el = document.getElementById(id); el && el.addEventListener("click", (e) => fn(e.currentTarget.dataset, e)); };')
    lines.append('window.boot = () => { noise(document.body, window.__CFG__); routes.forEach((x) => on(x.name, () => window.history.pushState({}, t(x.name), x.path))); };')
    for f, _c, _k in extra:
        lines.append(f'on("{f}", (d) => extra.{f}(d.id, d.sub, d));')
    for n, _m, _c, fn, _k in feats:
        for f, _c2, _k2 in fn:
            lines.append(f'on("{f}", (d) => {n[:-3]}.{f}(d.id, d.sub, d));' if n not in lazy else f'on("{f}", (d) => import("./{n}").then((m) => m.{f}(d.id, d.sub, d)));')
    w("main.js", "\n".join(lines))
    # the same modules, every function called once with and once without arguments: this gives the known answers
    w("truth.js", "\n".join(f'import * as m{i} from "./{n}";' for i, n in enumerate([x[0] for x in feats] + ["extra.js"])) + "\nexport const all = [" +
      ", ".join(f'["{f}", "{k}", m{i}.{f}]' for i, fn in enumerate([x[3] for x in feats] + [extra]) for f, _c, k in fn) + "];")
    json.dump({"seed": seed, "page": dict(g.page), "routes": ["/" + words["a"], "/" + words["b"]], "words": sorted(set(words.values())),
               "build": os.environ.get("BUILD") or r.choice(["esbuild", "webpack", "vite", "rollup", "esbuild-plain", "webpack-es5", "swc"]), "kinds": [x[4] for x in feats]}, open(os.path.join(out, "site.json"), "w"))


if __name__ == "__main__":
    a, b, out = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
    for s in range(a, b):
        main(s, os.path.join(out, str(s)))
