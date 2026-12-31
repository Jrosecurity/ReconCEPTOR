// node run.mjs DIR: calls every function of truth.mjs in a fake browser and writes the requests to answers.json
import fs from "fs";
const dir = process.argv[2], site = JSON.parse(fs.readFileSync(dir + "/site.json")), host = `r${site.seed}.rndlab.com`, origin = "https://" + host, log = [], fails = [];
let now = null;
const seen = (method, url, how) => log.push({ act: now[0], kind: now[1], method: String(method || "GET").toUpperCase(), url: new URL(String(url), origin + "/").href, how });
const def = (k, v) => Object.defineProperty(globalThis, k, { value: v, configurable: true, writable: true });
const loc = { href: origin + "/", origin, host, hostname: host, protocol: "https:", pathname: "/", search: "", hash: "" };
def("window", globalThis); def("self", globalThis); def("location", loc); def("__CFG__", site.page);
const RealRequest = globalThis.Request;
def("Request", class extends RealRequest { constructor(u, o) { super(typeof u === "string" || u instanceof URL ? new URL(String(u), origin + "/").href : u, o && o.body ? { ...o, duplex: "half" } : o); } });
const ok = () => new Response("{}", { status: 200, headers: { "content-type": "application/json" } });
def("fetch", async (u, o = {}) => { seen(o.method || (u && u.method), u && u.url ? u.url : u, "fetch"); return ok(); });
def("XMLHttpRequest", class { constructor() { this.h = {}; this.readyState = 0; this.upload = { addEventListener() {} }; } open(m, u) { this.m = m; this.u = u; } setRequestHeader() {} getAllResponseHeaders() { return "content-type: application/json\r\n"; } getResponseHeader() { return "application/json"; }
  addEventListener(n, f) { this["on" + n] = f; } abort() {} send() { seen(this.m, this.u, "xhr"); this.readyState = 4; this.status = 200; this.statusText = "OK"; this.response = this.responseText = "{}"; this.responseURL = String(this.u); this.onreadystatechange && this.onreadystatechange(); this.onload && this.onload(); this.onloadend && this.onloadend(); } });
def("EventSource", class { constructor(u) { seen("GET", u, "sse"); } }); def("WebSocket", class { constructor(u) { seen("GET", String(u).replace(/^ws/, "http"), "ws"); } });
def("navigator", { sendBeacon: (u) => seen("POST", u, "beacon"), userAgent: "x", product: "browser" });
const el = { addEventListener() {}, dataset: {}, style: {}, setAttribute() {}, appendChild() {} };
def("document", { getElementById: () => el, querySelector: () => el, createElement: () => ({ ...el, pathname: "/", href: "" }), cookie: "", documentElement: { style: {} }, body: el, location: loc });
def("render", () => {}); const J = (o) => (seen(o.type || o.method, o.url, "jquery"), Promise.resolve({}));
def("$", Object.assign(() => ({ load: (u) => seen("GET", u, "load") }), { ajax: J, getJSON: (u) => J({ url: u }), get: (u) => J({ url: u }), post: (u) => J({ url: u, type: "POST" }) }));
def("httpClient", { get: (u) => (seen("GET", u, "ng"), Promise.resolve({})), post: (u) => (seen("POST", u, "ng"), Promise.resolve({})) });
process.on("unhandledRejection", (e) => fails.push(String(e && e.message)));
const { all } = await import(dir + "/truth.mjs");
for (const [act, kind, fn] of all) for (const id of kind.endsWith("|both") ? ["zq0zq", ""] : ["zq0zq"]) {
  now = [act, kind]; const n = log.length;
  try { await Promise.race([fn(id, "zq1zq", { a: 1 }), new Promise((r) => setTimeout(r, 300))]); } catch (e) { fails.push(act + " " + kind + ": " + (e && e.message)); }
  await new Promise((r) => setTimeout(r, 2));
  if (log.length === n) fails.push(act + " " + kind + ": no request");
}
const rows = new Map();
for (const x of log) { const u = new URL(x.url), p = decodeURIComponent(u.pathname).replace(/zq\dzq/g, "{}"); rows.set(x.method + " " + u.host + p, { method: x.method, host: u.host, path: p, act: x.act, kind: x.kind, how: x.how }); }
fs.writeFileSync(dir + "/answers.json", JSON.stringify([...rows.values()], null, 1));
if (fails.length) console.log(dir, "FAILS", fails.slice(0, 5));
process.exit(0);
