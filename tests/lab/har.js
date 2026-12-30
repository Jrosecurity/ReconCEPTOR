// node har.js OUT.har URL...   Opens every URL in headless Chrome and writes what the network tab would export "with content".
const { spawn } = require("child_process"), fs = require("fs"), os = require("os"), path = require("path");
const [out, ...urls] = process.argv.slice(2);
const dir = fs.mkdtempSync(path.join(os.tmpdir(), "har-"));
const bin = ["chromium", "google-chrome", "google-chrome-stable"].find(b => (process.env.PATH || "").split(":").some(p => fs.existsSync(path.join(p, b))));
const chrome = spawn(bin, ["--headless=new", "--no-sandbox", "--disable-gpu", "--ignore-certificate-errors", "--remote-debugging-port=0",
  "--no-first-run", "--disable-background-networking", "--user-data-dir=" + dir, "about:blank"], { stdio: ["ignore", "ignore", "pipe"] });
const heads = o => Object.entries(o || {}).map(([name, value]) => ({ name, value: String(value) }));
let ws, id = 0; const wait = new Map(), on = [];
const send = (method, params = {}, sessionId) => new Promise(r => { wait.set(++id, r); ws.send(JSON.stringify({ id, method, params, sessionId })); });
const sleep = ms => new Promise(r => setTimeout(r, ms));
const quit = code => { chrome.kill(); setTimeout(() => { fs.rmSync(dir, { recursive: true, force: true }); process.exit(code); }, 300); };
setTimeout(() => { console.error("har.js: too slow"); quit(1); }, 90000);
async function visit(url, n) {
  const { result: { targetId } } = await send("Target.createTarget", { url: "about:blank" });
  const { result: { sessionId } } = await send("Target.attachToTarget", { targetId, flatten: true });
  const seen = new Map(), entries = [];
  on.push(m => {
    if (m.sessionId !== sessionId) return;
    const p = m.params, e = seen.get(p.requestId);
    if (m.method === "Network.requestWillBeSent") seen.set(p.requestId, { q: p.request, type: p.type, by: p.initiator, t: p.wallTime });
    else if (m.method === "Network.responseReceived" && e) e.r = p.response;
    else if (m.method === "Network.loadingFinished" && e) entries.push(send("Network.getResponseBody", { requestId: p.requestId }, sessionId).then(b => ({ ...e, b: b.result })));
    else if (m.method === "Network.loadingFailed" && e) entries.push(Promise.resolve({ ...e, failed: p.errorText }));
  });
  await send("Network.enable", { maxTotalBufferSize: 1e8, maxResourceBufferSize: 5e7 }, sessionId);
  await send("Page.enable", {}, sessionId);
  await send("Page.navigate", { url }, sessionId);
  await sleep(3500);
  const all = await Promise.all(entries);
  await send("Target.closeTarget", { targetId });
  return all.map(e => ({
    startedDateTime: new Date((e.t || 0) * 1000).toISOString(), time: 1, pageref: "page_" + n, _resourceType: (e.type || "").toLowerCase(), _initiator: e.by,
    request: { method: e.q.method, url: e.q.url, httpVersion: "HTTP/1.1", headers: heads(e.q.headers), queryString: [], cookies: [], headersSize: -1, bodySize: -1,
      ...(e.q.postData ? { postData: { mimeType: "application/json", text: e.q.postData } } : {}) },
    response: { status: e.r ? e.r.status : 0, statusText: "", httpVersion: "HTTP/1.1", headers: heads(e.r && e.r.headers), cookies: [], redirectURL: "", headersSize: -1, bodySize: -1,
      content: { size: 0, mimeType: (e.r && e.r.mimeType) || "", ...(e.b ? { text: e.b.body, ...(e.b.base64Encoded ? { encoding: "base64" } : {}) } : {}) }, ...(e.failed ? { _error: e.failed } : {}) },
    cache: {}, timings: { send: 0, wait: 1, receive: 0 } }));
}
let buf = "";
chrome.stderr.on("data", async d => {
  buf += d; const m = /ws:\/\/\S+/.exec(buf); if (!m || ws) return;
  ws = new WebSocket(m[0]);
  ws.onmessage = e => { const x = JSON.parse(e.data); if (x.id) { wait.get(x.id)?.(x); wait.delete(x.id); } else on.forEach(f => f(x)); };
  ws.onopen = async () => {
    const pages = [], entries = [];
    for (let i = 0; i < urls.length; i += 4)          // four pages at a time
      for (const e of await Promise.all(urls.slice(i, i + 4).map((u, k) => visit(u, i + k + 1)))) entries.push(...e);
    urls.forEach((u, i) => pages.push({ startedDateTime: new Date().toISOString(), id: "page_" + (i + 1), title: u, pageTimings: {} }));
    fs.writeFileSync(out, JSON.stringify({ log: { version: "1.2", creator: { name: "WebInspector", version: "537.36" }, pages, entries } }));
    console.log(entries.length, "requests ->", out); quit(0);
  };
});
