"""--headless: the requests that the pages send when they run in a real browser.

Some addresses are in no file: the page puts them together from an answer of the server, or its code can only be read by
its own decoder. Every request is written down at the moment it is sent, so a page that never comes to rest (live
updates, chat) loses nothing. Chrome is driven over a pipe: no open port, no extra package.
Nothing is clicked and no form is sent. What is found is a candidate; whether it answers is checked in js_verify.
"""
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from core import cf_gate, http_client
from core.i18n import t
from core.logger import log_exception
from core.normalizer import normalize, origin_of, safe_host, safe_urlparse, source_file
from core.runner import reset_skip, skip_requested
from core.url_constructor import hands_off, is_static_asset_url

BROWSERS = ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable")
TABS = 4                    # each tab is a process with 100 MB and more
PAGE_SECONDS = 15           # a page that never comes to rest
TOTAL_SECONDS = 420
PAGES_PER_HOST = 4          # the start page and other kinds of pages
MAX_PAGES = 160
MAX_BODY = 8_000_000
_CALLS = ("XHR", "Fetch", "EventSource", "WebSocket", "Ping")
_NOT_LOADED = ("Image", "Media", "Font")
_LINKS = """(()=>{scrollTo(0,document.documentElement.scrollHeight);
return JSON.stringify([...document.querySelectorAll('a[href],area[href]')].slice(0,3000).map(a=>a.href).filter(h=>typeof h==='string'&&h.startsWith('http')))})()"""
# fd 3 and 4 are what Chrome reads and writes with --remote-debugging-pipe
_EXEC = ("import os,sys,fcntl; a,b=(fcntl.fcntl(int(x),fcntl.F_DUPFD,10) for x in sys.argv[1:3]);"
         "os.dup2(a,3); os.dup2(b,4); os.close(a); os.close(b); os.execvp(sys.argv[3],sys.argv[3:])")


def browser_path():
    return next((p for p in map(shutil.which, BROWSERS) if p), None)


class Chrome:
    def __init__(self, path):
        self._dir = tempfile.mkdtemp(prefix="reconceptor-chrome-")
        self._id, self._lock, self._waiting, self.on = 0, threading.Lock(), {}, {}
        args = [path, "--headless=new", "--remote-debugging-pipe", "--ignore-certificate-errors", "--no-first-run", "--disable-gpu",
                "--disable-background-networking", "--disable-component-update", "--disable-sync", "--disable-default-apps",
                "--disable-extensions", "--mute-audio", "--no-default-browser-check", "--password-store=basic",
                "--user-data-dir=" + self._dir]
        if os.geteuid() == 0:           # Chrome refuses its sandbox to root
            args.append("--no-sandbox")
        if http_client._RESOLVE_MAP:
            args.append("--host-resolver-rules=" + ",".join(f"MAP {h} {ip}" for h, ip in http_client._RESOLVE_MAP.items()))
        proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
        if proxy:
            args.append("--proxy-server=" + proxy)
        r1, w1 = os.pipe()
        r2, w2 = os.pipe()
        try:
            self._p = subprocess.Popen([sys.executable, "-c", _EXEC, str(r1), str(w2)] + args + ["about:blank"], pass_fds=(r1, w2),
                                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        finally:
            os.close(r1)
            os.close(w2)
        self._w, self._r = w1, r2
        self.alive = True
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        buf = b""
        while True:
            try:
                chunk = os.read(self._r, 1 << 20)
            except OSError:
                chunk = b""
            if not chunk:
                break
            *whole, buf = (buf + chunk).split(b"\0")
            for raw in whole:
                try:
                    m = json.loads(raw)
                    if "id" in m:
                        w = self._waiting.pop(m["id"], None)
                        if w:
                            w[1] = m.get("result") or {}
                            w[0].set()
                    else:
                        f = self.on.get(m.get("sessionId"))
                        if f:
                            f(m["sessionId"], m["method"], m.get("params") or {})
                except Exception:       # one odd message must not stop the reader
                    log_exception("browser: a message of Chrome could not be read")
        self.alive = False
        for w in list(self._waiting.values()):
            w[0].set()

    def post(self, method, params=None, session=None, wait=None):
        """Send without waiting (the only way inside a handler)."""
        with self._lock:
            self._id += 1
            if wait:
                self._waiting[self._id] = wait
            m = {"id": self._id, "method": method, "params": params or {}}
            if session:
                m["sessionId"] = session
            data = json.dumps(m).encode() + b"\0"
            try:
                while data:
                    data = data[os.write(self._w, data):]
            except OSError:
                self.alive = False
            return self._id

    def call(self, method, params=None, session=None, timeout=10):
        w = [threading.Event(), {}]
        i = self.post(method, params, session, w)
        if self.alive:
            w[0].wait(timeout)
        self._waiting.pop(i, None)
        return w[1]

    def close(self):
        if self.alive:
            self.post("Browser.close")
        try:
            self._p.wait(3)
        except subprocess.TimeoutExpired:
            pass
        try:
            os.killpg(self._p.pid, signal.SIGKILL)      # its own group: only what was started here
        except OSError:
            pass
        self._p.wait(5)
        for fd in (self._w, self._r):
            try:
                os.close(fd)
            except OSError:
                pass
        shutil.rmtree(self._dir, ignore_errors=True)


class _Page:
    """One tab: collects the requests of the page, its frames and its workers."""

    def __init__(self, chrome, url, agent, in_scope):
        self.c, self.url, self.agent, self.in_scope = chrome, url, agent, in_scope
        self.sent, self.links, self.bodies, self._pending, self._last, self._sessions = [], [], {}, {}, time.time(), []
        self._auth = http_client.auth_active()

    def _listen(self, sid):
        self._sessions.append(sid)
        self.c.on[sid] = self._event
        self.c.post("Network.enable", {"maxResourceBufferSize": MAX_BODY, "maxTotalBufferSize": 6 * MAX_BODY}, sid)
        self.c.post("Network.setUserAgentOverride", {"userAgent": self.agent}, sid)
        self.c.post("Fetch.enable", {"patterns": [{"urlPattern": "*"}]}, sid)
        self.c.post("Target.setAutoAttach", {"autoAttach": True, "waitForDebuggerOnStart": True, "flatten": True}, sid)

    def _event(self, sid, method, p):
        rid = (sid, p.get("requestId"))
        if method == "Fetch.requestPaused":
            self._let_go(sid, p)
        elif method == "Network.requestWillBeSent":
            old = self._pending.pop(rid, None)
            if old and p.get("redirectResponse"):
                old["status"] = p["redirectResponse"].get("status")
            q, on = p.get("request") or {}, p.get("documentURL") or ""
            e = {"m": (q.get("method") or "GET").upper(), "u": (q.get("url") or "").split("#")[0], "type": p.get("type") or "", "status": 0, "mime": "",
                 "on": on if on.startswith("http") and p.get("type") != "Document" else self.url, "rid": rid}
            self._last = time.time()
            if e["u"].startswith("http"):
                self.sent.append(e)
                if e["type"] not in ("EventSource", "Ping"):
                    self._pending[rid] = e
        elif method == "Network.responseReceived":
            e, r = self._pending.get(rid), p.get("response") or {}
            if e:
                e["status"], e["mime"] = r.get("status") or 0, (r.get("mimeType") or "").lower()
                if e["type"] == "Document" and sid == self._sessions[0] and p.get("frameId") == self.frame:
                    self.url = r.get("url") or self.url         # after redirects
        elif method in ("Network.loadingFinished", "Network.loadingFailed"):
            if self._pending.pop(rid, None):
                self._last = time.time()
        elif method == "Network.webSocketCreated":
            self.sent.append({"m": "GET", "u": p.get("url") or "", "type": "WebSocket", "status": 0, "mime": "", "on": self.url, "rid": rid})
        elif method == "Target.attachedToTarget":
            child = p["sessionId"]
            self._listen(child)
            self.c.post("Runtime.runIfWaitingForDebugger", {}, child)
        elif method == "Page.javascriptDialogOpening":
            self.c.post("Page.handleJavaScriptDialog", {"accept": False}, sid)

    def _let_go(self, sid, p):
        q, url = p["request"], p["request"]["url"]
        if p.get("resourceType") in _NOT_LOADED or (self.in_scope(safe_host(url)) and hands_off(url)):
            self.c.post("Fetch.failRequest", {"requestId": p["requestId"], "errorReason": "BlockedByClient"}, sid)
            return
        go = {"requestId": p["requestId"]}
        if self._auth:          # the login goes to the target only, also after a redirect to another site
            mine = {k.lower() for k, _ in http_client.get_authscan_header_pairs()} - {"cookie"}
            own = {k: v for k, v in http_client.auth_headers_for(safe_host(url)).items() if k.lower() in mine}
            go["headers"] = [{"name": k, "value": str(v)} for k, v in (q.get("headers") or {}).items() if k.lower() not in mine]
            go["headers"] += [{"name": k, "value": str(v)} for k, v in own.items()]
        self.c.post("Fetch.continueRequest", go, sid)

    def _rest(self, sid, until):
        """Wait for a second without anything open."""
        while time.time() < until and self.c.alive and not skip_requested():
            if not self._pending and time.time() - self._last > 1.0:
                return
            time.sleep(0.1)

    def visit(self):
        tid = self.c.call("Target.createTarget", {"url": "about:blank"}).get("targetId")
        sid = tid and self.c.call("Target.attachToTarget", {"targetId": tid, "flatten": True}).get("sessionId")
        if not sid:
            return self
        try:
            self._listen(sid)
            self.c.call("Page.enable", {}, sid)
            end = time.time() + PAGE_SECONDS
            self.frame = tid
            self.c.post("Page.navigate", {"url": self.url}, sid)
            self._last = time.time()
            self._rest(sid, end)
            got = self.c.call("Runtime.evaluate", {"expression": _LINKS, "returnByValue": True}, sid, 3)      # scrolls down: some parts load only then
            self._rest(sid, min(end, time.time() + 3) if time.time() < end else time.time() + 1)
            try:
                self.links = json.loads((got.get("result") or {}).get("value") or "[]")
            except (ValueError, AttributeError):
                pass
            for e in [e for e in self.sent if e["type"] == "Script" and e["status"] == 200 and self.in_scope(safe_host(e["u"]))][:80]:
                b = self.c.call("Network.getResponseBody", {"requestId": e["rid"][1]}, e["rid"][0], 5)
                if b.get("body") and not b.get("base64Encoded"):
                    self.bodies[e["u"]] = b["body"]
        finally:
            self.c.call("Target.closeTarget", {"targetId": tid}, timeout=3)
            for s in self._sessions:
                self.c.on.pop(s, None)
        return self


def _answers(host):
    """https://host/ or http://host/ if something listens there."""
    for port, scheme in ((443, "https"), (80, "http")):
        try:
            socket.create_connection((host, port), timeout=4).close()
            return f"{scheme}://{host}/"
        except OSError:
            pass
    return None


def _next_pages(urls, seen, per_host):
    """One page of each kind: /shop/1 and /shop/2 run the same code."""
    out = []
    for u in sorted(set(urls), key=lambda x: (len(x), x)):
        h, path = safe_host(u), safe_urlparse(u).path
        kind = h, re.sub(r"[^/]*\d[^/]*", "0", "/".join(path.strip("/").split("/")[:2]))
        if kind in seen or per_host.get(h, 0) >= PAGES_PER_HOST or is_static_asset_url(u) or hands_off(u):
            continue
        seen.add(kind)
        per_host[h] = per_host.get(h, 0) + 1
        out.append(u)
    return out


def _set_cookies(chrome, jar):
    """One by one, because Chrome drops the whole list for one bad entry. -> names of those it did not take"""
    # __Host- and __Secure- exist only on https
    jar = [c for c in jar if c["url"].startswith("https:") or not c["name"].lower().startswith(("__host-", "__secure-"))]
    for c in jar:
        chrome.post("Storage.setCookies", {"cookies": [c]})
    kept = {(c.get("name"), c.get("domain")) for c in chrome.call("Storage.getCookies").get("cookies") or []} if jar else ()
    return list(dict.fromkeys(f"{c['name']} ({safe_host(c['url'])})" for c in jar if (c["name"], safe_host(c["url"])) not in kept))


def collect(domain, ds, progress, threads=10):
    path = browser_path()
    if not path:
        progress.warn(t("--headless: Chrome/Chromium bulunamadı → tarayıcı adımı atlandı (sudo apt install chromium)",
                        "--headless: no Chrome/Chromium found → browser step skipped (sudo apt install chromium)"))
        return None
    reset_skip()
    progress.start("browser")

    def in_scope(h):
        return bool(h) and ds._host_in_scope(h) and (getattr(ds, "_scope_spec", None) is not None or h == domain or h.endswith("." + domain))

    hosts = [h for h in dict.fromkeys([domain, "www." + domain] + sorted(ds.get_values("subdomain"))) if in_scope(h)]
    with ThreadPoolExecutor(max(4, min(32, threads * 2))) as pool:
        starts = [u for u in pool.map(_answers, hosts) if u]
    if not starts:
        progress.finish("browser", "empty", t("açılacak sayfa yok", "no page to open"))
        return {"pages": 0, "requests": 0}
    cf_gate.fresh(domain)
    chrome, end = Chrome(path), time.time() + TOTAL_SECONDS
    calls, scripts, opened, left = {}, 0, 0, 0
    seen, per_host = set(), {}
    try:
        agent = chrome.call("Browser.getVersion", timeout=20).get("userAgent", "").replace("Headless", "")
        chrome.call("Browser.setDownloadBehavior", {"behavior": "deny"})
        jar = [{"name": n.strip(), "value": v.strip(), "url": u} for u in starts
               for k, cookie in http_client.auth_headers_for(safe_host(u)).items() if k.lower() == "cookie"
               for n, eq, v in (x.partition("=") for x in cookie.split(";")) if eq and n.strip()]
        refused = _set_cookies(chrome, jar)
        if refused:
            progress.warn(t(f"--headless: Chrome şu çerezleri almadı, sayfalar onlarsız açılıyor: {', '.join(refused[:5])}",
                            f"--headless: Chrome refused these cookies, the pages are opened without them: {', '.join(refused[:5])}"))

        def one(u):
            if time.time() > end or skip_requested() or not chrome.alive:
                return None
            try:
                return _Page(chrome, u, agent, in_scope).visit()
            except Exception:
                log_exception("browser: a page could not be read: " + u)
                return None

        todo = _next_pages(starts, seen, per_host)
        known = [u for u in ds.get_values("url") if u.startswith("http") and in_scope(safe_host(u))]
        for level in range(2):
            left += max(0, opened + len(todo) - MAX_PAGES)
            todo, more = todo[:max(0, MAX_PAGES - opened)], []
            with ThreadPoolExecutor(TABS) as pool:
                for page in pool.map(one, todo):
                    if page is None:
                        left += 1
                        continue
                    opened += 1
                    scripts += _keep(page, ds, in_scope, calls)
                    more += [u.split("#")[0] for u in page.links if in_scope(safe_host(u))]
            for u in dict.fromkeys(more):
                ds.add("url", u, "browser")
            todo = _next_pages(more + known, seen, per_host)
        if not chrome.alive:
            progress.warn(t("Chrome beklenmedik şekilde kapandı → tarayıcı adımı eksik kalmış olabilir",
                            "Chrome ended unexpectedly → the browser step may be incomplete"))
    finally:
        chrome.close()
    note = t(f" · {left} sayfa açılmadı (süre/sayı sınırı)", f" · {left} pages not opened (time or number limit)") if left else ""
    progress.finish("browser", "ok" if calls else "empty",
                    t(f"{opened} sayfa açıldı → {len(calls)} API isteği, {scripts} JS dosyası görüldü", f"{opened} pages opened → {len(calls)} API requests, {scripts} JS files seen") + note)
    return {"pages": opened, "requests": len(calls), "scripts": scripts}


def _keep(page, ds, in_scope, calls):
    new = 0
    for e in page.sent:
        u, h = e["u"], safe_host(e["u"])
        if not in_scope(h):
            continue
        ds.add("subdomain", h, "browser")
        if e["type"] == "Script":
            new += ds.add("url", u, "browser") is True
            if origin_of(e["on"]):
                f = source_file(u).replace("|", "%7C")
                ds.add("meta", f"js_page={f}|{origin_of(e['on'])}", "browser")
        elif e["type"] in _CALLS:
            row = "|".join(str(x).replace("|", "%7C") for x in (e["m"], u, e["on"].split("#")[0], e["status"] if "json" in e["mime"] else ""))
            if e["m"] == "OPTIONS" or calls.get((e["m"], u)):
                continue
            calls[(e["m"], u)] = True
            ds.add("meta", "browser_request=" + row, "browser")
            if e["m"] == "GET" and u.startswith("http"):
                ds.add("url", u, "browser")
        elif e["type"] == "Document" and e["m"] == "GET":
            ds.add("url", u, "browser")
    for u, body in page.bodies.items():             # the analysis reads it from here, also where a firewall blocks scripts
        try:
            p = http_client._js_cache_path(normalize("url", u))
            if p and not os.path.exists(p):
                http_client._js_cache_write(p, body)
        except Exception:
            log_exception("browser: a JS file could not be kept: " + u)
    return new
