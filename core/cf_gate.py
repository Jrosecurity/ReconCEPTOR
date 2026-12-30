"""--cf-browser: the user ticks the box of Cloudflare, the scan goes on with the cookie of that visit.

When a host in scope answers with a challenge, an ordinary Chrome window opens on it and the requests that were challenged
wait. As soon as the user has passed, the cookie `cf_clearance` (nothing else) and the user agent of the window are sent to
the hosts the cookie is meant for, and the waiting requests are asked again. When the cookie ends, the same happens once more.
Nothing is solved or clicked here. Whoever does not come in time finds the window still open: the scan goes on as it does
without this option, and the cookie is used from the moment the box is ticked.

Off unless enable() is called; then every function here answers "nothing to do".
"""
import atexit
import base64
import json
import os
import shutil
import signal
import socket
import subprocess
import tempfile
import threading
import time
import urllib.request
from urllib.parse import urlsplit

from core.i18n import t

COOKIE = "cf_clearance"
BROWSERS = ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable")
FRESH = 30.0                # seconds; fresh() is called before every tool
_gate = None
_mine = threading.local()   # .waited: seconds this thread has spent waiting for the user; .trying: cookie that is being tested


# ------------------------------------------------------------------ what the other modules use
def on():
    return _gate is not None


def clock():
    """time.monotonic() without the time spent waiting for the user: a host is not slow because of that."""
    return time.monotonic() - getattr(_mine, "waited", 0.0)


def is_challenge(status, headers, body=""):
    """Cloudflare marks its challenge pages with a header; blocks without a way to pass ("you have been blocked") have none."""
    try:
        if "challenge" in str(headers.get("cf-mitigated") or "").lower():
            return True
    except AttributeError:
        pass
    return status in (403, 429, 503) and "_cf_chl_opt" in (body or "")[:20000]


def mark():
    """Taken before a request; tells passed() which cookies the request could know."""
    return _gate.version if _gate else 0


def passed(url, since):
    """The answer to `url` was a challenge. True: it has been passed by now, ask again."""
    if not _gate:
        return False
    began = time.monotonic()
    try:
        return _gate.passed(url, since)
    finally:
        _mine.waited = getattr(_mine, "waited", 0.0) + time.monotonic() - began


def merge(headers, host):
    """The headers with the cookie for this host, and without one that belongs to another host."""
    return _gate.merge(headers, host) if _gate else headers


def agents():
    return _gate.agents if _gate else ()


def fresh(host):
    """Before a tool that gets its headers only once: is the cookie still good?"""
    if _gate and _gate.in_scope(host) and time.monotonic() >= _gate.fresh_at.get(host, 0.0):
        from core import http_client
        gate, answer = _gate, None
        for scheme in ("https", "http"):
            answer = answer or http_client.get_response(f"{scheme}://{host}/", timeout=10)
        gate.fresh_at[host] = time.monotonic() + FRESH if answer else float("inf")      # nothing listens there


def last_chance():
    """The verification has addresses left that were challenged. True: the box has been ticked, ask them again."""
    return bool(_gate) and _gate.last_chance()


def enable(minutes, progress, in_scope):
    """False, and a word to the user, if no window can be opened here."""
    global _gate
    path = next((p for p in map(shutil.which, BROWSERS) if p), None)
    why = t("Chrome/Chromium bulunamadı (sudo apt install chromium)", "no Chrome/Chromium found (sudo apt install chromium)") if not path else \
        t("ekran yok (SSH/sunucu); masaüstünde çalıştır", "there is no screen (SSH/server); run it on a desktop") \
        if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")) else ""
    if why:
        progress.warn(t(f"--cf-browser kapalı: {why}. Tarama onsuz devam ediyor.", f"--cf-browser is off: {why}. The scan goes on without it."))
        return False
    _gate = Gate(max(0.0, minutes) * 60, progress, in_scope, lambda url: Window(path, url))
    atexit.register(disable)
    return True


def disable():
    global _gate
    gate, _gate = _gate, None
    if gate and gate.window:
        gate.window.close()


# ------------------------------------------------------------------ cookies and questions
class _Pass:
    def __init__(self, domain, value, agent, page, version):
        self.domain, self.value, self.agent, self.page, self.version = domain, value, agent, page, version
        self.checked = time.monotonic()

    def fits(self, host):
        d = self.domain.lstrip(".")
        return host == d or self.domain[:1] == "." and host.endswith("." + d)


def _host(url):
    return (urlsplit(url).hostname or "").lower().rstrip(".")


class Gate:
    POLL, REFUSALS = 1.0, 3
    TRIES, PAUSE = 4, 3.0       # a cookie that does not work is tried again, the window may still be loading the page

    def __init__(self, wait, progress, in_scope, opener):
        self.wait, self.progress, self.in_scope, self.opener = wait, progress, in_scope, opener
        self.passes, self.version, self.agents, self.used = [], 0, set(), set()
        self.lock = threading.Lock()            # one window at a time; who was challenged meanwhile waits for its result
        self.window = None                      # open; `late`: nobody came in time
        self.late = False
        self.given_up = set()                   # hosts, and "more:<domain>" of cookies for which no stronger one is to be had
        self.extra = {}                         # the same, asked while a cookie was good: {key: version it led to}
        self.refusals, self.fresh_at = 0, {}

    # .............................................................. headers
    def find(self, host):
        # www.x.com may be a zone of its own next to x.com: the closest cookie counts, as in a browser
        return max((p for p in self.passes if p.fits(host)), key=lambda p: (len(p.domain.lstrip(".")), p.version), default=None)

    def merge(self, headers, host):
        trying = getattr(_mine, "trying", None)
        if trying:
            return self._with(headers, *trying)
        p = self.find((host or "").lower().split(":")[0].rstrip("."))
        return self._with(headers, p.value if p else None, p.agent if p else None)

    def _with(self, headers, value, agent):
        out, cookies = {}, []
        for k, v in headers.items():
            if k.lower() == "cookie":
                cookies += [c.strip() for c in str(v).split(";") if c.strip()]
            elif not (agent and k.lower() == "user-agent"):
                out[k] = v
        # A cookie the user gave stays where there is no better one.
        cookies = [c for c in cookies if c.partition("=")[0] != COOKIE or not value and c.partition("=")[2] not in self.used]
        if value:
            cookies.append(f"{COOKIE}={value}")
        if cookies:
            out["Cookie"] = "; ".join(cookies)
        if agent:
            out["User-Agent"] = agent
        return out

    # .............................................................. the question to the user
    def _challenged(self, url, value=None, agent=None):
        """Does this address answer with a challenge (to a cookie that is not in use yet)? None: no answer"""
        from core import http_client
        _mine.trying = (value, agent) if value else None
        try:
            r = http_client.get_response_once(url, timeout=12)
        finally:
            _mine.trying = None
        return is_challenge(r["status"], r["headers"], r["body"]) if r else None

    def _newer(self, host, since):
        p = self.find(host)
        return bool(p) and p.version > since

    def passed(self, url, since):
        from core.http_client import cache_only_active
        from core.runner import skip_requested
        host, now = _host(url), time.monotonic()
        if self._newer(host, since):
            return True
        if not host or cache_only_active() or not self.in_scope(host):
            return False
        with self.lock:
            if self._newer(host, since):
                return True
            if host in self.given_up or self.refusals >= self.REFUSALS or self.window or skip_requested():
                return False
            p, key = self.find(host), host
            root = "{0.scheme}://{0.netloc}/".format(urlsplit(url))
            shut = None
            if p:                               # has the cookie ended, is it not for this host, or does only this address want more?
                ended = False
                if p.checked < now:             # nobody has looked since this answer came
                    p.checked = time.monotonic()
                    for _ in range(2):
                        ended = self._challenged(p.page)
                        if ended is not None:
                            break
                    else:                       # no answer: nothing can be said, and a window would not help
                        return False
                if not ended:
                    shut = root != p.page and self._challenged(root)
                    key = host if shut else "more:" + p.domain
                    if key in self.given_up or self.extra.get(key) == p.version:
                        return False            # asked for already: some addresses stay closed
            got = self._ask(host, root if shut or shut is None and self._challenged(root) else url, key)
            if p and not ended:
                self.extra[key] = getattr(self.find(host), "version", 0)
            return got

    def _refused(self, host, key, why):
        """No cookie came of it. If `key` is not the host, the cookie in use is still good and may be renewed when it ends."""
        self.given_up.add(key)
        if key == host:
            self.refusals += 1
            if self.refusals == self.REFUSALS:
                why += t(" Bu taramada artık pencere açılmayacak.", " No more windows in this scan.")
        if _gate is self:
            self.progress.warn(why)

    def _ask(self, host, page, key):
        try:
            self.window = window = self.opener(page)
        except Exception as e:
            self.given_up.add(key)
            self.progress.warn(t(f"Cloudflare penceresi açılamadı: {e}", f"The window for Cloudflare could not be opened: {e}"))
            return False
        self.late, done, result = False, threading.Event(), []
        threading.Thread(target=self._watch, args=(host, page, window, done, result, key), daemon=True).start()
        limit = t(f"en fazla {self.wait / 60:g} dk beklenir", f"waiting {self.wait / 60:g} min at most") if self.wait else \
            t("süre sınırı yok", "no time limit")
        self.progress.warn("\a" + t(
            f"🧩 Cloudflare {host} için onay istiyor → açılan Chrome penceresinde kutuyu işaretle ({limit}; Ctrl+K: beklemeden devam). "
            "Kutu hiç çıkmıyorsa pencereyi kapat.",
            f"🧩 Cloudflare wants a confirmation for {host} → tick the box in the Chrome window ({limit}; Ctrl+K: go on without). "
            "Close the window if there is no box."))
        return self._wait(done, result)

    def _wait(self, done, result):
        from core.runner import skip_requested
        end = time.monotonic() + self.wait if self.wait else float("inf")
        while not done.wait(0.3):
            if time.monotonic() > end or skip_requested():
                self.late = True
                self.progress.warn(t("Cloudflare onayı gelmedi → tarama devam ediyor, engellenen adresler \"engellendi\" olarak yazılır. "
                                     "Pencere açık kalıyor: kutuyu sonra işaretlersen o andan itibaren kullanılır.",
                                     "Nobody confirmed for Cloudflare → the scan goes on, what is refused is listed as blocked. "
                                     "The window stays open: tick the box later and it is used from then on."))
                return False
        return bool(result)

    def last_chance(self):
        window, seen = self.window, self.version
        if not window or not self.late or not self.wait:
            return False
        self.progress.warn("\a" + t(f"🧩 Engellenen adresler var ve Cloudflare penceresi hâlâ açık → kutuyu şimdi işaretlersen denenecekler "
                                    f"(en fazla {self.wait / 60:g} dk beklenir; Ctrl+K: beklemeden devam)",
                                    f"🧩 Some addresses are blocked and the window for Cloudflare is still open → tick the box now and they are "
                                    f"asked again (waiting {self.wait / 60:g} min at most; Ctrl+K: go on without)"))
        from core.runner import skip_requested
        end = time.monotonic() + self.wait
        while self.window is window and time.monotonic() < end and not skip_requested():
            time.sleep(0.3)
        return self.version > seen

    def _watch(self, host, page, window, done, result, key):
        """Waits, as long as the window is open, for a cookie that works outside of it."""
        tried = {}
        try:
            while True:
                time.sleep(self.POLL)
                found = window.cookie(host)
                if found is None:                   # closed
                    self._refused(host, key, t(f"Cloudflare penceresi kapandı → {host} için yeniden sorulmayacak.",
                                                f"The window for Cloudflare was closed → no more questions for {host}."))
                    return
                if not found:
                    continue
                domain, value, agent = found
                n, at = tried.get(value, (0, 0.0))
                if n >= self.TRIES or not n and len(tried) >= self.TRIES:       # the box may come back after every click
                    self._refused(host, key, t(f"{page} onaydan sonra da kapalı → \"engellendi\" olarak yazılır, tarama mevcut çerezle devam ediyor.",
                                                f"{page} stays closed after the confirmation → listed as blocked, the scan goes on with the cookie it has.")
                                  if key != host else
                                  t(f"Kutu işaretlendi ama {host} script'in isteklerini yine engelliyor (tarayıcı ve script aynı IP'den mi çıkıyor, "
                                    "VPN?). Bu host için HAR kullan (--js-har).",
                                    f"The box was ticked, but {host} still refuses the requests of the script (do browser and script have "
                                    "the same IP, a VPN?). Use a HAR file for this host (--js-har)."))
                    return
                if time.monotonic() - at < self.PAUSE:
                    continue
                tried[value] = n + 1, time.monotonic()
                self.agents.add(agent)
                self.used.add(value)
                if self._challenged(page, value, agent) is False:
                    # The version last: a request that knows it must have the cookie as well.
                    self.passes = [p for p in self.passes if p.domain != domain] + [_Pass(domain, value, agent, page, self.version + 1)]
                    self.version += 1
                    self.progress.info(t(f"✓ Cloudflare geçildi ({domain.lstrip('.')}) → tarama devam ediyor", f"✓ Cloudflare passed ({domain.lstrip('.')}) → the scan goes on"))
                    result.append(True)
                    return
        except Exception:
            from core.logger import log_exception
            log_exception("cf_gate: the window could not be watched")
            self._refused(host, key, t("Cloudflare penceresi izlenemedi", "The window for Cloudflare could not be watched"))
        finally:
            window.close()
            self.window = None
            done.set()


# ------------------------------------------------------------------ the window
class Window:
    """Chrome as the user would start it, with a new profile. It is only asked for its cookies, the page is left alone."""

    def __init__(self, path, url):
        from core import http_client
        self._dir = tempfile.mkdtemp(prefix="reconceptor-cf-")
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self._port = s.getsockname()[1]
        args = [path, "--user-data-dir=" + self._dir, f"--remote-debugging-port={self._port}", "--no-first-run", "--no-default-browser-check",
                "--password-store=basic", "--window-size=1000,760"]
        if os.geteuid() == 0:               # Chrome refuses its sandbox to root
            args.append("--no-sandbox")
        if http_client.is_insecure():
            args.append("--ignore-certificate-errors")
        if http_client._RESOLVE_MAP:
            args.append("--host-resolver-rules=" + ",".join(f"MAP {h} {ip}" for h, ip in http_client._RESOLVE_MAP.items()))
        proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
        if proxy:
            args.append("--proxy-server=" + proxy)
        self._agent, self._began, self._lock, self._closed = None, time.monotonic(), threading.Lock(), False
        try:
            self._p = subprocess.Popen(args + [url], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                       start_new_session=True)
        except OSError:
            shutil.rmtree(self._dir, ignore_errors=True)
            raise

    def _get(self, path):
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(f"http://127.0.0.1:{self._port}{path}", timeout=5) as r:
            return json.loads(r.read())

    def cookie(self, host):
        """(domain, value, user agent), () if there is none yet, None if the window is gone."""
        if self._closed or self._p.poll() is not None:
            return None
        try:
            v = self._get("/json/version")
            pages = [p for p in self._get("/json/list") if p.get("type") == "page"]
            if not pages:                       # the last tab was closed
                return None
            cookies = _ask_chrome(self._port, urlsplit(v["webSocketDebuggerUrl"]).path, "Storage.getCookies").get("cookies") or []
        except (OSError, ValueError, KeyError):
            if time.monotonic() - self._began < 30:         # still starting
                return ()
            return None if self._p.poll() is not None else ()
        for c in cookies:
            d = (c.get("domain") or "").lower()
            if c.get("name") == COOKIE and c.get("value") and _Pass(d, "", "", "", 0).fits(host):
                return d, c["value"], v["User-Agent"]
        return ()

    def close(self):
        with self._lock:
            if self._closed:
                return
            self._closed = True
        try:
            os.killpg(self._p.pid, signal.SIGTERM)      # its own group: only what was started here
            self._p.wait(4)
        except (OSError, subprocess.TimeoutExpired):
            pass
        try:
            os.killpg(self._p.pid, signal.SIGKILL)
        except OSError:
            pass
        try:
            self._p.wait(4)
        except subprocess.TimeoutExpired:
            pass
        shutil.rmtree(self._dir, ignore_errors=True)


def _ask_chrome(port, path, method):
    """One question over a WebSocket."""
    def frame(data):
        n, key = len(data), os.urandom(4)
        size = bytes([0x80 | n]) if n < 126 else bytes([0x80 | 126]) + n.to_bytes(2, "big")
        return b"\x81" + size + key + bytes(b ^ key[i % 4] for i, b in enumerate(data))

    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall((f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                   f"Sec-WebSocket-Key: {base64.b64encode(os.urandom(16)).decode()}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
        f = s.makefile("rb")
        if b" 101 " not in f.readline():
            raise OSError("no websocket")
        while f.readline().strip():
            pass
        s.sendall(frame(json.dumps({"id": 1, "method": method}).encode()))
        text = b""
        while True:
            head = f.read(2)
            if len(head) < 2:
                raise OSError("websocket closed")
            n = head[1] & 127
            if n > 125:
                n = int.from_bytes(f.read(2 if n == 126 else 8), "big")
            data, kind = f.read(n), head[0] & 15
            if kind > 2:
                continue
            text = data if kind else text + data
            if head[0] & 128:
                m = json.loads(text)
                if m.get("id") == 1:
                    return m.get("result") or {}
