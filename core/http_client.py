
import time
import random
import threading
import gzip
import zlib
import socket
import os
import re
import codecs
import hashlib
import shutil
import json as _json
import urllib.request
import urllib.error

from core.ssl_context import make_ssl_context, is_insecure
from core.version import VERSION
from core import cf_gate

try:
    import brotli as _brotli
    _HAS_BROTLI = True
except Exception:
    try:
        import brotlicffi as _brotli
        _HAS_BROTLI = True
    except Exception:
        _brotli = None
        _HAS_BROTLI = False

def _decode_urllib_body(raw, enc):
    enc = (enc or "").lower().strip()
    try:
        if enc == "gzip":
            return gzip.decompress(raw)
        if enc == "deflate":
            try:
                return zlib.decompress(raw)
            except Exception:
                return zlib.decompress(raw, -zlib.MAX_WBITS)
        if enc == "br" and _HAS_BROTLI:
            return _brotli.decompress(raw)
    except Exception:
        return raw
    return raw

_DEFAULT_TIMEOUT = 30
_DEFAULT_RETRIES = 4
_MIN_HOST_INTERVAL = 0.0
_BACKOFF_MAX = 8.0

_host_last = {}
_host_locks = {}
_host_locks_guard = threading.Lock()

def configure(timeout=None, retries=None, min_host_interval=None):
    global _DEFAULT_TIMEOUT, _DEFAULT_RETRIES, _MIN_HOST_INTERVAL
    if timeout is not None:
        _DEFAULT_TIMEOUT = max(5, int(timeout))
    if retries is not None:
        _DEFAULT_RETRIES = max(1, min(int(retries), 6))
    if min_host_interval is not None:
        _MIN_HOST_INTERVAL = max(0.0, float(min_host_interval))

def _host_of(url):

    try:
        from core.normalizer import safe_host
        return safe_host(url) or ""
    except Exception:
        return url

def _throttle(host):
    if _MIN_HOST_INTERVAL <= 0:
        return
    with _host_locks_guard:
        lock = _host_locks.setdefault(host, threading.Lock())
    with lock:
        wait = _MIN_HOST_INTERVAL - (time.time() - _host_last.get(host, 0.0))
        if wait > 0:
            time.sleep(wait + random.uniform(0, 0.2))
        _host_last[host] = time.time()

def _backoff(attempt):
    return min(_BACKOFF_MAX, (1.5 ** attempt)) + random.uniform(0, 1.0)

_session = None
_session_lock = threading.Lock()
_HAS_REQUESTS = False
try:
    import requests
    from requests.adapters import HTTPAdapter
    try:
        import urllib3
        urllib3.disable_warnings()
    except Exception:
        pass
    _HAS_REQUESTS = True
except Exception:
    _HAS_REQUESTS = False

_HAS_CURL_CFFI = False
try:
    from curl_cffi import requests as _ccreq
    _HAS_CURL_CFFI = True
except Exception:
    _HAS_CURL_CFFI = False

_IMPERSONATE = None

_cc_local = threading.local()

def set_impersonate(browser="chrome"):
    global _IMPERSONATE
    if not _HAS_CURL_CFFI or not browser:
        return False
    _IMPERSONATE = browser
    return True

def impersonation_active():
    return bool(_IMPERSONATE and _HAS_CURL_CFFI)

def has_curl_cffi():
    return _HAS_CURL_CFFI

def _get_cc_session():
    s = getattr(_cc_local, "session", None)
    if s is None:
        s = _ccreq.Session()
        _cc_local.session = s
    return s

def _get_session():
    global _session
    if _session is not None:
        return _session
    with _session_lock:
        if _session is None:
            s = _AuthSafeSession() if _AuthSafeSession is not None else requests.Session()

            adapter = HTTPAdapter(max_retries=0, pool_connections=32, pool_maxsize=64)
            s.mount("https://", adapter)
            s.mount("http://", adapter)
            _session = s
        return _session

_DEFAULT_HEADERS = {
    "User-Agent": f"Mozilla/5.0 (X11; Linux x86_64) ReconCEPTOR/{VERSION}",
    "Accept": "application/json, text/plain, */*",

    "Accept-Encoding": ("gzip, deflate, br" if _HAS_BROTLI else "gzip, deflate"),
}

_UA_POOL = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36 Edg/124.0.0.0",
]

def set_random_agent(enabled=True):
    import random as _r
    if enabled:
        _DEFAULT_HEADERS["User-Agent"] = _r.choice(_UA_POOL)
    else:
        _DEFAULT_HEADERS["User-Agent"] = f"Mozilla/5.0 (X11; Linux x86_64) ReconCEPTOR/{VERSION}"
    return _DEFAULT_HEADERS["User-Agent"]

def parse_header_line(s):
    if not s or ":" not in s:
        return None
    name, value = s.split(":", 1)
    name = name.strip().replace("\r", "").replace("\n", "")
    value = value.strip().replace("\r", "").replace("\n", "")
    if not name:
        return None
    return (name, value)

def set_custom_headers(pairs):
    n = 0
    for name, value in (pairs or []):
        name = (name or "").strip().replace("\r", "").replace("\n", "")
        value = (value or "").strip().replace("\r", "").replace("\n", "")
        if not name:
            continue

        for k in list(_DEFAULT_HEADERS.keys()):
            if k.lower() == name.lower():
                del _DEFAULT_HEADERS[k]
        _DEFAULT_HEADERS[name] = value
        n += 1
    return n

def get_default_headers():
    return dict(_DEFAULT_HEADERS)

_AUTH_HEADERS = {}
_AUTH_APEX = None

def set_auth_headers(pairs, apex):
    global _AUTH_APEX
    _AUTH_HEADERS.clear()
    for name, value in (pairs or []):
        name = (name or "").strip().replace("\r", "").replace("\n", "")
        value = (value or "").strip().replace("\r", "").replace("\n", "")
        if name:
            for k in list(_AUTH_HEADERS.keys()):
                if k.lower() == name.lower():
                    del _AUTH_HEADERS[k]
            _AUTH_HEADERS[name] = value
    _AUTH_APEX = ((apex or "").lower().strip() or None)
    return len(_AUTH_HEADERS) if _AUTH_APEX else 0

def auth_active():
    return bool(_AUTH_HEADERS and _AUTH_APEX)

def _host_in_auth_scope(host):
    if not _AUTH_APEX or not host:
        return False
    h = host.lower().split(":")[0]
    return h == _AUTH_APEX or h.endswith("." + _AUTH_APEX)

def auth_headers_for(host):
    own = dict(_AUTH_HEADERS) if auth_active() and _host_in_auth_scope(host) else {}
    return cf_gate.merge(own, host)

def get_authscan_header_pairs():
    if not auth_active():
        return []
    return [(k, v) for k, v in _AUTH_HEADERS.items()]

def auth_apex():
    return _AUTH_APEX

def _apply_auth(hdrs, host):
    for name, value in auth_headers_for(host).items():
        for k in list(hdrs.keys()):
            if k.lower() == name.lower():
                del hdrs[k]
        hdrs[name] = value
    return hdrs

def _cc_strip_headers(hdrs):
    _def_acc = _DEFAULT_HEADERS.get("Accept")
    _expl_ua = next((v for k, v in _AUTH_HEADERS.items() if k.lower() == "user-agent"), None)
    return {k: v for k, v in hdrs.items()
            if k.lower() != "accept-encoding"
            and not (k.lower() == "accept" and v == _def_acc)
            and not (k.lower() == "user-agent" and v != _expl_ua and v not in cf_gate.agents())}

_HARMLESS_HEADERS = frozenset({"user-agent", "accept", "accept-encoding", "accept-language", "connection", "range"})

def _for_redirect(headers, old_url, new_url):
    """Headers for the next hop. Login headers stay inside the scope; whatever a module added for the first host
    (an API key, a test header) never goes to another one."""
    a, b = _host_of(old_url), _host_of(new_url)
    same_host = a == b
    same_site = same_host or bool(a and b) and (a.endswith("." + b) or b.endswith("." + a))      # x.com <-> www.x.com
    downgrade = old_url.lower().startswith("https:") and new_url.lower().startswith("http:")
    if auth_active():
        login_ok = _host_in_auth_scope(_host_of(new_url)) and not downgrade
    else:
        login_ok = same_host and not downgrade
    login = _auth_header_names_lower()
    return cf_gate.merge({k: v for k, v in headers.items()
                          if (login_ok if k.lower() in login else same_site or k.lower() in _HARMLESS_HEADERS)}, b)

def _charset(content_type):
    """Charset the server names, else utf-8 (requests would take ISO-8859-1 for text/* and break every non-ASCII letter)."""
    m = re.search(r"charset\s*=\s*[\"']?([\w.:\-]+)", content_type or "", re.I)
    try:
        return codecs.lookup(m.group(1)).name if m else "utf-8"
    except LookupError:
        return "utf-8"

def _auth_header_names_lower():
    names = {"cookie", "authorization"}
    try:
        names.update(k.lower() for k in _AUTH_HEADERS.keys())
    except Exception:
        pass
    return names

def _cc_follow_safe(sess, url, headers, timeout, verify, max_hops=6):
    from urllib.parse import urljoin as _urljoin
    cur_u, cur_h = url, headers
    r = None
    for _hop in range(max_hops):
        prev = r
        r = sess.get(cur_u, headers=cur_h, timeout=timeout, verify=verify,
                     allow_redirects=False, stream=True, impersonate=_IMPERSONATE)
        if prev is not None:
            try:
                prev.close()
            except Exception:
                pass
        if r.status_code not in (301, 302, 303, 307, 308):
            return r
        loc = r.headers.get("location") or r.headers.get("Location")
        if not loc:
            return r
        _next = _urljoin(cur_u, loc)
        cur_u, cur_h = _next, _for_redirect(cur_h, cur_u, _next)
    return r

class _SafeRedirect(urllib.request.HTTPRedirectHandler):
    """urllib takes all headers along to the next host, the login too."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, 307 if code == 308 else code, msg, headers, newurl)
        if new is not None:
            new.headers = _for_redirect(new.headers, req.full_url, new.full_url)
        return new

    http_error_308 = urllib.request.HTTPRedirectHandler.http_error_302      # Python 3.10 does not know 308

def _urlopen(req, timeout, ctx):
    return urllib.request.build_opener(_SafeRedirect, urllib.request.HTTPSHandler(context=ctx)).open(req, timeout=timeout)

if _HAS_REQUESTS:
    class _AuthSafeSession(requests.Session):
        def should_strip_auth(self, old_url, new_url):

            try:
                if not auth_active():
                    return super().should_strip_auth(old_url, new_url)
                from urllib.parse import urlparse as _up
                op = _up(old_url); np_ = _up(new_url)
                if op.scheme == "https" and np_.scheme == "http":
                    return True
                if _host_in_auth_scope(_host_of(new_url)):
                    return False
                return True
            except Exception:
                return super().should_strip_auth(old_url, new_url)

        def rebuild_auth(self, prepared_request, response):
            super().rebuild_auth(prepared_request, response)
            try:
                keep = _for_redirect(dict(prepared_request.headers), response.request.url, prepared_request.url)
                for name in list(prepared_request.headers.keys()):
                    if name not in keep:
                        del prepared_request.headers[name]
                if cf_gate.on():
                    prepared_request.headers.update(keep)
            except Exception:
                pass
else:
    _AuthSafeSession = None

_DEFAULT_MAX_BYTES = 8 * 1024 * 1024
_JS_MAX_BYTES      = 16 * 1024 * 1024

_LAST_STATUS = threading.local()

def last_fetch_url():
    """Address the last body of this thread really came from (after redirects); None if it was not fetched."""
    return getattr(_LAST_STATUS, "url", None)

def last_fetch_status():
    return getattr(_LAST_STATUS, "code", None)

def last_fetch_link():
    """`Link` header of the last answer of this thread ("" if there was none)."""
    return getattr(_LAST_STATUS, "link", None) or ""

_ERROR_PAGES = (401, 403, 404)      # a login page or an application shell may be sent with these

_RESOLVE_MAP = {}
_orig_getaddrinfo = None
_resolve_lock = threading.Lock()

def _patched_getaddrinfo(host, *args, **kwargs):
    try:
        if isinstance(host, (str, bytes)):
            key = host.decode() if isinstance(host, bytes) else host
            ip = _RESOLVE_MAP.get(key.lower())
            if ip:
                return _orig_getaddrinfo(ip, *args, **kwargs)
    except Exception:
        pass
    return _orig_getaddrinfo(host, *args, **kwargs)

def set_resolve_override(host, ip):
    global _orig_getaddrinfo
    h = (host or "").lower().strip().split(":")[0]
    ip = (ip or "").strip()
    if not h or not ip:
        return False
    with _resolve_lock:
        _RESOLVE_MAP[h] = ip
        if _orig_getaddrinfo is None:
            _orig_getaddrinfo = socket.getaddrinfo
            socket.getaddrinfo = _patched_getaddrinfo
    return True

def resolve_active():
    return bool(_RESOLVE_MAP)

def _host_overridden(host):
    return bool(_RESOLVE_MAP) and (host or "").lower().split(":")[0] in _RESOLVE_MAP

_JS_CACHE_DIR = [None]

_CACHE_ONLY = [False]

def set_cache_only(flag):
    _CACHE_ONLY[0] = bool(flag)

def cache_only_active():
    return _CACHE_ONLY[0]

_VERIFY_SUPPRESS = [False]

def set_verify_suppress(flag):
    _VERIFY_SUPPRESS[0] = bool(flag)

def verify_suppressed():
    return _VERIFY_SUPPRESS[0]

def set_js_cache_dir(path):
    try:
        os.makedirs(path, exist_ok=True)
        _JS_CACHE_DIR[0] = path
    except Exception:
        _JS_CACHE_DIR[0] = None

def clear_js_cache():
    d = _JS_CACHE_DIR[0]
    _JS_CACHE_DIR[0] = None
    if d:
        shutil.rmtree(d, ignore_errors=True)

def _js_cache_path(url):
    d = _JS_CACHE_DIR[0]
    if not d:
        return None
    try:
        return os.path.join(d, hashlib.sha1(url.encode("utf-8", "replace")).hexdigest() + ".jsc")
    except Exception:
        return None

def _js_cache_read(p):
    try:
        with open(p, "r", encoding="utf-8") as f:
            return f.read()
    except Exception:
        return None

def _js_cache_write(p, text):

    tmp = f"{p}.tmp{os.getpid()}-{threading.get_ident()}"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(tmp, p)
    except Exception:
        try:
            os.remove(tmp)
        except Exception:
            pass

def get_text(url, timeout=None, retries=None, headers=None, expect_json=False,
             max_bytes=None, use_cache=False, error_page=False, auth=True) -> str | None:
    """`error_page`: also return the body of a 401/403/404 answer (last_fetch_status() tells which).
    `auth=False`: without the login headers of the user."""
    _LAST_STATUS.code = None
    _LAST_STATUS.url = None
    _LAST_STATUS.link = None

    _cpath = _js_cache_path(url) if use_cache else None
    if _cpath:
        _cached = _js_cache_read(_cpath)
        if _cached is not None:
            _LAST_STATUS.code = 200
            return _cached
    if _CACHE_ONLY[0]:
        _LAST_STATUS.code = None
        return None
    timeout = timeout or _DEFAULT_TIMEOUT

    retries = _DEFAULT_RETRIES if retries is None else max(1, int(retries))

    cap = max_bytes if (max_bytes is not None and max_bytes > 0) else _DEFAULT_MAX_BYTES
    host = _host_of(url)
    if impersonation_active() and not _host_overridden(host):
        fn = _get_curlcffi
    elif _HAS_REQUESTS:
        fn = _get_requests
    else:
        fn = _get_urllib
    while True:
        hdrs, since = dict(_DEFAULT_HEADERS), cf_gate.mark()
        if auth:
            _apply_auth(hdrs, host)
        if headers:
            hdrs.update(headers)
        hdrs = cf_gate.merge(hdrs, host)
        _LAST_STATUS.challenge = False
        deadline = time.time() + (timeout * retries) + 6
        _res = fn(url, host, timeout, retries, hdrs, expect_json, deadline, cap, _ERROR_PAGES if error_page else ())
        if not (_LAST_STATUS.challenge and cf_gate.passed(_LAST_STATUS.url or url, since)):
            break
    if _cpath and _res and _LAST_STATUS.code not in _ERROR_PAGES:
        _js_cache_write(_cpath, _res)
    return _res

def _complete(text, expect_json):
    if not text or not text.strip():
        return False
    if expect_json:
        return text.lstrip()[:1] in "[{"
    return True

def _get_requests(url, host, timeout, retries, hdrs, expect_json, deadline,
                  cap=_DEFAULT_MAX_BYTES, keep=()):
    sess = _get_session()
    verify = not is_insecure()
    for attempt in range(retries):
        if time.time() >= deadline:
            return None
        _throttle(host)
        try:
            resp = sess.get(url, headers=hdrs,
                            timeout=(min(timeout, 12), timeout),
                            verify=verify, allow_redirects=True, stream=True)
        except requests.exceptions.RequestException:
            time.sleep(min(_backoff(attempt), max(0, deadline - time.time())))
            continue
        try:
            code = resp.status_code
            _LAST_STATUS.code = code
            _LAST_STATUS.url = str(getattr(resp, "url", "") or "") or None
            _LAST_STATUS.link = resp.headers.get("Link")
            _LAST_STATUS.challenge = cf_gate.on() and cf_gate.is_challenge(code, resp.headers)
            if code in (400, 401, 403, 404, 410) and code not in keep:
                return None
            if code == 429 or code >= 500:
                time.sleep(min(_backoff(attempt) + 1.0, max(0, deadline - time.time())))
                continue
            if code >= 400 and code not in keep:
                return None
            try:

                raw = resp.raw.read(cap, decode_content=True)
                text = raw.decode(_charset(resp.headers.get("Content-Type")), errors="replace")
                if len(raw) < cap and getattr(resp.raw, "length_remaining", 0):         # urllib3 1.x does not raise
                    text = None
            except Exception:           # the connection broke while reading: ask again
                text = None
            if _complete(text, expect_json):
                return text
        finally:
            resp.close()
        time.sleep(min(_backoff(attempt), max(0, deadline - time.time())))
    return None

def _get_curlcffi(url, host, timeout, retries, hdrs, expect_json, deadline,
                  cap=_DEFAULT_MAX_BYTES, keep=()):
    sess = _get_cc_session()
    verify = not is_insecure()

    cc_hdrs = _cc_strip_headers(hdrs)

    def _cc_fetch(u, h):

        if not auth_active() and all(k.lower() in _HARMLESS_HEADERS for k in h):
            return sess.get(u, headers=h, timeout=timeout, verify=verify,
                            allow_redirects=True, stream=True, impersonate=_IMPERSONATE)
        return _cc_follow_safe(sess, u, h, timeout, verify)

    for attempt in range(retries):
        if time.time() >= deadline:
            return None
        _throttle(host)
        try:
            resp = _cc_fetch(url, cc_hdrs)
        except Exception:
            time.sleep(min(_backoff(attempt), max(0, deadline - time.time())))
            continue
        try:
            code = resp.status_code
            _LAST_STATUS.code = code
            _LAST_STATUS.url = str(getattr(resp, "url", "") or "") or None
            _LAST_STATUS.link = resp.headers.get("Link")
            _LAST_STATUS.challenge = cf_gate.on() and cf_gate.is_challenge(code, resp.headers)
            if code in (400, 401, 403, 404, 410) and code not in keep:
                return None
            if code == 429 or code >= 500:
                time.sleep(min(_backoff(attempt) + 1.0, max(0, deadline - time.time())))
                continue
            if code >= 400 and code not in keep:
                return None
            try:
                chunks, total = [], 0
                for ch in resp.iter_content():
                    if not ch:
                        continue
                    chunks.append(ch)
                    total += len(ch)
                    if total >= cap:
                        break
                raw = b"".join(chunks)[:cap]
                text = raw.decode(_charset(resp.headers.get("Content-Type")), errors="replace")
            except Exception:           # the connection broke while reading: ask again
                text = None
            if _complete(text, expect_json):
                return text
        finally:
            try:
                resp.close()
            except Exception:
                pass
        time.sleep(min(_backoff(attempt), max(0, deadline - time.time())))
    return None

def _get_urllib(url, host, timeout, retries, hdrs, expect_json, deadline,
                cap=_DEFAULT_MAX_BYTES, keep=()):
    ctx, part = make_ssl_context(), ""
    for attempt in range(retries):
        if time.time() >= deadline:
            break
        _throttle(host)
        try:
            req = urllib.request.Request(url, headers=hdrs)
            with _urlopen(req, timeout, ctx) as resp:
                _LAST_STATUS.code, _LAST_STATUS.url = resp.status, resp.url
                _LAST_STATUS.link = resp.info().get("Link")
                raw = resp.read(cap)
                size = resp.info().get("Content-Length") or ""
                short = size.isdigit() and len(raw) < min(cap, int(size))       # urllib says nothing when the connection breaks
                raw = _decode_urllib_body(raw, resp.info().get("Content-Encoding"))
                text = raw.decode(_charset(resp.info().get("Content-Type")), errors="replace")
            if short:
                part = part if resp.info().get("Content-Encoding") else max(part, text, key=len)
            elif _complete(text, expect_json):
                return text
            time.sleep(min(_backoff(attempt), max(0, deadline - time.time())))
        except urllib.error.HTTPError as e:
            _LAST_STATUS.code, _LAST_STATUS.url = e.code, e.url
            _LAST_STATUS.link = e.headers.get("Link") if e.headers else None
            _LAST_STATUS.challenge = cf_gate.on() and cf_gate.is_challenge(e.code, e.headers or {})
            if e.code in keep:
                try:
                    return _decode_urllib_body(e.read(cap), e.headers.get("Content-Encoding")).decode(
                        _charset(e.headers.get("Content-Type")), errors="replace") or None
                except Exception:
                    return None
            if e.code in (400, 401, 403, 404, 410):
                return None
            time.sleep(min(_backoff(attempt) + 1.0, max(0, deadline - time.time())))
        except (urllib.error.URLError, TimeoutError, OSError):
            time.sleep(min(_backoff(attempt), max(0, deadline - time.time())))
        except Exception:
            time.sleep(min(_backoff(attempt), max(0, deadline - time.time())))
    return part if part and not expect_json else None

def get_response(url, timeout=8, retries=1, headers=None, follow_redirects=False, auth=True):
    while True:
        since = cf_gate.mark()
        r = get_response_once(url, timeout, retries, headers, follow_redirects, auth)
        if not (cf_gate.on() and r and cf_gate.is_challenge(r["status"], r["headers"], r["body"]) and cf_gate.passed(url, since)):
            return r

def get_response_once(url, timeout=8, retries=1, headers=None, follow_redirects=False, auth=True):
    """get_response() that takes a challenge of Cloudflare for an answer."""
    if _CACHE_ONLY[0]:
        return None
    hdrs = dict(_DEFAULT_HEADERS)
    host = _host_of(url)
    if auth:
        _apply_auth(hdrs, host)
    if headers:
        hdrs.update(headers)
    hdrs = cf_gate.merge(hdrs, host)
    deadline = time.time() + (timeout * retries) + 6
    for attempt in range(retries):
        if time.time() >= deadline:
            return None
        _throttle(host)
        try:
            if impersonation_active() and not _host_overridden(host):

                _cc_h = _cc_strip_headers(hdrs)
                if follow_redirects and (auth_active() or not all(k.lower() in _HARMLESS_HEADERS for k in _cc_h)):

                    resp = _cc_follow_safe(_get_cc_session(), url, _cc_h, timeout, not is_insecure())
                else:
                    resp = _get_cc_session().get(url, headers=_cc_h, timeout=timeout,
                                                 verify=not is_insecure(), allow_redirects=follow_redirects,
                                                 stream=True, impersonate=_IMPERSONATE)
                try:
                    status = resp.status_code
                    rh = {k.lower(): v for k, v in resp.headers.items()}
                    try:
                        chunks, total = [], 0
                        for ch in resp.iter_content():
                            if not ch:
                                continue
                            chunks.append(ch); total += len(ch)
                            if total >= 256 * 1024:
                                break
                        body = b"".join(chunks)[:256 * 1024].decode(_charset(rh.get("content-type")), errors="replace")
                    except Exception:
                        body = ""
                finally:
                    try:
                        resp.close()
                    except Exception:
                        pass
                return {"status": status, "headers": rh, "body": body}
            if _HAS_REQUESTS:
                sess = _get_session()
                resp = sess.get(url, headers=hdrs, timeout=(min(timeout, 12), timeout),
                                verify=not is_insecure(), allow_redirects=follow_redirects, stream=True)
                try:
                    status = resp.status_code
                    rh = {k.lower(): v for k, v in resp.headers.items()}
                    try:
                        raw = resp.raw.read(256 * 1024, decode_content=True)
                        body = raw.decode(_charset(rh.get("content-type")), errors="replace")
                    except Exception:
                        body = ""
                finally:
                    resp.close()
                return {"status": status, "headers": rh, "body": body}
            else:
                ctx = make_ssl_context()
                req = urllib.request.Request(url, headers=hdrs)
                if not follow_redirects:
                    class _NoRedirect(urllib.request.HTTPRedirectHandler):
                        def redirect_request(self, *a, **k):
                            return None

                    opener = urllib.request.build_opener(_NoRedirect,
                                                         urllib.request.HTTPSHandler(context=ctx))
                    try:
                        resp = opener.open(req, timeout=timeout)
                    except urllib.error.HTTPError as e:
                        rh = {k.lower(): v for k, v in (e.headers.items() if e.headers else [])}
                        try:
                            body = e.read(256 * 1024).decode("utf-8", errors="replace")
                        except Exception:
                            body = ""
                        return {"status": e.code, "headers": rh, "body": body}
                    rh = {k.lower(): v for k, v in resp.info().items()}
                    raw = resp.read(256 * 1024)
                    raw = _decode_urllib_body(raw, resp.info().get("Content-Encoding"))
                    return {"status": resp.status, "headers": rh, "body": raw.decode("utf-8", errors="replace")}
                else:
                    with _urlopen(req, timeout, ctx) as resp:
                        rh = {k.lower(): v for k, v in resp.info().items()}
                        raw = resp.read(256 * 1024)
                        raw = _decode_urllib_body(raw, resp.info().get("Content-Encoding"))
                        return {"status": resp.status, "headers": rh, "body": raw.decode("utf-8", errors="replace")}
        except urllib.error.HTTPError as e:
            rh = {k.lower(): v for k, v in (e.headers.items() if e.headers else [])}
            try:
                body = e.read(256 * 1024).decode("utf-8", errors="replace")
            except Exception:
                body = ""
            return {"status": e.code, "headers": rh, "body": body}
        except Exception:
            time.sleep(min(_backoff(attempt), max(0, deadline - time.time())))
    return None

def get_json(url, **kw):
    kw.setdefault("expect_json", True)
    txt = get_text(url, **kw)
    if not txt:
        return None
    try:
        return _json.loads(txt)
    except Exception:
        return None

def get_status(url, timeout=8, retries=1):
    if _CACHE_ONLY[0]:
        return None
    host = _host_of(url)

    hdrs = dict(_DEFAULT_HEADERS)
    _apply_auth(hdrs, host)
    deadline = time.time() + max(timeout, 1) * max(retries, 1)
    if _HAS_REQUESTS:
        sess = _get_session()
        verify = not is_insecure()
        for attempt in range(retries):
            if time.time() >= deadline:
                return None
            _throttle(host)
            try:
                resp = sess.get(url, headers=hdrs, timeout=(min(timeout, 12), timeout),
                                verify=verify, allow_redirects=True, stream=True)
                code = resp.status_code
                _LAST_STATUS.code = code
                resp.close()
                if code == 429 or code >= 500:
                    time.sleep(min(_backoff(attempt) + 1.0, max(0, deadline - time.time())))
                    continue
                return code
            except requests.exceptions.RequestException:
                time.sleep(min(_backoff(attempt), max(0, deadline - time.time())))
                continue
        return None

    ctx = make_ssl_context()
    for attempt in range(retries):
        if time.time() >= deadline:
            return None
        _throttle(host)
        try:
            req = urllib.request.Request(url, headers=hdrs)
            with _urlopen(req, timeout, ctx) as resp:
                _LAST_STATUS.code = resp.status
                return resp.status
        except urllib.error.HTTPError as e:
            _LAST_STATUS.code = e.code
            if e.code == 429 or e.code >= 500:
                time.sleep(min(_backoff(attempt) + 1.0, max(0, deadline - time.time())))
                continue
            return e.code
        except (urllib.error.URLError, TimeoutError, OSError):
            time.sleep(min(_backoff(attempt), max(0, deadline - time.time())))
        except Exception:
            return None
    return None
