
import time
import random
import threading
import gzip
import zlib
import socket
import os
import hashlib
import shutil
import json as _json
import urllib.request
import urllib.error

from core.ssl_context import make_ssl_context, is_insecure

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
    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) ReconCEPTOR/1.3.1",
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
        _DEFAULT_HEADERS["User-Agent"] = "Mozilla/5.0 (X11; Linux x86_64) ReconCEPTOR/1.3.1"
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
    if not auth_active() or not _host_in_auth_scope(host):
        return {}
    return dict(_AUTH_HEADERS)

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
            and not (k.lower() == "user-agent" and v != _expl_ua)}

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
        cur_u = _urljoin(cur_u, loc)
        if not _host_in_auth_scope(_host_of(cur_u)):
            _strip = _auth_header_names_lower()
            cur_h = {k: v for k, v in cur_h.items() if k.lower() not in _strip}
    return r

def _urllib_follow_safe(url, headers, ctx, timeout, max_hops=6):
    from urllib.parse import urljoin as _urljoin

    class _NoRedir(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None

    opener = urllib.request.build_opener(_NoRedir, urllib.request.HTTPSHandler(context=ctx))
    cur_u, cur_h = url, dict(headers)
    for _hop in range(max_hops):
        req = urllib.request.Request(cur_u, headers=cur_h)
        try:
            resp = opener.open(req, timeout=timeout)
            rh = {k.lower(): v for k, v in resp.info().items()}
            raw = resp.read(256 * 1024)
            raw = _decode_urllib_body(raw, resp.info().get("Content-Encoding"))
            return {"status": resp.status, "headers": rh, "body": raw.decode("utf-8", errors="replace")}
        except urllib.error.HTTPError as e:
            if e.code in (301, 302, 303, 307, 308):
                loc = e.headers.get("Location") if e.headers else None
                if not loc:
                    rh = {k.lower(): v for k, v in (e.headers.items() if e.headers else [])}
                    try:
                        body = e.read(256 * 1024).decode("utf-8", errors="replace")
                    except Exception:
                        body = ""
                    return {"status": e.code, "headers": rh, "body": body}
                cur_u = _urljoin(cur_u, loc)
                if not _host_in_auth_scope(_host_of(cur_u)):
                    _strip = _auth_header_names_lower()
                    cur_h = {k: v for k, v in cur_h.items() if k.lower() not in _strip}
                continue
            raise
    return None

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
                if self.should_strip_auth(response.request.url, prepared_request.url):
                    strip = _auth_header_names_lower()
                    for name in list(prepared_request.headers.keys()):
                        if name.lower() in strip:
                            del prepared_request.headers[name]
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
             max_bytes=None, use_cache=False, error_page=False) -> str | None:
    """`error_page`: also return the body of a 401/403/404 answer (last_fetch_status() tells which)."""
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
    hdrs = dict(_DEFAULT_HEADERS)
    host = _host_of(url)
    _apply_auth(hdrs, host)
    if headers:
        hdrs.update(headers)

    deadline = time.time() + (timeout * retries) + 6

    if impersonation_active() and not _host_overridden(host):
        fn = _get_curlcffi
    elif _HAS_REQUESTS:
        fn = _get_requests
    else:
        fn = _get_urllib
    _res = fn(url, host, timeout, retries, hdrs, expect_json, deadline, cap, _ERROR_PAGES if error_page else ())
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
            if code in (400, 401, 403, 404, 410) and code not in keep:
                return None
            if code == 429 or code >= 500:
                time.sleep(min(_backoff(attempt) + 1.0, max(0, deadline - time.time())))
                continue
            if code >= 400 and code not in keep:
                return None
            try:

                raw = resp.raw.read(cap, decode_content=True)
                text = raw.decode(resp.encoding or "utf-8", errors="replace")
            except Exception:
                return None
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

        if not auth_active():
            return sess.get(u, headers=h, timeout=timeout, verify=verify,
                            allow_redirects=True, stream=True, impersonate=_IMPERSONATE)

        from urllib.parse import urljoin as _urljoin
        cur_u, cur_h = u, h
        r = None
        for _hop in range(6):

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
            cur_u = _urljoin(cur_u, loc)
            if not _host_in_auth_scope(_host_of(cur_u)):
                _strip = _auth_header_names_lower()
                cur_h = {k: v for k, v in cur_h.items() if k.lower() not in _strip}
        return r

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
            if code in (400, 401, 403, 404, 410) and code not in keep:
                return None
            if code == 429 or code >= 500:
                time.sleep(min(_backoff(attempt) + 1.0, max(0, deadline - time.time())))
                continue
            if code >= 400 and code not in keep:
                return None
            try:
                chunks, total = [], 0
                for ch in resp.iter_content(chunk_size=65536):
                    if not ch:
                        continue
                    chunks.append(ch)
                    total += len(ch)
                    if total >= cap:
                        break
                raw = b"".join(chunks)[:cap]
                enc = getattr(resp, "encoding", None) or "utf-8"
                text = raw.decode(enc, errors="replace")
            except Exception:
                return None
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
    ctx = make_ssl_context()
    for attempt in range(retries):
        if time.time() >= deadline:
            return None
        _throttle(host)
        try:
            req = urllib.request.Request(url, headers=hdrs)
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                raw = resp.read(cap)

                raw = _decode_urllib_body(raw, resp.info().get("Content-Encoding"))
                text = raw.decode("utf-8", errors="replace")
            if _complete(text, expect_json):
                return text
            time.sleep(min(_backoff(attempt), max(0, deadline - time.time())))
        except urllib.error.HTTPError as e:
            if e.code in keep:
                _LAST_STATUS.code, _LAST_STATUS.url = e.code, e.url
                try:
                    return _decode_urllib_body(e.read(cap), e.headers.get("Content-Encoding")).decode("utf-8", errors="replace") or None
                except Exception:
                    return None
            if e.code in (400, 401, 403, 404, 410):
                return None
            time.sleep(min(_backoff(attempt) + 1.0, max(0, deadline - time.time())))
        except (urllib.error.URLError, TimeoutError, OSError):
            time.sleep(min(_backoff(attempt), max(0, deadline - time.time())))
        except Exception:
            time.sleep(min(_backoff(attempt), max(0, deadline - time.time())))
    return None

def get_response(url, timeout=8, retries=1, headers=None, follow_redirects=False):
    if _CACHE_ONLY[0]:
        return None
    hdrs = dict(_DEFAULT_HEADERS)
    host = _host_of(url)
    _apply_auth(hdrs, host)
    if headers:
        hdrs.update(headers)
    deadline = time.time() + (timeout * retries) + 6
    for attempt in range(retries):
        if time.time() >= deadline:
            return None
        _throttle(host)
        try:
            if impersonation_active() and not _host_overridden(host):

                _cc_h = _cc_strip_headers(hdrs)
                if follow_redirects and auth_active():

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
                        for ch in resp.iter_content(chunk_size=65536):
                            if not ch:
                                continue
                            chunks.append(ch); total += len(ch)
                            if total >= 256 * 1024:
                                break
                        body = b"".join(chunks)[:256 * 1024].decode(
                            getattr(resp, "encoding", None) or "utf-8", errors="replace")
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
                        body = raw.decode(resp.encoding or "utf-8", errors="replace")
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
                    if auth_active():

                        return _urllib_follow_safe(url, hdrs, ctx, timeout)
                    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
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
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                return resp.status
        except urllib.error.HTTPError as e:
            return e.code
        except (urllib.error.URLError, TimeoutError, OSError):
            time.sleep(min(_backoff(attempt), max(0, deadline - time.time())))
        except Exception:
            return None
    return None
