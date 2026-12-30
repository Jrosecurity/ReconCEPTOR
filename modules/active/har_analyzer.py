import hashlib
import json
import re
from urllib.parse import urlsplit, parse_qsl

try:
    from core.i18n import t
except Exception:
    def t(tr, en):
        return tr

from modules.active.analyzer import (
    _STATIC_ASSET, _WAF_BLOCK, _is_soft_block,
    _BODY_404_STRONG, _GENERIC_REDIRECT, _is_api_shape_path, _is_junk_endpoint,
)

from core.js_store import _CHALLENGE_PAGE_RE, _decode_har_bytes, _is_meta_ssrf_host, _iter_har_entries

_PARAM_OK_RE = re.compile(r"^[a-z0-9_\-\[\]\.]{1,60}$")
_CACHE_BUSTER_PARAMS = frozenset({
    "v", "ver", "version", "_", "t", "ts", "time", "hash", "rev", "cb",
    "nocache", "rand", "random", "cachebust", "utm_source", "utm_medium",
    "utm_campaign", "utm_term", "utm_content", "fbclid", "gclid", "msclkid",
})
_ANALYTICS_HOSTS = frozenset({
    "googletagmanager.com", "google-analytics.com", "doubleclick.net",
    "mixpanel.com", "segment.io", "segment.com", "amplitude.com", "hotjar.com",
    "clarity.ms", "sentry.io", "newrelic.com", "nr-data.net", "datadoghq.com",
    "fullstory.com", "intercom.io", "optimizely.com", "cloudflareinsights.com",
})

_API_MIME_RE = re.compile(
    r"(?:^|/)(?:json|graphql|grpc|x-protobuf|protobuf|event-stream|x-ndjson)\b"
    r"|application/(?:[a-z0-9.\-]+\+)?(?:json|xml)\b"
    r"|application/(?:soap\+)?xml\b|text/xml\b",
    re.I,
)
_STATIC_MIME_RE = re.compile(
    r"^(?:image|font|audio|video|model)/"
    r"|(?:^|/)(?:javascript|ecmascript|x-javascript)\b"
    r"|^text/(?:css|javascript)\b"
    r"|application/(?:x-)?(?:javascript|ecmascript|font-woff2?|octet-stream|wasm)\b",
    re.I,
)
_STATIC_PATH_EXT = re.compile(r"\.(?:js|mjs|cjs)(?:[?#]|$)", re.I)
_SVG_XHTML_RE = re.compile(r"image/svg\+xml|application/xhtml\+xml", re.I)
_HTML_MIME_RE = re.compile(r"text/html|application/xhtml", re.I)

_LIVE_STATUS = frozenset({200, 201, 202, 203, 204, 206, 304,
                          400, 401, 403, 405, 409, 415, 422, 500})
_AUTH_LIVE_STATUS = frozenset({400, 401, 403, 405, 409, 415, 422, 500})
_REDIRECT_LIVE = frozenset({301, 302, 303, 307, 308})
_DEAD_STATUS = frozenset({404, 410})
_BLOCKED_STATUS = frozenset({429, 502, 503, 504})

_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_HEXID_RE = re.compile(r"^[0-9a-f]{16,}$", re.I)
_NUMID_RE = re.compile(r"^\d+$")

_PRIORITY = {2: 5, 4: 4, 5: 3, 3: 2, 0: 1}


def _san(x):
    s = str(x) if x is not None else ""
    return s.replace("|", "%7C").replace("\n", " ").replace("\r", " ").strip()


def _is_api_mime(mime):
    m = mime or ""
    if _SVG_XHTML_RE.search(m):
        return False
    return bool(_API_MIME_RE.search(m))


def _host_of(url):
    try:
        h = (urlsplit(url).hostname or "").lower().rstrip(".")
    except Exception:
        h = ""
    return h


def _no_query(url):
    try:
        p = urlsplit(url)
        host = (p.hostname or "").lower().rstrip(".")
        if not host:
            return url.split("?", 1)[0].split("#", 1)[0], "/"
        if ":" in host:
            host = f"[{host}]:{p.port}" if p.port else f"[{host}]"
        elif p.port:
            host = f"{host}:{p.port}"
        path = p.path or "/"
        scheme = (p.scheme or "https").lower()
        return f"{scheme}://{host}{path}", path
    except Exception:
        return url.split("?", 1)[0].split("#", 1)[0], "/"


def _tpl_path(path):
    out = []
    for seg in (path or "/").split("/"):
        if seg and (_NUMID_RE.match(seg) or _UUID_RE.match(seg) or _HEXID_RE.match(seg)):
            out.append("{id}")
        else:
            out.append(seg)
    return "/".join(out)


def _status_rank(status):
    if 200 <= status < 300:
        return _PRIORITY.get(2, 0)
    if status in (401, 403):
        return _PRIORITY.get(4, 0)
    if status in (405, 422, 400, 409, 415):
        return _PRIORITY.get(5, 0)
    if status == 500:
        return _PRIORITY.get(3, 0)
    if status == 304:
        return _PRIORITY.get(0, 0)
    return 0


def _says_not_found(body):
    """A 200 whose own error field says "not found"; the same words inside listed data do not count."""
    def bad(x):
        return isinstance(x, str) and re.search(r"no route|not found|does not exist", x[:300], re.I)
    try:
        obj = json.loads(body)
    except (ValueError, RecursionError):
        return bool(bad(body[:1500]))
    if not isinstance(obj, dict):
        return bool(bad(obj))
    top = [v for k, v in obj.items() if str(k).lower() not in ("title", "name", "description")]
    top += [w for v in top if isinstance(v, dict) for w in v.values()]
    return len(obj) <= 6 and any(bad(v) for v in top)


class HarTrafficAnalyzer:

    def __init__(self, domain, datastore, scope_check, wildcard_scope=False):
        self.domain = (domain or "").lower()
        self.ds = datastore
        self.scope_check = scope_check
        self.wildcard_scope = wildcard_scope
        self._session_hashes = set()
        self._live_map = {}
        self._blocked_seen = set()
        self.stats = {
            "live_eps": 0, "blocked_eps": 0, "params": 0,
            "subdomains": 0, "oos_dropped": 0, "static_skipped": 0,
            "dead_skipped": 0, "entries": 0,
        }

    def _is_analytics_host(self, host):
        return any(host == d or host.endswith("." + d) for d in _ANALYTICS_HOSTS)

    def _record_session_tokens(self, req_hdrs, resp_hdrs):
        for k in ("authorization", "cookie", "x-csrf-token", "x-xsrf-token", "x-api-key"):
            v = req_hdrs.get(k, "")
            if v:
                for tok in re.findall(r"[A-Za-z0-9_\-\.=]{16,}", v):
                    self._session_hashes.add(
                        hashlib.sha256(tok.encode("utf-8", "replace")).hexdigest())
        sc = resp_hdrs.get("set-cookie", "")
        if sc:
            for tok in re.findall(r"[A-Za-z0-9_\-\.=]{16,}", sc):
                self._session_hashes.add(
                    hashlib.sha256(tok.encode("utf-8", "replace")).hexdigest())

    def _extract_request_params(self, url, req):
        parts = urlsplit(url)
        names = []
        try:
            for k, _v in parse_qsl(parts.query, keep_blank_values=True):
                names.append(k)
        except Exception:
            pass
        pd = req.get("postData") or {}
        if isinstance(pd, dict):
            for p in (pd.get("params") or []):
                if isinstance(p, dict) and p.get("name"):
                    names.append(p.get("name"))
            txt = pd.get("text")
            mt = (pd.get("mimeType") or "").lower()
            if txt and "json" in mt:
                try:
                    obj = json.loads(txt)
                    names.extend(self._json_keys(obj, depth=0))
                except Exception:
                    pass
            elif txt and "x-www-form-urlencoded" in mt:
                try:
                    for k, _v in parse_qsl(txt, keep_blank_values=True):
                        names.append(k)
                except Exception:
                    pass
        for name in names:
            clean = str(name).lstrip("$").strip().lower()
            if clean in _CACHE_BUSTER_PARAMS:
                continue
            if _PARAM_OK_RE.match(clean):
                if self.ds.add("parameter", clean, "har_request"):
                    self.stats["params"] += 1

    def _json_keys(self, obj, depth=0, acc=None):
        if acc is None:
            acc = []
        if depth > 4 or len(acc) > 50:
            return acc
        if isinstance(obj, dict):
            for k, v in obj.items():
                acc.append(k)
                if len(acc) > 50:
                    break
                self._json_keys(v, depth + 1, acc)
        elif isinstance(obj, list):
            for it in obj[:10]:
                self._json_keys(it, depth + 1, acc)
        return acc

    def _is_blocked(self, status, mime, resp_hdrs, body):
        if status in _BLOCKED_STATUS:
            return True
        cfm = (resp_hdrs.get("cf-mitigated", "") or "").lower()
        if "challenge" in cfm:
            return True
        if resp_hdrs.get("x-sucuri-block"):
            return True
        if body and not _is_api_mime(mime) and (
                _CHALLENGE_PAGE_RE.search(body[:4000]) or _WAF_BLOCK.search(body[:4000])
                or _is_soft_block(body)):
            return True
        return False

    def _has_api_signal(self, method, mime, req_hdrs, resource_type, path):
        if _is_api_mime(mime):
            return True
        if (resource_type or "").lower() in ("xhr", "fetch"):
            return True
        if req_hdrs.get("x-requested-with"):
            return True
        if method in ("POST", "PUT", "PATCH", "DELETE"):
            return True
        if _is_api_shape_path(path):
            return True
        return False

    def _classify_endpoint(self, url, host, method, status, mime, req_hdrs,
                           resp_hdrs, body, resource_type):
        full, path = _no_query(url)
        if full.startswith(("ws://", "wss://")):
            if status in (0, 101, 200):         # some browsers leave the status of a socket empty
                self._live_map[(host, method, _tpl_path(path))] = (5, 101, path, full)
            return
        if _STATIC_ASSET.search(path) or _STATIC_PATH_EXT.search(path) \
                or _STATIC_MIME_RE.search(mime or ""):
            self.stats["static_skipped"] += 1
            return
        if method == "OPTIONS":
            return
        if _is_junk_endpoint(path):
            return

        if self._is_blocked(status, mime, resp_hdrs, body):
            bkey = (host, method, _tpl_path(path))
            if bkey not in self._blocked_seen:
                self._blocked_seen.add(bkey)
                self.ds.add("meta",
                            f"js_blocked_endpoint={_san(path)}|{_san(host)}|"
                            f"[har:{method}] {_san(full)}", "har_verify")
                self.stats["blocked_eps"] += 1
            return

        if status in _DEAD_STATUS:
            self.stats["dead_skipped"] += 1
            return
        if status in _REDIRECT_LIVE:
            loc = resp_hdrs.get("location", "")
            try:
                _lp = urlsplit(loc).path if loc else ""
            except Exception:
                _lp = loc
            if not loc or _lp in ("", "/") or _GENERIC_REDIRECT.search(_lp) \
                    or _host_of(loc) not in ("", host):
                self.stats["dead_skipped"] += 1
                return
        elif 300 <= status < 400 and status != 304:
            self.stats["dead_skipped"] += 1
            return
        if status not in _LIVE_STATUS and status not in _REDIRECT_LIVE:
            return

        is_html_shell = bool(_HTML_MIME_RE.search(mime or "")) and not _is_api_mime(mime)
        if 200 <= status < 300 and is_html_shell:
            if body and _BODY_404_STRONG.search(body[:2000]):
                self.stats["dead_skipped"] += 1
            return
        if status in (200, 201, 202, 203, 204, 206) and body and _BODY_404_STRONG.search(body[:1500]) \
                and _is_api_mime(mime):
            if _says_not_found(body):
                self.stats["dead_skipped"] += 1
                return

        _sig = self._has_api_signal(method, mime, req_hdrs, resource_type, path)
        if is_html_shell and not _sig:
            return
        if status not in _AUTH_LIVE_STATUS and not _sig:
            return

        tpl = _tpl_path(path)
        key = (host, method, tpl)
        rank = _status_rank(status)
        prev = self._live_map.get(key)
        if prev is None or rank > prev[0]:
            self._live_map[key] = (rank, status, path, full)

    def consume(self, url, host, method, status, mime, req, resp_hdrs, body, resource_type=""):
        self.stats["entries"] += 1
        if not host or not self.scope_check(host) or _is_meta_ssrf_host(host):
            self.stats["oos_dropped"] += 1
            return
        if self.wildcard_scope and self._is_analytics_host(host):
            return
        req_hdrs = {
            (h.get("name") or "").lower(): (h.get("value") or "")
            for h in (req.get("headers") or []) if isinstance(h, dict)
        }
        self._record_session_tokens(req_hdrs, resp_hdrs)
        if status > 0:
            if self.ds.add("subdomain", host, "js_har_file"):
                self.stats["subdomains"] += 1
        _pfull, _ppath = _no_query(url)
        if not (_STATIC_ASSET.search(_ppath) or _STATIC_PATH_EXT.search(_ppath)
                or _STATIC_MIME_RE.search(mime or "") or _is_junk_endpoint(_ppath)):
            self._extract_request_params(url, req)
        self._classify_endpoint(url, host, method, status, mime, req_hdrs,
                                resp_hdrs, body, resource_type)

    def _answers_everything(self):
        """Observed addresses whose host gives a made-up name the same answer: seeing 200 or 401 there proves nothing.
        An answer that has changed since the recording (the browser was logged in, this scan is not) decides nothing."""
        from concurrent.futures import ThreadPoolExecutor
        from core.url_constructor import hands_off
        from modules.active.analyzer import _judge_url, make_judge
        judge = make_judge(self.ds)

        def same(item):
            (_host, method, _tpl), (_rank, status, _path, full) = item
            if method != "GET" or not full.startswith("http") or hands_off(full):
                return None
            r = _judge_url(judge, full)
            return item[0] if r["kind"] == "same" and r["status"] == status else None
        with ThreadPoolExecutor(8) as pool:
            return {k for k in pool.map(same, list(self._live_map.items())) if k}

    def flush(self, verify=False):
        for key in self._answers_everything() if verify else ():
            full = self._live_map.pop(key)[3]
            self.stats["same_answer"] = self.stats.get("same_answer", 0) + 1
            self.ds.add("meta", f"browser_request=GET|{_san(full)}|{_san(full)}|", "har_verify")     # js_verify lists it with the reason
        for (host, method, _tpl), (_rank, status, path, full) in self._live_map.items():
            self.ds.add("meta",
                        f"js_live={_san(host)}|{status}|{_san(path)}|"
                        f"[har:{method}] {_san(full)}", "har_verify")
            self.stats["live_eps"] += 1

    def finalize(self, verify=False):
        self.flush(verify)
        return {
            "stats": dict(self.stats),
            "summary": t(
                f"HAR offline gözlem: {self.stats['live_eps']} canlı API, "
                f"{self.stats['blocked_eps']} bloklu, {self.stats['params']} parametre, "
                f"{self.stats['subdomains']} subdomain",
                f"HAR offline observation: {self.stats['live_eps']} live API, "
                f"{self.stats['blocked_eps']} blocked, {self.stats['params']} params, "
                f"{self.stats['subdomains']} subdomains"),
        }


def analyze_har_file(har_path, domain, datastore, scope_check, wildcard_scope=False, verify=False):
    entries = _iter_har_entries(har_path)
    an = HarTrafficAnalyzer(domain, datastore, scope_check, wildcard_scope)
    for e in entries:
        if not isinstance(e, dict):
            continue
        req = e.get("request") or {}
        resp = e.get("response") or {}
        url = req.get("url") or ""
        if not url:
            continue
        try:
            _scheme = (urlsplit(url).scheme or "").lower()
        except Exception:
            _scheme = ""
        if _scheme not in ("http", "https", "ws", "wss"):
            continue
        method = (req.get("method") or "GET").upper()
        try:
            status = int(resp.get("status") or 0)
        except Exception:
            status = 0
        content = resp.get("content") or {}
        mime = (content.get("mimeType") or "").lower()
        body = content.get("text") or ""
        resp_hdrs = {
            (h.get("name") or "").lower(): (h.get("value") or "")
            for h in (resp.get("headers") or []) if isinstance(h, dict)
        }
        if not mime:
            mime = (resp_hdrs.get("content-type") or "").lower()
        if (content.get("encoding") or "").lower() == "base64" and body:
            _is_text = (not mime) or _HTML_MIME_RE.search(mime) or _is_api_mime(mime) \
                or mime.startswith("text/") or "xml" in mime
            if _is_text:
                try:
                    import base64 as _b64h
                    _t = "".join(body.split())
                    if len(_t) <= 12_000_000:
                        _raw = _b64h.b64decode(_t + "=" * (-len(_t) % 4))
                        body = _decode_har_bytes(_raw)[:65536]
                    else:
                        body = ""
                except Exception:
                    body = ""
            else:
                body = ""
        rtype = (e.get("_resourceType") or e.get("_resourcetype") or "").lower()
        host = _host_of(url)
        an.consume(url, host, method, status, mime, req, resp_hdrs, body, rtype)
    return an.finalize(verify)
