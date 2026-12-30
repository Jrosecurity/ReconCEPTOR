
import re
import json as _json
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse, parse_qs

from core.http_client import get_text, get_json
from core.normalizer import safe_urlparse
from core.url_constructor import destructive
from core.i18n import t

_NOISE_EXT = re.compile(
    r"\.(?:jpg|jpeg|png|gif|svg|webp|ico|bmp|tiff|css|scss|less|woff2?|ttf|eot|otf|"
    r"mp4|webm|mp3|wav|avi|mov|flv|pdf|docx?|xlsx?|pptx?)(?:\?|$)", re.I)

_HOT_EXT = re.compile(
    r"\.(?:json|xml|yaml|yml|bak|old|orig|save|swp|backup|sql|db|sqlite|zip|tar|gz|tgz|"
    r"7z|rar|env|config|conf|ini|log|txt|csv|git|htaccess|htpasswd|key|pem|crt|p12|pfx)(?:\?|$)",
    re.I)

_HOT_PATH = re.compile(
    r"/(?:api|graphql|admin|internal|debug|dev|test|staging|backup|old|legacy|private|"
    r"secret|config|setup|install|actuator|swagger|redoc|openapi|\.well-known|"
    r"phpmyadmin|wp-admin|wp-json|v[0-9]+)(?:/|$|\?)", re.I)

_HOT_PARAMS = {
    "redirect", "redirect_url", "redirect_uri", "url", "next", "return", "returnurl",
    "return_url", "goto", "dest", "destination", "continue", "callback", "callback_url",
    "file", "filename", "path", "filepath", "page", "template", "load", "include",
    "id", "user", "userid", "user_id", "account", "uid", "doc", "document", "download",
    "cmd", "exec", "command", "query", "q", "search", "debug", "test", "admin",
    "token", "api_key", "apikey", "key", "secret", "auth", "access_token", "jwt",
    "data", "xml", "json", "target", "host", "domain", "ip", "port", "proxy", "fetch",
}

_MAX_URLS = 5000
_MAX_LIVENESS = 150

def _fetch_wayback(domain, timeout=25):
    urls = []
    try:
        url = (f"https://web.archive.org/cdx/search/cdx?url=*.{domain}/*"
               f"&output=json&fl=original&collapse=urlkey&limit=8000")
        data = get_json(url, timeout=timeout, retries=2)
        if isinstance(data, list):
            for row in data[1:]:
                if row and isinstance(row, list) and row[0]:
                    urls.append(row[0])
    except Exception:
        pass
    return urls

def _fetch_otx(domain, timeout=20):
    urls = []
    try:
        import modules.passive.sources as _src
        _otxk = getattr(_src, "_OTX_KEY", None)
    except Exception:
        _otxk = None
    _hdr = {"X-OTX-API-KEY": _otxk} if _otxk else None
    _to = (30 if _otxk else timeout)
    try:
        for page in (1, 2):
            raw = get_text(f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/url_list"
                           f"?limit=500&page={page}", timeout=_to, retries=1, expect_json=True,
                           headers=_hdr)
            if not raw:
                break
            data = _json.loads(raw)
            rows = data.get("url_list", []) or []
            for r in rows:
                u = r.get("url")
                if u:
                    urls.append(u)
            if not data.get("has_next"):
                break
    except Exception:
        pass
    return urls

def _fetch_urlscan(domain, timeout=20):
    urls = []
    try:
        raw = get_text(f"https://urlscan.io/api/v1/search/?q=domain:{domain}&size=1000",
                       timeout=timeout, retries=1, expect_json=True)
        if not raw:
            return urls
        data = _json.loads(raw)
        for res in (data.get("results", []) or []):
            u = (res.get("page", {}) or {}).get("url") or (res.get("task") or {}).get("url")
            if u:
                urls.append(u)
    except Exception:
        pass
    return urls

def _dedupe_key(url):
    try:
        pr = urlparse(url)
        params = ",".join(sorted(parse_qs(pr.query).keys()))
        return f"{pr.netloc.lower()}{pr.path.lower()}?{params}"
    except Exception:
        return url.lower()

def _interesting(url):
    return bool(_HOT_EXT.search(url) or _HOT_PATH.search(url))

def mine_historical(domain, datastore, progress, scope_check=None,
                    do_liveness=True, threads=10):
    from core.runner import reset_skip
    reset_skip()
    result = {"urls": 0, "params": 0, "interesting": 0, "live": 0}

    def _info(msg):
        try:
            progress.info(msg)
        except Exception:
            pass

    raw_urls = []
    for name, fn in (("wayback", _fetch_wayback), ("otx", _fetch_otx), ("urlscan", _fetch_urlscan)):
        try:
            got = fn(domain)
        except Exception:
            got = []
        if got:
            _info(f"historical: {name} → {len(got)} URL")
        raw_urls.extend(got)

    if not raw_urls:
        _info(t("historical: geçmiş URL bulunamadı", "historical: no past URLs found"))
        return result

    seen = set()
    kept = []
    for u in raw_urls:
        if not u or not u.startswith(("http://", "https://")):
            continue
        if _NOISE_EXT.search(u):
            continue

        host = (safe_urlparse(u).hostname or "")
        if not host:
            continue
        if scope_check and not scope_check(host):
            continue
        if "@" in safe_urlparse(u).netloc:
            continue
        k = _dedupe_key(u)
        if k in seen:
            continue
        seen.add(k)
        kept.append((u, _interesting(u)))
        if len(kept) >= _MAX_URLS:
            break

    interesting_urls = []
    for u, is_int in kept:
        datastore.add("url", u, "historical")
        result["urls"] += 1
        if is_int:
            interesting_urls.append(u)
            result["interesting"] += 1

        try:
            qs = parse_qs(urlparse(u).query)
        except Exception:
            qs = {}
        for pname in qs:
            if not pname or len(pname) > 64:
                continue
            datastore.add("parameter", pname, "historical")
            datastore.add("meta", f"param_url={pname}:{u}", "historical")
            result["params"] += 1

            if pname.lower() in _HOT_PARAMS:
                datastore.add("meta", f"param_hint={pname}:historical-hot:{u}", "historical")

    _info(t(f"historical: {result['urls']} URL, {result['params']} parametre, {result['interesting']} ilginç endpoint", f"historical: {result['urls']} URLs, {result['params']} params, {result['interesting']} interesting endpoints"))

    # Leftover files and hot parameters first: the order of the archive says nothing.
    interesting_urls.sort(key=lambda u: (not _HOT_EXT.search(u), "?" not in u))
    if do_liveness and interesting_urls:
        from core.runner import skip_requested

        from modules.active.analyzer import _probe_sig, _is_live_ep
        import threading as _th
        import os as _os
        targets = [u for u in interesting_urls if not destructive(u)]       # ?action=delete&id=5 may still work
        if len(targets) < len(interesting_urls):
            _info(t(f"historical: {len(interesting_urls) - len(targets)} URL silme/çıkış işlemi çağrıştırıyor → istek atılmadı (URL listesinde)",
                    f"historical: {len(interesting_urls) - len(targets)} URLs look like delete/logout actions → not requested (see the URL list)"))
        if len(targets) > _MAX_LIVENESS:
            _info(t(f"historical: {len(targets)} URL'den ilk {_MAX_LIVENESS} tanesi kontrol edilecek",
                    f"historical: only the first {_MAX_LIVENESS} of {len(targets)} URLs are checked"))
        targets = targets[:_MAX_LIVENESS]
        _info(t(f"historical: {len(targets)} ilginç endpoint canlılık için kontrol ediliyor (soft-404 korumalı)...", f"historical: checking {len(targets)} interesting endpoints for liveness (soft-404 safe)..."))

        _baselines = {}
        _bl_lock = _th.Lock()

        def _get_baseline(host, scheme):

            _key = f"{scheme}://{host}"
            with _bl_lock:
                if _key in _baselines:
                    return _baselines[_key]
            bl = None
            for _wait in (8, 15, 15):           # without it no URL of this host can be judged
                bl = bl or _probe_sig(f"{scheme}://{host}/zz9{_os.urandom(6).hex()}-notfound", timeout=_wait)
            with _bl_lock:
                _baselines[_key] = bl = _baselines.get(_key) or bl
            return bl

        def _check(u):
            if skip_requested():
                return None
            try:
                _pr = safe_urlparse(u)
                host = _pr.netloc           # with its port: another port is another server
                if not _pr.hostname or "@" in host:
                    return None
                bl = _get_baseline(host, _pr.scheme or "https")
                if bl is None:
                    return None
                sig = _probe_sig(u, timeout=8)
                if sig and _is_live_ep(sig, bl):
                    return (u, sig.get("status", 200))
            except Exception:
                pass
            return None

        with ThreadPoolExecutor(max_workers=max(2, min(threads, len(targets)))) as pool:
            for fut in as_completed([pool.submit(_check, u) for u in targets]):
                if skip_requested():
                    break
                res = fut.result()
                if res:
                    u, st = res

                    path = (safe_urlparse(u).path or "/").lstrip("/").replace("|", "%7C")
                    _u_safe = u.replace("|", "%7C")
                    datastore.add("meta", f"discovery={path}|{_u_safe}|{st}", "historical")
                    result["live"] += 1

        if result["live"]:
            _info(t(f"historical: {result['live']} UNUTULMUŞ endpoint HÂLÂ CANLI (discovery'ye eklendi)", f"historical: {result['live']} FORGOTTEN endpoints STILL LIVE (added to discovery)"))

    return result
