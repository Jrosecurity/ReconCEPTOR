
import re
import random
import string
import concurrent.futures
import threading
from urllib.parse import urlparse, urlencode, parse_qsl, urlunparse
from core.i18n import t

from core.http_client import get_response
from core.normalizer import safe_urlparse, safe_host
from core.url_constructor import destructive
from core.runner import skip_requested, reset_skip

_progress = None
def _info(m):
    try:
        if _progress: _progress.info(m)
    except Exception: pass

_STATIC_EXT = ["css", "js", "png", "jpg", "gif", "svg", "ico", "woff", "woff2",
               "ttf", "json", "txt", "pdf", "webp", "bmp", "eot", "otf"]

_DELIMITERS = [";", "%3B", "%0A", "%00", "%23", "%09", "%20", "?", "#", "!", "%2F", "/"]

# "RefreshHit from cloudfront" is a hit as well
_HIT_PATTERNS = {
    "x-cache": re.compile(r"hit\b", re.I),
    "cf-cache-status": re.compile(r"hit\b", re.I),
    "x-cache-status": re.compile(r"hit\b", re.I),
    "x-drupal-cache": re.compile(r"hit\b", re.I),
    "x-proxy-cache": re.compile(r"hit\b", re.I),
    "cache": re.compile(r"hit\b", re.I),
    "x-vercel-cache": re.compile(r"hit\b", re.I),
}

_CDN_HINT = re.compile(r"cloudflare|cf-ray|akamai|fastly|x-served-by|cloudfront|"
                       r"x-amz-cf|varnish|x-cache|sucuri|stackpath|bunnycdn|vercel", re.I)

def _rand(n=10):
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=n))

def is_cached(headers):
    if not headers:
        return False, ""
    h = {k.lower(): str(v) for k, v in headers.items()}
    for hdr, pat in _HIT_PATTERNS.items():
        if hdr in h and pat.search(h[hdr]):
            return True, f"{hdr}: {h[hdr]}"

    age = h.get("age", "")
    if age.isdigit() and int(age) > 0:
        return True, f"age: {age}"
    return False, ""

def cache_backed(headers):
    if not headers:
        return False
    blob = " ".join(f"{k}:{v}" for k, v in headers.items())
    return bool(_CDN_HINT.search(blob))

def wcd_variants(url):
    p = safe_urlparse(url)
    if not p.scheme or not p.netloc:
        return []
    path = p.path or "/"
    if path.endswith("/"):
        path = path[:-1] or "/"
    base = f"{p.scheme}://{p.netloc}{path}"
    q = ("?" + p.query) if p.query else ""
    out = []
    marker = _rand(6)

    for ext in _STATIC_EXT[:6]:
        fake = f"{marker}.{ext}"

        out.append((f"{base}.{ext}{q}", f"static-suffix .{ext}"))

        out.append((f"{base}/{fake}{q}", f"path-segment /{fake}"))

        for d in _DELIMITERS[:6]:
            out.append((f"{base}{d}{fake}{q}", f"delimiter '{d}' + .{ext}"))
    return out

def _looks_error(status, body):
    if status is None or status >= 400:
        return True
    b = (body or "")[:3000]
    low = b.lower()

    tm = re.search(r"<title[^>]*>(.*?)</title>", low, re.S)
    title = tm.group(1) if tm else ""
    if any(k in title for k in ("not found", "404", "403", "forbidden", "error", "access denied")):
        return True

    if len(b) < 512 and any(k in low for k in ("not found", "forbidden", "access denied", "error occurred")):
        return True
    return False

def _content_type(headers):
    return (headers or {}).get("content-type", "").lower()

def _similar(a, b):
    if not a or not b:
        return False
    la, lb = len(a), len(b)
    if min(la, lb) == 0:
        return False
    ratio = min(la, lb) / max(la, lb)
    if ratio < 0.5:
        return False

    wa = set(re.findall(r"[a-zA-Z]{4,}", a[:8000]))
    wb = set(re.findall(r"[a-zA-Z]{4,}", b[:8000]))
    if not wa or not wb:
        return ratio > 0.85
    overlap = len(wa & wb) / max(1, len(wa | wb))
    return overlap > 0.6

def _near_identical(a, b):
    if not a or not b:
        return False
    la, lb = len(a), len(b)
    if max(la, lb) == 0 or (min(la, lb) / max(la, lb)) < 0.90:
        return False
    wa = set(re.findall(r"[a-zA-Z]{4,}", a[:8000]))
    wb = set(re.findall(r"[a-zA-Z]{4,}", b[:8000]))
    if not wa or not wb:
        return (min(la, lb) / max(la, lb)) > 0.98
    return len(wa & wb) / max(1, len(wa | wb)) > 0.90

_WCD_BASELINE = {}
_WCD_BL_LOCK = threading.Lock()

def _wcd_baseline(url, timeout):
    """Text of the answer to a made-up name, None: made-up names are refused, False: no answer, nothing can be judged"""
    p = safe_urlparse(url)
    host = p.netloc.lower()
    with _WCD_BL_LOCK:
        if host in _WCD_BASELINE:
            return _WCD_BASELINE[host]
    body = False
    for wait in (timeout, 15, 15):
        try:
            rnd = f"{p.scheme}://{p.netloc}/zz9{_rand(8)}-wcdbaseline"
            r = get_response(rnd, timeout=wait, retries=1, follow_redirects=False)
        except Exception:
            r = None
        if r:
            body = None if _looks_error(r["status"], r["body"]) else r["body"]
            break
    with _WCD_BL_LOCK:
        _WCD_BASELINE[host] = body
    return body

def probe_wcd(url, timeout=8):
    result = {"finding": None, "waf_blocked": False, "tested": 0}

    base_resp = get_response(url, timeout=timeout, retries=1, follow_redirects=False)
    if not base_resp or _looks_error(base_resp["status"], base_resp["body"]):
        return result
    base_cached, _ = is_cached(base_resp["headers"])
    if base_cached:
        return result
    base_body = base_resp["body"]
    base_ct = _content_type(base_resp["headers"])

    if any(t in base_ct for t in ("text/css", "javascript", "image/", "font/")):
        return result

    _bl_body = _wcd_baseline(url, timeout)
    if _bl_body is False or _bl_body is not None and _near_identical(base_body, _bl_body):
        return result

    waf_hits = 0
    for variant_url, tech in wcd_variants(url):
        if skip_requested():
            break
        result["tested"] += 1
        r1 = get_response(variant_url, timeout=timeout, retries=1, follow_redirects=False)
        if not r1:
            continue

        if r1["status"] in (403, 406, 501) and base_resp["status"] == 200:
            waf_hits += 1
            continue

        if _looks_error(r1["status"], r1["body"]):
            continue

        ct = _content_type(r1["headers"])
        if any(t in ct for t in ("text/css", "javascript", "image/", "font/")):
            continue

        if not _similar(base_body, r1["body"]):
            continue

        r2 = get_response(variant_url, timeout=timeout, retries=1, follow_redirects=False)
        cached, evidence = is_cached((r2 or {}).get("headers", {}))
        if cached and r2 and _similar(base_body, r2["body"]):
            result["finding"] = {
                "url": variant_url, "technique": tech, "evidence": evidence,
                "base": url, "status": r1["status"], "content_type": ct,
            }
            return result
    if waf_hits >= 3 and result["tested"] > 0:
        result["waf_blocked"] = True
    return result

_UNKEYED_HEADERS = [
    "X-Forwarded-Host", "X-Forwarded-Scheme", "X-Forwarded-Proto", "X-Forwarded-Port",
    "X-Host", "X-Forwarded-Server", "X-HTTP-Host-Override", "Forwarded",
    "X-Original-URL", "X-Rewrite-URL",
]

def _add_cache_buster(url, marker):
    p = safe_urlparse(url)
    q = dict(parse_qsl(p.query))
    q["cb"] = marker
    return urlunparse((p.scheme, p.netloc, p.path or "/", p.params, urlencode(q), ""))

def probe_poisoning(url, timeout=8):
    result = {"finding": None, "tested": 0}
    marker = _rand(8)
    canary = f"wcdcanary{marker}"

    base_busted = _add_cache_buster(url, "b" + marker)
    base = get_response(base_busted, timeout=timeout, retries=1, follow_redirects=False)
    if not base:
        return result
    if not cache_backed(base["headers"]):
        return result

    def _reflects(resp, hdr_):
        if not resp:
            return False, ""
        _rhl = {k.lower(): str(v) for k, v in (resp["headers"] or {}).items()}
        if canary in (resp["body"] or ""):
            return True, t("gövdede yansıdı", "reflected in body")
        _loc = _rhl.get("location", "")
        if canary in _loc:
            return True, f"Location: {_loc[:80]}"
        if hdr_ in ("X-Forwarded-Scheme", "X-Forwarded-Proto") and _loc.startswith("http://"):
            return True, f"Location(http): {_loc[:80]}"
        return False, ""

    for hdr in _UNKEYED_HEADERS:
        if skip_requested():
            break
        result["tested"] += 1

        poison_url = _add_cache_buster(url, _rand(8))

        val = f"{canary}.com" if "host" in hdr.lower() or hdr == "Forwarded" else canary
        if hdr in ("X-Forwarded-Scheme", "X-Forwarded-Proto"):
            val = "http"
        r = get_response(poison_url, timeout=timeout, retries=1,
                         headers={hdr: val}, follow_redirects=False)
        if not r:
            continue
        reflected, evidence = _reflects(r, hdr)

        if reflected and _reflects(base, hdr)[0]:
            reflected = False
        if reflected:

            cached, ev2 = is_cached(r["headers"])
            if cached or cache_backed(r["headers"]):

                confirm = get_response(poison_url, timeout=timeout, retries=1, follow_redirects=False)
                persisted, _pev = _reflects(confirm, hdr)
                if persisted:
                    result["finding"] = {
                        "url": url, "header": hdr, "value": val,
                        "evidence": evidence, "cache": ev2 or t("cache katmanı var", "cache layer present"),
                        "confirm": t("replay doğrulandı: canary header'sız temiz istekte de servis edildi (cache'lendi)", "replay confirmed: served even on a clean request without the canary header (cached)"),
                    }
                    return result

    return result

_STATIC_URL_RE = re.compile(r"\.(css|js|png|jpe?g|gif|svg|ico|woff2?|ttf|eot|otf|"
                            r"webp|bmp|pdf|mp4|webm|zip|map|json|xml|txt)($|\?)", re.I)

_DYNAMIC_HINT = re.compile(r"account|profile|user|dashboard|setting|admin|api|me\b|"
                           r"orders?|billing|payment|cart|checkout|inbox|message|"
                           r"session|token|auth|private|member|portal", re.I)

def _select_urls(datastore, domain, scope_check, max_urls):
    dynamic, other, seen_paths = [], [], set()
    for u in datastore.get_values("url"):
        p = safe_urlparse(u)
        host = safe_host(u)
        if not host:
            continue
        if scope_check and not scope_check(host):
            continue
        if _STATIC_URL_RE.search(u) or destructive(u):
            continue

        pathkey = f"{host}{p.path}"
        if pathkey in seen_paths:
            continue
        seen_paths.add(pathkey)
        if _DYNAMIC_HINT.search(p.path or ""):
            dynamic.append(u)
        else:
            other.append(u)

    return (dynamic + other)[:max_urls]

def analyze_cache(domain, datastore, progress, scope_check=None,
                  do_poisoning=True, max_urls=40, threads=6, timeout=8):
    global _progress
    _progress = progress
    reset_skip()
    out = {"wcd": [], "poisoning": [], "waf_hits": 0, "tested": 0}

    urls = _select_urls(datastore, domain, scope_check, max_urls)
    if not urls:
        _info(t("cache testi: uygun dinamik URL bulunamadı (önce --js/crawl çalıştır)", "cache test: no suitable dynamic URL found (run --js/crawl first)"))
        return out
    _info(t(f"cache testi: {len(urls)} dinamik URL taranıyor (WCD + poisoning)", f"cache test: scanning {len(urls)} dynamic URLs (WCD + poisoning)"))

    def _work(u):
        res = {"url": u, "wcd": None, "poison": None, "waf": False}
        try:
            w = probe_wcd(u, timeout=timeout)
            res["wcd"] = w["finding"]; res["waf"] = w["waf_blocked"]
            if do_poisoning:
                pz = probe_poisoning(u, timeout=timeout)
                res["poison"] = pz["finding"]
        except Exception:
            pass
        return res

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        for res in ex.map(_work, urls):
            if skip_requested():
                break
            out["tested"] += 1
            if res["waf"]:
                out["waf_hits"] += 1
            if res["wcd"]:
                f = res["wcd"]
                out["wcd"].append(f)

                datastore.add("meta", f"cachedeception=high|{f['technique']}|{f['url']}|{f['evidence']}", "cachedeceptor")
            if res["poison"]:
                f = res["poison"]
                out["poisoning"].append(f)

                _ev = f['evidence'] + (f" · {f['confirm']}" if f.get('confirm') else "")
                datastore.add("meta", f"cachepoisoning=medium|{f['header']}|{f['url']}|{_ev}", "cachedeceptor")

    if out["wcd"]:
        _info(t(f"cache testi: 🔴 {len(out['wcd'])} WCD adayı (manuel doğrula: session ile kişisel veri)", f"cache test: 🔴 {len(out['wcd'])} WCD candidates (verify manually: personal data via session)"))
    if out["poisoning"]:
        _info(t(f"cache testi: 🟡 {len(out['poisoning'])} cache poisoning adayı (unkeyed header yansıması)", f"cache test: 🟡 {len(out['poisoning'])} cache poisoning candidates (unkeyed header reflection)"))
    if out["waf_hits"]:
        _info(t(f"cache testi: ⚠ {out['waf_hits']} hedefte WAF probe'ları engelledi (manuel kontrol gerekebilir)", f"cache test: ⚠ WAF blocked probes on {out['waf_hits']} targets (manual check may be needed)"))
    if not out["wcd"] and not out["poisoning"]:
        _info(t("cache testi: WCD/poisoning bulgusu yok", "cache test: no WCD/poisoning finding"))
    return out
