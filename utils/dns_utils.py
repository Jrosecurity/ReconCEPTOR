
import socket
import re
import uuid
import http.client
from core.ssl_context import make_ssl_context
from urllib.parse import urlparse
from core.normalizer import safe_urlparse, safe_host

_HAS_DNS = False
try:
    import dns.resolver
    import dns.exception
    _resolver = dns.resolver.Resolver()
    _resolver.timeout = 5.0
    _resolver.lifetime = 5.0
    _HAS_DNS = True
except Exception:
    _HAS_DNS = False

CDN_RANGES = {
    "Cloudflare": [
        "103.21.244.", "103.22.200.", "103.31.4.", "104.16.", "104.17.",
        "104.18.", "104.19.", "104.20.", "104.21.", "104.22.", "108.162.",
        "131.0.72.", "141.101.64.", "141.101.65.", "162.158.", "172.64.",
        "172.65.", "172.66.", "172.67.", "172.68.", "172.69.", "172.70.",
        "172.71.", "188.114.96.", "188.114.97.", "190.93.240.", "197.234.240.",
        "198.41.128.", "198.41.129.",
    ],
    "Akamai": [
        "23.32.", "23.64.", "23.192.", "23.48.", "23.72.", "23.96.",
        "104.64.", "104.65.", "104.66.", "104.67.", "104.68.", "104.69.",
        "104.70.", "104.71.", "92.122.", "92.123.",
    ],
    "Fastly": [
        "151.101.", "199.27.72.", "199.27.73.", "199.27.74.", "199.27.75.",
        "23.235.32.", "23.235.33.", "23.235.34.", "23.235.35.",
    ],
    "Vercel": ["76.76.21.", "76.76.19."],
    "AWS CloudFront": [
        "13.32.", "13.35.", "52.84.", "54.182.", "54.192.", "54.230.",
        "64.252.", "99.84.", "205.251.192.", "216.137.32.",
    ],
    "Sucuri": ["192.88.134.", "185.93.228.", "66.248.200."],
}

CDN_CNAME_PATTERNS = [
    (r"cloudflare\.net$", "Cloudflare"),
    (r"akamaiedge\.net$", "Akamai"), (r"akamai\.net$", "Akamai"),
    (r"edgekey\.net$", "Akamai"), (r"edgesuite\.net$", "Akamai"),
    (r"fastly\.net$", "Fastly"),
    (r"vercel-dns\.com$", "Vercel"),
    (r"cloudfront\.net$", "AWS CloudFront"),
    (r"sucuri\.net$", "Sucuri"),
    (r"incapdns\.net$", "Imperva"), (r"incapsula\.com$", "Imperva"),
    (r"azureedge\.net$", "Azure CDN"),
]

CDN_HEADERS = [
    "cf-ray", "cf-cache-status", "x-amz-cf-id", "x-served-by",
    "x-cache", "x-sucuri-id", "x-cdn", "x-fastly-request-id",
]

def dns_resolve(hostname: str, timeout: float = 5.0) -> str | None:
    ips = dns_resolve_all(hostname, timeout)
    return ips[0] if ips else None

def dns_resolve_all(hostname: str, timeout: float = 5.0) -> list:
    if _HAS_DNS:
        ips = []
        for rdtype in ("A", "AAAA"):
            try:
                ans = _resolver.resolve(hostname, rdtype, lifetime=timeout)
                ips.extend(str(r) for r in ans)
            except dns.resolver.NXDOMAIN:       # the name does not exist: no AAAA either
                break
            except Exception:
                continue
        return list(dict.fromkeys(ips))

    try:
        results = socket.getaddrinfo(hostname, None)
        return list({r[4][0] for r in results})
    except Exception:
        return []

def exists_in_dns(hostname: str, timeout: float = 5.0) -> bool:
    """False only when DNS clearly says there is no such name. A dangling CNAME exists (takeover candidate)."""
    if not _HAS_DNS:
        return bool(dns_resolve_all(hostname, timeout))
    try:
        _resolver.resolve(hostname, "A", lifetime=timeout)
        return True
    except dns.resolver.NXDOMAIN:
        return get_cname(hostname, timeout) is not None
    except Exception:
        return True

def existing_names(names, domain: str, workers: int = 30) -> list:
    """Names that exist in DNS. Under a wildcard every name resolves, so names
    that only give its addresses are dropped; a dangling CNAME or a timeout gives no address and is kept."""
    from concurrent.futures import ThreadPoolExecutor
    wild, wips = detect_wildcard(domain)
    def ok(h):
        if not exists_in_dns(h):
            return False
        ips = set(dns_resolve_all(h)) if wild else ()
        return not ips or bool(ips - set(wips))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        res = list(pool.map(ok, names))
    return [h for h, keep in zip(names, res) if keep]

def get_cname(hostname: str, timeout: float = 5.0) -> str | None:
    if not _HAS_DNS:
        return None
    try:
        ans = _resolver.resolve(hostname, "CNAME", lifetime=timeout)
        target = str(ans[0].target).rstrip(".").lower()
        return target or None
    except Exception:
        return None

def detect_wildcard(domain: str, tests: int = 8) -> tuple:
    wildcard_ips = set()
    resolved_count = 0
    for _ in range(tests):
        rnd = f"{uuid.uuid4().hex[:14]}.{domain}"
        ips = dns_resolve_all(rnd, timeout=3.0)
        if ips:
            resolved_count += 1
            wildcard_ips.update(ips)

    if resolved_count >= 2:
        return True, wildcard_ips
    return False, set()

def is_wildcard_subdomain(subdomain: str, wildcard_ips, timeout: float = 5.0) -> bool:
    if not wildcard_ips:
        return False
    ips = set(dns_resolve_all(subdomain, timeout))
    if not ips:
        return False

    return ips.issubset(set(wildcard_ips))

def detect_cdn(hostname: str, ip: str | None = None) -> tuple:
    signals = []
    cdn_name = None

    if ip:
        for name, prefixes in CDN_RANGES.items():
            if any(ip.startswith(p) for p in prefixes):
                signals.append(f"ip_range:{name}")
                cdn_name = name
                break

    cname = get_cname(hostname)
    if cname:
        for pattern, name in CDN_CNAME_PATTERNS:
            if re.search(pattern, cname):
                signals.append(f"cname:{cname}")
                if not cdn_name:
                    cdn_name = name
                break

    headers = _get_headers_quick(hostname)
    if headers:
        for h in CDN_HEADERS:
            if h in headers:
                signals.append(f"header:{h}")

    is_cdn = len(signals) >= 2
    if not is_cdn and signals:

        strong = [s for s in signals if "cf-ray" in s or "x-amz-cf-id" in s
                  or s.startswith("cname:")]
        is_cdn = bool(strong)
    return is_cdn, cdn_name, signals

def _get_headers_quick(hostname: str, timeout: float = 5.0) -> dict:
    for scheme, port in [("https", 443), ("http", 80)]:
        conn = None
        try:
            if scheme == "https":
                conn = http.client.HTTPSConnection(hostname, port, timeout=timeout,
                                                    context=make_ssl_context())
            else:
                conn = http.client.HTTPConnection(hostname, port, timeout=timeout)
            conn.request("GET", "/", headers={"User-Agent": "Mozilla/5.0"})
            resp = conn.getresponse()
            resp.read(64)
            return {k.lower(): v for k, v in resp.getheaders()}
        except Exception:
            continue
        finally:
            if conn:
                try: conn.close()
                except Exception: pass
    return {}

SOFT_404_TITLES = [
    "not found", "404", "page not found", "doesn't exist", "does not exist",
    "no page", "gone", "bulunamadı", "sayfa bulunamadı", "access denied",
    "site not found", "domain not found", "default web site page",
]
SOFT_404_BODY = [
    r"\b404\b[^0-9]{0,20}(not\s*found|hata|error)",
    r"page\s*(you.{0,30})?(not|couldn't be)\s*found",
    r"the\s*page\s*you.{0,40}(not exist|doesn't exist|unavailable)",
    r"bulunamad[ıi]", r"sayfa\s*bulunamad[ıi]",
    r"<h[1-3][^>]*>\s*404",
]

def http_probe(hostname: str, timeout: float = 8.0) -> dict:
    result = {"alive": False, "url": None, "status": None, "title": None,
              "server": None, "headers": {}, "soft404": False,
              "empty_body": False, "body_len": 0}

    def _conn(scheme, host, port):
        if scheme == "https":
            return http.client.HTTPSConnection(host, port, timeout=timeout,
                                               context=make_ssl_context())
        return http.client.HTTPConnection(host, port, timeout=timeout)

    def _analyze(body: str, status: int):
        stripped = body.strip()
        body_len = len(stripped)
        is_json = stripped[:1] in "{["
        empty = body_len < 40 and not is_json
        m = re.search(r"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
        title = m.group(1).strip()[:120] if m else None
        soft404 = False
        if status == 200:
            if title and any(p in title.lower() for p in SOFT_404_TITLES):
                soft404 = True
            if not soft404:
                low = body.lower()
                if any(re.search(p, low, re.IGNORECASE) for p in SOFT_404_BODY):
                    soft404 = True
            if not soft404 and is_json:
                try:
                    import json
                    d = json.loads(stripped)
                    if isinstance(d, dict):
                        code = str(d.get("code", d.get("status", d.get("error_code", ""))))
                        msg = str(d.get("message", d.get("error", d.get("msg", "")))).lower()
                        if code in ("404", "4040", "40400") or "not found" in msg:
                            soft404 = True
                except Exception:
                    pass
        return soft404, empty, title, body_len

    def _probe(scheme, host, path="/", depth=0):
        if depth > 3:
            return None
        port = 443 if scheme == "https" else 80
        conn = None
        try:
            conn = _conn(scheme, host, port)
            conn.request("GET", path or "/", headers={
                "User-Agent": globals().get("PROBE_UA", "Mozilla/5.0 (X11; Linux x86_64)"),
                "Accept": "text/html,application/xhtml+xml,application/json,*/*",
            })
            resp = conn.getresponse()
            headers = {k.lower(): v for k, v in resp.getheaders()}
            if resp.status in (301, 302, 303, 307, 308):
                loc = headers.get("location", "")
                conn.close(); conn = None
                if not loc:
                    return None
                if loc.startswith("http"):
                    p = safe_urlparse(loc)

                    return _probe(p.scheme, safe_host(loc), p.path or "/", depth + 1)
                return _probe(scheme, host, loc, depth + 1)
            body = resp.read(8192).decode("utf-8", errors="replace")
            conn.close(); conn = None
            soft404, empty, title, blen = _analyze(body, resp.status)
            return {
                "alive": (resp.status < 400) and not soft404 and not empty,
                "url": f"{scheme}://{host}{path}", "status": resp.status,
                "title": title, "server": headers.get("server"),
                "headers": headers, "soft404": soft404,
                "empty_body": empty, "body_len": blen,
                "body": body[:4096],
            }
        except Exception:
            return None
        finally:
            if conn:
                try: conn.close()
                except Exception: pass

    for scheme, _ in [("https", 443), ("http", 80)]:
        p = _probe(scheme, hostname, "/")
        if p:
            result.update(p)
            return result
    return result
