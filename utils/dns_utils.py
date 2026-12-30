
import socket
import re
import uuid
import http.client
from core import cf_gate
from core.ssl_context import make_ssl_context
from urllib.parse import quote
from core.normalizer import safe_host_port, safe_urljoin, safe_urlparse

_HAS_DNS = False
try:
    import dns.resolver
    import dns.exception
    import dns.rdatatype
    _resolver = dns.resolver.Resolver()
    _resolver.timeout = 5.0
    _resolver.lifetime = 5.0
    _HAS_DNS = True
except Exception:
    _HAS_DNS = False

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

def get_cname_chain(hostname: str, timeout: float = 5.0) -> list:
    """Every name the host points to, in order: x.acme.com -> alias.partner.net -> acme.github.io. Works for a
    dangling chain, too; the last name is then the one that does not exist."""
    if not _HAS_DNS:
        return []
    chain, seen = [], {hostname.rstrip(".").lower()}
    try:
        msg = _resolver.resolve(hostname, "A", lifetime=timeout, raise_on_no_answer=False).response
    except dns.resolver.NXDOMAIN as e:
        msg = next(iter(e.responses().values()), None)
    except Exception:
        msg = None
    links = {}
    for rr in (msg.answer if msg else ()):
        if rr.rdtype == dns.rdatatype.CNAME:
            links[str(rr.name).rstrip(".").lower()] = str(rr[0].target).rstrip(".").lower()
    cur = hostname.rstrip(".").lower()
    for _ in range(12):
        nxt = links.get(cur) if msg else get_cname(cur, timeout)
        if not nxt or nxt in seen:
            break
        seen.add(nxt)
        chain.append(nxt)
        cur = nxt
    return chain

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

_CDN_HEADER_NAMES = {"cf-ray": "Cloudflare", "cf-cache-status": "Cloudflare", "x-amz-cf-id": "AWS CloudFront",
                     "x-sucuri-id": "Sucuri", "x-fastly-request-id": "Fastly"}

def cdn_of_ip(ip: str | None) -> str | None:
    """Name of the CDN whose published ranges hold this address (the same list as in the origin search)."""
    if not ip:
        return None
    try:
        from modules.active.origin.cdnfilter import cdn_by_ranges
        return cdn_by_ranges(ip)
    except Exception:
        return None

def detect_cdn(hostname: str, ip: str | None = None, headers: dict | None = None) -> tuple:
    """`headers`: what the host has already answered; without it the host is asked."""
    signals = []
    cdn_name = cdn_of_ip(ip)
    if cdn_name:
        signals.append(f"ip_range:{cdn_name}")

    for cname in get_cname_chain(hostname):
        name = next((n for pattern, n in CDN_CNAME_PATTERNS if re.search(pattern, cname)), None)
        if name:
            signals.append(f"cname:{cname}")
            cdn_name = cdn_name or name
            break

    if headers is None:
        headers = _get_headers_quick(hostname)
    for h in CDN_HEADERS:
        if h in (headers or {}):
            signals.append(f"header:{h}")
            cdn_name = cdn_name or _CDN_HEADER_NAMES.get(h)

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
    """What the start page of a host says.

    alive    the host answers HTTP, with any status: an API often says 401 or 404 at "/"
    content  the start page is a real page (no error, not empty, no "not found" text)
    base     the address that answered: "https://host", or "http://host" when only that works
    """
    result = {"alive": False, "content": False, "base": None, "url": None, "status": None, "title": None,
              "server": None, "headers": {}, "first_headers": {}, "soft404": False,
              "empty_body": False, "body_len": 0}

    def _conn(scheme, host, port):
        if scheme == "https":
            return http.client.HTTPSConnection(host, port, timeout=timeout,
                                               context=make_ssl_context())
        return http.client.HTTPConnection(host, port, timeout=timeout)

    def _analyze(body: str, status: int):
        stripped = body.strip()
        body_len = len(stripped)
        is_json = stripped[:1] in ("{", "[")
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

    def _get(url):
        """(status, headers, body) without following redirects, or None."""
        scheme = safe_urlparse(url).scheme.lower()
        host, port = safe_host_port(url, scheme)
        if scheme not in ("http", "https") or not host:
            return None
        p, conn, since = safe_urlparse(url), None, cf_gate.mark()
        try:
            conn = _conn(scheme, host, port)
            conn.request("GET", quote((p.path or "/") + (f"?{p.query}" if p.query else ""), safe="/?&=:%#+,;@!()$*~'[]"), headers=cf_gate.merge({
                "User-Agent": globals().get("PROBE_UA", "Mozilla/5.0 (X11; Linux x86_64)"),
                "Accept": "text/html,application/xhtml+xml,application/json,*/*",
            }, host))
            resp = conn.getresponse()
            if cf_gate.on() and cf_gate.is_challenge(resp.status, resp.headers) and cf_gate.passed(url, since):
                return _get(url)
            return resp.status, {k.lower(): v for k, v in resp.getheaders()}, resp.read(8192).decode("utf-8", errors="replace")
        except Exception:
            return None
        finally:
            if conn:
                try: conn.close()
                except Exception: pass

    def _probe(base):
        url, first, got = base + "/", None, None
        for _hop in range(5):
            ans = _get(url)
            if not ans:
                break
            got = (url, *ans)
            first = first or ans[1]
            loc = ans[1].get("location", "")
            if ans[0] not in (301, 302, 303, 307, 308) or not loc:
                break
            nxt = safe_urljoin(url, loc)
            if not nxt or nxt == url:
                break
            url = nxt
        if not got:
            return None
        url, status, headers, body = got        # where a broken redirect ends, the redirect itself is the answer
        soft404, empty, title, blen = _analyze(body, status)
        return {"alive": True, "content": status < 300 and not soft404 and not empty, "base": base,
                "url": url, "status": status, "title": title, "server": headers.get("server"),
                "headers": headers, "first_headers": first, "soft404": soft404,
                "empty_body": empty, "body_len": blen, "body": body[:4096]}

    https = _probe(f"https://{hostname}")
    if https and https["content"]:
        result.update(https)
        return result
    plain = _probe(f"http://{hostname}")        # another site, or the only one, may be there
    if plain and (not https or plain["content"] and plain["url"].startswith(f"http://{hostname}/")):
        result.update(plain)
    elif https:
        result.update(https)
    return result
