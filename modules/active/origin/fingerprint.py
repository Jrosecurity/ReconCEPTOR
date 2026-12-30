"""Which hosts are behind a CDN, and what does the CDN show for them?"""
import re
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

from modules.active.origin import page as _page

MAX_TARGETS = 30


def _in_scope(ds, host):
    try:
        return bool(ds._host_in_scope(host))
    except Exception:
        return True


def survey(domain, ds, known=None, threads=20):
    """(behind, direct): {host: (addresses, CDN)} and {host: addresses}. `known`: what the scan already measured per host."""
    from modules.active.origin import cdnfilter
    from utils.dns_utils import dns_resolve_all
    have = {e["subdomain"].lower(): e for e in (known or []) if e.get("subdomain")}
    hosts = [domain, "www." + domain] + sorted((h.lower().strip(".") for h in ds.get_values("subdomain")), key=lambda h: (not (have.get(h) or {}).get("alive"), h.count("."), h))
    hosts = [h for h in dict.fromkeys(hosts) if "*" not in h and _in_scope(ds, h) and (have.get(h) or {}).get("priority") != "wildcard"][:3000]

    def look(h):
        e = have.get(h) or {}
        try:
            # The name of a CDN alone may come from an address range that also holds ordinary servers.
            return h, ([e["ip"]] if e.get("ip") else dns_resolve_all(h, timeout=4)), e.get("cdn") if "cdn" in (e.get("signals") or ()) else None
        except Exception:
            return h, [], None
    with ThreadPoolExecutor(max(4, min(40, threads * 2))) as pool:
        rows = [r for r in pool.map(look, hosts) if r[1]]
    _, cdn = cdnfilter.filter_cdn_ips(list(dict.fromkeys(ip for _, ips, _ in rows for ip in ips)), target_cdns=set())
    cdn, behind, direct = dict(cdn), {}, {}
    for h, ips, name in rows:
        hit = next((cdn[ip] for ip in ips if ip in cdn), None) or (name if isinstance(name, str) else None)
        if hit:
            behind[h] = (ips, hit)
        else:
            direct[h] = ips
    return behind, direct


def _ask(proto, host, path, timeout):
    from core.http_client import get_response
    from modules.active.origin import verify
    r = get_response(f"{proto}://{host}{path}", timeout=timeout, retries=1, auth=False,
                     headers={"User-Agent": verify.UA, "Accept": "text/html,*/*"})
    return {**r, "headers": {k.lower(): v for k, v in (r.get("headers") or {}).items()}} if r else None


def _known_paths(ds, hosts, limit=4):
    """Addresses of the scan that can stand in for an empty start page; files first, because they are the same for everyone."""
    from core.url_constructor import hands_off
    out = {}
    for kind in ("url", "js_endpoint"):
        try:
            values = ds.get_values(kind)
        except Exception:
            continue
        for v in values:
            u = urlsplit(v) if v.startswith("http") else None
            if u and u.hostname in hosts and len(u.path) > 1 and not hands_off(v):
                out.setdefault(u.hostname, set()).add(u.path)
    rank = lambda p: (0 if re.search(r"\.(?:js|css)$", p) else 1 if re.search(r"\.(?:json|txt|xml|html?)$", p) else 2, len(p), p)
    return {h: sorted((p for p in paths if not re.search(r"\.(?:png|jpe?g|gif|svg|ico|woff2?|ttf|mp4|zip|pdf)$", p, re.I)), key=rank)[:limit]
            for h, paths in out.items()}


def references(domain, ds, behind, timeout=8, threads=10, limit=MAX_TARGETS):
    """[{"host", "sig", "why", "path", "title"}]; "sig" is None when the page behind the CDN cannot be recognised elsewhere ("why")."""
    from modules.active.origin import verify
    hosts = sorted(behind, key=lambda h: (h not in (domain, "www." + domain), h != domain))[:limit]      # stable: living hosts come first
    paths = _known_paths(ds, set(hosts))

    def one(host):
        get = lambda proto, h, path: _ask(proto, h, path, timeout)
        ref = {"host": host, "sig": None, "why": "no-answer", "path": "/", "title": ""}
        ans = verify.walk(get, "https", host) or verify.walk(get, "http", host)
        for path in ["/"] + paths.get(host, []) + ["/robots.txt"]:
            r = ans if path == "/" else get("https", host, path)
            if not r or r.get("moved") or (path != "/" and r["status"] != 200):
                continue
            sig = _page.signature(r, host)
            why = _page.why_unusable(sig, r.get("body") or "")
            if path == "/":
                ref.update(why=why, title=sig["title"])
            if not why:
                return {**ref, "sig": sig, "why": "", "path": path, "title": sig["title"] or ref["title"]}
            if why == "challenge":
                break                   # the CDN will show it for every other address, too
        return ref
    with ThreadPoolExecutor(max(2, min(threads, 10))) as pool:
        return list(pool.map(one, hosts))


def cert_cn(domain, timeout=6):
    from modules.active.origin import verify
    r = verify._probe_ip(domain, domain, "https", timeout=timeout)
    return ((r or {}).get("cert") or {}).get("cn", "")
