
import ipaddress
from core.i18n import t
import re
from core.http_client import get_text

try:
    import dns.resolver as _dnsresolver
    _HAS_DNS = True
except Exception:
    _HAS_DNS = False

_CDN_V6 = [
    "2606:4700::/32",
    "2a06:98c0::/29",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2c0f:f248::/32",
    "2a04:4e40::/32",
    "2620:11a:a000::/40",
]
_CDN_V6_NETS = []
for _c in _CDN_V6:
    try:
        _CDN_V6_NETS.append(ipaddress.ip_network(_c))
    except ValueError:
        pass

_COMMON_ORIGIN_SUBS = [
    "direct", "origin", "origin-www", "real", "backend", "server", "host",
    "cpanel", "whm", "webmail", "mail", "smtp", "ftp", "old", "legacy",
    "staging", "stage", "dev", "test", "internal", "corp", "vpn", "api-origin",
    "www-origin", "cdn-origin", "app-origin", "old-www", "dc", "srv", "web",
]

from modules.active.origin.iputil import is_valid_public_ip as _valid_pub

def _is_cdn_v6(ip):
    try:
        a = ipaddress.ip_address(str(ip))
        if a.version != 6:
            return False
        return any(a in n for n in _CDN_V6_NETS)
    except ValueError:
        return False

def aaaa_ips(domain, timeout=5):
    out = []
    try:
        from utils.dns_utils import dns_resolve_all
        for ip in dns_resolve_all(domain, timeout=timeout):
            try:
                if ipaddress.ip_address(ip).version == 6 and not _is_cdn_v6(ip) and _valid_pub(ip):
                    out.append(ip)
            except ValueError:
                continue
    except Exception:
        pass
    return list(dict.fromkeys(out))

def mx_ips(domain, timeout=5):
    if not _HAS_DNS:
        return []
    out = []
    try:
        res = _dnsresolver.Resolver()
        res.lifetime = res.timeout = timeout
        for rec in res.resolve(domain, "MX"):
            mx_host = str(rec.exchange).rstrip(".")
            try:
                for a in res.resolve(mx_host, "A"):
                    ip = str(a)
                    if _valid_pub(ip):
                        out.append(ip)
            except Exception:
                continue
    except Exception:
        pass
    return list(dict.fromkeys(out))

def _spf_scope(host, domain):
    h = (host or "").rstrip(".").lower()
    d = (domain or "").rstrip(".").lower()
    return bool(h) and bool(d) and (h == d or h.endswith("." + d))

def _resolve_a(res, host):
    out = []
    try:
        for a in res.resolve(host, "A"):
            ip = str(a)
            if _valid_pub(ip):
                out.append(ip)
    except Exception:
        pass
    return out

def _harvest_spf(res, spf_domain, target_domain, out, depth=0):
    if depth > 2:
        return
    try:
        recs = res.resolve(spf_domain, "TXT")
    except Exception:
        return
    for rec in recs:
        try:
            txt = b"".join(rec.strings).decode("utf-8", "replace") if hasattr(rec, "strings") \
                  else str(rec).strip('"')
        except Exception:
            continue
        if "v=spf1" not in txt.lower():
            continue
        for tok in txt.split():
            tl = tok.strip().lstrip("+-~?").lower()
            raw = tok.strip().lstrip("+-~?")
            if tl.startswith("ip4:"):
                m = raw.split(":", 1)[1]

                if "/" in m:
                    if m.endswith("/32") and _valid_pub(m[:-3]):
                        out.append(m[:-3])
                elif _valid_pub(m):
                    out.append(m)
            elif tl == "a":
                out.extend(_resolve_a(res, spf_domain))
            elif tl.startswith("a:"):
                h = raw.split(":", 1)[1].split("/")[0]
                if _spf_scope(h, target_domain):
                    out.extend(_resolve_a(res, h))
            elif tl.startswith("mx:"):
                h = raw.split(":", 1)[1].split("/")[0]
                if _spf_scope(h, target_domain):
                    try:
                        for mrec in res.resolve(h, "MX"):
                            ex = str(mrec.exchange).rstrip(".")

                            if _spf_scope(ex, target_domain):
                                out.extend(_resolve_a(res, ex))
                    except Exception:
                        pass
            elif tl.startswith("include:"):
                inc = raw.split(":", 1)[1]
                if _spf_scope(inc, target_domain):
                    _harvest_spf(res, inc, target_domain, out, depth + 1)

def spf_ips(domain, timeout=5):
    if not _HAS_DNS:
        return []
    out = []
    try:
        res = _dnsresolver.Resolver()
        res.lifetime = res.timeout = timeout
        _harvest_spf(res, domain, domain, out, depth=0)
    except Exception:
        pass
    return list(dict.fromkeys(out))

def hackertarget_ips(domain, timeout=15):
    out = []
    try:
        raw = get_text(f"https://api.hackertarget.com/hostsearch/?q={domain}",
                       timeout=timeout, retries=1)
        if not raw or "error" in raw.lower() or "api count exceeded" in raw.lower():
            return []
        for line in raw.splitlines():
            parts = line.split(",")
            if len(parts) == 2 and _valid_pub(parts[1].strip()):
                out.append(parts[1].strip())
    except Exception:
        pass
    return list(dict.fromkeys(out))

def rapiddns_ips(domain, timeout=15):
    out = []
    try:
        import re as _re
        raw = get_text(f"https://rapiddns.io/sameip/{domain}?full=1", timeout=timeout, retries=1)
        if not raw:

            raw = get_text(f"https://rapiddns.io/subdomain/{domain}?full=1",
                           timeout=timeout, retries=1)
        if not raw:
            return []

        for m in _re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", raw):
            if _valid_pub(m):
                out.append(m)
    except Exception:
        pass
    return list(dict.fromkeys(out))[:200]

def otx_ips(domain, timeout=15):
    import json as _json
    out = []
    try:
        url = f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns"
        raw = get_text(url, timeout=timeout, retries=1, expect_json=True)
        if not raw:
            return []
        data = _json.loads(raw)
        for rec in (data.get("passive_dns", []) or []):
            ip = rec.get("address", "")
            if _valid_pub(ip):
                out.append(ip)
    except Exception:
        pass
    return list(dict.fromkeys(out))

def common_subdomain_ips(domain, timeout=4, threads=8):
    from concurrent.futures import ThreadPoolExecutor, as_completed
    from utils.dns_utils import dns_resolve_all
    out = []

    def _res(sub):
        host = f"{sub}.{domain}"
        try:
            return [ip for ip in dns_resolve_all(host, timeout=timeout)
                    if ipaddress.ip_address(ip).version == 4 and _valid_pub(ip)]
        except Exception:
            return []

    with ThreadPoolExecutor(max_workers=threads) as pool:
        for fut in as_completed([pool.submit(_res, s) for s in _COMMON_ORIGIN_SUBS]):
            try:
                out.extend(fut.result())
            except Exception:
                pass
    return list(dict.fromkeys(out))

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

def _scrape_ips(url, timeout=15, cap=150):
    out = []
    try:
        raw = get_text(url, timeout=timeout, retries=1)
        if not raw:
            return []
        for m in _IPV4_RE.findall(raw):
            if _valid_pub(m):
                out.append(m)
    except Exception:
        return []
    return list(dict.fromkeys(out))[:cap]

def viewdns_ips(domain, timeout=15):
    return _scrape_ips(f"https://viewdns.info/iphistory/?domain={domain}", timeout=timeout)

def dnshistory_ips(domain, timeout=15):
    return _scrape_ips(f"https://dnshistory.org/historical-dns-records/a/{domain}", timeout=timeout)

def netcraft_ips(domain, timeout=15):
    return _scrape_ips(f"https://sitereport.netcraft.com/?url={domain}", timeout=timeout, cap=80)

FREE_SOURCES = [
    ("aaaa-ipv6", aaaa_ips),
    ("mx-record", mx_ips),
    ("spf-ip4", spf_ips),
    ("hackertarget", hackertarget_ips),
    ("otx-passive", otx_ips),
    ("rapiddns", rapiddns_ips),
    ("viewdns-iphistory", viewdns_ips),
    ("dnshistory", dnshistory_ips),
    ("netcraft", netcraft_ips),
    ("common-subdomain", common_subdomain_ips),
]

def collect_free(domain, progress=None):
    found = {}
    for name, fn in FREE_SOURCES:
        try:
            ips = fn(domain)
        except Exception:
            ips = []
        for ip in ips:
            found.setdefault(ip, set()).add(name)
        if ips and progress is not None:
            try:
                progress.info(t(f"origin: {name} → {len(ips)} aday (ucretsiz)", f"origin: {name} → {len(ips)} candidates (free)"))
            except Exception:
                pass
    return found
