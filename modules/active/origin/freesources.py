
"""Where a server of the target may be: public records and services that need no key.

Every source returns [(address, host or None, first year, last year)] and raises SourceError when it could not answer,
so that "nothing known" and "the service refused" are not the same for the user.
"""
import ipaddress
import json
import re
import time
from concurrent.futures import ThreadPoolExecutor

from core.http_client import get_text, last_fetch_status
from core.i18n import t


class SourceError(Exception):
    """The service did not answer; `rows` holds what it had said before that."""
    rows = ()

class NothingKnown(SourceError):
    """The service works, but has no entry for this name."""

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
                    try:
                        net = ipaddress.ip_network(m, strict=False)
                    except ValueError:
                        continue
                    if net.prefixlen >= 24:             # larger ones belong to a mail provider
                        out.extend(str(ip) for ip in (net.hosts() if net.prefixlen < 31 else net) if _valid_pub(str(ip)))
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

def _fetch(url, timeout=15, **kw):
    raw = get_text(url, timeout=timeout, retries=1, auth=False, **kw)
    if raw:
        return raw
    code = last_fetch_status()
    raise (NothingKnown if code in (200, 404) else SourceError)({401: t("anahtar istiyor", "needs a key"), 403: t("engelledi (403)", "refused (403)"), 429: t("limit doldu (429)", "limit reached (429)")}
                      .get(code) or (f"HTTP {code}" if code and code != 200 else t("yanıt yok", "no answer")))

def _year(seconds):
    return time.gmtime(seconds).tm_year if seconds else None

def _per_host(ask, hosts, budget=40):
    """Ask for one host after the other: what was found stays when the service starts to refuse."""
    out, end, unknown = [], time.time() + budget, []
    for i, host in enumerate(hosts):
        why = t("süre doldu", "out of time") if time.time() > end else ""
        try:
            if not why:
                out += ask(host)
        except NothingKnown as e:
            unknown.append(e)
        except SourceError as e:
            why = str(e)
        if why:
            stop = SourceError(why + (t(f", {i}/{len(hosts)} host soruldu", f", {i} of {len(hosts)} hosts asked") if i else ""))
            stop.rows = out
            raise stop
    if unknown and len(unknown) == len(hosts):      # or the service has moved
        raise unknown[0]
    return out

def _all_of(asks):
    """The answers of several questions; when one is refused, the others count nevertheless."""
    out, refused = [], None
    for ask in asks:
        try:
            out += ask()
        except SourceError as e:
            refused = refused or e
    if refused:
        refused.rows = out
        raise refused
    return out

def mnemonic(hosts, timeout=15):
    """Passive DNS: every address that a name ever had."""
    def ask(host):
        data = json.loads(_fetch(f"https://api.mnemonic.no/pdns/v3/{host}?limit=300&rrType=a", timeout, expect_json=True))
        return [(r["answer"], host, _year((r.get("firstSeenTimestamp") or 0) / 1000), _year((r.get("lastSeenTimestamp") or 0) / 1000))
                for r in data.get("data") or [] if r.get("rrtype") in ("a", "aaaa")]
    return _per_host(ask, hosts)

def robtex(hosts, timeout=15):
    def ask(host):
        rows = [json.loads(line) for line in _fetch(f"https://freeapi.robtex.com/pdns/forward/{host}", timeout).splitlines() if line.strip().startswith("{")]
        return [(r["rrdata"], host, _year(r.get("time_first")), _year(r.get("time_last"))) for r in rows if r.get("rrtype") in ("A", "AAAA") and r.get("rrdata")]
    return _per_host(ask, hosts[:6])

def netlas(hosts, timeout=20):
    """Servers that show a certificate of the domain. A few requests per day work without a key."""
    from modules.active.origin import keys
    key, more = keys.get("NETLAS_API_KEY"), [True]

    def page(start):
        if not more[0]:
            return []
        more[0] = False             # also after a refusal
        raw = _fetch(f"https://app.netlas.io/api/responses/?q=certificate.names:{hosts[0]}&start={start}", timeout, expect_json=True,
                     headers={"X-API-Key": key} if key else None)
        items = json.loads(raw).get("items") or []
        more[0] = len(items) >= 20
        return [((i.get("data") or {}).get("ip"), None, None, None) for i in items if isinstance(i, dict)]
    return _all_of([lambda s=s: page(s) for s in ((0, 20, 40) if key else (0,))])

def hackertarget(hosts, timeout=15):
    raw = _fetch(f"https://api.hackertarget.com/hostsearch/?q={hosts[0]}", timeout)
    if "api count exceeded" in raw.lower():
        raise SourceError(t("günlük limit doldu", "daily limit reached"))
    return [(p[1].strip(), None, None, None) for p in (line.split(",") for line in raw.splitlines()) if len(p) == 2]

def rapiddns(hosts, timeout=15):
    """Only the A records of names of the domain: the page also lists servers of strangers."""
    raw = _fetch(f"https://rapiddns.io/subdomain/{hosts[0]}?full=1", timeout)
    out = []
    for row in re.findall(r"<tr>(.*?)</tr>", raw, re.S):
        cell = [re.sub(r"<[^>]+>|\s+", "", c) for c in re.findall(r"<td[^>]*>(.*?)</td>", row, re.S)]
        if len(cell) >= 3 and cell[2] in ("A", "AAAA") and _spf_scope(cell[0], hosts[0]):
            out.append((cell[1], None, None, None))
    return out

def otx(hosts, timeout=15):
    from modules.active.origin import keys
    key = keys.get("OTX_API_KEY")
    raw = _fetch(f"https://otx.alienvault.com/api/v1/indicators/domain/{hosts[0]}/passive_dns", timeout, expect_json=True,
                 headers={"X-OTX-API-KEY": key} if key else None)
    year = lambda s: int(s[:4]) if (s or "")[:4].isdigit() else None
    return [(r.get("address"), r.get("hostname"), year(r.get("first")), year(r.get("last"))) for r in json.loads(raw).get("passive_dns") or []]

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

def viewdns(hosts, timeout=15):
    raw = _fetch(f"https://viewdns.info/iphistory/?domain={hosts[0]}", timeout)
    return [(ip, hosts[0], None, None) for ip in dict.fromkeys(_IPV4_RE.findall(raw))][:150]

def netcraft(hosts, timeout=15):
    raw = _fetch(f"https://sitereport.netcraft.com/?url=https://{hosts[0]}", timeout)
    return [(ip, hosts[0], None, None) for ip in dict.fromkeys(_IPV4_RE.findall(raw))][:80]

def common_names(hosts, timeout=4, threads=20):
    """origin.example.com, direct-shop.example.com, ...: names under which the real server is often left."""
    from utils.dns_utils import dns_resolve_all
    domain = hosts[0]
    names = [f"{s}.{domain}" for s in _COMMON_ORIGIN_SUBS]
    for h in hosts[1:16]:
        label, _, rest = h.partition(".")
        names += [f"{x}.{rest}" for w in ("origin", "direct", "old", "backend") for x in (f"{w}-{label}", f"{label}-{w}")] + [f"origin.{h}", f"direct.{h}"]

    def look(name):
        try:
            return [(ip, None, None, None) for ip in dns_resolve_all(name, timeout=timeout)]
        except Exception:
            return []
    with ThreadPoolExecutor(threads) as pool:
        return [x for rows in pool.map(look, dict.fromkeys(names)) for x in rows]

def _plain(fn):
    return lambda hosts: [(ip, None, None, None) for ip in fn(hosts[0])]

FREE_SOURCES = [
    ("mnemonic", mnemonic),
    ("robtex", robtex),
    ("netlas", netlas),
    ("hackertarget", hackertarget),
    ("rapiddns", rapiddns),
    ("otx-passive", otx),
    ("viewdns-iphistory", viewdns),
    ("netcraft", netcraft),
    ("aaaa-ipv6", _plain(aaaa_ips)),
    ("mx-record", _plain(mx_ips)),
    ("spf-ip4", _plain(spf_ips)),
    ("common-subdomain", common_names),
]
