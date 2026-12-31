
import json
import re
import time
from functools import lru_cache
import urllib.parse

from core.i18n import t
from core.http_client import get_text, get_json, last_fetch_status

def _err_msg() -> str:
    try:
        return "rate-limited (429)" if last_fetch_status() == 429 else "ulaşılamadı"
    except Exception:
        return "ulaşılamadı"

_OTX_KEY = None

def set_otx_key(k):
    global _OTX_KEY
    _OTX_KEY = (str(k).strip() or None) if k else None
from utils.dns_utils import dns_resolve
from core.normalizer import safe_urlparse, safe_host

def _valid_sub(host: str, domain: str) -> str | None:
    if not host:
        return None
    host = host.strip().lower().rstrip(".").lstrip("*.")
    host = host.split("/")[0].split("?")[0].split(":")[0]
    if host == domain or host.endswith("." + domain):

        if re.match(r"^([a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,}|xn--[a-z0-9-]+)$", host):
            return host
    return None

@lru_cache(maxsize=8)
def _host_pattern(domain: str):
    esc = re.escape(domain)
    return re.compile(
        rf"(?<![\w.\-])((?:[a-zA-Z0-9](?:[a-zA-Z0-9_\-]{{0,61}}[a-zA-Z0-9])?\.)+{esc})(?![\w.\-])",
        re.IGNORECASE,
    )

def _hosts_from_text(text: str, domain: str) -> set:
    pat = _host_pattern(domain)
    out = set()
    # In raw JSON a line break is the two characters \\ and n: "a.x.com\\ndev.x.com" is not "ndev.x.com".
    text = re.sub(r"\\[nrt]|\*\.", " ", text)
    for m in pat.finditer(text):
        v = _valid_sub(m.group(1), domain)
        if v:
            out.add(v)
    return out

def _looks_like_ip(s: str) -> bool:
    return bool(re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", s))

_BIG_BODY = 64 * 1024 * 1024       # busy domains return tens of MB; a cut body loses names

def _crtsh_query(q, domain, timeout, retries, expired):
    """(names, names in a certificate that is still valid, complete). A body cut in the middle still gives the names it has."""
    url = f"https://crt.sh/?q=%25.{urllib.parse.quote(q)}&output=json" + ("" if expired else "&exclude=expired")
    # expect_json: an HTML error page sent with status 200 is asked again
    raw = get_text(url, timeout=timeout, retries=retries, expect_json=True, max_bytes=_BIG_BODY)
    return _crtsh_names(raw, domain)

def _crtsh_names(raw, domain):
    if not raw:
        return set(), set(), False
    try:
        data = json.loads(raw)
    except Exception:
        return _hosts_from_text(raw, domain), set(), False
    if not isinstance(data, list):
        return set(), set(), False
    now = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())
    subs, valid = set(), set()
    for entry in data:
        if not isinstance(entry, dict):
            continue
        for field in ("name_value", "common_name"):
            for line in str(entry.get(field) or "").splitlines():
                v = _valid_sub(line, domain)
                if v:
                    subs.add(v)
                    if str(entry.get("not_after") or "") > now:
                        valid.add(v)
    return subs, valid, True

def module_crtsh(domain: str) -> dict:
    """Valid certificates -> `values`. Names seen only in expired ones -> `unsure`: the caller keeps those that exist in DNS."""
    subs, _, full = _crtsh_query(domain, domain, 35, 3, expired=False)
    err = None if (subs or full) else _err_msg()
    old, old_valid, _ = _crtsh_query(domain, domain, 40, 1, expired=True)
    if not full:                        # the main list is cut or missing
        subs |= old_valid | set(_certspotter(domain))
    elif not subs and not old:
        subs = set(_certspotter(domain))
    old -= subs
    if err and not subs and not old:
        return {"status": "error", "error": err, "values": []}
    note = "" if full else ("backup sources" if err else "partial+backup sources")
    return {"status": "ok", "values": sorted(subs), "unsure": sorted(old), "note": note}

_RECURSE_HINTS = ("api", "admin", "dev", "staging", "stage", "test", "qa", "uat", "internal", "int",
                  "corp", "intranet", "vpn", "portal", "app", "gateway", "gw", "svc", "service",
                  "services", "cloud", "k8s", "private", "priv", "backend", "auth", "sso", "mail",
                  "ns", "cdn", "edge", "lab", "git", "admin-api", "mgmt")

def module_crtsh_recursive(domain: str, known_subs, cap: int = 25, timeout: int = 20) -> dict:
    d = (domain or "").lower().strip(".")
    known = set(h.lower().strip(".") for h in (known_subs or []) if isinstance(h, str) and h)
    parents = set()
    for h in known:
        if not h or h == d or not h.endswith("." + d):
            continue
        label = h[:-(len(d) + 1)]
        if not label or "." in label:
            continue
        parents.add(h)

    def _pri(h):
        lab = h[:-(len(d) + 1)]
        return (0 if any(k in lab for k in _RECURSE_HINTS) else 1, h)

    sel = sorted(parents, key=_pri)[:max(0, int(cap))]
    try:
        from core.runner import skip_requested as _skip
    except Exception:
        _skip = None
    found = set()
    for p in sel:
        if _skip and _skip():
            break
        found |= _crtsh_query(p, domain, timeout, 1, expired=False)[0] - known
    return {"status": "ok", "values": sorted(found), "note": f"recursive(parents={len(sel)})"}

def _certspotter(domain: str) -> list:
    url = (f"https://api.certspotter.com/v1/issuances?domain={urllib.parse.quote(domain)}"
           f"&include_subdomains=true&expand=dns_names")
    data = get_json(url, timeout=18, retries=2)
    subs = set()
    for item in (data if isinstance(data, list) else []):
        for name in item.get("dns_names", []):
            v = _valid_sub(name, domain)
            if v:
                subs.add(v)
    return list(subs)

def module_hackertarget(domain: str) -> dict:
    url = f"https://api.hackertarget.com/hostsearch/?q={urllib.parse.quote(domain)}"
    raw = get_text(url, timeout=20, retries=2, expect_json=False)
    if raw is None:
        return {"status": "error", "error": _err_msg(), "values": []}
    if "API count exceeded" in raw or "error check your search" in raw.lower():
        return {"status": "error", "error": "rate limit", "values": []}
    values = []
    for line in raw.splitlines():
        parts = line.strip().split(",")
        if len(parts) >= 2:
            v = _valid_sub(parts[0], domain)
            if v:
                values.append(f"subdomain:{v}")
                if _looks_like_ip(parts[1].strip()):
                    values.append(f"ip:{parts[1].strip()}")
    return {"status": "ok", "values": values}

def module_alienvault(domain: str) -> dict:
    url = (f"https://otx.alienvault.com/api/v1/indicators/domain/"
           f"{urllib.parse.quote(domain)}/passive_dns")

    _hdr = {"X-OTX-API-KEY": _OTX_KEY} if _OTX_KEY else None
    _to = 30 if _OTX_KEY else 18
    _ret = 1 if _OTX_KEY else 2
    data = get_json(url, timeout=_to, retries=_ret, headers=_hdr)
    if not isinstance(data, dict):
        if not _OTX_KEY and last_fetch_status() in (401, 403):
            return {"status": "skipped", "reason": t("OTX artık anahtar istiyor (ücretsiz) → config.yaml: otx",
                                                     "OTX asks for a key now (free) → config.yaml: otx"), "values": []}
        return {"status": "error", "error": _err_msg(), "values": []}
    subs, ips = set(), set()
    for rec in (data.get("passive_dns") or []):
        v = _valid_sub(rec.get("hostname", ""), domain)
        if v:
            subs.add(v)
        addr = (rec.get("address") or "").strip()
        if _looks_like_ip(addr):
            ips.add(addr)
    return {"status": "ok",
            "values": [f"subdomain:{s}" for s in subs] + [f"ip:{i}" for i in ips]}

def module_urlscan(domain: str) -> dict:
    url = (f"https://urlscan.io/api/v1/search/?q=domain:{urllib.parse.quote(domain)}"
           f"&size=100")
    data = get_json(url, timeout=18, retries=2)
    if not isinstance(data, dict):
        return {"status": "error", "error": _err_msg(), "values": []}
    subs, urls, ips = set(), set(), set()
    for res in (data.get("results") or []):
        page = res.get("page", {}) or {}
        v = _valid_sub(page.get("domain", ""), domain)
        if not v:           # the search also finds pages of others that only load something from the target
            continue
        subs.add(v)
        if page.get("url"):
            urls.add(page["url"])
        ip = page.get("ip", "")
        if _looks_like_ip(ip):
            ips.add(ip)
    return {"status": "ok",
            "values": [f"subdomain:{s}" for s in subs]
            + [f"url:{u}" for u in list(urls)[:300]]
            + [f"ip:{i}" for i in ips]}

def module_threatminer(domain: str) -> dict:
    url = f"https://api.threatminer.org/v2/domain.php?q={urllib.parse.quote(domain)}&rt=5"
    data = get_json(url, timeout=12, retries=1)
    if not isinstance(data, dict):
        return {"status": "error", "error": _err_msg(), "values": []}
    if str(data.get("status_code")) not in ("200",):
        return {"status": "empty", "values": []}
    subs = set()
    for s in (data.get("results") or []):
        v = _valid_sub(s, domain) if isinstance(s, str) else None
        if v:
            subs.add(v)
    return {"status": "ok", "values": list(subs)}

def module_rapiddns(domain: str) -> dict:
    url = f"https://rapiddns.io/subdomain/{urllib.parse.quote(domain)}?full=1"
    raw = get_text(url, timeout=18, retries=2, expect_json=False)
    if raw is None:
        return {"status": "error", "error": _err_msg(), "values": []}
    return {"status": "ok", "values": list(_hosts_from_text(raw, domain))}

def module_anubisdb(domain: str) -> dict:

    urls = [f"https://anubisdb.com/anubis/subdomains/{urllib.parse.quote(domain)}",
            f"https://jldc.me/anubis/subdomains/{urllib.parse.quote(domain)}"]
    empty = False
    for url in urls:
        data = get_json(url, timeout=12, retries=2)
        if isinstance(data, list):
            subs = {v for v in (_valid_sub(s, domain) for s in data if isinstance(s, str)) if v}
            if subs:
                return {"status": "ok", "values": list(subs)}
            empty = True            # it answered and knows nothing about this domain
            continue
        raw = get_text(url, timeout=12, retries=2, expect_json=False)
        if raw:
            hosts = list(_hosts_from_text(raw, domain))
            if hosts:
                return {"status": "ok", "values": hosts}
    if empty:
        return {"status": "empty", "values": []}
    return {"status": "error", "error": _err_msg(), "values": []}

def module_commoncrawl(domain: str) -> dict:
    indexes = get_json("https://index.commoncrawl.org/collinfo.json", timeout=12, retries=2)

    fallback_ids = ["CC-MAIN-2024-51", "CC-MAIN-2024-46", "CC-MAIN-2024-42",
                    "CC-MAIN-2024-38", "CC-MAIN-2024-33"]
    if isinstance(indexes, list) and indexes:

        index_ids = [ix.get("id") for ix in indexes[:5] if ix.get("id")]
        if not index_ids:
            index_ids = fallback_ids
    else:
        index_ids = fallback_ids

    subs, urls = set(), {}
    answered = 0
    import json as _json
    per_index_cap = 1000
    # Rows are sorted by host, so a big main site can fill the limit alone: ask again without it.
    _not_main = urllib.parse.quote(rf"!~url:https?://(www\.)?{re.escape(domain)}[:/].*", safe="")

    for idx_id in index_ids:

        try:
            url = (f"https://index.commoncrawl.org/{idx_id}-index"
                   f"?url=*.{urllib.parse.quote(domain)}&output=json&fl=url&limit={per_index_cap}")
            raw = get_text(url, timeout=15, retries=1, expect_json=False)
            if raw and raw.count("\n") >= per_index_cap - 1:
                raw += "\n" + (get_text(url + "&filter=" + _not_main, timeout=20, retries=1, expect_json=False) or "")
        except Exception:
            continue
        if raw is None:
            continue
        answered += 1
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = _json.loads(line)
                if not isinstance(obj, dict):
                    continue
                u = obj.get("url", "")

                if not isinstance(u, str) or not u or u in urls:
                    continue
                urls[u] = 1
                host = safe_host(u)
                v = _valid_sub(host, domain)
                if v:
                    subs.add(v)
            except Exception:

                subs.update(_hosts_from_text(line, domain))

    if not urls and not subs:
        return {"status": "error", "error": _err_msg(), "values": []}

    return {"status": "ok",
            "values": [f"subdomain:{s}" for s in subs] + [f"url:{u}" for u in list(urls)[:5000]],
            "note": "" if answered == len(index_ids) else t(f"{len(index_ids)} indeksin {answered} tanesi yanıt verdi",
                                                            f"{answered} of {len(index_ids)} indexes answered")}

_WAYBACK_ROWS = 8000

def module_wayback(domain: str) -> dict:

    url = (f"https://web.archive.org/cdx/search/cdx?url=*.{urllib.parse.quote(domain)}/*"
           f"&output=json&fl=original&collapse=urlkey&limit={_WAYBACK_ROWS}")
    data = get_json(url, timeout=25, retries=2, max_bytes=_BIG_BODY)
    if data is None:
        return {"status": "error", "error": _err_msg(), "values": []}
    subs, urls, seen_urls = set(), [], set()
    if isinstance(data, list) and len(data) > _WAYBACK_ROWS:
        # Rows are sorted by host and the limit is full: the later hosts are missing. Ask for about one row per
        # host: rows whose key starts with the same characters ("com,example,api)/") are merged.
        n = len(",".join(reversed(domain.split(".")))) + 13
        more = get_json(f"https://web.archive.org/cdx/search/cdx?url=*.{urllib.parse.quote(domain)}/*"
                        f"&output=json&fl=original&collapse=urlkey:{n}&limit=50000", timeout=40, retries=1, max_bytes=_BIG_BODY)
        for row in (more[1:] if isinstance(more, list) else []):
            v = _valid_sub(safe_host(row[0]), domain) if row and isinstance(row, list) and isinstance(row[0], str) else None
            if v:
                subs.add(v)
    for row in (data[1:] if isinstance(data, list) else []):
        if row and isinstance(row, list):
            u = row[0]

            if not isinstance(u, str) or not u or u in seen_urls:
                continue
            seen_urls.add(u)
            urls.append(f"url:{u}")
            host = safe_host(u)
            v = _valid_sub(host, domain)
            if v:
                subs.add(v)
    return {"status": "ok",
            "values": [f"subdomain:{s}" for s in subs] + urls[:5000]}

_CLOUD_ASN_ORGS = re.compile(
    r"(?i)("

    r"\bamazon\b|\baws\b|\bgoogle\b|\bmicrosoft\b|\bazure\b|\boracle\b|\balibaba\b|\btencent\b|"
    r"\bcloudflare\b|\bakamai\b|\bfastly\b|cloudfront|incapsula|imperva|sucuri|stackpath|"
    r"edgecast|limelight|\bcdn77\b|\bgcore\b|bunny|keycdn|cachefly|\bsection\b|\bibm\b|"

    r"vercel|netlify|heroku|\brender\b|fly\.io|railway|firebase|\bgithub\b|gitlab|surge\.sh|"
    r"\brenderco\b|platform\.sh|\bglitch\b|\brepl\.it|replit|\bpages\b|digitalocean|\bdo-app\b|"

    r"\blinode\b|vultr|\bovh\b|hetzner|leaseweb|contabo|scaleway|upcloud|hostinger|godaddy|"
    r"namecheap|bluehost|hostgator|dreamhost|siteground|kinsta|wp ?engine|rackspace|liquid ?web|"
    r"inmotion|a2 ?hosting|ionos|\b1&1\b|gandi|hostwinds|kamatera|time4vps|netcup|choopa|"
    r"datacamp|\bm247\b|psychz|quadranet|colocrossing|fdcservers|servers\.com|hostkey|melbicom|"
    r"\bovhcloud\b|dedipath|buyvm|frantech|racknerd|\bnexril\b|hostwinds|interserver|namecrane|"

    r"\blumen\b|level ?3|\bcogent\b|\bgtt\b|\bzayo\b|\bverizon\b|\bat&t\b|\bcomcast\b|\bntt\b|"
    r"\btelia\b|\bhurricane\b|\bhe\.net\b|"

    r"hosting|host|cloud|cdn|data ?cent(?:er|re)|colocation|\bcolo\b|dedicated|"
    r"\bvps\b|virtual ?server|\bservers?\b|web ?services|internet ?services|broadband|"
    r"telecom|communications?|\bisp\b|network ?solutions|digital ?ocean|content ?delivery"
    r")")

def _asn_prefixes(asn_num, org, cap=40):
    if org and _CLOUD_ASN_ORGS.search(org):
        return [], True
    try:
        raw = get_text(f"https://bgp.he.net/AS{asn_num}", timeout=18, retries=2, expect_json=False)
        if not raw:
            return [], False
        found = re.findall(r"\b(\d{1,3}(?:\.\d{1,3}){3}/\d{1,2})\b", raw)
        out = []
        for p in dict.fromkeys(found):
            try:
                bits = int(p.split("/")[1])
                octets = [int(x) for x in p.split("/")[0].split(".")]
                if all(0 <= o <= 255 for o in octets) and 16 <= bits <= 32:
                    out.append(p)
            except Exception:
                continue
        return out[:cap], False
    except Exception:
        return [], False

def _asn_by_dns(ip):
    """(number, organisation) from the DNS service of Team Cymru, or ("", "")"""
    try:
        import dns.resolver
        def ask(name):
            return b"".join(dns.resolver.resolve(name, "TXT", lifetime=8)[0].strings).decode("utf-8", "replace").split("|")
        num = ask(".".join(reversed(ip.split("."))) + ".origin.asn.cymru.com")[0].split()[0]
        try:
            org = ask(f"AS{num}.asn.cymru.com")[-1].strip()
        except Exception:
            org = ""
        return num, org[:80]
    except Exception:
        return "", ""

def module_asn(domain: str) -> dict:
    ip = dns_resolve(domain)
    if not ip:
        return {"status": "error", "error": t("IP çözülemedi", "IP could not be resolved"), "values": []}
    num, org_name = _asn_by_dns(ip)
    if num:
        values = [f"ip:{ip}", f"meta:asn=AS{num}"] + ([f"meta:org={org_name}"] if org_name else [])
        # Without the name of the organisation the blocks may be those of a hosting company.
        return {"status": "ok", "values": values + [f"meta:asn_prefix={p}" for p in (_asn_prefixes(num, org_name)[0] if org_name else [])]}
    raw = get_text(f"https://bgp.he.net/ip/{urllib.parse.quote(ip)}",
                   timeout=18, retries=2, expect_json=False)
    values = [f"ip:{ip}"]
    if raw:
        asn = re.findall(r"AS(\d+)", raw)
        org = re.findall(r"(?:OrgName|descr|netname)[:\s]+([^\n<]+)", raw)
        org_name = org[0].strip()[:80] if org else ""
        if asn:
            values.append(f"meta:asn=AS{asn[0]}")
            if org_name:
                values.append(f"meta:org={org_name}")

            prefixes, is_cloud = _asn_prefixes(asn[0], org_name)
            for pfx in prefixes:
                values.append(f"meta:asn_prefix={pfx}")
        elif org_name:
            values.append(f"meta:org={org_name}")
    return {"status": "ok", "values": values}

PASSIVE_MODULES = {
    "crtsh":        module_crtsh,
    "hackertarget": module_hackertarget,
    "alienvault":   module_alienvault,
    "urlscan":      module_urlscan,
    "anubisdb":     module_anubisdb,
    "commoncrawl":  module_commoncrawl,
    "wayback":      module_wayback,
    "asn":          module_asn,

}
