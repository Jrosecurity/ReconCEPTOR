
import json as _json
from core.i18n import t
import ipaddress
from core.http_client import get_text
from modules.active.origin import keys as _keys

def _valid_ip(ip):
    try:
        a = ipaddress.ip_address(str(ip))
        return not (a.is_private or a.is_loopback or a.is_reserved or a.is_multicast)
    except (ValueError, TypeError):
        return False

def _uniq(ips):
    out, seen = [], set()
    for ip in ips:
        ip = (ip or "").strip()
        if ip and _valid_ip(ip) and ip not in seen:
            seen.add(ip)
            out.append(ip)
    return out

def securitytrails_historical(domain, timeout=15):
    key = _keys.get("SECURITYTRAILS_API_KEY")
    if not key:
        return []
    try:
        url = f"https://api.securitytrails.com/v1/history/{domain}/dns/a?apikey={key}"
        raw = get_text(url, timeout=timeout, retries=2, expect_json=True)
        if not raw:
            return []
        data = _json.loads(raw)
        ips = []
        for rec in (data.get("records", []) or []):
            for v in (rec.get("values", []) or []):
                ip = v.get("ip")
                if ip:
                    ips.append(ip)
        return _uniq(ips)
    except Exception:
        return []

def shodan_ssl_search(domain, timeout=15):
    key = _keys.get("SHODAN_API_KEY")
    if not key:
        return []
    try:
        q = f"ssl.cert.subject.cn:{domain}"
        url = (f"https://api.shodan.io/shodan/host/search?key={key}"
               f"&query={q}")
        raw = get_text(url, timeout=timeout, retries=2, expect_json=True)
        if not raw:
            return []
        data = _json.loads(raw)
        return _uniq(m.get("ip_str") for m in (data.get("matches", []) or []))
    except Exception:
        return []

def shodan_hostname_search(domain, timeout=15):
    key = _keys.get("SHODAN_API_KEY")
    if not key:
        return []
    try:
        url = (f"https://api.shodan.io/shodan/host/search?key={key}"
               f"&query=hostname:{domain}")
        raw = get_text(url, timeout=timeout, retries=2, expect_json=True)
        if not raw:
            return []
        data = _json.loads(raw)
        return _uniq(m.get("ip_str") for m in (data.get("matches", []) or []))
    except Exception:
        return []

def censys_cert_search(domain, timeout=15):
    api_id = _keys.get("CENSYS_API_ID")
    api_secret = _keys.get("CENSYS_API_SECRET")
    if not api_id or not api_secret:
        return []
    try:
        import base64
        auth = base64.b64encode(f"{api_id}:{api_secret}".encode()).decode()
        url = (f"https://search.censys.io/api/v2/hosts/search?q="
               f"services.tls.certificates.leaf_data.subject.common_name:{domain}&per_page=50")
        raw = get_text(url, timeout=timeout, retries=2, expect_json=True,
                       headers={"Authorization": f"Basic {auth}"})
        if not raw:
            return []
        data = _json.loads(raw)
        hits = (data.get("result", {}) or {}).get("hits", []) or []
        return _uniq(h.get("ip") for h in hits)
    except Exception:
        return []

def zoomeye_search(domain, timeout=15):
    key = _keys.get("ZOOMEYE_API_KEY")
    if not key:
        return []
    try:
        url = f"https://api.zoomeye.org/host/search?query=hostname:{domain}"
        raw = get_text(url, timeout=timeout, retries=2, expect_json=True,
                       headers={"API-KEY": key})
        if not raw:
            return []
        data = _json.loads(raw)
        ips = []
        for m in (data.get("matches", []) or []):
            ip = m.get("ip")
            if isinstance(ip, list):
                ips.extend(ip)
            elif ip:
                ips.append(ip)
        return _uniq(ips)
    except Exception:
        return []

def fofa_search(domain, timeout=15):
    email = _keys.get("FOFA_EMAIL")
    key = _keys.get("FOFA_KEY") or _keys.get("FOFA_API_KEY")
    if not email or not key:
        return []
    try:
        import base64
        query = base64.b64encode(f'domain="{domain}"'.encode()).decode()
        url = (f"https://fofa.info/api/v1/search/all?email={email}&key={key}"
               f"&qbase64={query}&fields=ip&size=100")
        raw = get_text(url, timeout=timeout, retries=2, expect_json=True)
        if not raw:
            return []
        data = _json.loads(raw)
        return _uniq(row[0] if isinstance(row, list) else row
                     for row in (data.get("results", []) or []))
    except Exception:
        return []

def virustotal_resolutions(domain, timeout=15):
    key = _keys.get("VIRUSTOTAL_API_KEY")
    if not key:
        return []
    try:
        url = f"https://www.virustotal.com/api/v3/domains/{domain}/resolutions?limit=40"
        raw = get_text(url, timeout=timeout, retries=2, expect_json=True,
                       headers={"x-apikey": key})
        if not raw:
            return []
        data = _json.loads(raw)
        ips = []
        for item in (data.get("data", []) or []):
            attr = item.get("attributes", {}) if isinstance(item, dict) else {}
            ip = attr.get("ip_address")
            if ip:
                ips.append(ip)
        return _uniq(ips)
    except Exception:
        return []

def netlas_search(domain, timeout=15):
    key = _keys.get("NETLAS_API_KEY")
    if not key:
        return []
    try:
        url = f"https://app.netlas.io/api/responses/?q=domain:{domain}&limit=50"
        raw = get_text(url, timeout=timeout, retries=2, expect_json=True,
                       headers={"X-API-Key": key})
        if not raw:
            return []
        data = _json.loads(raw)
        ips = []
        items = data.get("items", []) if isinstance(data, dict) else []
        for it in (items or []):
            d = it.get("data", {}) if isinstance(it, dict) else {}
            ip = d.get("ip")
            if not ip:
                h = str(d.get("host", ""))
                ip = h if _valid_ip(h) else None
            if ip:
                ips.append(ip)
        return _uniq(ips)
    except Exception:
        return []

def leakix_search(domain, timeout=15):
    key = _keys.get("LEAKIX_API_KEY")
    if not key:
        return []
    try:
        url = f"https://leakix.net/api/subdomains/{domain}"
        raw = get_text(url, timeout=timeout, retries=2, expect_json=True,
                       headers={"api-key": key, "Accept": "application/json"})
        if not raw:
            return []
        data = _json.loads(raw)
        ips = []
        rows = data if isinstance(data, list) else data.get("subdomains", [])
        for r in (rows or []):
            if not isinstance(r, dict):
                continue
            ip = r.get("ip")
            if ip:
                ips.append(ip)
            for ip2 in (r.get("distinct_ips", []) or []):
                ips.append(ip2)
        return _uniq(ips)
    except Exception:
        return []

def whoisxml_history(domain, timeout=15):
    key = _keys.get("WHOISXML_API_KEY")
    if not key:
        return []
    try:
        url = (f"https://www.whoisxmlapi.com/whoisserver/DNSService?apiKey={key}"
               f"&domainName={domain}&type=A&outputFormat=JSON")
        raw = get_text(url, timeout=timeout, retries=2, expect_json=True)
        if not raw:
            return []
        data = _json.loads(raw)
        ips = []
        rec = data.get("DNSData", {}) if isinstance(data, dict) else {}
        for r in (rec.get("dnsRecords", []) or []):
            if isinstance(r, dict):
                ip = r.get("address") or r.get("ip")
                if ip:
                    ips.append(ip)
        return _uniq(ips)
    except Exception:
        return []

ALL_SOURCES = [
    ("securitytrails-historical", securitytrails_historical),
    ("shodan-ssl", shodan_ssl_search),
    ("shodan-hostname", shodan_hostname_search),
    ("censys-cert", censys_cert_search),
    ("zoomeye", zoomeye_search),
    ("fofa", fofa_search),
    ("virustotal", virustotal_resolutions),
    ("netlas", netlas_search),
    ("leakix", leakix_search),
    ("whoisxml", whoisxml_history),
]

def collect_from_sources(domain, progress=None):
    found = {}
    for name, fn in ALL_SOURCES:
        try:
            ips = fn(domain)
        except Exception:
            ips = []
        for ip in ips:
            found.setdefault(ip, set()).add(name)
        if ips and progress is not None:
            try:
                progress.info(t(f"origin: {name} → {len(ips)} aday", f"origin: {name} → {len(ips)} candidates"))
            except Exception:
                pass
    return found
