"""Services that need a key of the user. Same answers as in freesources: [(address, host or None, first year, last year)]."""
import base64
import json
import re
import time
from urllib.parse import quote

from modules.active.origin import keys as _keys
from modules.active.origin.freesources import _all_of, _fetch, _per_host

def _year(s):
    return int(str(s)[:4]) if str(s or "")[:4].isdigit() else None

def _json(url, timeout=20, **kw):
    data = json.loads(_fetch(url, timeout, expect_json=True, **kw))
    return data if isinstance(data, dict) else {"items": data}

def _post(url, body, headers, timeout=20):
    """POST with a JSON body; the services that moved to it answer nothing else."""
    import urllib.error
    import urllib.request
    from core.ssl_context import make_ssl_context
    from modules.active.origin.freesources import SourceError
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "Accept": "application/json", "User-Agent": "Mozilla/5.0", **headers})
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=make_ssl_context()) as r:
            return json.loads(r.read(20_000_000))
    except urllib.error.HTTPError as e:
        raise SourceError(f"HTTP {e.code}")
    except (OSError, ValueError) as e:
        raise SourceError(type(e).__name__)

def securitytrails(hosts, key):
    def ask(host):
        data = _json(f"https://api.securitytrails.com/v1/history/{host}/dns/a", headers={"APIKEY": key})
        return [(v.get("ip"), host, _year(r.get("first_seen")), _year(r.get("last_seen"))) for r in data.get("records") or [] for v in r.get("values") or []]
    return _per_host(ask, hosts[:3])            # 50 questions a month in the free plan

def shodan(hosts, key):
    def ask(q):
        data = _json(f"https://api.shodan.io/shodan/host/search?key={key}&query={quote(q)}", timeout=30)
        return [(m.get("ip_str"), None, None, None) for m in data.get("matches") or []]
    return _all_of([lambda: ask(f'ssl:"{hosts[0]}"'), lambda: ask(f"hostname:{hosts[0]}")])

def _all_ips(o):
    if isinstance(o, dict):
        return ([o["ip"]] if isinstance(o.get("ip"), str) else []) + [x for v in o.values() for x in _all_ips(v)]
    return [x for v in o for x in _all_ips(v)] if isinstance(o, list) else []

def censys_platform(hosts, key):
    """The API of the Censys Platform; the older search.censys.io was announced to end in 2026."""
    org = _keys.get("CENSYS_ORG_ID")
    data = _post("https://api.platform.censys.io/v3/global/search/query" + (f"?organization_id={quote(org)}" if org else ""),
                 {"query": f'host.services.cert.names: "{hosts[0]}"', "page_size": 100, "fields": ["host.ip"]}, {"Authorization": f"Bearer {key}"})
    return [(ip, None, None, None) for ip in _all_ips((data.get("result") or {}).get("hits") or [])]

def censys_legacy(hosts, key):
    auth = base64.b64encode(f"{key}:{_keys.get('CENSYS_API_SECRET')}".encode()).decode()
    data = _json(f"https://search.censys.io/api/v2/hosts/search?q=services.tls.certificates.leaf_data.names:{hosts[0]}&per_page=50", headers={"Authorization": f"Basic {auth}"})
    return [(h.get("ip"), None, None, None) for h in (data.get("result") or {}).get("hits") or []]

def zoomeye(hosts, key):
    q = base64.b64encode(f'ssl="{hosts[0]}" || hostname="{hosts[0]}"'.encode()).decode()
    data = _post("https://api.zoomeye.ai/v2/search", {"qbase64": q, "page": 1, "pagesize": 50}, {"API-KEY": key})
    return [(ip, None, None, None) for ip in _all_ips(data.get("data") or [])]

def fofa(hosts, key):
    q = quote(base64.b64encode(f'cert="{hosts[0]}" || domain="{hosts[0]}"'.encode()).decode())
    mail = _keys.get("FOFA_EMAIL")              # not needed any more, but still accepted
    data = _json(f"https://fofa.info/api/v1/search/all?key={key}" + (f"&email={quote(mail)}" if mail else "") + f"&qbase64={q}&fields=ip,host&size=100")
    if data.get("error"):
        from modules.active.origin.freesources import SourceError
        raise SourceError(str(data.get("errmsg"))[:60])
    return [(row[0] if isinstance(row, list) else row, None, None, None) for row in data.get("results") or []]

def virustotal(hosts, key):
    def ask(host):
        data = _json(f"https://www.virustotal.com/api/v3/domains/{host}/resolutions?limit=40", headers={"x-apikey": key})
        rows = [i.get("attributes") or {} for i in data.get("data") or []]
        return [(a.get("ip_address"), host, None, time.gmtime(a["date"]).tm_year if a.get("date") else None) for a in rows]
    return _per_host(ask, hosts[:4])            # 4 questions a minute in the free plan

def leakix(hosts, key):
    data = _json(f"https://leakix.net/domain/{hosts[0]}", headers={"api-key": key, "Accept": "application/json"})
    return [(e.get("ip"), None, None, None) for kind in ("Services", "Leaks") for e in data.get(kind) or []]

def whoisxml(hosts, key):
    data = _post("https://dns-history.whoisxmlapi.com/api/v1", {"apiKey": key, "searchType": "forward", "recordType": "a", "domainName": hosts[0]}, {})
    return [(ip, hosts[0], None, None) for ip in _all_ips(data) + _strings(data)]

def _strings(o):
    """Every text that is an address, whatever the field is called."""
    return re.findall(r'"((?:\d{1,3}\.){3}\d{1,3})"', json.dumps(o))

# name -> (function, key, second key that must be there)
KEYED = {
    "securitytrails": (securitytrails, "SECURITYTRAILS_API_KEY", None),
    "shodan": (shodan, "SHODAN_API_KEY", None),
    "censys": (censys_platform, "CENSYS_PLATFORM_TOKEN", None),
    "censys-legacy": (censys_legacy, "CENSYS_API_ID", "CENSYS_API_SECRET"),
    "zoomeye": (zoomeye, "ZOOMEYE_API_KEY", None),
    "fofa": (fofa, "FOFA_KEY", None),
    "virustotal": (virustotal, "VIRUSTOTAL_API_KEY", None),
    "leakix": (leakix, "LEAKIX_API_KEY", None),
    "whoisxml": (whoisxml, "WHOISXML_API_KEY", None),
}

def with_keys():
    """[(name, function(hosts))] of the services for which the user has a key."""
    out = []
    for name, (fn, key, other) in KEYED.items():
        value = _keys.get(key) or (_keys.get("FOFA_API_KEY") if key == "FOFA_KEY" else None)
        if value and (not other or _keys.get(other)):
            out.append((name, lambda hosts, fn=fn, value=value: fn(hosts, value)))
    return out
