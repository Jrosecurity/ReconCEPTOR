
import urllib.parse
import time
import re

from core.http_client import get_json

def module_chaos(domain: str, api_key: str) -> dict:
    if not api_key:
        return {"status": "skipped", "reason": "API key yok", "values": []}
    url = f"https://dns.projectdiscovery.io/dns/{urllib.parse.quote(domain)}/subdomains"
    data = get_json(url, headers={"Authorization": api_key}, timeout=45)
    if not isinstance(data, dict):
        return {"status": "error", "error": "ulaşılamadı veya geçersiz key", "values": []}
    subs = []
    for sub in (data.get("subdomains") or []):
        if isinstance(sub, str) and sub:
            full = sub if sub.endswith("." + domain) or sub == domain else f"{sub}.{domain}"
            subs.append(f"subdomain:{full.lower()}")
    return {"status": "ok" if subs else "empty", "values": subs}

def module_shodan(domain: str, api_key: str) -> dict:
    if not api_key:
        return {"status": "skipped", "reason": "API key yok", "values": []}
    values = []
    data = get_json(f"https://api.shodan.io/dns/domain/{urllib.parse.quote(domain)}"
                    f"?key={api_key}", timeout=30)
    if isinstance(data, dict):
        for sub in (data.get("subdomains") or []):
            values.append(f"subdomain:{sub}.{domain}")
        for rec in (data.get("data") or []):
            if rec.get("type") in ("A", "AAAA") and rec.get("value"):
                values.append(f"ip:{rec['value']}")
    data2 = get_json(f"https://api.shodan.io/shodan/host/search?key={api_key}"
                     f"&query=hostname:{urllib.parse.quote(domain)}", timeout=30)
    if isinstance(data2, dict):
        for m in data2.get("matches", []):
            if m.get("ip_str"):
                values.append(f"ip:{m['ip_str']}")
            if m.get("port"):
                values.append(f"port:{m['port']}")
            product, version = m.get("product", ""), m.get("version", "")
            if product:
                values.append(f"technology:{product}/{version}" if version
                              else f"technology:{product}")
    return {"status": "ok" if values else "empty", "values": values}

def module_securitytrails(domain: str, api_key: str) -> dict:
    if not api_key:
        return {"status": "skipped", "reason": "API key yok", "values": []}
    values = []
    data = get_json(f"https://api.securitytrails.com/v1/domain/{urllib.parse.quote(domain)}"
                    f"/subdomains?children_only=false&include_inactive=true",
                    headers={"APIKEY": api_key}, timeout=30)
    if isinstance(data, dict):
        for sub in (data.get("subdomains") or []):
            values.append(f"subdomain:{sub}.{domain}")
    data2 = get_json(f"https://api.securitytrails.com/v1/history/"
                     f"{urllib.parse.quote(domain)}/dns/a",
                     headers={"APIKEY": api_key}, timeout=30)
    if isinstance(data2, dict):
        for rec in data2.get("records", []):
            for val in rec.get("values", []):
                if val.get("ip"):
                    values.append(f"ip:{val['ip']}")
    return {"status": "ok" if values else "empty", "values": values}

def module_github(domain: str, api_key: str) -> dict:
    if not api_key:
        return {"status": "skipped", "reason": "API key yok", "values": []}
    values, seen = [], set()

    queries = [
        f'"{domain}" filename:.env',
        f'"{domain}" filename:.npmrc',
        f'"{domain}" filename:credentials',
        f'"{domain}" "BEGIN RSA PRIVATE KEY"',
        f'"{domain}" password',
        f'"{domain}" api_key',
    ]

    NOISE_REPO = ("wordlist", "seclist", "payloadsallthething", "payload", "awesome",
                  "dork", "top-1m", "top1million", "alexa", "majestic", "cheatsheet",
                  "hacktricks", "dictionary", "fuzzdb", "list-of", "-lists", "collection")
    NOISE_FILE = ("readme", "license", "changelog", "contributing", "code_of_conduct")

    def _is_noise(repo, fname):
        rl, fl = repo.lower(), fname.lower()
        if any(n in rl for n in NOISE_REPO):
            return True
        if any(fl.startswith(n) for n in NOISE_FILE):
            return True
        if fl.endswith((".md", ".rst")):
            return True
        return False

    _dom_re = re.compile(r"(?<![a-zA-Z0-9-])" + re.escape(domain) + r"(?![a-zA-Z0-9-])", re.I)

    def _domain_bounded(item):
        tms = item.get("text_matches") or []
        if not tms:
            return True
        for tm in tms:
            if _dom_re.search(tm.get("fragment", "") or ""):
                return True
        return False

    headers = {"Authorization": f"token {api_key}",
               "Accept": "application/vnd.github.v3.text-match+json"}
    for q in queries:
        url = (f"https://api.github.com/search/code?q={urllib.parse.quote(q)}"
               f"&per_page=10")
        data = get_json(url, headers=headers, timeout=20)
        if not isinstance(data, dict):
            time.sleep(2)
            continue
        for item in (data.get("items") or []):
            file_url = item.get("html_url", "")
            repo = item.get("repository", {}).get("full_name", "")
            fname = item.get("name", "")
            if (file_url and file_url not in seen
                    and not _is_noise(repo, fname)
                    and _domain_bounded(item)):
                seen.add(file_url)
                values.append(f"meta:github_leak={repo}:{fname}:{file_url}")
        time.sleep(2)
    return {"status": "ok" if values else "empty", "values": values}

API_MODULES = {
    "chaos":          module_chaos,
    "shodan":         module_shodan,
    "securitytrails": module_securitytrails,
    "github":         module_github,
}
