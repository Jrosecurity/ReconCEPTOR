
import ipaddress
import json
import re
import xml.etree.ElementTree as ET
from enum import Enum

from core.normalizer import safe_host

_WAF_JUNK_PARAM_NAMES = frozenset({
    "cwudnsai", "swudnsai", "__cf_chl_jschl_tk__", "__cf_chl_captcha_tk__",
    "__cf_chl_f_tk", "__cf_chl_rt_tk", "cf_chl_prog", "cf_chl_rt_tk",
    "cf_ob_info", "cf_use_ob", "sucuri_cloudproxy_js", "awswafcookie",
})
_WAF_JUNK_URL_RE = re.compile(
    r"(?i)(?:_Incapsula_Resource|/cdn-cgi/(?:challenge|chl|bm/)|__cf_chl|"
    r"/_sec/cp_challenge|/akamai/sec|/_Incapsula|x-iinfo)")


def _is_ip_literal(s: str) -> bool:
    if not s:
        return False
    s = s.strip().strip("[]")
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False

def _strip_port(h: str) -> str:
    h = (h or "").strip()
    if h.startswith("["):
        end = h.find("]")
        return h[1:end] if end != -1 else h.strip("[]")
    if h.count(":") == 1:
        return h.split(":")[0]
    return h

class ParseStatus(Enum):
    OK           = "ok"
    EMPTY        = "empty"
    PARSE_FAILED = "parse_failed"

class ParseResult:
    def __init__(self, values: list, status: ParseStatus, note: str = ""):
        self.values = values
        self.status = status
        self.note   = note

    @property
    def ok(self):
        return self.status == ParseStatus.OK

    def __len__(self):
        return len(self.values)

_ANSI = re.compile(r"\x1b\[[0-9;]*[mGKHF]")

def parse_output(tool_name: str, raw: str) -> ParseResult:
    if not raw or not raw.strip():
        return ParseResult([], ParseStatus.EMPTY, "Boş çıktı")

    if "\x1b[" in raw:
        raw = _ANSI.sub("", raw)

    specific = _TOOL_PARSERS.get(tool_name)
    if specific:
        try:
            values = specific(raw)

            return ParseResult(values, ParseStatus.OK if values else ParseStatus.EMPTY)
        except Exception:
            pass

    strategies = [
        ("json",       _parse_json),
        ("jsonl",      _parse_jsonl),
        ("xml",        _parse_xml_nmap),
        ("plain_list", _parse_plain_list),
    ]

    for name, fn in strategies:
        try:
            values = fn(raw)
            if values:
                return ParseResult(values, ParseStatus.OK, f"strateji={name}")
        except Exception:
            continue

    return ParseResult([], ParseStatus.PARSE_FAILED, "Hiçbir strateji çalışmadı")

def _parse_json(raw: str) -> list:
    data = json.loads(raw)
    if isinstance(data, list):
        return _extract_strings(data)
    if isinstance(data, dict):
        return _extract_strings_from_dict(data)
    return []

def _parse_jsonl(raw: str) -> list:
    results = []
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            results.extend(_extract_strings_from_dict(obj))
        except json.JSONDecodeError:

            if _looks_like_domain_or_url(line):
                results.append(line)
    return results

def _parse_xml_nmap(raw: str) -> list:
    root = ET.fromstring(raw)
    results = []
    for host in root.findall(".//host"):

        for addr in host.findall("address"):
            if addr.get("addrtype") in ("ipv4", "ipv6"):
                results.append(f"ip:{addr.get('addr', '')}")

        for hn in host.findall(".//hostname"):
            name = hn.get("name", "")
            if name:
                results.append(f"subdomain:{name}")

        for port in host.findall(".//port"):
            portid   = port.get("portid", "")
            protocol = port.get("protocol", "tcp")
            state    = port.find("state")
            if state is not None and state.get("state") == "open":
                service = port.find("service")
                svc_name = service.get("name", "") if service is not None else ""
                results.append(f"port:{portid}/{protocol}:{svc_name}")

    return results

def _parse_plain_list(raw: str) -> list:
    results = []
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        results.append(line)
    return results

def _parse_subfinder(raw: str) -> list:
    return [line.strip() for line in raw.splitlines()
            if line.strip() and not line.startswith("[")]

def _parse_amass(raw: str) -> list:
    results = []
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            name = obj.get("name") or obj.get("domain") or obj.get("host")
            if name:
                results.append(name)
        except json.JSONDecodeError:

            if _looks_like_domain_or_url(line):
                results.append(line)
    return results

def _parse_httpx(raw: str) -> list:
    results = []
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)

            url = obj.get("url") or obj.get("input")
            if url:
                results.append(f"url:{url}")

            host = obj.get("host") or ""
            if host and "://" not in host:
                _h = _strip_port(host)
                if _is_ip_literal(_h):
                    results.append(f"ip:{_h}")
                else:
                    results.append(f"subdomain:{_h}")
            inp = obj.get("input") or ""
            if inp and "://" not in inp:
                _i = _strip_port(inp)
                if _i and not _is_ip_literal(_i):
                    results.append(f"subdomain:{_i}")

            th = obj.get("input") or url or host or ""
            if "://" in th:
                th = th.split("://", 1)[1]
            th = th.split("/")[0].split(":")[0].lower()
            for tech in (obj.get("tech") or []):
                results.append(f"technology:{tech}")
                if th and "." in th:
                    results.append(f"meta:tech_host={tech}|{th}")

            status = obj.get("status_code")
            if status:
                results.append(f"meta:status={status}:{url or host}")
        except json.JSONDecodeError:
            if _looks_like_domain_or_url(line):
                results.append(line)
    return results

def _parse_gau(raw: str) -> list:
    results = []
    for line in raw.splitlines():
        line = line.strip()
        if line and line.startswith("http"):
            results.append(f"url:{line}")
    return results

def _parse_waybackurls(raw: str) -> list:
    return _parse_gau(raw)

_GOSPIDER_URL = re.compile(r"https?://[^\s\"'<>\]]+")

def _parse_gospider(raw: str) -> list:
    results, seen = [], set()
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("INFO") or line.startswith("ERROR"):
            continue
        m = _GOSPIDER_URL.search(line)
        if m:
            u = m.group(0).rstrip(".,);")
            if u not in seen:
                seen.add(u)
                results.append(f"url:{u}")
    return results

def _parse_katana(raw: str) -> list:
    results = []
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue

        if line[0] != "{":
            if line.startswith("http"):
                results.append(f"url:{line}")
            continue

        try:
            obj = json.loads(line)
            req = obj.get("request") or {}
            ep = (obj.get("endpoint") or obj.get("url")
                  or req.get("endpoint") or req.get("url"))
            if ep:
                results.append(f"url:{ep}")
            page = req.get("endpoint") or ""
            for x in (obj.get("response") or {}).get("xhr_requests") or []:         # --headless: what the page itself asked for
                u, m = str(x.get("endpoint") or ""), str(x.get("method") or "GET").upper()
                if not re.match(r"(?:https?|wss?)://", u, re.I) or not re.fullmatch(r"[A-Z]{3,10}", m) or m == "OPTIONS":
                    continue
                on = (x.get("headers") or {}).get("Referer") or page
                if safe_host(on) == safe_host(u):       # import() names the script as referrer, not the page
                    on = page or on
                if m == "GET" and u[:4].lower() == "http":
                    results.append(f"url:{u}")
                results.append("meta:browser_request=" + "|".join(p.replace("|", "%7C") for p in (m, u.split("#")[0], str(on).split("#")[0])))
        except (json.JSONDecodeError, AttributeError, TypeError):
            if line.startswith("http"):
                results.append(f"url:{line}")
    return list(dict.fromkeys(results))

def _parse_arjun(raw: str) -> list:
    results = []

    VULN_HINTS = {
        "redirect": "open_redirect", "next": "open_redirect",
        "url": "open_redirect", "return": "open_redirect",
        "return_url": "open_redirect", "callback": "open_redirect",
        "id": "idor", "user_id": "idor", "account": "idor",
        "user": "idor", "uid": "idor", "pid": "idor",
        "file": "lfi", "path": "lfi", "dir": "lfi",
        "include": "lfi", "page": "lfi", "doc": "lfi",
        "q": "sqli", "search": "sqli", "query": "sqli",
        "token": "auth_bypass", "key": "auth_bypass",
        "api_key": "auth_bypass", "secret": "auth_bypass",
        "cmd": "rce", "exec": "rce", "command": "rce",
        "ping": "rce", "host": "ssrf", "server": "ssrf",
        "dest": "ssrf", "target": "ssrf",
    }

    def _add_param(param: str, url: str = ""):
        p = param.strip().rstrip("=").lower()
        if not p or len(p) > 50:
            return
        if p in _WAF_JUNK_PARAM_NAMES or (url and _WAF_JUNK_URL_RE.search(url)):
            return
        results.append(f"parameter:{p}")
        if url:
            results.append(f"meta:param_src={url}|{p}")
        hint = VULN_HINTS.get(p)
        if hint:
            results.append(f"meta:param_hint={p}:{hint}:{url}")

    try:
        data = json.loads(raw.strip())
    except json.JSONDecodeError:

        for line in raw.splitlines():
            line = line.strip().rstrip("=")
            if line and not line.startswith("[") and not line.startswith("{"):
                _add_param(line)
        return results

    if isinstance(data, list):
        for item in data:
            if isinstance(item, dict):
                url = item.get("url", "")
                params = item.get("params", item.get("parameters", []))
                if isinstance(params, list):
                    for p in params:
                        _add_param(p, url)
        return results

    if isinstance(data, dict):
        for url, value in data.items():
            if isinstance(value, list):

                for p in value:
                    if isinstance(p, str):
                        _add_param(p, url)

            elif isinstance(value, dict):

                for key, params in value.items():
                    if isinstance(params, list):
                        for p in params:
                            if isinstance(p, str):
                                _add_param(p, url)

    return results

def _parse_paramspider(raw: str) -> list:
    results = []
    VULN_HINTS = {
        "redirect": "open_redirect", "next": "open_redirect",
        "url": "open_redirect", "return": "open_redirect",
        "id": "idor", "user_id": "idor", "uid": "idor",
        "file": "lfi", "path": "lfi", "page": "lfi",
        "q": "sqli", "search": "sqli", "query": "sqli",
        "cmd": "rce", "exec": "rce", "host": "ssrf",
    }
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("[") or not line.startswith("http"):
            continue

        if "?" in line:
            from urllib.parse import urlparse, parse_qs
            try:
                parsed = urlparse(line)
                params = parse_qs(parsed.query)
                for p in params:
                    p_lower = p.lower()
                    results.append(f"parameter:{p_lower}")

                    results.append(f"meta:param_url={p_lower}:{line}")
                    hint = VULN_HINTS.get(p_lower)
                    if hint:
                        results.append(f"meta:param_hint={p_lower}:{hint}:{line}")

                base_ep = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
                if parsed.scheme and parsed.netloc:
                    results.append(f"url:{base_ep}")
            except Exception:
                pass
    return results

def _parse_wafw00f(raw: str) -> list:
    results = []
    try:
        data = json.loads(raw)
        if isinstance(data, list):
            for entry in data:
                waf = entry.get("detected_wafs") or entry.get("waf")
                if waf:
                    if isinstance(waf, list):
                        for w in waf:
                            results.append(f"technology:WAF:{w}")
                    else:
                        results.append(f"technology:WAF:{waf}")
    except Exception:

        for line in raw.splitlines():
            low = line.lower()
            if "is behind" in low:
                m = re.search(r"is behind\s+(.+?)(?:\s+WAF|\.\s*$|$)", line, re.I)
                waf = (m.group(1).strip() if m else line.strip())[:120]
                results.append(f"technology:WAF:{waf}")
            elif "detected" in low and "no waf" not in low:
                results.append(f"technology:WAF:{line.strip()[:120]}")
    return results

def _parse_trufflehog(raw: str) -> list:
    import os as _os
    results = []
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            raw_val = obj.get("Raw") or obj.get("raw") or obj.get("secret")
            det_type = obj.get("DetectorName") or obj.get("detector_name", "secret")

            src = ""
            data = (obj.get("SourceMetadata") or {}).get("Data") or {}
            for k in ("Filesystem", "Git", "Github", "Gitlab"):
                d = data.get(k)
                if isinstance(d, dict):
                    src = d.get("file") or d.get("link") or d.get("repository") or ""
                    if src:
                        break
            label = f"{det_type} [{_os.path.basename(src)}]" if src else det_type
            if raw_val:
                results.append(f"secret:{label}:{raw_val}")
        except json.JSONDecodeError:
            pass
    return results

def _parse_naabu(raw: str) -> list:
    results = []
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            port = obj.get("port")
            host = obj.get("host") or obj.get("ip")
            if port:
                results.append(f"port:{port}")
            if host:
                if _looks_like_ip(host):
                    results.append(f"ip:{host}")
                else:
                    results.append(f"subdomain:{host}")
        except json.JSONDecodeError:

            if ":" in line:
                parts = line.rsplit(":", 1)
                if len(parts) == 2 and parts[1].isdigit():
                    results.append(f"port:{parts[1]}")
    return results

SOFT_404_TITLES = [
    "not found", "404", "page not found", "error", "not exist",
    "doesn't exist", "no page", "oops", "gone", "missing",
    "bulunamadı", "sayfa bulunamadı",
]

def _is_soft_404(result: dict, baseline_size: int = 0) -> bool:
    title = (result.get("title") or "").lower()
    if any(kw in title for kw in SOFT_404_TITLES):
        return True

    size = result.get("length", result.get("content-length", 0))
    if baseline_size > 0 and size == baseline_size:
        return True

    return False

def _catchall(status_counts: dict, total: int):
    if total >= 80 and status_counts:
        top_status, top_n = max(status_counts.items(), key=lambda x: x[1])
        if top_n / total >= 0.88:
            return (top_status, top_n)
    return None

def _parse_ffuf(raw: str) -> list:
    results, status_counts = [], {}
    try:
        data = json.loads(raw)
        sizes = [r.get("length", 0) for r in data.get("results", [])]
        baseline_size = 0
        if sizes:
            from collections import Counter
            most_common = Counter(sizes).most_common(1)
            if most_common and most_common[0][1] > 3:
                baseline_size = most_common[0][0]
        for result in data.get("results", []):
            url    = result.get("url", "")
            status = result.get("status", 0)
            if not url or status in (0, 404, 429, 500, 503):
                continue
            if _is_soft_404(result, baseline_size):
                continue
            status_counts[status] = status_counts.get(status, 0) + 1
            results.append(f"meta:fuzz=ffuf|{status}|{url}")
    except json.JSONDecodeError:
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                url    = obj.get("url", "")
                status = obj.get("status", 404)
                if url and status not in (0, 404, 429, 500, 503) and not _is_soft_404(obj):
                    status_counts[status] = status_counts.get(status, 0) + 1
                    results.append(f"meta:fuzz=ffuf|{status}|{url}")
            except Exception:
                pass
    ca = _catchall(status_counts, len(results))
    if ca:
        dom = str(ca[0])

        kept = [r for r in results if r.split("|", 2)[1] != dom]
        return [f"meta:fuzz_catchall=ffuf|{ca[0]}|{ca[1]}"] + kept
    return results

def _parse_feroxbuster(raw: str) -> list:
    results, status_counts = [], {}
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            url    = obj.get("url", "")
            status = obj.get("status", 0)
            if url and obj.get("type") == "response" and status not in (0, 404, 429, 500, 503):
                status_counts[status] = status_counts.get(status, 0) + 1
                results.append(f"meta:fuzz=feroxbuster|{status}|{url}")
        except Exception:
            pass
    ca = _catchall(status_counts, len(results))
    if ca:
        dom = str(ca[0])
        kept = [r for r in results if r.split("|", 2)[1] != dom]
        return [f"meta:fuzz_catchall=feroxbuster|{ca[0]}|{ca[1]}"] + kept
    return results

def _parse_whatweb(raw: str) -> list:
    results = []
    try:
        data = json.loads(raw)
        items = data if isinstance(data, list) else [data]
        for item in items:
            plugins = item.get("plugins", {})
            for tech, info in plugins.items():

                versions = info.get("version", [])
                if versions:
                    results.append(f"technology:{tech}/{versions[0]}")
                else:
                    strings = info.get("string", [])
                    if strings:
                        results.append(f"technology:{tech}/{strings[0]}")
                    else:
                        results.append(f"technology:{tech}")
    except (json.JSONDecodeError, AttributeError):
        pass
    return results

def _parse_gitleaks(raw: str) -> list:
    results = []
    try:
        data = json.loads(raw)
        items = data if isinstance(data, list) else [data]
        for item in items:
            secret    = item.get("Secret", item.get("secret", ""))
            desc      = item.get("Description", item.get("description", "secret"))
            rule_id   = item.get("RuleID", item.get("rule_id", ""))
            if secret and len(secret) >= 8:
                label = rule_id or desc
                results.append(f"secret:{label}:{secret}")
    except (json.JSONDecodeError, AttributeError):
        pass
    return results

def _parse_masscan(raw: str) -> list:
    results = []
    try:
        data = json.loads(raw)
        items = data if isinstance(data, list) else [data]
        for item in items:
            ip    = item.get("ip", "")
            ports = item.get("ports", [])
            if ip:
                results.append(f"ip:{ip}")
            for p in ports:
                port  = p.get("port", "")
                proto = p.get("proto", "tcp")
                if port and p.get("status") == "open":
                    results.append(f"port:{port}/{proto}")
    except (json.JSONDecodeError, AttributeError):

        for line in raw.splitlines():
            line = line.strip().strip(",")
            if not line or line in ("[", "]"):
                continue
            try:
                item = json.loads(line)
                ip   = item.get("ip", "")
                if ip:
                    results.append(f"ip:{ip}")
                for p in item.get("ports", []):
                    port = p.get("port", "")
                    if port:
                        results.append(f"port:{port}")
            except Exception:
                pass
    return results

def _parse_bbot(raw: str) -> list:
    results = []
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
            btype = item.get("type", "")
            data  = item.get("data", "")
            if btype == "DNS_NAME" and data:
                results.append(f"subdomain:{data}")
            elif btype == "IP_ADDRESS" and data:
                results.append(f"ip:{data}")
            elif btype == "URL" and data:
                results.append(f"url:{data}")
            elif btype == "TECHNOLOGY" and data:
                results.append(f"technology:{data}")
            elif btype == "OPEN_TCP_PORT" and data:

                parts = str(data).rsplit(":", 1)
                if len(parts) == 2:
                    results.append(f"port:{parts[1]}")
        except (json.JSONDecodeError, AttributeError):
            pass
    return results

def _parse_testssl(raw: str) -> list:
    results = []
    try:
        data = json.loads(raw)
        items = data if isinstance(data, list) else [data]
        for item in items:
            severity = item.get("severity", "").upper()
            finding  = item.get("finding", "")
            item_id  = item.get("id", "")

            if severity in ("HIGH", "CRITICAL", "MEDIUM") and finding:
                results.append(f"technology:SSL_ISSUE:{item_id}:{finding[:80]}")
    except (json.JSONDecodeError, AttributeError):
        pass
    return results

def _parse_gf(raw: str) -> list:
    results = []
    for line in raw.splitlines():
        line = line.strip()
        if line and line.startswith("http"):
            results.append(f"url:{line}")
    return results

def _parse_nuclei(raw: str) -> list:
    results = []
    for line in raw.splitlines():
        line = line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            o = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = o.get("info", {}) or {}
        sev = (info.get("severity") or "unknown").lower()
        tid = o.get("template-id") or o.get("templateID") or "?"
        name = info.get("name") or tid
        at = o.get("matched-at") or o.get("matched_at") or o.get("host") or ""
        results.append(f"meta:nuclei={sev}|{tid}|{name}|{at}")
    return results

def _parse_dalfox(raw: str) -> list:
    results = []
    raw = (raw or "").strip()
    if not raw:
        return results
    data = None
    try:
        data = json.loads(raw)
    except Exception:

        for line in raw.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                o = json.loads(line)
            except Exception:
                continue
            _dalfox_one(o, results)
        return results
    if isinstance(data, list):
        for o in data:
            if isinstance(o, dict):
                _dalfox_one(o, results)
    elif isinstance(data, dict):
        _dalfox_one(data, results)
    return results

def _dalfox_one(o, results):
    typ = (o.get("type") or "").upper()
    if typ not in ("V", "R"):
        return
    sev = (o.get("severity") or "").lower() or ("high" if typ == "V" else "medium")
    param = o.get("param") or ""
    url = o.get("data") or o.get("evidence") or o.get("message_str") or ""
    if not url:
        return
    results.append(f"meta:dalfox={typ}|{sev}|{param}|{url}")

def _parse_dnsx(raw: str) -> list:
    results = []
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("["):
            continue
        host = line.split()[0].strip()
        if _looks_like_domain_or_url(host):
            results.append(f"subdomain:{host}")
        for ip in re.findall(r"\[(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\]", line):
            results.append(f"ip:{ip}")
    return results

_TOOL_PARSERS = {
    "subfinder":    _parse_subfinder,
    "amass":        _parse_amass,
    "assetfinder":  _parse_subfinder,
    "findomain":    _parse_subfinder,
    "bbot":         _parse_bbot,
    "httpx":        _parse_httpx,
    "gau":          _parse_gau,
    "urlfinder":    _parse_gau,
    "waybackurls":  _parse_waybackurls,
    "katana":       _parse_katana,
    "hakrawler":    _parse_gau,
    "gospider":     _parse_gospider,
    "arjun":        _parse_arjun,
    "dalfox":       _parse_dalfox,
    "paramspider":  _parse_paramspider,
    "wafw00f":      _parse_wafw00f,
    "whatweb":      _parse_whatweb,
    "trufflehog":   _parse_trufflehog,
    "gitleaks":     _parse_gitleaks,
    "masscan":      _parse_masscan,
    "nmap":         _parse_xml_nmap,
    "testssl":      _parse_testssl,
    "naabu":        _parse_naabu,
    "ffuf":         _parse_ffuf,
    "feroxbuster":  _parse_feroxbuster,
    "gf":           _parse_gf,
    "dnsx":         _parse_dnsx,
    "nuclei":       _parse_nuclei,
    "puredns":      _parse_subfinder,
    "shuffledns":   _parse_subfinder,
}

def _looks_like_domain_or_url(s: str) -> bool:
    s = s.strip()
    if s.startswith("http"):
        return True
    return bool(re.match(r"^[a-zA-Z0-9]([a-zA-Z0-9\-\.]*[a-zA-Z0-9])?$", s) and "." in s)

def _looks_like_ip(s: str) -> bool:
    return bool(re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", s))

def _extract_strings(data: list) -> list:
    results = []
    for item in data:
        if isinstance(item, str):
            results.append(item)
        elif isinstance(item, dict):
            results.extend(_extract_strings_from_dict(item))
    return results

def _extract_strings_from_dict(obj: dict) -> list:
    if not isinstance(obj, dict):
        return [obj.strip()] if isinstance(obj, str) and obj.strip() else []
    priority_keys = [
        "name", "domain", "host", "subdomain", "url",
        "endpoint", "address", "value", "target"
    ]
    results = []
    for key in priority_keys:
        val = obj.get(key)
        if isinstance(val, str) and val.strip():
            results.append(val.strip())
        elif isinstance(val, list):
            results.extend([v for v in val if isinstance(v, str)])
    return results

KNOWN_TYPES = {
    "subdomain", "url", "port", "ip", "technology",
    "secret", "parameter", "email", "meta",
}

def split_typed(values: list) -> dict:
    result = {}
    for v in values:
        if not isinstance(v, str):
            continue
        dtype, val = "subdomain", v
        if ":" in v:
            head, rest = v.split(":", 1)
            if head in KNOWN_TYPES:
                dtype, val = head, rest
        if val.strip():
            result.setdefault(dtype, []).append(val)
    return result
