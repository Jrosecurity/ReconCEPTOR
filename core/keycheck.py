
import json as _json
from core.i18n import t

try:
    from core.http_client import get_text
except Exception:
    get_text = None

def _none_reason():
    try:
        from core.http_client import last_fetch_status
        st = last_fetch_status()
    except Exception:
        st = None
    if st in (401, 403):
        return ("invalid", t(f"geçersiz/süresi dolmuş (HTTP {st})", f"invalid/expired (HTTP {st})"))
    if st == 429:
        return ("quota", f"kota doldu (HTTP {st})")
    return ("error", "yanıt yok (ağ?)" if st is None else f"beklenmeyen yanıt (HTTP {st})")

def _check_shodan(key, timeout=10):
    try:
        raw = get_text(f"https://api.shodan.io/api-info?key={key}", timeout=timeout,
                       retries=1, expect_json=True)
        if not raw:
            return _none_reason()
        data = _json.loads(raw)
        if "error" in data:
            return ("invalid", data.get("error", t("geçersiz", "invalid")))

        plan = data.get("plan", "?")
        credits = data.get("query_credits", "?")
        scan = data.get("scan_credits", "?")
        return ("valid", f"plan={plan}, sorgu kredisi={credits}, tarama kredisi={scan}")
    except Exception as e:
        return ("error", str(e)[:40])

def _check_securitytrails(key, timeout=10):
    try:
        raw = get_text("https://api.securitytrails.com/v1/ping",
                       timeout=timeout, retries=1, expect_json=True,
                       headers={"APIKEY": key})
        if not raw:
            return _none_reason()
        data = _json.loads(raw)
        if data.get("success") is True:
            return ("valid", "aktif")
        msg = data.get("message", "")
        if "quota" in msg.lower() or "limit" in msg.lower():
            return ("quota", msg[:50])
        return ("invalid", msg[:50] or t("geçersiz", "invalid"))
    except Exception as e:
        return ("error", str(e)[:40])

def _check_github(key, timeout=10):
    try:

        raw = get_text("https://api.github.com/rate_limit", timeout=timeout, retries=1,
                       expect_json=True, headers={"Authorization": f"token {key}",
                                                  "User-Agent": "ReconCEPTOR"})
        if not raw:
            return _none_reason()
        data = _json.loads(raw)
        if data.get("message") == "Bad credentials":
            return ("invalid", t("geçersiz token", "invalid token"))
        core = (data.get("resources", {}) or {}).get("core", {})
        if core:
            return ("valid", f"kalan istek={core.get('remaining','?')}/{core.get('limit','?')}")
        return ("valid", "aktif")
    except Exception as e:
        return ("error", str(e)[:40])

def _check_chaos(key, timeout=10):
    try:

        raw = get_text("https://dns.projectdiscovery.io/dns/example.com/subdomains",
                       timeout=timeout, retries=1, expect_json=True,
                       headers={"Authorization": key})
        if raw is None:
            return _none_reason()
        try:
            data = _json.loads(raw)
            if isinstance(data, dict) and ("unauthorized" in str(data).lower()
                                           or data.get("message") == "unauthorized"):
                return ("invalid", t("geçersiz", "invalid"))
        except Exception:
            pass
        return ("valid", "aktif")
    except Exception as e:
        return ("error", str(e)[:40])

def _check_censys(key, timeout=10):

    try:
        import base64
        if ":" not in key:
            return ("unchecked", t("id:secret formatı gerekli", "id:secret format required"))
        auth = base64.b64encode(key.encode()).decode()
        raw = get_text("https://search.censys.io/api/v1/account", timeout=timeout, retries=1,
                       expect_json=True, headers={"Authorization": f"Basic {auth}"})
        if not raw:
            return _none_reason()
        data = _json.loads(raw)
        if data.get("login") or data.get("email"):
            qu = data.get("quota", {})
            return ("valid", f"kota={qu.get('used','?')}/{qu.get('allowance','?')}")
        return ("invalid", t("geçersiz", "invalid"))
    except Exception as e:
        return ("error", str(e)[:40])

def _check_virustotal(key, timeout=10):
    try:
        raw = get_text("https://www.virustotal.com/api/v3/domains/google.com",
                       timeout=timeout, retries=1, expect_json=True, headers={"x-apikey": key})
        if not raw:
            return _none_reason()
        data = _json.loads(raw)
        if isinstance(data, dict) and data.get("error"):
            code = str(data["error"].get("code", "")).lower()
            if "wrongcredentials" in code or "authentication" in code:
                return ("invalid", t("geçersiz", "invalid"))
            if "quota" in code:
                return ("quota", "kota doldu")
            return ("error", code[:40])
        return ("valid", "aktif")
    except Exception as e:
        return ("error", str(e)[:40])

def _check_leakix(key, timeout=10):
    try:
        raw = get_text("https://leakix.net/api/subdomains/google.com", timeout=timeout,
                       retries=1, expect_json=True,
                       headers={"api-key": key, "Accept": "application/json"})
        if raw is None:
            return _none_reason()
        if "unauthorized" in raw.lower() or "invalid api" in raw.lower():
            return ("invalid", t("geçersiz", "invalid"))
        return ("valid", "aktif")
    except Exception as e:
        return ("error", str(e)[:40])

def _check_netlas(key, timeout=10):
    try:
        raw = get_text("https://app.netlas.io/api/users_info/", timeout=timeout, retries=1,
                       expect_json=True, headers={"X-API-Key": key})
        if not raw:
            return _none_reason()
        data = _json.loads(raw)
        if isinstance(data, dict) and (data.get("email") or data.get("id") or data.get("username")):
            return ("valid", "aktif")
        if "forbidden" in str(data).lower() or "unauthorized" in str(data).lower():
            return ("invalid", t("geçersiz", "invalid"))
        return ("valid", "aktif")
    except Exception as e:
        return ("error", str(e)[:40])

def _check_whoisxml(key, timeout=10):
    try:
        raw = get_text(f"https://www.whoisxmlapi.com/whoisserver/DNSService?apiKey={key}"
                       f"&domainName=google.com&type=A&outputFormat=JSON",
                       timeout=timeout, retries=1, expect_json=True)
        if not raw:
            return _none_reason()
        low = raw.lower()
        if "apikey not found" in low or "access restricted" in low or "invalid" in low:
            return ("invalid", t("geçersiz", "invalid"))
        return ("valid", "aktif")
    except Exception as e:
        return ("error", str(e)[:40])

_CHECKERS = {
    "shodan": _check_shodan,
    "securitytrails": _check_securitytrails,
    "github": _check_github,
    "chaos": _check_chaos,
    "censys": _check_censys,
    "SHODAN_API_KEY": _check_shodan,
    "SECURITYTRAILS_API_KEY": _check_securitytrails,
    "CENSYS_API_ID": _check_censys,
    "VIRUSTOTAL_API_KEY": _check_virustotal,
    "LEAKIX_API_KEY": _check_leakix,
    "NETLAS_API_KEY": _check_netlas,
    "WHOISXML_API_KEY": _check_whoisxml,
}

def check_all_keys(config=None, origin_keys=None, timeout=10):
    results = []
    if not get_text:
        return results

    seen = set()

    def _run(name, value, checker):
        if not value or name in seen:
            return
        seen.add(name)
        try:
            status, detail = checker(value, timeout=timeout)
        except Exception as e:
            status, detail = "error", str(e)[:40]
        results.append((name, status, detail))

    if config:
        for name, value in config.items():
            checker = _CHECKERS.get(name)
            if checker:
                _run(name, value, checker)

    if origin_keys:
        ok = dict(origin_keys)
        if ok.get("CENSYS_API_ID") and ok.get("CENSYS_API_SECRET"):
            _run("censys (origin)", f"{ok['CENSYS_API_ID']}:{ok['CENSYS_API_SECRET']}", _check_censys)
        for name in ("SHODAN_API_KEY", "SECURITYTRAILS_API_KEY", "VIRUSTOTAL_API_KEY",
                     "LEAKIX_API_KEY", "NETLAS_API_KEY", "WHOISXML_API_KEY"):
            if ok.get(name):
                _run(f"{name} (origin)", ok[name], _CHECKERS[name])

    return results

def format_key_check(results, lang="tr"):
    C = {"g": "\033[92m", "y": "\033[93m", "r": "\033[91m", "gray": "\033[90m", "rst": "\033[0m"}
    if not results:
        return f"  {C['gray']}" + ("Kontrol edilecek API key bulunamadı" if lang == "tr"
                                    else "No API keys to check") + C['rst']
    icon = {"valid": f"{C['g']}✓ GEÇERLİ{C['rst']}", "invalid": f"{C['r']}✗ GEÇERSİZ{C['rst']}",
            "quota": f"{C['y']}⚠ KOTA DOLU{C['rst']}", "error": f"{C['gray']}? kontrol edilemedi{C['rst']}",
            "unchecked": f"{C['gray']}– atlandı{C['rst']}"}
    if lang != "tr":
        icon = {"valid": f"{C['g']}✓ VALID{C['rst']}", "invalid": f"{C['r']}✗ INVALID{C['rst']}",
                "quota": f"{C['y']}⚠ QUOTA{C['rst']}", "error": f"{C['gray']}? unchecked{C['rst']}",
                "unchecked": f"{C['gray']}– skipped{C['rst']}"}
    lines = []
    for name, status, detail in results:
        tag = icon.get(status, status)
        lines.append(f"  {tag}  {name:28} {C['gray']}{detail}{C['rst']}")

    bad = [r for r in results if r[1] in ("invalid", "quota")]
    if bad:
        warn = ("⚠ Yenilenmesi gereken key'ler var (yukarıda ✗/⚠)" if lang == "tr"
                else "⚠ Some keys need renewal (✗/⚠ above)")
        lines.append(f"  {C['y']}{warn}{C['rst']}")
    return "\n".join(lines)
