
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
        return ("quota", t(f"kota doldu (HTTP {st})", f"quota used up (HTTP {st})"))
    return ("error", t("yanıt yok (ağ?)", "no answer (network?)") if st is None else t(f"beklenmeyen yanıt (HTTP {st})", f"unexpected answer (HTTP {st})"))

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
        return ("valid", t(f"plan={plan}, sorgu kredisi={credits}, tarama kredisi={scan}", f"plan={plan}, query credits={credits}, scan credits={scan}"))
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
            return ("valid", t("aktif", "active"))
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
            return ("valid", t("kalan istek", "requests left") + f"={core.get('remaining','?')}/{core.get('limit','?')}")
        return ("valid", t("aktif", "active"))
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
        return ("valid", t("aktif", "active"))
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
            return ("valid", t("kota", "quota") + f"={qu.get('used','?')}/{qu.get('allowance','?')}")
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
                return ("quota", t("kota doldu", "quota used up"))
            return ("error", code[:40])
        return ("valid", t("aktif", "active"))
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
        return ("valid", t("aktif", "active"))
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
            return ("valid", t("aktif", "active"))
        if "forbidden" in str(data).lower() or "unauthorized" in str(data).lower():
            return ("invalid", t("geçersiz", "invalid"))
        return ("valid", t("aktif", "active"))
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
        return ("valid", t("aktif", "active"))
    except Exception as e:
        return ("error", str(e)[:40])

def _check_answer(url, headers=None, post=False, refused=None):
    """For services that only have to be asked who we are: refused key, limit, or working."""
    import urllib.error
    import urllib.request
    from core.ssl_context import make_ssl_context
    req = urllib.request.Request(url, data=b"{}" if post else None, method="POST" if post else "GET",
                                 headers={"User-Agent": "Mozilla/5.0", "Accept": "application/json", "Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=10, context=make_ssl_context()) as r:
            text = r.read(200000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        if e.code in (401, 403):
            return ("invalid", t(f"geçersiz/süresi dolmuş (HTTP {e.code})", f"invalid/expired (HTTP {e.code})"))
        return ("quota", t("kota doldu", "quota used up")) if e.code in (402, 429) else ("error", f"HTTP {e.code}")
    except (OSError, ValueError) as e:
        return ("error", type(e).__name__)
    return ("invalid", t("geçersiz", "invalid")) if refused and refused in text.replace(" ", "") else ("valid", t("aktif", "active"))

def _check_fofa(key, timeout=10):
    from urllib.parse import quote
    return _check_answer(f"https://fofa.info/api/v1/info/my?key={quote(key)}", refused='"error":true')

def _check_zoomeye(key, timeout=10):
    return _check_answer("https://api.zoomeye.ai/v2/userinfo", {"API-KEY": key}, post=True)

def _check_censys_platform(key, timeout=10):
    return _check_answer("https://api.platform.censys.io/v3/accounts/users/credits", {"Authorization": f"Bearer {key}"})

def _check_otx(key, timeout=10):
    return _check_answer("https://otx.alienvault.com/api/v1/users/me", {"X-OTX-API-KEY": key})

_CHECKERS = {
    "otx": _check_otx,
    "OTX_API_KEY": _check_otx,
    "FOFA_KEY": _check_fofa,
    "FOFA_API_KEY": _check_fofa,
    "ZOOMEYE_API_KEY": _check_zoomeye,
    "CENSYS_PLATFORM_TOKEN": _check_censys_platform,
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
                     "LEAKIX_API_KEY", "NETLAS_API_KEY", "WHOISXML_API_KEY", "OTX_API_KEY", "FOFA_KEY", "FOFA_API_KEY",
                     "ZOOMEYE_API_KEY", "CENSYS_PLATFORM_TOKEN"):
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
