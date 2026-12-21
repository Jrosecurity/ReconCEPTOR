
import re
from core.i18n import t
import concurrent.futures as cf
from core.runner import skip_requested, reset_skip

try:
    import requests
    _HAS_REQUESTS = True
except ImportError:
    _HAS_REQUESTS = False

_TIMEOUT = 8
_UA = {"User-Agent": "ReconCEPTOR-verify/1.0"}

def _v_google(key):

    r = requests.get("https://generativelanguage.googleapis.com/v1beta/models",
                     params={"key": key}, timeout=_TIMEOUT, headers=_UA)
    if r.status_code == 200:
        n = len(r.json().get("models", []))
        return "valid", f"Google/Gemini API — {n} model erişilebilir"
    _body = ""
    try:
        _body = (r.text or "")[:400].lower()
    except Exception:
        _body = ""
    if r.status_code == 400 and ("api_key_invalid" in _body or "api key not valid" in _body):
        return "invalid", "geçersiz API key (Google: API_KEY_INVALID)"
    if r.status_code in (400, 403):

        return "unknown", f"HTTP {r.status_code} — Gemini kapalı/kısıtlı (Maps/Places/Firebase olabilir; başka Google servisinde geçerli olabilir)"
    return "unknown", f"HTTP {r.status_code}"

def _v_anthropic(key):

    r = requests.get("https://api.anthropic.com/v1/models",
                     headers={"x-api-key": key, "anthropic-version": "2023-06-01", **_UA}, timeout=_TIMEOUT)
    if r.status_code == 200:
        try:
            n = len(r.json().get("data", []))
        except Exception:
            n = "?"
        return "valid", f"Anthropic API — {n} model erişilebilir"
    if r.status_code in (401, 403):
        return "invalid", "geçersiz (Anthropic)"
    if r.status_code == 429:
        return "valid", "Anthropic — rate/quota (key CANLI, doğrulandı)"
    return "unknown", f"HTTP {r.status_code}"

def _v_github(key):
    r = requests.get("https://api.github.com/user",
                     headers={"Authorization": f"Bearer {key}", **_UA}, timeout=_TIMEOUT)
    if r.status_code == 200:
        j = r.json()
        scopes = r.headers.get("x-oauth-scopes", "")
        return "valid", f"GitHub — kullanıcı={j.get('login')} scope=[{scopes}]"
    return ("invalid", "geçersiz token (GitHub)") if r.status_code == 401 else ("unknown", f"HTTP {r.status_code}")

def _v_gitlab(key):
    r = requests.get("https://gitlab.com/api/v4/user",
                     headers={"PRIVATE-TOKEN": key, **_UA}, timeout=_TIMEOUT)
    if r.status_code == 200:
        return "valid", f"GitLab — kullanıcı={r.json().get('username')}"
    return ("invalid", "geçersiz (GitLab)") if r.status_code == 401 else ("unknown", f"HTTP {r.status_code}")

def _v_cloudflare(key):

    r = requests.get("https://api.cloudflare.com/client/v4/user/tokens/verify",
                     headers={"Authorization": f"Bearer {key}", **_UA}, timeout=_TIMEOUT)
    if r.status_code == 200 and r.json().get("success"):
        st = r.json().get("result", {}).get("status", "active")
        return "valid", f"Cloudflare token — durum={st}"
    return ("invalid", "geçersiz/iptal (Cloudflare)") if r.status_code in (401, 403) else ("unknown", f"HTTP {r.status_code}")

def _v_slack(key):
    r = requests.post("https://slack.com/api/auth.test",
                      headers={"Authorization": f"Bearer {key}", **_UA}, timeout=_TIMEOUT)
    if r.status_code != 200:
        return "unknown", f"HTTP {r.status_code}"
    j = r.json()
    if j.get("ok"):
        return "valid", f"Slack — team={j.get('team')} user={j.get('user')}"
    return "invalid", f"geçersiz (Slack: {j.get('error', '?')})"

def _v_stripe(key):

    r = requests.get("https://api.stripe.com/v1/account",
                     headers={"Authorization": f"Bearer {key}", **_UA}, timeout=_TIMEOUT)
    if r.status_code == 200:
        sev = "⚠KRİTİK (canlı ödeme anahtarı)" if "sk_live" in key or "rk_live" in key else "test anahtarı"
        return "valid", f"Stripe — {sev}"
    if r.status_code == 403:
        sev = "⚠KRİTİK (canlı kısıtlı anahtar)" if "_live_" in key else "kısıtlı anahtar"
        return "valid", f"Stripe — {sev} (restricted, /account yetkisi yok ama key CANLI)"
    return ("invalid", "geçersiz (Stripe)") if r.status_code == 401 else ("unknown", f"HTTP {r.status_code}")

def _v_sendgrid(key):
    r = requests.get("https://api.sendgrid.com/v3/scopes",
                     headers={"Authorization": f"Bearer {key}", **_UA}, timeout=_TIMEOUT)
    if r.status_code == 200:
        return "valid", f"SendGrid — {len(r.json().get('scopes', []))} scope"
    return ("invalid", "geçersiz (SendGrid)") if r.status_code == 401 else ("unknown", f"HTTP {r.status_code}")

def _v_openai(key):
    r = requests.get("https://api.openai.com/v1/models",
                     headers={"Authorization": f"Bearer {key}", **_UA}, timeout=_TIMEOUT)
    if r.status_code == 200:
        return "valid", "OpenAI — geçerli (model listesi erişilebilir)"
    if r.status_code == 429:
        return "valid", "OpenAI — quota/rate-limit (key CANLI, doğrulandı)"
    return ("invalid", "geçersiz (OpenAI)") if r.status_code == 401 else ("unknown", f"HTTP {r.status_code}")

def _v_telegram(key):
    if not re.fullmatch(r"\d{8,10}:[0-9A-Za-z_\-]{35}", key or ""):
        return "invalid", "geçersiz format (Telegram)"
    r = requests.get(f"https://api.telegram.org/bot{key}/getMe", timeout=_TIMEOUT, headers=_UA)
    if r.status_code == 200 and r.json().get("ok"):
        return "valid", f"Telegram bot — @{r.json().get('result', {}).get('username')}"
    if r.status_code in (401, 404):
        return "invalid", "geçersiz (Telegram)"
    return "unknown", f"HTTP {r.status_code}"

def _v_digitalocean(key):
    r = requests.get("https://api.digitalocean.com/v2/account",
                     headers={"Authorization": f"Bearer {key}", **_UA}, timeout=_TIMEOUT)
    if r.status_code == 200:
        return "valid", f"DigitalOcean — email={r.json().get('account', {}).get('email', '?')}"
    return ("invalid", "geçersiz (DigitalOcean)") if r.status_code == 401 else ("unknown", f"HTTP {r.status_code}")

def _v_npm(key):
    r = requests.get("https://registry.npmjs.org/-/npm/v1/user",
                     headers={"Authorization": f"Bearer {key}", **_UA}, timeout=_TIMEOUT)
    if r.status_code == 200:
        return "valid", f"npm — kullanıcı={r.json().get('name')}"
    return ("invalid", "geçersiz (npm)") if r.status_code == 401 else ("unknown", f"HTTP {r.status_code}")

def _v_mapbox(key):

    r = requests.get("https://api.mapbox.com/tokens/v2",
                     params={"access_token": key}, timeout=_TIMEOUT, headers=_UA)
    if r.status_code == 200:
        return "valid", "Mapbox token GEÇERLİ (sk. = server token sızıntısı → kritik)"
    return ("invalid", "geçersiz/iptal (Mapbox)") if r.status_code in (401, 403) else ("unknown", f"HTTP {r.status_code}")

def _v_postman(key):
    r = requests.get("https://api.getpostman.com/me", headers={"X-API-Key": key, **_UA}, timeout=_TIMEOUT)
    if r.status_code == 200:
        try:
            u = r.json().get("user", {}).get("username", "?")
        except Exception:
            u = "?"
        return "valid", f"Postman — kullanıcı={u}"
    return ("invalid", "geçersiz (Postman)") if r.status_code in (401, 403) else ("unknown", f"HTTP {r.status_code}")

def _v_newrelic(key):

    r = requests.post("https://api.newrelic.com/graphql",
                      json={"query": "{actor{user{email}}}"},
                      headers={"API-Key": key, "Content-Type": "application/json", **_UA}, timeout=_TIMEOUT)
    try:
        j = r.json() if r.status_code == 200 else {}
    except Exception:
        j = {}
    if r.status_code == 200 and "errors" not in j:
        email = (((j.get("data") or {}).get("actor") or {}).get("user") or {}).get("email", "?")
        return "valid", f"New Relic — {email} (US region)"
    return ("invalid", "geçersiz veya EU-region (api.eu.newrelic.com)") if r.status_code in (401, 403) else ("unknown", f"HTTP {r.status_code}")

def _v_hubspot(key):
    r = requests.get("https://api.hubapi.com/account-info/v3/details",
                     headers={"Authorization": f"Bearer {key}", **_UA}, timeout=_TIMEOUT)
    if r.status_code == 200:
        try:
            pid = r.json().get("portalId", "?")
        except Exception:
            pid = "?"
        return "valid", f"HubSpot — portalId={pid}"
    return ("invalid", "geçersiz (HubSpot)") if r.status_code in (401, 403) else ("unknown", f"HTTP {r.status_code}")

def _v_doppler(key):
    r = requests.get("https://api.doppler.com/v3/me",
                     headers={"Authorization": f"Bearer {key}", **_UA}, timeout=_TIMEOUT)
    if r.status_code == 200:
        return "valid", "Doppler token GEÇERLİ (secret-yönetim erişimi → kritik)"
    return ("invalid", "geçersiz (Doppler)") if r.status_code in (401, 403) else ("unknown", f"HTTP {r.status_code}")

def _v_linear(key):
    r = requests.post("https://api.linear.app/graphql",
                      json={"query": "{viewer{id email}}"},
                      headers={"Authorization": key, "Content-Type": "application/json", **_UA}, timeout=_TIMEOUT)
    try:
        j = r.json() if r.status_code == 200 else {}
    except Exception:
        j = {}
    if r.status_code == 200 and "errors" not in j:
        email = ((j.get("data") or {}).get("viewer") or {}).get("email", "?")
        return "valid", f"Linear — {email}"
    return ("invalid", "geçersiz (Linear)") if r.status_code in (400, 401, 403) else ("unknown", f"HTTP {r.status_code}")

PROVIDERS = [
    ("google",       re.compile(r"AIza[0-9A-Za-z_\-]{35}"),                 _v_google),
    ("github",       re.compile(r"gh[posru]_[0-9A-Za-z]{36,}|github_pat_[0-9A-Za-z_]{50,}"), _v_github),
    ("gitlab",       re.compile(r"glpat-[0-9A-Za-z_\-]{20,}"),              _v_gitlab),
    ("slack",        re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}"),           _v_slack),
    ("stripe",       re.compile(r"[sr]k_(live|test)_[0-9A-Za-z]{20,}"),     _v_stripe),
    ("sendgrid",     re.compile(r"SG\.[0-9A-Za-z_\-]{22}\.[0-9A-Za-z_\-]{43}"), _v_sendgrid),

    ("anthropic",    re.compile(r"sk-ant-[a-z]+[0-9]{2}-[0-9A-Za-z_\-]{20,}"), _v_anthropic),
    ("openai",       re.compile(r"sk-(?!ant-)(proj-|svcacct-|admin-)?[0-9A-Za-z_\-]{20,}"), _v_openai),
    ("telegram",     re.compile(r"\d{8,10}:[0-9A-Za-z_\-]{35}"),            _v_telegram),
    ("digitalocean", re.compile(r"dop_v1_[0-9a-f]{64}"),                    _v_digitalocean),
    ("npm",          re.compile(r"npm_[0-9A-Za-z]{36}"),                    _v_npm),

    ("mapbox",       re.compile(r"sk\.eyJ[0-9A-Za-z_\-]{20,}\.[0-9A-Za-z_\-]{20,}"), _v_mapbox),
    ("postman",      re.compile(r"PMAK-[0-9a-f]{24}-[0-9a-f]{34}"),         _v_postman),
    ("newrelic",     re.compile(r"NRAK-[A-Z0-9]{27}"),                      _v_newrelic),
    ("hubspot",      re.compile(r"pat-(?:na|eu)1-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"), _v_hubspot),
    ("doppler",      re.compile(r"dp\.(?:pt|st|ct|sa|scim|audit)\.[A-Za-z0-9]{40,44}"), _v_doppler),
    ("linear",       re.compile(r"lin_api_[A-Za-z0-9]{40,}"),               _v_linear),
]

_LABEL_MAP = {"cloudflare": ("cloudflare", _v_cloudflare), "gemini": ("google", _v_google),
              "google": ("google", _v_google), "github": ("github", _v_github),
              "gitlab": ("gitlab", _v_gitlab), "slack": ("slack", _v_slack),
              "stripe": ("stripe", _v_stripe), "sendgrid": ("sendgrid", _v_sendgrid),
              "openai": ("openai", _v_openai), "anthropic": ("anthropic", _v_anthropic),
              "telegram": ("telegram", _v_telegram),
              "mapbox": ("mapbox", _v_mapbox), "postman": ("postman", _v_postman),
              "relic": ("newrelic", _v_newrelic), "hubspot": ("hubspot", _v_hubspot),
              "doppler": ("doppler", _v_doppler), "linear": ("linear", _v_linear)}

_NEEDS_PAIR = re.compile(r"\b(?:AKIA[0-9A-Z]{16}|AC[0-9a-f]{32})\b")

def _mask(k):
    return f"{k[:4]}…{k[-4:]}" if len(k) > 10 else "****"

def _classify(label, value):

    if not value or not isinstance(value, str):
        return None
    low = (label or "").lower()
    for kw, (name, fn) in _LABEL_MAP.items():
        if kw in low:

            _has_regex = False
            for _, pat, _f in PROVIDERS:
                if _f is fn:
                    _has_regex = True
                    m = pat.search(value)
                    if m:
                        return name, fn, m.group(0)
            if _has_regex:
                return None
            return name, fn, value.strip()
    for name, pat, fn in PROVIDERS:
        m = pat.search(value)
        if m:
            return name, fn, m.group(0)
    return None

def verify_secrets(secret_pairs, progress, threads=8):
    if not _HAS_REQUESTS:
        progress.warn(t("secret doğrulama atlandı: 'requests' kütüphanesi yok", "secret verification skipped: 'requests' library missing"))
        return []

    jobs = []
    seen = set()
    for label, value in secret_pairs:
        if not value:
            continue
        c = _classify(label, value)
        if c:
            name, fn, key = c
            if key in seen:
                continue
            seen.add(key)
            jobs.append((name, fn, key, label))
            continue
        m = _NEEDS_PAIR.search(value)
        if m:
            key = m.group(0)
            if key not in seen:
                seen.add(key)
                jobs.append(("(pair gerekli)", None, key, label))

    if not jobs:
        progress.info(t("Doğrulanabilir (tanınan) API key bulunamadı", "No verifiable (recognized) API keys found"))
        return []

    provs = sorted({n for n, _, _, _ in jobs if n != "(pair gerekli)"})
    progress.warn_group(
        t("🔑 SECRET DOĞRULAMA (read-only) — key'ler provider'a HTTPS ile gönderilip SADECE geçerlilik kontrolü yapılacak:",
          "🔑 SECRET VERIFICATION (read-only) — keys are sent to their provider over HTTPS ONLY to check validity:"),
        [
            t(f"Temas edilecek servisler: {', '.join(provs) or 'yok'}",
              f"Services to contact: {', '.join(provs) or 'none'}"),
            t("Yüklenen tek şey key'in kendisi; dosyaların/verilerin GÖNDERİLMEZ (provider loglayabilir → sadece YETKİLİ scope'ta kullan)",
              "Only the key itself is sent; your files/data are NOT transmitted (provider may log usage → use only within AUTHORIZED scope)"),
        ])
    progress.info(t(f"{len(jobs)} API key read-only doğrulanıyor...", f"{len(jobs)} API keys being verified read-only..."))
    results = []

    def _run(job):
        name, fn, key, label = job
        if skip_requested():
            return {"provider": name, "status": "unknown",
                    "info": "atlandı (manuel Ctrl+K)", "key_masked": _mask(key)}
        if fn is None:
            return {"provider": name, "status": "unknown",
                    "info": "id+secret çifti gerekir (tek key ile test edilemez)",
                    "key_masked": _mask(key)}
        try:
            status, info = fn(key)
        except Exception as e:
            status, info = "unknown", f"ağ hatası: {type(e).__name__}"
        return {"provider": name, "status": status, "info": info, "key_masked": _mask(key)}

    reset_skip()
    with cf.ThreadPoolExecutor(max_workers=max(2, threads)) as pool:
        for r in pool.map(_run, jobs):
            results.append(r)

    valid = sum(1 for r in results if r["status"] == "valid")
    progress.finish("secret:verify", "ok" if valid else "empty",
                    f"{valid} CANLI / {len(results)} test edildi")
    return results
