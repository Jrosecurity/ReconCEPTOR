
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

_SCOPE_RE = re.compile(r"missing[ _]scopes?|insufficient[ _](?:permission|scope)|does not have (?:permission|access)|MISSING_SCOPES", re.I)

def _refused(r, name):
    """The answer to a key that was not accepted. 401: the key is wrong. 403: the server may know it, but not allow this request."""
    if r.status_code == 401:
        return "invalid", t(f"geçersiz ({name})", f"invalid ({name})")
    if r.status_code == 403 and _SCOPE_RE.search((r.text or "")[:2000]):
        return "valid", t(f"{name} — key CANLI, ama bu istek için yetkisi yok (kısıtlı)", f"{name} — key LIVE, but without permission for this request (restricted)")
    return "unknown", f"HTTP {r.status_code}"

def _v_google(key):

    r = requests.get("https://generativelanguage.googleapis.com/v1beta/models",
                     params={"key": key}, timeout=_TIMEOUT, headers=_UA)
    if r.status_code == 200:
        n = len(r.json().get("models", []))
        return "valid", t(f"Google/Gemini API — {n} model erişilebilir", f"Google/Gemini API — {n} models accessible")
    _body = ""
    try:
        _body = (r.text or "")[:400].lower()
    except Exception:
        _body = ""
    if r.status_code == 400 and ("api_key_invalid" in _body or "api key not valid" in _body):
        return "invalid", t("geçersiz API key (Google: API_KEY_INVALID)", "invalid API key (Google: API_KEY_INVALID)")
    if r.status_code in (400, 403):

        return "unknown", t(f"HTTP {r.status_code} — Gemini kapalı/kısıtlı (Maps/Places/Firebase olabilir; başka Google servisinde geçerli olabilir)", f"HTTP {r.status_code} — Gemini disabled/restricted (may be Maps/Places/Firebase; could be valid on another Google service)")
    return "unknown", f"HTTP {r.status_code}"

def _v_anthropic(key):

    r = requests.get("https://api.anthropic.com/v1/models",
                     headers={"x-api-key": key, "anthropic-version": "2023-06-01", **_UA}, timeout=_TIMEOUT)
    if r.status_code == 200:
        try:
            n = len(r.json().get("data", []))
        except Exception:
            n = "?"
        return "valid", t(f"Anthropic API — {n} model erişilebilir", f"Anthropic API — {n} models accessible")
    if r.status_code in (401, 403):
        return _refused(r, "Anthropic")
    if r.status_code == 429:
        return "valid", t("Anthropic — rate/quota (key CANLI, doğrulandı)", "Anthropic — rate/quota (key LIVE, verified)")
    return "unknown", f"HTTP {r.status_code}"

def _v_github(key):
    r = requests.get("https://api.github.com/user",
                     headers={"Authorization": f"Bearer {key}", **_UA}, timeout=_TIMEOUT)
    if r.status_code == 200:
        j = r.json()
        scopes = r.headers.get("x-oauth-scopes", "")
        return "valid", t(f"GitHub — kullanıcı={j.get('login')} scope=[{scopes}]", f"GitHub — user={j.get('login')} scope=[{scopes}]")
    return _refused(r, "GitHub")

def _v_gitlab(key):
    r = requests.get("https://gitlab.com/api/v4/user",
                     headers={"PRIVATE-TOKEN": key, **_UA}, timeout=_TIMEOUT)
    if r.status_code == 200:
        return "valid", t(f"GitLab — kullanıcı={r.json().get('username')}", f"GitLab — user={r.json().get('username')}")
    return _refused(r, "GitLab")

def _v_cloudflare(key):

    r = requests.get("https://api.cloudflare.com/client/v4/user/tokens/verify",
                     headers={"Authorization": f"Bearer {key}", **_UA}, timeout=_TIMEOUT)
    if r.status_code == 200 and r.json().get("success"):
        st = r.json().get("result", {}).get("status", "active")
        return "valid", t(f"Cloudflare token — durum={st}", f"Cloudflare token — status={st}")
    if r.status_code == 401:            # tokens that belong to an account, not to a user, are refused here as well
        return "unknown", t("Cloudflare kullanıcı token'ı değil/iptal (hesap token'ı ya da Global API Key olabilir)",
                            "not a valid Cloudflare user token (may be an account token or a Global API Key)")
    return _refused(r, "Cloudflare")

def _v_slack(key):
    r = requests.post("https://slack.com/api/auth.test",
                      headers={"Authorization": f"Bearer {key}", **_UA}, timeout=_TIMEOUT)
    if r.status_code != 200:
        return "unknown", f"HTTP {r.status_code}"
    j = r.json()
    if j.get("ok"):
        return "valid", f"Slack — team={j.get('team')} user={j.get('user')}"
    return "invalid", t(f"geçersiz (Slack: {j.get('error', '?')})", f"invalid (Slack: {j.get('error', '?')})")

def _v_stripe(key):

    r = requests.get("https://api.stripe.com/v1/account",
                     headers={"Authorization": f"Bearer {key}", **_UA}, timeout=_TIMEOUT)
    if r.status_code == 200:
        sev = t("⚠KRİTİK (canlı ödeme anahtarı)", "⚠CRITICAL (live payment key)") if "sk_live" in key or "rk_live" in key else t("test anahtarı", "test key")
        return "valid", f"Stripe — {sev}"
    if r.status_code == 403:
        sev = t("⚠KRİTİK (canlı kısıtlı anahtar)", "⚠CRITICAL (live restricted key)") if "_live_" in key else t("kısıtlı anahtar", "restricted key")
        return "valid", t(f"Stripe — {sev} (restricted, /account yetkisi yok ama key CANLI)", f"Stripe — {sev} (restricted, no /account permission but key LIVE)")
    return ("invalid", t("geçersiz (Stripe)", "invalid (Stripe)")) if r.status_code == 401 else ("unknown", f"HTTP {r.status_code}")

def _v_sendgrid(key):
    r = requests.get("https://api.sendgrid.com/v3/scopes",
                     headers={"Authorization": f"Bearer {key}", **_UA}, timeout=_TIMEOUT)
    if r.status_code == 200:
        return "valid", f"SendGrid — {len(r.json().get('scopes', []))} scope"
    return _refused(r, "SendGrid")

def _v_openai(key):
    if "T3BlbkFJ" not in key:           # every key of OpenAI holds this text; others also start with sk-
        return "unknown", t("sk- ile başlıyor ama OpenAI key'i değil (OpenRouter, DeepSeek vb. olabilir) — gönderilmedi",
                            "starts with sk- but is no OpenAI key (may be OpenRouter, DeepSeek, ...) — not sent")
    r = requests.get("https://api.openai.com/v1/models",
                     headers={"Authorization": f"Bearer {key}", **_UA}, timeout=_TIMEOUT)
    if r.status_code == 200:
        return "valid", t("OpenAI — geçerli (model listesi erişilebilir)", "OpenAI — valid (model list accessible)")
    if r.status_code == 429:
        return "valid", t("OpenAI — quota/rate-limit (key CANLI, doğrulandı)", "OpenAI — quota/rate-limit (key LIVE, verified)")
    return _refused(r, "OpenAI")

def _v_telegram(key):
    if not re.fullmatch(r"\d{8,10}:[0-9A-Za-z_\-]{35}", key or ""):
        return "invalid", t("geçersiz format (Telegram)", "invalid format (Telegram)")
    r = requests.get(f"https://api.telegram.org/bot{key}/getMe", timeout=_TIMEOUT, headers=_UA)
    if r.status_code == 200 and r.json().get("ok"):
        return "valid", f"Telegram bot — @{r.json().get('result', {}).get('username')}"
    if r.status_code in (401, 404):
        return "invalid", t("geçersiz (Telegram)", "invalid (Telegram)")
    return "unknown", f"HTTP {r.status_code}"

def _v_digitalocean(key):
    r = requests.get("https://api.digitalocean.com/v2/account",
                     headers={"Authorization": f"Bearer {key}", **_UA}, timeout=_TIMEOUT)
    if r.status_code == 200:
        return "valid", f"DigitalOcean — email={r.json().get('account', {}).get('email', '?')}"
    return _refused(r, "DigitalOcean")

def _v_npm(key):
    r = requests.get("https://registry.npmjs.org/-/npm/v1/user",
                     headers={"Authorization": f"Bearer {key}", **_UA}, timeout=_TIMEOUT)
    if r.status_code == 200:
        return "valid", t(f"npm — kullanıcı={r.json().get('name')}", f"npm — user={r.json().get('name')}")
    return _refused(r, "npm")

def _v_mapbox(key):

    r = requests.get("https://api.mapbox.com/tokens/v2",
                     params={"access_token": key}, timeout=_TIMEOUT, headers=_UA)
    if r.status_code == 200:
        return "valid", t("Mapbox token GEÇERLİ (sk. = server token sızıntısı → kritik)", "Mapbox token VALID (sk. = server token leak → critical)")
    return ("invalid", t("geçersiz/iptal (Mapbox)", "invalid/revoked (Mapbox)")) if r.status_code in (401, 403) else ("unknown", f"HTTP {r.status_code}")

def _v_postman(key):
    r = requests.get("https://api.getpostman.com/me", headers={"X-API-Key": key, **_UA}, timeout=_TIMEOUT)
    if r.status_code == 200:
        try:
            u = r.json().get("user", {}).get("username", "?")
        except Exception:
            u = "?"
        return "valid", t(f"Postman — kullanıcı={u}", f"Postman — user={u}")
    return _refused(r, "Postman")

def _v_newrelic(key):
    last = None
    for region, host in (("US", "api.newrelic.com"), ("EU", "api.eu.newrelic.com")):
        r = requests.post(f"https://{host}/graphql", json={"query": "{actor{user{email}}}"},
                          headers={"API-Key": key, "Content-Type": "application/json", **_UA}, timeout=_TIMEOUT)
        try:
            j = r.json() if r.status_code == 200 else {"errors": 1}
        except Exception:
            j = {"errors": 1}
        if "errors" not in j:
            email = (((j.get("data") or {}).get("actor") or {}).get("user") or {}).get("email", "?")
            return "valid", f"New Relic — {email} ({region} region)"
        last = r
    return _refused(last, "New Relic")

def _v_hubspot(key):
    r = requests.get("https://api.hubapi.com/account-info/v3/details",
                     headers={"Authorization": f"Bearer {key}", **_UA}, timeout=_TIMEOUT)
    if r.status_code == 200:
        try:
            pid = r.json().get("portalId", "?")
        except Exception:
            pid = "?"
        return "valid", f"HubSpot — portalId={pid}"
    return _refused(r, "HubSpot")

def _v_doppler(key):
    r = requests.get("https://api.doppler.com/v3/me",
                     headers={"Authorization": f"Bearer {key}", **_UA}, timeout=_TIMEOUT)
    if r.status_code == 200:
        return "valid", t("Doppler token GEÇERLİ (secret-yönetim erişimi → kritik)", "Doppler token VALID (secret-management access → critical)")
    return _refused(r, "Doppler")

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
    return ("invalid", t("geçersiz (Linear)", "invalid (Linear)")) if r.status_code in (400, 401, 403) else ("unknown", f"HTTP {r.status_code}")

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
    """What the value looks like decides; its label only when the value has no known form."""
    if not value or not isinstance(value, str):
        return None
    low = (label or "").lower()
    named = [(name, fn) for kw, (name, fn) in _LABEL_MAP.items() if kw in low]
    for name, pat, fn in sorted(PROVIDERS, key=lambda p: p[2] not in [f for _n, f in named]):
        m = pat.search(value)
        if m:
            return name, fn, m.group(0)
    with_form = [fn for _n, _p, fn in PROVIDERS]
    return next(((name, fn, value.strip()) for name, fn in named if fn not in with_form), None)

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
                jobs.append((t("(pair gerekli)", "(pair needed)"), None, key, label))

    if not jobs:
        progress.info(t("Doğrulanabilir (tanınan) API key bulunamadı", "No verifiable (recognized) API keys found"))
        return []

    provs = sorted({n for n, _, _, _ in jobs if n != t("(pair gerekli)", "(pair needed)")})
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
                    "info": t("atlandı (manuel Ctrl+K)", "skipped (manual Ctrl+K)"), "key_masked": _mask(key)}
        if fn is None:
            return {"provider": name, "status": "unknown",
                    "info": t("id+secret çifti gerekir (tek key ile test edilemez)", "id+secret pair required (cannot test with a single key)"),
                    "key_masked": _mask(key)}
        try:
            status, info = fn(key)
        except Exception as e:
            status, info = "unknown", t(f"ağ hatası: {type(e).__name__}", f"network error: {type(e).__name__}")
        return {"provider": name, "status": status, "info": info, "key_masked": _mask(key)}

    reset_skip()
    with cf.ThreadPoolExecutor(max_workers=max(2, threads)) as pool:
        for r in pool.map(_run, jobs):
            results.append(r)

    valid = sum(1 for r in results if r["status"] == "valid")
    progress.finish("secret:verify", "ok" if valid else "empty",
                    t(f"{valid} CANLI / {len(results)} test edildi", f"{valid} LIVE / {len(results)} tested"))
    return results
