
import re
from urllib.parse import urlparse
from core.normalizer import safe_urlparse
from core.i18n import t as _L

_BRAIN_EN = {
    "GraphQL introspection (şema çek)": "GraphQL introspection (pull schema)",
    "Yetkisiz mutation / query": "Unauthorized mutation / query",
    "Batching ile rate-limit bypass": "Rate-limit bypass via batching",
    "API Dokümantasyonu": "API Documentation",
    "Swagger/OpenAPI'yi oku → dokümante edilmemiş endpoint": "Read Swagger/OpenAPI → undocumented endpoint",
    "Mass assignment (gizli alan)": "Mass assignment (hidden field)",
    "Admin / Yönetim": "Admin / Management",
    "Broken Access Control (düşük yetkiyle admin endpoint çağır)": "Broken Access Control (call admin endpoint with low privilege)",
    "Kimlik Doğrulama": "Authentication",
    "OAuth redirect_uri / state manipülasyonu": "OAuth redirect_uri / state manipulation",
    "Account takeover zinciri": "Account takeover chain",
    "Ödeme / Faturalama": "Payment / Billing",
    "İş mantığı: fiyat/miktar manipülasyonu (negatif/ondalık)": "Business logic: price/quantity manipulation (negative/decimal)",
    "Çok-Kiracılı (Multi-tenant)": "Multi-tenant",
    "Tenant izolasyonu (başka org'un verisine eriş)": "Tenant isolation (access another org's data)",
    "IDOR (tenant/org ID değiştir)": "IDOR (change tenant/org ID)",
    "Davet / Affiliate": "Invite / Affiliate",
    "Invite akışında rol yükseltme": "Role escalation in invite flow",
    "E-posta/parametre enjeksiyonu": "Email/parameter injection",
    "Referral/affiliate iş mantığı abuse": "Referral/affiliate business logic abuse",
    "Dosya / Upload": "File / Upload",
    "Uzantı/MIME bypass + içerik": "Extension/MIME bypass + content",
    "SSRF (URL'den fetch eden upload)": "SSRF (upload that fetches from URL)",
    "İç / Debug Endpoint": "Internal / Debug Endpoint",
    "Yetkisiz erişim dene": "Try unauthorized access",
    "Hata/stack trace bilgi sızıntısı": "Error/stack trace info leak",
    "Debug fonksiyonu kötüye kullanımı (örn. create-deposit)": "Debug function abuse (e.g. create-deposit)",
    "Kullanıcı Yönetimi": "User Management",
    "IDOR (başka kullanıcının kaynağı)": "IDOR (another user's resource)",
    "Mass assignment (role/isAdmin alanı ekle)": "Mass assignment (add role/isAdmin field)",
    "Hesap bilgisi sızıntısı": "Account info leak",
    "Export / Veri Çıkışı": "Export / Data Egress",
    "Yetkisiz veri çıkışı / IDOR ile başkasının raporu": "Unauthorized data egress / another's report via IDOR",
    "Enjeksiyon (formül/CSV)": "Injection (formula/CSV)",
    "Broken Access Control (rol kontrolünü atlat)": "Broken Access Control (bypass role check)",
    "Bulunan secret'ı doğrula (canlı mı, neye erişiyor)": "Verify the found secret (is it live, what it accesses)",
    "Zayıf config / default cred (staging gevşek olur)": "Weak config / default cred (staging is often loose)",
    "IDOR (ID'leri değiştirip başkasının kaynağına eriş)": "IDOR (change IDs to access another's resource)",
    "Davet → Org → Kullanıcı zinciri": "Invite → Org → User chain",
    "login → me → user kimlik akışı": "login → me → user identity flow",
    "Sipariş/Ödeme akışı": "Order/Payment flow",
    "Fiyat/miktar manipülasyonu": "Price/quantity manipulation",
    "Upload akışı": "Upload flow",
    "Uzantı/MIME bypass": "Extension/MIME bypass",
    "Admin → Tenant yönetimi": "Admin → Tenant management",
    " (host adından)": " (from host name)",
    "canlı✓": "live✓",
    "JS-ref (doğrulanmadı)": "JS-ref (unverified)",
    " canlı endpoint (geniş yüzey)": " live endpoints (broad surface)",
    "JS'te yetki/rol mantığı (": "authz/role logic in JS (",
    " bulgu)": " findings)",
    "JS'te secret/anahtar (": "secret/key in JS (",
    ") → doğrudan etki": ") → direct impact",
    "Staging/dev/legacy host (genelde daha az korunmuş)": "Staging/dev/legacy host (usually less protected)",
    " kaynak/ID endpoint (IDOR adayı)": " resource/ID endpoint (IDOR candidate)",
}

def _bt(s):
    return _L(s, _BRAIN_EN.get(s, s))

SIGNALS = [
    ("graphql", re.compile(r"/graphql\b", re.I), 16, "GraphQL API",
     ["GraphQL introspection (şema çek)", "Yetkisiz mutation / query", "Batching ile rate-limit bypass"]),
    ("swagger", re.compile(r"\b(swagger|openapi|api-docs|redoc)\b", re.I), 16, "API Dokümantasyonu",
     ["Swagger/OpenAPI'yi oku → dokümante edilmemiş endpoint", "Mass assignment (gizli alan)"]),
    ("admin", re.compile(r"/admin\b|/admin-|/superuser\b|/backoffice\b|/manage\b", re.I), 15, "Admin / Yönetim",
     ["Broken Access Control (düşük yetkiyle admin endpoint çağır)", "Privilege escalation"]),
    ("auth", re.compile(r"/auth\b|/login\b|/signin\b|/signup\b|/register\b|/oauth\b|/sso\b|/2fa\b|/mfa\b|/tokens?\b|/refresh\b|/session", re.I), 11, "Kimlik Doğrulama",
     ["JWT alg confusion / none-alg", "OAuth redirect_uri / state manipülasyonu", "2FA bypass / brute", "Account takeover zinciri"]),
    ("payment", re.compile(r"/payment|/billing|/invoice|/checkout|/refund|/subscri|/purchase|/deposit|/withdraw|/wallet|/orders?\b|/accounting|/transaction|/coupon|/voucher", re.I), 15, "Ödeme / Faturalama",
     ["İş mantığı: fiyat/miktar manipülasyonu (negatif/ondalık)", "Race condition (refund/double-spend)", "IDOR (order/invoice ID)"]),
    ("multitenant", re.compile(r"/orgs?\b|/organization|/tenants?\b|/workspaces?\b|/teams?\b|/account/|/companies\b|/company\b", re.I), 13, "Çok-Kiracılı (Multi-tenant)",
     ["Tenant izolasyonu (başka org'un verisine eriş)", "IDOR (tenant/org ID değiştir)"]),
    ("invite", re.compile(r"/invite|/invitation|/referral|/affiliate|/partner\b|/reseller", re.I), 12, "Davet / Affiliate",
     ["Invite akışında rol yükseltme", "E-posta/parametre enjeksiyonu", "Referral/affiliate iş mantığı abuse"]),
    ("upload", re.compile(r"/upload|/files?\b|/attachment|/media/|/import\b|/avatar\b|/document", re.I), 11, "Dosya / Upload",
     ["Uzantı/MIME bypass + içerik", "Path traversal", "SSRF (URL'den fetch eden upload)", "XXE/zip parsing"]),
    ("internal", re.compile(r"/internal\b(?!-(?:server-)?error)|/debug\b|/actuator\b|/private\b|/admin-api\b|/sysadmin\b|/_debug", re.I), 14, "İç / Debug Endpoint",
     ["Yetkisiz erişim dene", "Hata/stack trace bilgi sızıntısı", "Debug fonksiyonu kötüye kullanımı (örn. create-deposit)"]),
    ("user", re.compile(r"/users?\b|/accounts?\b|/profile\b|/me\b|/me/|/customers?\b|/members?\b", re.I), 9, "Kullanıcı Yönetimi",
     ["IDOR (başka kullanıcının kaynağı)", "Mass assignment (role/isAdmin alanı ekle)", "Hesap bilgisi sızıntısı"]),
    ("export", re.compile(r"/export\b|/downloads?\b|/reports?\b|/backup\b|/dump\b", re.I), 9, "Export / Veri Çıkışı",
     ["Yetkisiz veri çıkışı / IDOR ile başkasının raporu", "Enjeksiyon (formül/CSV)"]),
]

LOGIC_BONUS = 12
SECRET_BONUS = 22
SINK_BONUS = 5
STAGING_RE = re.compile(r"(?:^|[.-])(dev|staging|stage|qa|uat|preprod|sandbox|internal|legacy|test)(?:[.-]|$)", re.I)

_RESOURCE = (r"users?|accounts?|orders?|invoices?|profiles?|customers?|members?|teams?|"
             r"orgs?|organizations?|groups?|files?|documents?|tickets?|messages?|payments?|"
             r"transactions?|bookings?|reservations?|cards?|addresses?|sessions?|devices?|"
             r"projects?|items?|posts?|comments?|notifications?|subscriptions?|battles?|games?")
IDOR_NUM = re.compile(r"/(?:" + _RESOURCE + r")/\d{1,12}(?:/|$|\?)", re.I)
IDOR_UUID = re.compile(r"/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
IDOR_TPL = re.compile(r"/(?:" + _RESOURCE + r")/[:{][\w]+[}]?", re.I)

PRIV_ROLES = re.compile(r"\b(super[_ ]?admin|administrator|admin|moderator|manager|owner|"
                        r"staff|root|reseller|impersonat)\w*", re.I)
TIER_ROLES = re.compile(r"\b(premium|enterprise|vip|pro|business|partner|affiliate|"
                        r"editor|operator|support|member|user|guest|viewer|basic|free)\b", re.I)

def _scenarios(f):
    out = []
    if "Davet / Affiliate" in f and "Çok-Kiracılı (Multi-tenant)" in f:
        out.append(("Davet → Org → Kullanıcı zinciri", ["IDOR", "Privilege Escalation", "Tenant Escape"]))
    if "Kimlik Doğrulama" in f and "Kullanıcı Yönetimi" in f:
        out.append(("login → me → user kimlik akışı", ["IDOR", "Broken Access Control", "Account Takeover"]))
    if "Ödeme / Faturalama" in f:
        out.append(("Sipariş/Ödeme akışı", ["Fiyat/miktar manipülasyonu", "Race condition (refund)", "IDOR (order ID)"]))
    if "Dosya / Upload" in f:
        out.append(("Upload akışı", ["Uzantı/MIME bypass", "Path traversal", "SSRF"]))
    if "Admin / Yönetim" in f and "Çok-Kiracılı (Multi-tenant)" in f:
        out.append(("Admin → Tenant yönetimi", ["Broken Access Control", "Tenant isolation bypass"]))
    return out

def _est_minutes(tests, score):
    return min(60, 12 + 5 * min(len(tests), 6) + (10 if score >= 70 else 0))

def build_attack_surface(domain, analysis, datastore):
    metas = datastore.get_all("meta") if hasattr(datastore, "get_all") else []
    hosts = {}

    def H(host):
        return hosts.setdefault(host, {
            "js_eps": set(), "live_eps": set(), "logic": 0, "logic_snips": [],
            "secrets": 0, "sinks": 0, "nuclei": []})

    def _host(u):

        if isinstance(u, str) and u.startswith("[dyn] "):
            u = u[6:]
        try:
            return (safe_urlparse(u).hostname or domain).lower()
        except Exception:
            return domain

    seen_js_live = False
    pending_js = []
    for e in metas:
        v = e["value"]
        if v.startswith("js_live="):

            p = v.split("=", 1)[1].split("|", 3)
            if len(p) >= 3:
                H(p[0])["live_eps"].add(p[2])
                seen_js_live = True
        elif v.startswith("js_endpoint="):
            p = v.split("=", 1)[1].split("|", 2)
            if len(p) == 3:
                _ep = p[2]
                if _ep.startswith(("http://", "https://")):
                    pending_js.append((_host(_ep), safe_urlparse(_ep).path or "/"))
                else:
                    pending_js.append((_host(p[1]), _ep))
        elif v.startswith("js_finding="):
            p = v.split("=", 1)[1].split("|", 3)
            if len(p) >= 3:
                h = H(_host(p[2]))
                if p[0] == "logic":
                    h["logic"] += 1
                    if len(p) > 3:
                        h["logic_snips"].append(p[3])
                elif p[0] == "sink":
                    h["sinks"] += 1
        elif v.startswith("js_secret="):
            p = v.split("=", 1)[1].split("|", 2)

            if len(p) == 3 and not p[0].startswith(("PUBLIC[", "JWT[info]")):
                H(_host(p[1]))["secrets"] += 1
        elif v.startswith("fuzz="):
            p = v.split("=", 1)[1].split("|", 2)
            if len(p) == 3:
                H(_host(p[2]))["live_eps"].add(safe_urlparse(p[2]).path or "/")
        elif v.startswith("nuclei="):
            p = v.split("=", 1)[1].split("|")
            if len(p) >= 4:
                H(_host(p[3]))["nuclei"].append((p[0], p[2]))

    for u in analysis.get("urls", {}).get("interesting", []):
        H(_host(u["url"]))["live_eps"].add(safe_urlparse(u["url"]).path or "/")
    for s in analysis.get("subdomains", []):
        H(s["subdomain"])

    _live_anywhere = set()
    for _d in hosts.values():
        _live_anywhere |= _d["live_eps"]
    for host, ep in pending_js:
        if ep in H(host)["live_eps"] or ep in _live_anywhere:
            continue
        H(host)["js_eps"].add(ep)

    results = []
    for host, d in hosts.items():
        all_eps = d["js_eps"] | d["live_eps"]
        reasons, tests, features = [], [], []
        score = 0

        if host == domain or host.endswith("." + domain):
            _host_sub = host[:-len(domain)].rstrip(".")
        else:
            _hp = host.split(".")
            _host_sub = ".".join(_hp[:-2]) if len(_hp) > 2 else ""
        for key, rx, pts, feat, ts in SIGNALS:
            live_hits = [ep for ep in d["live_eps"] if rx.search(ep)]
            js_hits = [ep for ep in d["js_eps"] if rx.search(ep)]

            _sub = _host_sub
            host_hit = bool(_sub and (rx.search("/" + _sub) or
                            rx.search("/" + _sub.replace(".", "/").replace("-", "/"))))
            if not (live_hits or js_hits or host_hit):
                continue
            confirmed = bool(live_hits) or host_hit
            gain = pts if confirmed else max(3, int(pts * 0.6))
            score += gain
            features.append(feat)
            n = len(set(live_hits) | set(js_hits))
            if n == 0 and host_hit:
                reasons.append((gain, _bt(feat) + _bt(" (host adından)")))
            else:
                tag = _bt("canlı✓") if live_hits else _bt("JS-ref (doğrulanmadı)")
                reasons.append((gain, _bt(feat) + " (" + str(n) + " endpoint, " + tag + ")"))
            for t in ts:
                if t not in tests:
                    tests.append(t)

        live_n = len(d["live_eps"])
        if live_n >= 6:
            b = min(12, live_n // 3)
            score += b
            reasons.append((b, str(live_n) + _bt(" canlı endpoint (geniş yüzey)")))

        if d["logic"]:
            score += LOGIC_BONUS
            reasons.append((LOGIC_BONUS, _bt("JS'te yetki/rol mantığı (") + str(d["logic"]) + _bt(" bulgu)")))
            for t in ["Broken Access Control (rol kontrolünü atlat)", "IDOR / privilege escalation"]:
                if t not in tests:
                    tests.append(t)
        if d["secrets"]:
            score += SECRET_BONUS
            reasons.append((SECRET_BONUS, _bt("JS'te secret/anahtar (") + str(d["secrets"]) + _bt(") → doğrudan etki")))
            tests.insert(0, "Bulunan secret'ı doğrula (canlı mı, neye erişiyor)")
        if d["sinks"]:
            score += SINK_BONUS
            reasons.append((SINK_BONUS, "DOM XSS/eval sink (" + str(d["sinks"]) + ")"))

        if _host_sub and STAGING_RE.search(_host_sub):
            score += 10
            reasons.append((10, _bt("Staging/dev/legacy host (genelde daha az korunmuş)")))
            tests.append("Zayıf config / default cred (staging gevşek olur)")

        idor = sorted({ep for ep in all_eps
                       if IDOR_NUM.search(ep) or IDOR_UUID.search(ep) or IDOR_TPL.search(ep)})
        if idor:
            b = min(12, 5 + len(idor))
            score += b
            reasons.append((b, str(len(idor)) + _bt(" kaynak/ID endpoint (IDOR adayı)")))
            tests.insert(0, "IDOR (ID'leri değiştirip başkasının kaynağına eriş)")

        for sev, name in d["nuclei"]:
            pts = {"critical": 25, "high": 18, "medium": 8}.get(sev, 3)
            score += pts
            reasons.append((pts, "nuclei [" + sev + "] " + name))

        raw_score = score           # two hosts at 100 are not equal
        score = min(100, score)
        if score < 18 and not d["nuclei"] and not d["secrets"]:
            continue
        reasons.sort(key=lambda x: -x[0])

        priv = sorted({m.group(0).title() for snip in d["logic_snips"] for m in PRIV_ROLES.finditer(snip)})
        roles = []
        if priv:
            tiers = sorted({m.group(0).title() for snip in d["logic_snips"] for m in TIER_ROLES.finditer(snip)})
            roles = priv + [t for t in tiers if t.lower() not in (p.lower() for p in priv)]

        dev_mistake = None
        has_admin_ep = any(re.search(r"/admin\b|/manage\b|/superuser\b", ep, re.I) for ep in d["live_eps"])
        if d["logic"] and has_admin_ep:
            dev_mistake = _L("Frontend'de rol/yetki kontrolü VAR + CANLI admin endpoint VAR → "
                           "backend yetki doğrulaması TEYİT EDİLMEDİ. Düşük yetkili hesapla "
                           "admin endpoint'i çağır (Broken Access Control adayı).",
                           "Role/authz check EXISTS in frontend + LIVE admin endpoint EXISTS → "
                           "backend authorization NOT CONFIRMED. Call the admin endpoint with a "
                           "low-privilege account (Broken Access Control candidate).")

        results.append({
            "host": host, "score": score, "score_raw": raw_score,
            "priority": "critical" if score >= 70 else "high" if score >= 45
                        else "medium" if score >= 28 else "low",
            "reasons": [r[1] for r in reasons], "tests": [_bt(x) for x in tests[:8]],
            "features": sorted({_bt(f) for f in features}),
            "idor_candidates": idor[:10], "roles": roles,
            "dev_mistake": dev_mistake, "scenarios": [(_bt(n), [_bt(x) for x in vs]) for n, vs in _scenarios(set(features))],
            "live_endpoints": live_n, "est_minutes": _est_minutes(tests, score),
        })

    results.sort(key=lambda x: (-x["score_raw"], x["host"]))
    return {"hosts": results, "features": sorted({f for r in results for f in r["features"]})}
