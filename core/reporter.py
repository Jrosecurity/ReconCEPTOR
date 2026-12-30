
import json
import os
import re
import time
from core.version import VERSION
from core.i18n import t as _L
from core.logger import log_exception

C = {"red": "\033[91m", "yellow": "\033[93m", "green": "\033[92m",
     "blue": "\033[94m", "cyan": "\033[96m", "white": "\033[97m",
     "gray": "\033[90m", "bold": "\033[1m", "reset": "\033[0m"}

PRIORITY_COLORS = {"critical": C["red"], "high": C["yellow"], "medium": C["blue"],
                   "low": C["gray"], "dead": C["gray"], "wildcard": C["gray"]}
PRIORITY_ICONS = {"critical": "🔴", "high": "🟡", "medium": "🔵",
                  "low": "🟢", "dead": "⚫", "wildcard": "👻"}

def _js_test_hint(cat, label):
    l = (label or "").lower()
    where = _L("Bu JS'i yukleyen bir sayfada test et (bundle/SPA ise sitenin app koku ya da "
              "herhangi bir sayfasi yeterli). ",
              "Test on any page that loads this JS (for a bundle/SPA the app root or any page works). ")
    if "redirect" in l:
        return _L("NEREDE: " + where + "NASIL: yonlendiren parametreye  ?url=https://evil.com  "
                 "veya  ?next=//evil.com  koy (open redirect).",
                 "WHERE: " + where + "HOW: set the redirect param to  ?url=https://evil.com  "
                 "or  ?next=//evil.com  (open redirect).")
    if "dom xss" in l:
        if "hash" in l:
            return _L('NEREDE: ' + where + 'NASIL: URL sonuna  #"><img src=x onerror=alert(1)>  '
                     "ekle. Vektor = URL'nin # (hash) kismi.",
                     'WHERE: ' + where + 'HOW: append  #"><img src=x onerror=alert(1)>  '
                     "to the URL. Vector = the URL's # (hash).")
        if "search" in l or "href" in l:
            return _L('NEREDE: ' + where + 'NASIL: ilgili  ?param="><img src=x onerror=alert(1)>  '
                     "ekle. Vektor = URL parametresi.",
                     'WHERE: ' + where + 'HOW: add  ?param="><img src=x onerror=alert(1)>  '
                     "to the param. Vector = URL parameter.")
        return _L("NEREDE: " + where + "NASIL: '<- kaynak' kismindaki girdiye payload enjekte et. "
                 "Kodu okumana gerek yok, kaynak = vektor.",
                 "WHERE: " + where + "HOW: inject a payload into the input shown after the source. "
                 "No need to read code, source = vector.")
    if "eval" in l or "function(" in l:
        return _L("Bu JS'i yukleyen sayfada: eval/Function'a giren deger URL/param/postMessage'dan "
                 "mi geliyor? Oyleyse o vektore JS payload'u koy (RCE-in-browser).",
                 "On a page loading this JS: does the value entering eval/Function come from "
                 "URL/param/postMessage? If so, put a JS payload in that vector (RCE-in-browser).")
    if cat == "comment":
        return _L("Oku: gizli endpoint, TODO, eski kimlik/anahtar ipucu olabilir (bilgi)",
                 "Read it: may contain a hidden endpoint, TODO, or old credential (info)")
    if cat == "hidden":
        return _L("Bu gizli parametreyi/alani isteklere ekle, yanit degisiyor mu goz at",
                 "Add this hidden parameter/field to requests and watch if the response changes")
    if cat == "infra":

        if "supabase" in l:
            return _L("SUPABASE — hemen dene: bulunan URL'e /rest/v1/{tablo}?select=* GET at "
                      "(anon key ile). RLS acik degilse veri gelir (P1). "
                      "curl -H 'apikey: <ANON>' 'https://XXX.supabase.co/rest/v1/users?select=*'. "
                      "Ayrica /rest/v1/ altindaki 401/403 donen tablolari listeleyip her birini dene.",
                      "SUPABASE — try: GET /rest/v1/{table}?select=* on the URL (with anon key). "
                      "If RLS is off, rows leak (P1). curl -H 'apikey: <ANON>' "
                      "'https://XXX.supabase.co/rest/v1/users?select=*'. Also enumerate tables under /rest/v1/.")
        if "firebase rtdb" in l or "firebase realtime" in l:
            return _L("FIREBASE RTDB — hemen dene: <URL>/.json  ile GET at (auth siz). "
                      "'null' veya JSON donerse public read/write acik demektir (P1). "
                      "curl 'https://XXX.firebaseio.com/.json'. "
                      "Ayrica /users.json /posts.json /admin.json gibi yaygin path'leri dene.",
                      "FIREBASE RTDB — try: GET <URL>/.json (no auth). If it returns 'null' or JSON, "
                      "public read/write is on (P1). curl 'https://XXX.firebaseio.com/.json'. "
                      "Also try common paths: /users.json /posts.json /admin.json.")
        if "firebase storage" in l:
            return _L("FIREBASE STORAGE — kontrol et: bucket public listelenebilir mi? "
                      "https://firebasestorage.googleapis.com/v0/b/<BUCKET>/o "
                      "'items' donerse public listing acik. Dosyalari indir, PII/secret bak.",
                      "FIREBASE STORAGE — check: is the bucket publicly listable? "
                      "https://firebasestorage.googleapis.com/v0/b/<BUCKET>/o "
                      "If 'items' returns, public listing is open. Download files, look for PII/secrets.")
        if "firebase auth" in l:
            return _L("FIREBASE AUTH — anon signup dene: identitytoolkit.googleapis.com/v1/accounts:signUp "
                      "endpoint'ine POST at. Acik kaydolma varsa hesap yaratabilirsin.",
                      "FIREBASE AUTH — try anonymous signup: POST to identitytoolkit.googleapis.com/v1/accounts:signUp. "
                      "If open signup is enabled, you can create an account.")
        if "sentry dsn" in l:
            return _L("SENTRY DSN — DSN sizmis (kod icinde). Etkisi: sahte error/session ingest edebilirsin, "
                      "quota tuketebilirsin, kotu adam session takibi yapabilir. Rapor icin: bu bir "
                      "'Sensitive Data Exposure' - kritiklik dusuk-orta. Fix: env-only + backend proxy.",
                      "SENTRY DSN — DSN leaked (in code). Impact: fake error/session ingest, quota drain, "
                      "session tracking abuse. Report as 'Sensitive Data Exposure' - low-medium. "
                      "Fix: env-only + backend proxy.")
        if "algolia" in l:
            return _L("ALGOLIA — anahtar tipini kontrol et: 'admin' key ise (nadir) TUM index'leri "
                      "manipule edebilirsin (P1). 'search-only' key ise, index isimlerini "
                      "listeleyip hassas veri (email/telefon) sizintisi ara. "
                      "curl 'https://<APP>-dsn.algolia.net/1/indexes' -H 'X-Algolia-API-Key: <KEY>'",
                      "ALGOLIA — check key type: if 'admin' (rare), you can manipulate all indexes (P1). "
                      "If 'search-only', enumerate index names and hunt for sensitive data leaks "
                      "(emails/phones). curl 'https://<APP>-dsn.algolia.net/1/indexes' -H 'X-Algolia-API-Key: <KEY>'")
        if "contentful" in l:
            return _L("CONTENTFUL — Content Delivery API key (CDA) sizmis. Etki: tum public/draft "
                      "icerigi okuyabilirsin. 'accessToken' ile: "
                      "curl 'https://cdn.contentful.com/spaces/<SPACE>/entries?access_token=<TOKEN>'. "
                      "Draft/preview varsa yayimlanmamis icerik da gorulur.",
                      "CONTENTFUL — Content Delivery API key (CDA) leaked. Impact: read all "
                      "public/draft content. Use 'accessToken': "
                      "curl 'https://cdn.contentful.com/spaces/<SPACE>/entries?access_token=<TOKEN>'.")
        if "auth0 tenant" in l:
            return _L("AUTH0 TENANT — tenant domain'i bilinmesi bircok saldiri kapisi acar: "
                      "(1) client_id/secret sizinti kontrolu, (2) callback URL wildcard abuse, "
                      "(3) OpenID connect metadata: /.well-known/openid-configuration - config'i oku, "
                      "(4) /authorize?response_type=... akisini test et.",
                      "AUTH0 TENANT — knowing the tenant domain opens attack paths: "
                      "(1) check for client_id/secret leaks, (2) callback URL wildcard abuse, "
                      "(3) OpenID metadata: /.well-known/openid-configuration - read config, "
                      "(4) test /authorize?response_type=... flow.")
        if "aws api gateway" in l or "aws lambda" in l:
            return _L("AWS API GATEWAY / LAMBDA — endpoint kesin bulundu. (1) Auth kontrolu: "
                      "kimliksiz istekle 200 doner mi? (2) IAM role misconfiguration - AWS_ACCESS'lu "
                      "istek gonderilerek yetki testi, (3) Lambda function icin CORS misconfiguration, "
                      "(4) Path'te parametre varsa IDOR (order/{id}).",
                      "AWS API GATEWAY / LAMBDA — endpoint confirmed. (1) Auth check: does unauthenticated "
                      "request return 200? (2) IAM role misconfiguration - test with AWS_ACCESS request, "
                      "(3) CORS misconfiguration on Lambda, (4) if path has params, try IDOR (order/{id}).")
        if "workers.dev" in l or "cloudflare worker" in l:
            return _L("CLOUDFLARE WORKER — worker URL'i bulundu. Testler: "
                      "(1) endpoint'e kimliksiz erisim, (2) CORS misconfiguration, (3) rate-limit yok? "
                      "(4) worker source secret expose ediyor mu (env var'lar client'a sizmis olabilir).",
                      "CLOUDFLARE WORKER — worker URL found. Tests: (1) unauthenticated access, "
                      "(2) CORS misconfiguration, (3) no rate limit? (4) does worker source leak "
                      "secrets (env vars possibly exposed to client).")
        if "vercel" in l or "netlify" in l:
            return _L("VERCEL/NETLIFY DEPLOYMENT — deployment URL'i. Testler: preview URL'ler "
                      "auth'suz erisilebilir mi? /api/* fonksiyonlari kimlikli mi? Environment "
                      "variable'lar client bundle'a sizmis mi? .env dosyasi expose mi?",
                      "VERCEL/NETLIFY DEPLOYMENT — deployment URL. Tests: are preview URLs accessible "
                      "without auth? Are /api/* functions authenticated? Are env vars leaked to client "
                      "bundle? Is .env exposed?")
        if "hasura" in l:
            return _L("HASURA — GraphQL endpoint. Testler: (1) /v1/graphql'e introspection query at "
                      "(schema dokulur), (2) admin secret sizmis mi? (x-hasura-admin-secret header), "
                      "(3) Anonymous role acik mi? (4) Aksi halde rate-limit yok test et.",
                      "HASURA — GraphQL endpoint. Tests: (1) send introspection query to /v1/graphql "
                      "(schema dumps), (2) is admin secret leaked? (x-hasura-admin-secret header), "
                      "(3) is anonymous role enabled? (4) otherwise test rate limits.")
        if "s3 bucket" in l or "s3 uri" in l or "gcs bucket" in l:
            return _L("BUCKET — public listing dene: bucket URL'e GET at, XML/JSON listing dondurur mu? "
                      "AccessDenied donerse bile 'varlik' dogrulanir. Ic dosyalari (env, config, "
                      "backup, log) ismini tahmin edip PUT/GET dene.",
                      "BUCKET — try public listing: GET the bucket URL, does it return XML/JSON listing? "
                      "Even AccessDenied confirms existence. Guess internal file names (env, config, "
                      "backup, log) and try PUT/GET.")

        return _L("Ic altyapi ipucu (IP/host/servis) - kapsam icindeyse dogrudan hedefle",
                 "Internal infra hint (IP/host/service) - target it directly if in scope")
    if cat == "dev":
        return _L("Dev/test izi - debug endpoint veya acik test paneli olabilir, ziyaret et",
                 "Dev/test trace - may be a debug endpoint or open test panel, visit it")
    if cat == "warning" and "truncated" in l:
        return _L("UYARI: JS dosyasi cap sinirinda kesildi -> son bolumdeki endpoint/secret KAYIP olabilir. "
                  "Cozum: `--js-max-mb 32` (veya 64) ile tekrar tara; RAM izin verirse daha buyuk cap.",
                  "WARNING: JS file was truncated at the cap -> endpoints/secrets in the tail may be LOST. "
                  "Fix: re-scan with `--js-max-mb 32` (or 64); use a higher cap if RAM permits.")
    return _L("Incele - bu bir ADAY (otomatik dogrulanmadi), elle test gerekir",
             "Investigate - this is a CANDIDATE (not auto-verified), manual testing required")

def _print_new_findings(analysis):
    diff = analysis.get("new_findings")
    if not diff:
        return
    from core.monitor import CATEGORIES
    total = sum(len(v) for v in diff.values())
    if total == 0:
        return
    _sep()
    _header(_L(f"YENİ BULGULAR — önceki taramadan bu yana ({total})", f"NEW FINDINGS — since the last scan ({total})"))
    print(f"  {C['gray']}Baseline: {analysis.get('baseline_time', '?')} · "
          + _L("aşağıdakiler ÖNCEKİ taramada YOKTU.", "these were NOT in the PREVIOUS scan.") + f"{C['reset']}")
    for key, _tr, _en in CATEGORIES:
        label = _L(_tr, _en)
        items = diff.get(key, [])
        if not items:
            continue

        col = C['red'] if key in ("takeovers", "secrets") else C['cyan']
        print(f"\n  {col}{label} ({len(items)}){C['reset']}")
        for it in items[:40]:
            print(f"    + {it}")
        if len(items) > 40:
            print(f"    … +{len(items) - 40} " + _L("daha", "more"))

    changed = diff.get("changed_js", [])
    if changed:
        print(f"\n  {C['yellow']}" + _L(f"🔄 İÇERİĞİ DEĞİŞEN JS BUNDLE ({len(changed)})",
                                        f"🔄 CHANGED JS BUNDLES ({len(changed)})") + f"{C['reset']}")
        print(f"    {C['gray']}" + _L("Bu JS'ler önceki taramadan beri DEĞİŞTİ — taze/test edilmemiş kod. "
                                      "Yeni endpoint/secret için tekrar incele.",
                                      "These JS files CHANGED since the last scan — fresh/untested code. "
                                      "Re-inspect for new endpoints/secrets.") + f"{C['reset']}")
        for it in changed[:40]:
            print(f"    ~ {it}")
        if len(changed) > 40:
            print(f"    … +{len(changed) - 40} daha")

def print_report(analysis):
    domain = analysis["domain"]
    _print_new_findings(analysis)
    _print_hunter_brain(analysis)
    _sep(); _header(_L("GENEL ÖZET", "GENERAL SUMMARY"))
    print(f"  Hedef domain  : {C['white']}{domain}{C['reset']}")
    print(f"  Tarama tarihi : {time.strftime('%Y-%m-%d %H:%M:%S')}")
    wc = analysis.get("wildcard")
    print(f"  Wildcard DNS  : {_L('⚠️  VAR','⚠️  YES') if wc else _L('✓ Yok','✓ No')}"
          + (f" ({len(analysis.get('wildcard_ips', []))} IP)" if wc else ""))
    print(f"\n  {_L('Veri tipi','Data type'):<20} {_L('Unique sayı','Unique count')}")
    print(f"  {'─'*40}")
    for dtype, count in analysis["stats"].items():
        if count > 0:
            print(f"  {dtype:<20} {count}")

    _sep(); _header(_L("SUBDOMAIN ANALİZİ", "SUBDOMAIN ANALYSIS"))
    by_p = {}
    for s in analysis["subdomains"]:

        by_p.setdefault(s.get("priority", "medium"), []).append(s)
    for pr in ["critical", "high", "medium", "low", "dead", "wildcard"]:
        entries = by_p.get(pr, [])
        if not entries:
            continue
        color, icon = PRIORITY_COLORS.get(pr, ""), PRIORITY_ICONS.get(pr, "")
        print(f"\n{color}{C['bold']}  {icon} {pr.upper()} ({len(entries)}){C['reset']}")
        print(f"  {'─'*60}")

        if pr in ("dead", "wildcard"):
            sample = ", ".join(e["subdomain"] for e in entries[:8])
            print(f"  {C['gray']}{sample}{' …' if len(entries) > 8 else ''}{C['reset']}")
            continue
        for s in entries:
            _print_sub(s)

    flagged = [p for p in analysis["ports"] if p.get("flag")]
    if flagged:
        _sep(); _header(_L("DİKKAT ÇEKEN PORTLAR", "NOTABLE PORTS"))
        for p in flagged:
            print(f"  {C['yellow']}:{p['port']:<8}{C['reset']} {p['note']:<32} "
                  f"[{', '.join(p['sources'])}]")

    uinfo = analysis["urls"]
    iu = uinfo.get("interesting", [])
    if iu or any(uinfo.get(k) for k in ("same_answer_count", "unprobed_count", "dead_count", "blocked_count")):
        _sep(); _header(_L(f"İLGİNÇ URL'LER (canlı: {len(iu)}, {uinfo['total']} URL'den)", f"INTERESTING URLs (live: {len(iu)}, of {uinfo['total']})"))
        sc = {3: (C["red"], "🔴"), 2: (C["yellow"], "🟡"), 1: (C["blue"], "🔵")}
        cur = None
        for u in iu:
            s = u.get("score", 1)
            if s != cur:
                cur = s
                lbl = {3: _L("YÜKSEK", "HIGH"), 2: _L("ORTA", "MEDIUM"), 1: _L("DÜŞÜK", "LOW")}.get(s, "")
                print(f"\n  {sc.get(s, ('', ''))[0]}{sc.get(s, ('', '•'))[1]} {lbl} " + _L("ÖNCELİK","PRIORITY") + f"{C['reset']}")
            st = f"[{u['status']}]" if u.get("status") else ""
            print(f"    {u['reason']:<28} {st:<6} {u['url'][:95]}")
        extra = []
        _hl = uinfo.get("historical_live", [])
        if _hl:
            extra.append(_L(f"{len(_hl)} geçmiş+CANLI (unutulmuş yüzey) → raw/_urls_historical_live.txt",
                            f"{len(_hl)} historical+LIVE (forgotten surface) → raw/_urls_historical_live.txt"))
        if uinfo.get("same_answer_count"):
            extra.append(_L(f"{uinfo['same_answer_count']} uydurma adla aynı yanıt (login duvarı/SPA) → raw/_urls_same_answer.txt",
                            f"{uinfo['same_answer_count']} answered like a made-up name (login wall/SPA) → raw/_urls_same_answer.txt"))
        if uinfo.get("unprobed_count"):
            extra.append(_L(f"{uinfo['unprobed_count']} istek atılmadı → raw/_urls_unprobed.txt",
                            f"{uinfo['unprobed_count']} not requested → raw/_urls_unprobed.txt"))
        if uinfo.get("dead_count"):
            extra.append(_L(f"{uinfo['dead_count']} ölü (404 vb) → raw/_urls_dead.txt", f"{uinfo['dead_count']} dead (404 etc.) → raw/_urls_dead.txt"))
        if uinfo.get("blocked_count"):
            extra.append(_L(f"{uinfo['blocked_count']} CF/WAF bloklu → raw/_urls_blocked.txt", f"{uinfo['blocked_count']} CF/WAF blocked → raw/_urls_blocked.txt"))
        if extra:
            print(f"\n  {C['gray']}" + _L("Gösterilmedi","Not shown") + f": {' | '.join(extra)}{C['reset']}")

    secrets = analysis.get("secrets", [])
    if secrets:
        _sep(); _header(_L("SECRET / TOKEN BULGULARI", "SECRET / TOKEN FINDINGS"))
        print(f"  {C['gray']}" + _L("(tam değerler — sadece yetkili kendi analizinde kullan)","(full values — use only in your own authorized analysis)") + f"{C['reset']}")
        for s in secrets:
            print(f"  {C['red']}⚠{C['reset']} {s['value']}  [{', '.join(s['sources'])}]")

    metas = analysis.get("meta_findings", [])
    nuclei = [m for m in metas if m["kind"] == "nuclei"]
    if nuclei:
        _sep(); _header(_L("NUCLEI ZAFİYET BULGULARI", "NUCLEI VULNERABILITY FINDINGS"))
        sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "unknown": 4}
        sev_color = {"critical": C["red"], "high": C["red"], "medium": C["yellow"],
                     "low": C["blue"], "unknown": C["gray"]}
        def _nkey(m):
            parts = m["value"].split("=", 1)[1].split("|")
            return sev_rank.get(parts[0], 5)
        for m in sorted(nuclei, key=_nkey):
            p = m["value"].split("=", 1)[1].split("|")
            sev = p[0] if p else "?"
            name = p[2] if len(p) > 2 else (p[1] if len(p) > 1 else "?")
            at = p[3] if len(p) > 3 else ""
            col = sev_color.get(sev, C["gray"])
            print(f"  {col}[{sev.upper():<8}]{C['reset']} {name[:45]:<45} {at[:55]}")

    js_live = [m for m in metas if m["kind"] == "js_live"]
    if js_live:
        _sep(); _header(_L(f"DOĞRULANMIŞ CANLI JS ENDPOINT'LERİ ({len(js_live)})", f"VERIFIED LIVE JS ENDPOINTS ({len(js_live)})"))
        print(f"  {C['gray']}" + _L("Host = endpoint'in CANLI olduğu yer (burayı test et). "
              "'JS:' = bulunduğu dosya. Ölüler → raw/_js_endpoints_dead.txt",
              "Host = where the endpoint is LIVE (test here). "
              "'JS:' = the file it's in. Dead ones → raw/_js_endpoints_dead.txt") + f"{C['reset']}")
        by_h = {}
        for m in js_live:
            p = m["value"].split("=", 1)[1].split("|", 3)
            if len(p) >= 3:
                src = p[3] if len(p) > 3 else ""
                by_h.setdefault(p[0], []).append((p[1], p[2], src))
        for host in sorted(by_h, key=lambda h: (h != domain, h)):
            tag = _L("ANA DOMAIN", "MAIN DOMAIN") if host == domain else "subdomain"
            print(f"\n  {C['bold']}{C['white']}{host}{C['reset']} {C['gray']}({tag}){C['reset']}")
            for status, ep, src in sorted(by_h[host], key=lambda x: x[1]):
                sc = C["green"] if status.startswith("2") else C["yellow"]
                print(f"    {sc}[{status}]{C['reset']} {ep}")
                if src:
                    print(f"        {C['gray']}JS: {src}{C['reset']}")

    sv = [m for m in metas if m["kind"] == "secret_verified"]
    if sv:
        _sep(); _header(_L("SECRET DOĞRULAMA (CANLI MI?)", "SECRET VERIFICATION (LIVE?)"))
        order = {"valid": 0, "unknown": 1, "invalid": 2}
        rows = []
        for m in sv:
            p = m["value"].split("=", 1)[1].split("|", 3)
            if len(p) == 4:
                rows.append(p)
        for prov, status, info, masked in sorted(rows, key=lambda r: order.get(r[1], 3)):
            if status == "valid":
                ic = f"{C['red']}✓ " + _L("CANLI", "LIVE") + f"{C['reset']}"
            elif status == "invalid":
                ic = f"{C['gray']}✗ " + _L("ölü/iptal", "dead/revoked") + f"{C['reset']}"
            else:
                ic = f"{C['yellow']}? " + _L("bilinmiyor", "unknown") + f"{C['reset']}"
            print(f"  {ic}  {C['white']}{prov}{C['reset']} {masked}  {C['gray']}{info}{C['reset']}")

    js_files = [m for m in metas if m["kind"] == "js_file"]
    js_secrets = [m for m in metas if m["kind"] == "js_secret"]
    js_eps = [m for m in metas if m["kind"] == "js_endpoint"]
    js_finds = [m for m in metas if m["kind"] == "js_finding"]
    if js_files or js_eps or js_finds or js_secrets:
        _sep(); _header(_L(f"JS ANALİZİ ({len(js_files)} JS dosyası tarandı — host bazlı)", f"JS ANALYSIS ({len(js_files)} JS files scanned — by host)"))
        by_host = _js_group_by_host(domain, js_secrets, js_eps, js_finds)
        cat_label = {"sink": _L("🔴 TEHLİKELİ KOD (XSS/RCE)", "🔴 DANGEROUS CODE (XSS/RCE)"),
                     "logic": _L("🔴 YETKİ / İŞ MANTIĞI", "🔴 AUTH / BUSINESS LOGIC"),
                     "hidden": _L("🟣 GİZLİ VERİ / MESAJ", "🟣 HIDDEN DATA / MESSAGE"),
                     "infra": _L("🟡 ALTYAPI SIZINTISI", "🟡 INFRASTRUCTURE LEAK"),
                     "comment": _L("🔵 GELİŞTİRİCİ YORUMLARI", "🔵 DEVELOPER COMMENTS"),
                     "dev": _L("🔵 DEV / TEST İZİ", "🔵 DEV / TEST TRACE"),
                     "warning": _L("⚠️  UYARI (JS kesildi/eksik analiz)", "⚠️  WARNING (JS truncated/partial analysis)")}
        order = ["sink", "logic", "hidden", "infra", "comment", "dev", "warning"]
        for host in _host_order(domain, by_host):
            data = by_host[host]
            tag = _L("ANA DOMAIN", "MAIN DOMAIN") if host == domain else "SUBDOMAIN"
            print(f"\n{C['bold']}{C['white']}  ══ {host}  ({tag}) ══{C['reset']}")
            if data["secrets"]:
                print(f"  {C['red']}🔑 " + _L("SECRET'LER (tam değer)","SECRETS (full value)") + f"{C['reset']}")
                for label, src, val in data["secrets"]:
                    print(f"    {C['red']}⚠{C['reset']} {label} = {C['white']}{val}{C['reset']}")
                    print(f"        {C['gray']}{src}{C['reset']}")
            for cat in order:
                items = data["findings"].get(cat, [])
                if not items:
                    continue
                print(f"  {cat_label.get(cat, cat)}")
                _seen_hints = set()
                for label, src, snip in items:
                    print(f"    {C['white']}{label}{C['reset']}  {C['gray']}{src}{C['reset']}")
                    if snip:
                        print(f"        {C['gray']}" + _L("kod: ", "code: ") + f"…{snip}{C['reset']}")
                    _hint = _js_test_hint(cat, label)
                    if _hint not in _seen_hints:
                        print(f"        {C['cyan']}{_hint}{C['reset']}")
                        _seen_hints.add(_hint)
            iep = data["endpoints_interesting"]
            if iep:
                print(f"  ⭐ " + _L("İLGİNÇ ENDPOINT'LER","INTERESTING ENDPOINTS") + f" ({len(iep)})")
                for ep, src in iep:
                    print(f"    {C['cyan']}→{C['reset']} {ep}")
                    print(f"        {C['gray']}" + _L("bulunduğu JS","found in JS") + f": {src}{C['reset']}")
            n_all = data["endpoints_total"]
            if n_all > len(iep):
                print(f"  {C['gray']}  + {n_all-len(iep)} " + _L("diğer endpoint","more endpoints") + f" → raw/_js_endpoints.txt{C['reset']}")

    js_ext = [m for m in metas if m["kind"] == "js_external"]
    if js_ext:
        _sep(); _header(_L(f"🔗 DIŞ REFERANSLAR — recon ({len(js_ext)})", f"🔗 EXTERNAL REFERENCES — recon ({len(js_ext)})"))
        print(f"  {C['gray']}" + _L("JS'te geçen kapsam-dışı URL'ler (GitHub/S3/3.taraf). Test hedefi değil ama "
                                     "altyapı/entegrasyon ipucu — elle bak.",
                                     "Out-of-scope URLs referenced in JS (GitHub/S3/third-party). Not test targets but "
                                     "infra/integration hints — check manually.") + f"{C['reset']}")
        seen_ext = set()
        for m in js_ext:
            pp = m["value"].split("=", 1)[1].split("|", 2)
            u = pp[2] if len(pp) > 2 else ""
            if u and u not in seen_ext:
                seen_ext.add(u)
                print(f"    {C['cyan']}{u}{C['reset']}")

    disc = [m for m in metas if m["kind"] == "discovery"]
    if disc:
        _sens=re.compile(r"\.git|\.env|\.svn|\.sql|backup|dump|credential|id_rsa|\.aws|config\.|web\.config|wp-config|\.bak|secret|actuator/env|heapdump|telescope|phpinfo|\.htaccess",re.I)
        _sn=[m for m in disc if _sens.search(m["value"].split("=",1)[1].split("|")[0])]
        _sep(); _header(_L(f"🔍 İÇERİK KEŞFİ ({len(disc)}) — {len(_sn)} hassas", f"🔍 CONTENT DISCOVERY ({len(disc)}) — {len(_sn)} sensitive"))
        print(f"  {C['gray']}" + _L("soft-404 baseline ile doğrulandı (FP değil). Hassas dosyalar ⚠️ ile.",
                                     "Verified against soft-404 baseline (not FP). Sensitive files marked ⚠️.") + f"{C['reset']}")
        for m in sorted(disc, key=lambda x: (not _sens.search(x["value"].split("=",1)[1].split("|")[0]))):
            pp=m["value"].split("=",1)[1].split("|",2); pth=pp[0] if pp else ""; u=pp[1] if len(pp)>1 else ""; st=pp[2] if len(pp)>2 else ""
            mark=f"{C['red']}⚠️ " if _sens.search(pth) else f"{C['cyan']}"
            print(f"    {mark}[{st}] /{pth}{C['reset']}  {u[:70]}")

    oapi = [m for m in metas if m["kind"] == "openapi_op"]
    if oapi:
        _osens = re.compile(r"admin|internal|debug|token|secret|password|account|payment|invoice|"
                            r"refund|delete|export|impersonat|privilege|role|config", re.I)
        _os = [m for m in oapi if _osens.search(m["value"].split("=", 1)[1].split("|", 2)[1] if "|" in m["value"] else "")]
        _sep(); _header(_L(f"📘 OPENAPI/SWAGGER ENDPOINT ({len(oapi)}) — {len(_os)} dikkat",
                           f"📘 OPENAPI/SWAGGER ENDPOINTS ({len(oapi)}) — {len(_os)} notable"))
        print(f"  {C['gray']}" + _L("Spec'ten parse edildi (dokümante API). JS'te hiç çağrılmayan admin/v1/internal yolları.",
                                    "Parsed from spec (documented API). Admin/v1/internal paths never called in JS.") + f"{C['reset']}")
        for m in oapi[:60]:
            pp = m["value"].split("=", 1)[1].split("|", 4)
            verb = pp[0] if pp else ""; opth = pp[1] if len(pp) > 1 else ""
            prm = pp[2] if len(pp) > 2 else ""
            _ost = pp[4].partition("|")[2] if len(pp) > 4 else ""
            if _ost:
                verb = f"[{_ost}] {verb}"
            mark = f"{C['red']}⚠️ " if _osens.search(opth) else f"{C['green']}"
            print(f"    {mark}{verb:6} {opth}{C['reset']}  {(C['gray'] + 'param: ' + prm + C['reset']) if prm else ''}")
        if len(oapi) > 60:
            print(f"    {C['gray']}... +{len(oapi) - 60} " + _L("daha (HTML/JSON raporda)", "more (in HTML/JSON report)") + f"{C['reset']}")

    asurf = [m for m in metas if m["kind"] == "auth_surface"]
    if asurf:
        _reg = [m for m in asurf if m["value"].split("=", 1)[1].split("|", 1)[0] == "registration_endpoint"]
        _sep(); _header(_L(f"🔑 OIDC/OAUTH KİMLİK YÜZEYİ ({len(asurf)})" + (" — DCR AÇIK ⚠️" if _reg else ""),
                           f"🔑 OIDC/OAUTH IDENTITY SURFACE ({len(asurf)})" + (" — DCR OPEN ⚠️" if _reg else "")))
        print(f"  {C['gray']}" + _L(".well-known'dan parse edildi. registration_endpoint = Dynamic Client Registration (yetki/SSRF).",
                                    "Parsed from .well-known. registration_endpoint = Dynamic Client Registration (authz/SSRF).") + f"{C['reset']}")
        for m in asurf:
            pp = m["value"].split("=", 1)[1].split("|", 2)
            fld = pp[0] if pp else ""; val = pp[1] if len(pp) > 1 else ""
            mark = f"{C['red']}⚠️ " if fld == "registration_endpoint" else f"{C['cyan']}"
            print(f"    {mark}{fld}{C['reset']}  {val[:90]}")

    asn_pfx = [m for m in metas if m["kind"] == "asn_prefix"]
    if asn_pfx:
        _sep(); _header(_L(f"🌐 HEDEF IP BLOKLARI — ASN ({len(asn_pfx)})", f"🌐 TARGET IP BLOCKS — ASN ({len(asn_pfx)})"))
        print(f"  {C['gray']}" + _L("Hedefin kendi ASN'ine kayıtlı CIDR blokları (cloud/CDN elendi). DNS'te olmayan "
                                     "sunucular burada olabilir — scope'unu doğrulayıp naabu/httpx ile tara.",
                                     "CIDR blocks under the target's own ASN (cloud/CDN filtered). Servers not in DNS "
                                     "may live here — verify scope, then scan with naabu/httpx.") + f"{C['reset']}")
        for m in asn_pfx:
            print(f"    {C['cyan']}{m['value'].split('=',1)[1]}{C['reset']}")

    exposures = [m for m in metas if m["kind"] == "exposure"]
    if exposures:
        _sep(); _header(_L(f"⚠ HASSAS DOSYA İFŞASI ({len(exposures)})", f"⚠ SENSITIVE FILE EXPOSURE ({len(exposures)})"))
        print(f"  {C['gray']}" + _L("İçeriği doğrulandı (sadece 200 değil). Doğrudan aç, secret/kaynak-kod var mı bak.", "Content verified (not just 200). Open it, check for secrets/source code.") + f"{C['reset']}")
        for m in exposures:
            p = m["value"].split("=", 1)[1].split("|", 1)
            typ = p[0] if p else ""
            url = p[1] if len(p) > 1 else ""
            print(f"    {C['red']}[{typ}]{C['reset']}  {url}")

    exposure_info = [m for m in metas if m["kind"] == "exposure_info"]
    if exposure_info:
        _sep(); _header(_L(f"ℹ️ Public Build Dosyaları ({len(exposure_info)}) — recon, hassas değil",
                           f"ℹ️ Public Build Files ({len(exposure_info)}) — recon, not sensitive"))
        print(f"  {C['gray']}" + _L("Her CRA/webpack/Next.js app public servis eder (asset/chunk listesi). İfşa DEĞİL; JS keşfine yardımcı olabilir.",
                                    "Served public by every CRA/webpack/Next.js app (asset/chunk list). Not a disclosure; may aid JS discovery.") + f"{C['reset']}")
        for m in exposure_info:
            p = m["value"].split("=", 1)[1].split("|", 1)
            typ = p[0] if p else ""
            url = p[1] if len(p) > 1 else ""
            print(f"    {C['gray']}[{typ}]{C['reset']}  {url}")

    bypasses = [m for m in metas if m["kind"] == "bypass"]
    if bypasses:
        _sep(); _header(_L(f"🔓 403/401 BYPASS ({len(bypasses)})", f"🔓 403/401 BYPASS ({len(bypasses)})"))
        print(f"  {C['gray']}" + _L("Erişim engeli aşıldı + içerik doğrulandı (kalibrasyonlu). Bu teknikle dosyaya erişilebilir.",
                                     "Access block bypassed + content verified (calibrated). File reachable via this technique.") + f"{C['reset']}")
        for m in bypasses:
            p = m["value"].split("=", 1)[1].split("|", 1)
            technique = p[0] if p else ""
            url = p[1] if len(p) > 1 else ""
            print(f"    {C['red']}[{technique}]{C['reset']}  {url}")

    gqls = [m for m in metas if m["kind"] == "graphql"]
    if gqls:
        _sep(); _header(_L(f"GRAPHQL INTROSPECTION AÇIK ({len(gqls)})", f"GRAPHQL INTROSPECTION OPEN ({len(gqls)})"))
        print(f"  {C['gray']}" + _L("Şema doğrulandı. Tüm sorgu/mutation haritasını çıkarabilirsin.", "Schema verified. You can map all queries/mutations.") + f"{C['reset']}")
        for m in gqls:
            print(f"    {C['yellow']}{m['value'].split('=',1)[1]}{C['reset']}")

    oob = [m for m in metas if m["kind"] == "oob_ssrf"]
    if oob:
        _nd = sum("|dns|" in m["value"] for m in oob)
        _sep(); _header(_L(f"🎯 BLIND SSRF — {len(oob) - _nd} doğrulanmış, {_nd} yalnızca DNS",
                           f"🎯 BLIND SSRF — {len(oob) - _nd} confirmed, {_nd} DNS only"))
        print(f"  {C['gray']}" + _L("http/https/smtp… = sunucu OAST host'una istek attı (kesin kanıt, hemen bildir). "
                                     "dns = ad yalnızca çözüldü, log/WAF ürünü de olabilir → elle doğrula.",
                                     "http/https/smtp… = the server reached the OAST host (definitive proof, report now). "
                                     "dns = the name was only resolved, may be a log/WAF product → verify by hand.") + f"{C['reset']}")
        for m in oob:
            pp = m["value"].split("=",1)[1].split("|",3)
            prm = pp[0] if pp else ""; u = pp[1] if len(pp)>1 else ""
            pr = pp[2] if len(pp)>2 else "oob"; vr = pp[3] if len(pp)>3 else ""
            vtag = f" ({vr})" if vr else ""
            print(f"    {C['red']}[{pr}{vtag}] param '{prm}'{C['reset']}  {u[:90]}")

    vorigins = [m for m in metas if m["kind"] == "origin_verified"]
    if vorigins:
        _nc = sum("|confirmed|" in m["value"] for m in vorigins)
        _sep(); _header(_L(f"🎯 ORIGIN IP (CDN/WAF BYPASS) — {_nc} doğrulanmış, {len(vorigins) - _nc} olası",
                           f"🎯 ORIGIN IP (CDN/WAF BYPASS) — {_nc} verified, {len(vorigins) - _nc} likely"))
        print(f"  {C['gray']}" + _L(
            "Sunucu, CDN'in gösterdiği sayfanın aynısını veriyor (yabancı bir ada verdiği cevapla da karşılaştırıldı). "
            "DOĞRULANDI = aynı sayfa + bu ada özel cevap ya da sertifika, OLASI = elle doğrula.",
            "The server sends the same page as the CDN (its answer for a foreign name was compared, too). "
            "CONFIRMED = same page + an answer or certificate for this name, LIKELY = verify by hand.") + f"{C['reset']}")

        def _score(m):
            try:
                return int(m["value"].split("=", 1)[1].split("|", 1)[0])
            except Exception:
                return 0
        for m in sorted(vorigins, key=_score, reverse=True):
            parts = m["value"].split("=", 1)[1].split("|")
            score = parts[0] if len(parts) > 0 else "?"
            verdict = parts[1] if len(parts) > 1 else ""
            ip = parts[2] if len(parts) > 2 else ""
            details = parts[3] if len(parts) > 3 else ""
            srcs = parts[4] if len(parts) > 4 else ""
            tag = _L("DOĞRULANDI", "CONFIRMED") if verdict == "confirmed" else _L("OLASI", "LIKELY")
            col = C['red'] if verdict == "confirmed" else C['yellow']
            _for, details = _origin_hosts(details)
            print(f"    {col}[{tag}]{C['reset']} {C['red']}{ip}{C['reset']} {'→ ' + _for if _for else ''} "
                  f"{C['gray']}({_L('skor', 'score')} {score}){C['reset']}")
            if details:
                print(f"        {C['gray']}" + _L("sinyaller: ", "signals: ") + f"{_origin_signals_disp(details)}{C['reset']}")
            if srcs:
                print(f"        {C['gray']}" + _L("kaynaklar: ", "sources: ") + f"{srcs}{C['reset']}")

    oldips = [m["value"].split("=", 1)[1].split("|") for m in metas if m["kind"] == "origin_unverified"]
    if oldips:
        _sep(); _header(_L(f"ORIGIN — doğrulanamayan eski adresler ({len(oldips)})", f"ORIGIN — old addresses that could not be verified ({len(oldips)})"))
        for p in oldips:
            print(f"    {C['yellow']}{p[0]}{C['reset']}  {p[1]}  {C['gray']}{_origin_why(p)}{C['reset']}")

    _ver_ips = set()
    for _m in vorigins:
        _pp = _m["value"].split("=", 1)[-1].split("|")
        if len(_pp) > 2 and _pp[2].strip():
            _ver_ips.add(_pp[2].strip())
    origins = [m for m in metas if m["kind"] == "favicon_origin"
               and m["value"].split("=", 1)[-1].split("|", 1)[0].strip() not in _ver_ips]
    if origins:
        _sep(); _header(_L(f"🎯 ORIGIN ADAYI — favicon→Shodan (DOĞRULANMAMIŞ) ({len(origins)})",
                           f"🎯 ORIGIN CANDIDATE — favicon→Shodan (UNVERIFIED) ({len(origins)})"))
        print(f"  {C['gray']}" + _L(
            "Aynı favicon'a sahip Shodan IP'leri (CDN-edge'ler elendi). DOĞRULANMADI — ortak/varsayılan "
            "favicon FP olabilir. `--origin` ile doğrula ya da Host header'ıyla elle bağlan.",
            "Shodan IPs sharing the same favicon (CDN edges filtered). UNVERIFIED — may be a shared/default "
            "favicon FP. Verify with `--origin` or connect manually with a Host header.") + f"{C['reset']}")
        for m in origins:
            ip = m["value"].split("=", 1)[-1].split("|", 1)[0]
            print(f"    {C['yellow']}{ip}{C['reset']}")

    dalfoxs = [m for m in metas if m["kind"] == "dalfox"]
    if dalfoxs:
        _sep(); _header(_L(f"XSS BULGULARI — dalfox ({len(dalfoxs)})", f"XSS FINDINGS — dalfox ({len(dalfoxs)})"))
        print(f"  {C['gray']}" + _L("dalfox payload'u enjekte edip doğruladı. PoC URL'yi tarayıcıda aç.",
                                     "dalfox injected a payload and verified it. Open the PoC URL in a browser.") + f"{C['reset']}")
        for m in dalfoxs:
            p = m["value"].split("=", 1)[1].split("|", 3)
            typ = p[0] if p else ""; param = p[2] if len(p) > 2 else ""; url = p[3] if len(p) > 3 else ""
            tag = _L("DOĞRULANMIŞ", "VERIFIED") if typ == "V" else _L("yansıma", "reflected")
            print(f"    {C['red']}[{tag}]{C['reset']} param={param}  {url}")

    corss = [m for m in metas if m["kind"] == "cors"]
    if corss:
        _sep(); _header(_L(f"CORS YANLIŞ YAPILANDIRMASI ({len(corss)})", f"CORS MISCONFIGURATION ({len(corss)})"))
        for m in corss:
            p = m["value"].split("=", 1)[1].split("|", 2)
            level = p[0] if p else ""
            url = p[1] if len(p) > 1 else ""
            det = p[2] if len(p) > 2 else ""
            col = C['red'] if level == "critical" else C['yellow']
            print(f"    {col}[{level}]{C['reset']} {url}  {C['gray']}{det}{C['reset']}")

    takeovers = [m for m in metas if m["kind"] == "takeover"]
    if takeovers:
        _sep(); _header(_L(f"⚠ OLASI SUBDOMAIN TAKEOVER ({len(takeovers)})", f"⚠ POSSIBLE SUBDOMAIN TAKEOVER ({len(takeovers)})"))
        print(f"  {C['gray']}" + _L("CNAME bilinen bir servise işaret ediyor VE yanıtta o servisin 'sahipsiz' parmak izi var. Manuel doğrula/exploit et.", "The CNAME points to a known service AND the response has that service's 'unclaimed' fingerprint. Verify/exploit manually.") + f"{C['reset']}")
        for m in takeovers:
            p = m["value"].split("=", 1)[1].split("|", 2)
            if len(p) >= 2:
                service, sub = p[0], p[1]
                cname = p[2] if len(p) > 2 else ""
                print(f"    {C['red']}{sub}{C['reset']}  →  {C['cyan']}{service}{C['reset']}  "
                      f"{C['gray']}(CNAME: {cname}){C['reset']}")

    js_sms = [m for m in metas if m["kind"] == "js_sourcemap"]
    if js_sms:
        _sep(); _header(_L(f"AÇIKTA SOURCE MAP — orijinal kaynak sızıntısı ({len(js_sms)})", f"EXPOSED SOURCE MAP — original source leak ({len(js_sms)})"))
        print(f"  {C['gray']}" + _L("Bu .map dosyaları minify edilmemiş orijinal kodu açığa çıkarır "
              "(yorumlar, iç yollar, gizli endpoint/secret).",
              "These .map files expose the original un-minified source "
              "(comments, internal paths, hidden endpoints/secrets).") + f"{C['reset']}")
        for m in js_sms:
            p = m["value"].split("=", 1)[1].split("|", 2)
            if len(p) >= 2:
                tag = f"{C['red']}⚠ " + _L("KAYNAK KOD gömülü", "SOURCE CODE embedded") + f"{C['reset']}" if p[0] == "1" else _L("açıkta", "exposed")
                print(f"    {C['cyan']}{p[1]}{C['reset']}  [{tag}]")

    js_libs = [m for m in metas if m["kind"] == "js_library"]
    if js_libs:
        _sep(); _header(_L(f"3. TARAF KÜTÜPHANELER — versiyon ({len(js_libs)})", f"THIRD-PARTY LIBRARIES — version ({len(js_libs)})"))
        print(f"  {C['gray']}" + _L("Bu versiyonlarda bilinen CVE var mı araştır (retire.js / snyk.io / CVE).","Check these versions for known CVEs (retire.js / snyk.io / CVE).") + f"{C['reset']}")
        seen_l = set()
        for m in js_libs:
            p = m["value"].split("=", 1)[1].split("|", 2)
            if len(p) >= 2:
                name, ver, src = p[0], p[1], (p[2] if len(p) > 2 else "")
                if (name, ver) in seen_l:
                    continue
                seen_l.add((name, ver))
                print(f"    {C['cyan']}{name} {ver}{C['reset']}  {C['gray']}{src}{C['reset']}")

    js_live_cands = [m for m in metas if m["kind"] == "js_candidate_live"]
    if js_live_cands:
        def _parse_live(m):
            p = m["value"].split("=", 1)[1].split("|", 3)
            return {
                "status": p[0] if p else "?",
                "url":    p[1] if len(p) > 1 else "",
                "src":    p[2] if len(p) > 2 else "",
                "pat":    p[3] if len(p) > 3 else "",
            }
        parsed_live = [_parse_live(m) for m in js_live_cands]

        _st_rank = {"401": 0, "403": 0, "405": 1, "500": 1, "200": 2}
        parsed_live.sort(key=lambda c: (_st_rank.get(c["status"], 3), c["url"]))
        n_auth = sum(1 for c in parsed_live if c["status"] in ("401", "403"))
        n_open = sum(1 for c in parsed_live if c["status"] == "200")
        _sep(); _header(_L(
            f"✅ DEEP JS DOĞRULANMIŞ ENDPOINTLER ({len(parsed_live)}: {n_auth} auth-gated, {n_open} açık)",
            f"✅ DEEP JS VERIFIED ENDPOINTS ({len(parsed_live)}: {n_auth} auth-gated, {n_open} open)"))
        print(f"  {C['gray']}" + _L(
            "baseURL-aware canlı-doğrulama. Bu TAM URL'ler test edildi: 401/403=auth-gated "
            "(yüksek değer, yetki/IDOR dene), 200=açık, 405=method (POST/PUT dene).",
            "baseURL-aware live verification. These FULL URLs were tested: 401/403=auth-gated "
            "(high value, try auth/IDOR), 200=open, 405=method (try POST/PUT).") + f"{C['reset']}")
        seen_lu = set()
        _ST_COLOR = {"401": C.get('red', ''), "403": C.get('red', ''),
                     "405": C.get('yellow', ''), "500": C.get('yellow', ''),
                     "200": C.get('green', '')}
        for c in parsed_live:
            if c["url"] in seen_lu:
                continue
            seen_lu.add(c["url"])
            col = _ST_COLOR.get(c["status"], "")
            reset = C['reset']
            src_short = c["src"].split("/")[-1][:35] if c["src"] else "-"
            print(f"    {col}[{c['status']:3s}]{reset} "
                  f"{C['cyan']}{c['url']}{reset} "
                  f"{C['gray']}[{c['pat']}] " + _L("kaynak:", "source:") + f" {src_short}{reset}")

    js_recon = [m for m in metas if m["kind"] == "js_reconstructed"]
    if js_recon:
        def _parse_rec(m):
            p = m["value"].split("=", 1)[1].split("|", 4)
            return {"conf": p[0] if p else "low", "url": p[1] if len(p) > 1 else "",
                    "pat": p[3] if len(p) > 3 else "", "basis": p[4] if len(p) > 4 else ""}
        parsed_rec = [_parse_rec(m) for m in js_recon]
        _cr = {"high": 0, "medium": 1, "low": 2}
        parsed_rec.sort(key=lambda c: (_cr.get(c["conf"], 3), c["url"]))
        n_hi = sum(1 for c in parsed_rec if c["conf"] == "high")
        n_md = sum(1 for c in parsed_rec if c["conf"] == "medium")
        n_lo = sum(1 for c in parsed_rec if c["conf"] == "low")
        _sep(); _header(_L(
            f"🧩 YENİDEN KURULMUŞ ENDPOINTLER ({len(parsed_rec)}: {n_hi} yüksek, {n_md} orta, {n_lo} düşük)",
            f"🧩 RECONSTRUCTED ENDPOINTS ({len(parsed_rec)}: {n_hi} high, {n_md} medium, {n_lo} low)"))
        _n_ok = sum(1 for c in parsed_rec if c["basis"].startswith("✅"))
        if _n_ok:
            print(f"  {C['gray']}" + _L(f"✅ işaretli {_n_ok} tanesi istek atılarak doğrulandı.",
                                        f"{_n_ok} marked ✅ were confirmed with a request.") + f"{C['reset']}")
        if _n_ok < len(parsed_rec):
            print(f"  {C['gray']}" + (_L("Diğerleri: ", "The others: ") if _n_ok else "") + _L(
            "PROBE EDİLMEDİ — route+baseURL kaynak-JS eşleştirmesiyle kuruldu (verify WAF/auth yüzünden 0 "
            "bulunca devrede). Geçerli session ile aç (Burp/curl/--cookie): 200/401/403=canlı. Tümü → HTML rapor.",
            "NOT probed — route+baseURL built via source-JS pairing (kicks in when verify finds 0 due to WAF/auth). "
            "Open with a valid session (Burp/curl/--cookie): 200/401/403=live. All → HTML report.") + f"{C['reset']}")
        _CC = {"high": C.get('green', ''), "medium": C.get('yellow', ''), "low": C.get('gray', '')}
        seen_ru = set(); shown = 0
        for c in parsed_rec:
            if c["url"] in seen_ru:
                continue
            seen_ru.add(c["url"])
            if shown >= 40:
                continue
            shown += 1
            col = _CC.get(c["conf"], "")
            print(f"    {col}[{c['conf'][:4]:4s}]{C['reset']} {C['cyan']}{c['url']}{C['reset']} "
                  f"{C['gray']}[{c['pat']}·{c['basis']}]{C['reset']}")
        if len(seen_ru) > 40:
            print(f"  {C['gray']}  + {len(seen_ru)-40} " +
                  _L("daha → HTML rapordaki '🧩 Yeniden Kurulmuş' kategorisi",
                     "more → '🧩 Reconstructed' category in HTML report") + f"{C['reset']}")

    js_routes = [m for m in metas if m["kind"] == "js_route"]
    if js_routes:
        _rparsed = []
        for m in js_routes:
            p = m["value"].split("=", 1)[1].split("|", 2)
            _rparsed.append((p[0] if p else "", p[2] if len(p) > 2 else "router"))
        _rparsed.sort()
        _fw0 = _rparsed[0][1] if _rparsed else "router"
        _sep(); _header(_L(
            f"🧭 SPA SAYFA-ROUTE'LARI ({len(_rparsed)} route · {_fw0})",
            f"🧭 SPA PAGE ROUTES ({len(_rparsed)} routes · {_fw0})"))
        print(f"  {C['gray']}" + _L(
            "Frontend router'dan gezinilebilir sayfalar (API DEĞİL). Gizli/hassas sayfa haritası → tarayıcıda "
            "aç, client-side yetki/IDOR test et. Nested olabilir (üst-route ön-eki). Tümü → HTML rapor.",
            "Navigable pages from the frontend router (NOT APIs). Hidden/sensitive page map → open in browser, "
            "test client-side authz/IDOR. May be nested (parent-route prefix). All → HTML report.") + f"{C['reset']}")
        _rseen = set(); _rshown = 0; _rt_hosts = _hosts_by_path(js_routes, 0, 1)
        for _rp, _fw in _rparsed:
            if _rp in _rseen:
                continue
            _rseen.add(_rp)
            if _rshown >= 40:
                continue
            _rshown += 1
            print(f"    {C['cyan']}{_rp}{C['reset']}  {C['gray']}{', '.join(_rt_hosts.get(_rp, []))}{C['reset']}")
        if len(_rseen) > 40:
            print(f"  {C['gray']}  + {len(_rseen)-40} " +
                  _L("daha → HTML rapordaki '🧭 SPA Sayfa Route' kategorisi",
                     "more → '🧭 SPA Page Route' category in HTML report") + f"{C['reset']}")

    js_param_eps = [m for m in metas if m["kind"] == "js_param_endpoint"]
    if js_param_eps:
        _pseen = set(); _pp = []
        for m in js_param_eps:
            p = m["value"].split("=", 1)[1].split("|", 2)
            if len(p) < 3:
                continue
            _ep = p[2]
            if _ep in _pseen:
                continue
            _pseen.add(_ep)
            _pp.append((p[0] == "1", _ep))
        if _pp:
            _pp.sort(key=lambda x: (not x[0], x[1])); _ep_hosts = _hosts_by_path(js_param_eps, 2, 1)
            _sep(); _header(_L(
                f"🔑 PARAMETRİK ENDPOINT'LER ({len(_pp)} · IDOR/BOLA adayı)",
                f"🔑 PARAMETRIC ENDPOINTS ({len(_pp)} · IDOR/BOLA candidate)"))
            print(f"  {C['gray']}" + _L(
                "ID/parametre alan framework route tanımları (gerçek URL değil). Örnek link'te ID'yi değiştir, "
                "yetkisiz erişim dene. Tümü → HTML rapor.",
                "Framework route defs that take an ID/param (not real URLs). Change the ID in the sample, "
                "test unauthorized access. All → HTML report.") + f"{C['reset']}")
            for _i, (_intr, _ep) in enumerate(_pp):
                if _i >= 40:
                    print(f"  {C['gray']}  + {len(_pp)-40} " +
                          _L("daha → HTML rapor", "more → HTML report") + f"{C['reset']}")
                    break
                _flag = (" ⚠️" if _intr else "")
                print(f"    {C['cyan']}{_ep}{C['reset']}{_flag}  {C['gray']}{', '.join(_ep_hosts.get(_ep, [])) if _ep[:1] == '/' else ''}{C['reset']}")

    js_candidates = [m for m in metas if m["kind"] == "js_candidate"]
    if js_candidates:

        _conf_rank = {"high": 0, "medium": 1, "low": 2}
        def _parse_cand(m):
            p = m["value"].split("=", 1)[1].split("|", 4)
            return {
                "conf":    p[0] if p else "low",
                "pattern": p[1] if len(p) > 1 else "unknown",
                "src_js":  p[2] if len(p) > 2 else "",
                "url":     p[3] if len(p) > 3 else "",
                "hint":    p[4] if len(p) > 4 else "",
            }
        _tc_paths, _tc_hostpaths = _verified_recon_keys(metas)
        parsed = sorted(
            (c for c in (_parse_cand(m) for m in js_candidates)
             if not _is_recon_dup(c["url"], _tc_paths, _tc_hostpaths)),
            key=lambda c: (_conf_rank.get(c["conf"], 3), c["pattern"], c["url"]))

        n_high = sum(1 for c in parsed if c["conf"] == "high")
        n_med  = sum(1 for c in parsed if c["conf"] == "medium")
        n_low  = sum(1 for c in parsed if c["conf"] == "low")

        def _action_cat(c):
            url = c["url"]
            if url.startswith(("[const-ref]", "[dotted-ref]")):
                return "C"
            if url.startswith("[relative]"):
                return "B"
            if url.startswith(("[trpc]", "[ember]")):
                return "A"
            if url.startswith(("http://", "https://", "ws://", "wss://", "/")):
                return "A"

            return "B"

        cat_A = [c for c in parsed if _action_cat(c) == "A"]
        cat_B = [c for c in parsed if _action_cat(c) == "B"]
        cat_C = [c for c in parsed if _action_cat(c) == "C"]

        _sep(); _header(_L(
            f"🔍 MANUEL REVIEW ADAYLARI ({len(parsed)}: {n_high} yüksek, {n_med} orta, {n_low} düşük)",
            f"🔍 MANUAL REVIEW CANDIDATES ({len(parsed)}: {n_high} high, {n_med} medium, {n_low} low)"))
        print(f"  {C['gray']}" + _L(
            "jsanalyzer regex'inin yakalayamadığı endpoint ipuçları. 3 grupta, her grup için NE YAPILACAĞI yazıyor.",
            "Endpoint hints jsanalyzer regex couldn't catch. Grouped into 3 with WHAT TO DO for each.")
            + f"{C['reset']}")

        _CONF_COLOR = {"high": C.get('red', ''), "medium": C.get('yellow', ''), "low": C.get('gray', '')}
        reset = C['reset']
        seen_url = set()

        def _print_cat(items, title_tr, title_en, howto_tr, howto_en):
            if not items:
                return
            print(f"\n  {C.get('cyan','')}{_L(title_tr, title_en)}{reset}")
            print(f"  {C['gray']}→ {_L(howto_tr, howto_en)}{reset}")
            for c in items:
                if c["url"] in seen_url:
                    continue
                seen_url.add(c["url"])
                col = _CONF_COLOR.get(c["conf"], "")
                src_short = c["src_js"].split("/")[-1][:40] if c["src_js"] else "-"
                print(f"    {col}[{c['conf']:6s}]{reset} "
                      f"{C['cyan']}{c['url']}{reset} "
                      f"{C['gray']}[{c['pattern']}] " + _L("kaynak:", "source:") + f" {src_short}"
                      + (f" · {c['hint']}" if c["hint"] else "") + reset)

        _print_cat(
            cat_A,
            "🟢 DİREKT PROBE (tam URL/path var — analyzer canlı-doğruladı, canlı olanlar yukarıda 'js_live'da)",
            "🟢 DIRECT PROBE (full URL/path — analyzer already live-verified; live ones under 'js_live' above)",
            "Yap: URL'yi tarayıcı/curl ile aç. 401/403/200 = canlı endpoint. tRPC farklı prefix (/trpc/ vs /api/trpc/) deneyebilir.",
            "Do: open the URL in browser/curl. 401/403/200 = live endpoint. tRPC may use a different prefix (/trpc/ vs /api/trpc/).")
        _print_cat(
            cat_B,
            "🟡 baseURL GEREKLİ (relative path / çıplak route adı — API kökü eksik)",
            "🟡 baseURL NEEDED (relative path / bare route name — API root missing)",
            "Yap: Kaynak JS'te `baseURL` / `axios.create({baseURL})` / `VITE_API_URL` / `REACT_APP_API_URL` grep'le → önüne ekle → probe et. Ör: baseURL='/api/proxy' + 'manager/X' → /api/proxy/manager/X",
            "Do: grep `baseURL` / `axios.create({baseURL})` / `VITE_API_URL` / `REACT_APP_API_URL` in the source JS → prepend it → probe. E.g. baseURL='/api/proxy' + 'manager/X' → /api/proxy/manager/X")
        _print_cat(
            cat_C,
            "🔵 CONSTANT TABLE LOOKUP (sadece referans adı — JS'te string değeri var)",
            "🔵 CONSTANT TABLE LOOKUP (reference name only — string value lives elsewhere in JS)",
            "Yap: Bu ismi tüm JS'lerde grep'le (ör: grep -rn 'apiPath:' *.js) → literal string değerini bul (ör 'api/v1/orders') → sonra baseURL ile birleştir (yukarıdaki 🟡 adımı).",
            "Do: grep this name across all JS (e.g. grep -rn 'apiPath:' *.js) → find its literal string value (e.g. 'api/v1/orders') → then combine with baseURL (🟡 step above).")

    fuzz = [m for m in metas if m["kind"] == "fuzz"]
    catchall = [m for m in metas if m["kind"] == "fuzz_catchall"]
    if fuzz or catchall:
        _sep(); _header(_L(f"DİZİN / DOSYA KEŞFİ — ffuf/feroxbuster ({len(fuzz)})", f"DIRECTORY / FILE DISCOVERY — ffuf ({len(fuzz)})"))
        for m in catchall:
            p = m["value"].split("=", 1)[1].split("|", 2)
            if len(p) == 3:
                print(f"  {C['yellow']}⚠ {p[0]}: " + _L(
                      f"CDN/WAF catch-all tespit edildi ({p[2]}×{p[1]} aynı yanıt) → tüm sonuçlar ELENDİ (sahte)",
                      f"CDN/WAF catch-all detected ({p[2]}×{p[1]} same response) → all results FILTERED (fake)") + f"{C['reset']}")
        by_tool = {}
        for m in fuzz:
            p = m["value"].split("=", 1)[1].split("|", 2)
            if len(p) == 3:
                by_tool.setdefault(p[0], []).append((p[1], p[2]))
        for tool, hits in sorted(by_tool.items()):
            print(f"\n  {C['cyan']}[{tool}]{C['reset']} {len(hits)} bulgu")
            for status, url in sorted(hits, key=lambda x: x[1]):
                print(f"    [{status}] {url[:100]}")

    try:
        _dmd2, _trows, _tsum = _html_dataset(analysis)
    except Exception:
        _trows = []
    _TERM_EXTRA = {
        "cloud_bucket":        _L("☁️  CLOUD BUCKET (S3/GCS/Firebase)", "☁️  CLOUD BUCKET (S3/GCS/Firebase)"),
        "supplychain":         _L("📦 SUPPLY CHAIN", "📦 SUPPLY CHAIN"),
        "cachedeception":      _L("🧁 WEB CACHE DECEPTION", "🧁 WEB CACHE DECEPTION"),
        "cachepoisoning":      _L("🧁 CACHE POISONING", "🧁 CACHE POISONING"),
        "dnsintel":            _L("📧 DNS / E-POSTA GÜVENLİĞİ", "📧 DNS / EMAIL SECURITY"),
        "js_blocked_host":     _L("🚫 JS ÇEKİLEMEYEN HOST (WAF/bloklu)", "🚫 JS UNFETCHABLE HOST (WAF/blocked)"),
        "js_blocked_endpoint": _L("🚫 WAF-BLOKLU ENDPOINT (doğrulanamadı)", "🚫 WAF-BLOCKED ENDPOINT (undetermined)"),
        "js_unreadable":       _L("🔒 ÇÖZÜLEMEYEN JS (içinde kaçan adres olabilir)", "🔒 UNDECODED JS (may hide addresses)"),
    }
    _extra_by_type = {}
    for _r in _trows:
        _rt = _r.get("type", "")
        if _rt in _TERM_EXTRA:
            _extra_by_type.setdefault(_rt, []).append(_r)
    for _rt, _rlabel in _TERM_EXTRA.items():
        _ritems = _extra_by_type.get(_rt, [])
        if not _ritems:
            continue
        _sep(); _header(f"{_rlabel} ({len(_ritems)})")
        for _r in _ritems[:60]:
            _rsev = _r.get("severity", "") or ""
            _rsevc = PRIORITY_COLORS.get(_rsev, C['gray'])
            _rval = str(_r.get("value", ""))[:110]
            _rdet = str(_r.get("detail", "") or "")
            print(f"  {_rsevc}[{_rsev or '-'}]{C['reset']} {_rval}")
            if _rdet:
                print(f"      {C['gray']}{_rdet[:140]}{C['reset']}")

    params = analysis.get("parameters", {})
    pall = params.get("all", []) if isinstance(params, dict) else []
    psrc = {}
    for m in metas:
        if m["kind"] == "param_src":
            pp = m["value"].split("=", 1)[1].split("|", 1)
            if len(pp) == 2:
                psrc.setdefault(pp[1], set()).add(pp[0])
    if pall:

        psources = sorted({s for p in pall for s in p.get("sources", []) if s})
        src_label = ", ".join(psources) if psources else _L("keşif", "discovery")
        _sep(); _header(_L(f"KEŞFEDİLEN PARAMETRELER — {src_label} ({len(pall)})", f"DISCOVERED PARAMETERS — {src_label} ({len(pall)})"))
        flagged = [p for p in pall if p.get("flagged")]
        if flagged:
            print(f"  {C['red']}⚠ Zafiyet ipucu olanlar (kaynak URL ile):{C['reset']}")
            for p in flagged:
                vd = "; ".join(
                    f"{v['icon']}{v['desc']}" + (f" (×{v['count']})" if v.get('count', 0) > 1 else "")
                    for v in p["vulns"])
                print(f"    {C['white']}{p['param']}{C['reset']}  {vd}")
                urls = p.get("urls") or sorted(psrc.get(p["param"], []))
                for u in urls[:6]:
                    print(f"        {C['gray']}↳ {u}{C['reset']}")
        rest = [p for p in pall if not p.get("flagged")]
        for p in rest:
            srcs = p.get("urls") or sorted(psrc.get(p["param"], []))
            loc = f"  {C['gray']}↳ {srcs[0]}{C['reset']}" if srcs else ""
            print(f"    {p['param']}{loc}")

    leaks = [m for m in metas if m["kind"] == "github_leak"]
    if leaks:
        _sep(); _header(_L(f"GITHUB EŞLEŞMELERİ — manuel incele ({len(leaks)})", f"GITHUB MATCHES — review manually ({len(leaks)})"))
        print(f"  {C['gray']}" + _L("Domaini anan public dosyalar. Otomatik doğrulanmadı; gerçek secret mı elle bak.", "Public files mentioning the domain. Not auto-verified; check manually if it's a real secret.") + f"{C['reset']}")
        for m in leaks[:30]:
            p = m["value"].split("=", 1)[1].split(":", 2)
            repo = p[0] if p else ""
            fname = p[1] if len(p) > 1 else ""
            furl = p[2] if len(p) > 2 else ""
            print(f"  {C['cyan']}{repo}{C['reset']}  {C['gray']}{fname}{C['reset']}  {furl}")
    infra = [m for m in metas if m["kind"] in ("asn", "org", "favicon", "favicon_query")]
    if infra:
        _sep(); _header(_L("ALTYAPI / FAVICON", "INFRASTRUCTURE / FAVICON"))
        for m in infra:
            print(f"  {C['blue']}◆{C['reset']} {m['value'][:110]}")

    nt = [t for t in analysis["technologies"] if t["notable"]]
    if nt:
        _sep(); _header(_L("TESPİT EDİLEN TEKNOLOJİLER", "DETECTED TECHNOLOGIES"))
        for t in nt[:20]:
            print(f"  {C['blue']}◆{C['reset']} {t['technology']:<30} [{', '.join(t['sources'])}]")

    _sep()
    print(f"\n{C['gray']}  ℹ " + _L("Ham çıktılar: raw/  |  Kirli kayıtlar: dirty.log","Raw outputs: raw/  |  Dirty records: dirty.log") + f"{C['reset']}\n")

def _print_sub(s):

    color = PRIORITY_COLORS.get(s.get("priority", "medium"), "")
    srcs = ", ".join(s.get("sources", [])[:3]) + (f" +{len(s['sources'])-3}" if len(s.get("sources", [])) > 3 else "")
    status = f"[{s['status']}]" if s.get("status") else "[?]"
    cdn = f" CDN:{s['cdn']}" if s.get("cdn") else ""
    sd_name = s.get("subdomain", s.get("host", "?"))
    print(f"\n  {color}{sd_name}{C['reset']}")
    print(f"    {'IP':<11}: {s.get('ip') or '?'}{cdn}")
    print(f"    {'HTTP':<11}: {status} {s.get('title') or ''}")
    if s.get("server"):
        print(f"    {'Server':<11}: {s['server']}")
    print(f"    {_L('Kaynak','Source'):<11}: [{srcs}]  " + _L('güven','conf') + f"={_conf(s['sources'])}  " + _L('skor','score') + f"={s['score']}")
    for f in s.get("findings", []):
        print(f"      • {f}")

def _conf(sources):
    n = len(sources)
    if n >= 3:
        return f"{C['green']}" + _L('yüksek', 'high') + f" ({n}){C['reset']}"
    if n == 2:
        return f"{C['yellow']}" + _L('orta', 'medium') + f" ({n}){C['reset']}"
    return f"{C['gray']}" + _L('düşük', 'low') + f" ({n}){C['reset']}"

_JWT_LEVEL = {"kritik": "critical", "yüksek": "high", "orta": "medium", "düşük": "low"}

def _secret_severity(label):
    """The severity of a js_secret, the same in every report: a key that is public by design is no leak."""
    if label.startswith("PUBLIC["):
        return "info"
    if label.startswith("JWT["):
        return _JWT_LEVEL.get(label[4:].partition("]")[0], "info")
    l = (label or "").lower()
    if "twilio sid" in l or "test key" in l:        # names an account; works in a sandbox only
        return "medium"

    crit = ("aws", "gcp", "azure", "private key", "connection string", "service account",
            "digitalocean", "cloudflare", "openai", "anthropic", "npm", "basic-auth",
            "stripe live", "github", "gitlab", "slack app", "twilio", "sendgrid", "mailgun",
            "sentry secret",
            "planetscale", "databricks", "airtable")
    if any(k in l for k in crit):
        return "critical"

    high = ("token", "jwt", "oauth", "webhook", "authorization", "firebase", "square", "key")
    return "high" if any(k in l for k in high) else "medium"

def _secret_crit_label(label):
    if label.startswith("PUBLIC["):
        return "ℹ️ PUBLIC"
    return {"critical": _L("🔴 **KRİTİK**", "🔴 **CRITICAL**"), "high": _L("🟠 **YÜKSEK**", "🟠 **HIGH**"),
            "medium": _L("🟡 ORTA", "🟡 MEDIUM"), "low": _L("🔵 DÜŞÜK", "🔵 LOW"), "info": _L("ℹ️ BİLGİ", "ℹ️ INFO")}[_secret_severity(label)]

def _hosts_by_path(metas, path_at, src_at):
    """{route or path: [hosts of the JS files it stands in]}"""
    out = {}
    for m in metas:
        p = m["value"].split("=", 1)[1].split("|", 2)
        if len(p) > max(path_at, src_at):
            hosts = out.setdefault(p[path_at], [])
            h = _host_url(p[src_at])
            if h != "?" and h not in hosts:
                hosts.append(h)
    return out

def _jwt_disp_label(label):
    if label.startswith("JWT["):
        return (label.replace("[kritik]", _L("[kritik]", "[critical]"))
                     .replace("[yüksek]", _L("[yüksek]", "[high]"))
                     .replace("[orta]", _L("[orta]", "[medium]"))
                     .replace("[düşük]", _L("[düşük]", "[low]")))
    return label

def _dnsintel_detail(cat, f1, f2, f3=""):
    if cat == "saas":
        svc = f1.strip() or "?"
        tr = (f"🔎 SaaS PARMAK İZİ — hedef '{svc}' kullanıyor (DNS TXT doğrulama token'ından tespit). "
              f"SALDIRI DEĞERİ: bu, hedefin 3. parti entegrasyon yüzeyini açığa çıkarır. NE YAPILIR (yetkili): "
              f"1) Bu servise ait subdomain/tenant ara ({svc.split()[0].lower()} portalı, SSO giriş sayfası). "
              f"2) Servise özgü misconfig/takeover kalıplarını dene (terk edilmiş tenant, açık kayıt, SSO bypass). "
              f"3) Bu servisin geçmiş CVE'lerini + hedefin sürümünü kontrol et. Tek başına bilgi; değeri hedefli "
              f"kontrole yönlendirmesinde.")
        en = (f"🔎 SaaS FINGERPRINT — target uses '{svc}' (detected from a DNS TXT verification token). VALUE: "
              f"reveals the target's 3rd-party integration surface. NEXT (authorized): 1) Find the service's "
              f"subdomain/tenant ({svc.split()[0].lower()} portal, SSO login). 2) Try service-specific "
              f"misconfig/takeover patterns (abandoned tenant, open signup, SSO bypass). 3) Check the service's "
              f"past CVEs vs the target's version. Informational alone; value is in steering targeted checks.")
        return "info", "🔎", f"SaaS: {svc}", tr, en
    if cat == "takeover_ext":
        svc, sub = f1, f2
        tr = (f"🟠 SaaS TAKEOVER YÜZEYİ (KAPSAM DIŞI 3. TARAF) — '{svc}' token'ı hedefin '{sub}' asset'ine sahip "
              f"olduğunu gösteriyor. Bu, hedefin birincil apex'inde DEĞİL (3. taraf altyapı) → araç OTOMATİK "
              f"PROBE ETMEDİ (yetki-dışı tarama olmasın diye). MANUEL DEĞERLENDİR (kendi yetki kapsamınla): "
              f"'{sub}' terk edilmiş/kayıtsız mı? Eğer bug bounty kapsamın bu asset'i içeriyorsa: ziyaret et → "
              f"'unclaimed/not found' → takeover adayı, servisin claim prosedürüyle kontrollü doğrula. Kapsamında "
              f"değilse: sadece bilgi (hedefin dış saldırı yüzeyi). ATTACK: terk edilmişse subdomain ele geçirme → "
              f"phishing/oturum çalma.")
        en = (f"🟠 SaaS TAKEOVER SURFACE (OUT-OF-SCOPE 3RD PARTY) — the '{svc}' token shows the target owns '{sub}'. "
              f"This is NOT on the primary apex (3rd-party infra) → the tool did NOT auto-probe it (to avoid "
              f"unauthorized scanning). ASSESS MANUALLY (within your authorization): is '{sub}' abandoned/unclaimed? "
              f"If your bug bounty scope includes this asset: visit → 'unclaimed/not found' → takeover candidate, "
              f"verify via the service's claim procedure. If out of your scope: informational only. ATTACK: if "
              f"abandoned, subdomain takeover → phishing/session theft.")
        return "medium", "🟠", _L(f"Takeover yüzeyi (dış): {sub}", f"Takeover surface (external): {sub}"), tr, en
    if cat == "takeover":
        svc, sub = f1, f2
        tr = (f"🔴 SaaS SUBDOMAIN TAKEOVER YÜZEYİ — '{svc}' token'ı, hedefin '{sub}' asset'ine sahip olduğunu "
              f"gösteriyor. Bu subdomain hedefin KENDİ DNS'inde olmayabilir (crt.sh/brute-force bulamaz) ama ona "
              f"aittir. ATTACK VEKTÖRÜ: eğer bu tenant/asset terk edilmiş/kayıtsızsa → SEN kaydedip subdomain'i "
              f"ELE GEÇİREBİLİRSİN (içerik enjeksiyonu, phishing, çerez/oturum çalma).\n\n"
              f"NASIL DOĞRULANIR (yetkili): 1) '{sub}' adresini ziyaret et — 404/'not found'/'unclaimed workspace' "
              f"→ takeover adayı. 2) Servisin takeover prosedürüyle (kendi hesabınla o subdomain'i claim et) "
              f"kontrollü doğrula. 3) Başarılıysa zararsız PoC (kendi işaretin) + hemen raporla. Bu takeover.py'a "
              f"otomatik beslendi — CNAME sonucu da kontrol edilecek. En kolay yüksek-ödüllü buglardan.")
        en = (f"🔴 SaaS SUBDOMAIN TAKEOVER SURFACE — the '{svc}' token shows the target owns the '{sub}' asset. This "
              f"subdomain may not be in the target's OWN DNS (crt.sh/brute-force won't find it) but belongs to them. "
              f"ATTACK VECTOR: if the tenant/asset is abandoned/unclaimed → YOU can register and TAKE OVER the "
              f"subdomain (content injection, phishing, cookie/session theft).\n\nHOW TO VERIFY (authorized): 1) "
              f"Visit '{sub}' — 404/'not found'/'unclaimed workspace' → takeover candidate. 2) Verify via the "
              f"service's takeover procedure (claim it with your own account, controlled). 3) If successful, harmless "
              f"PoC + report immediately. Auto-fed to takeover.py for CNAME check too. One of the easiest high-payout "
              f"bugs.")
        return "high", "🔴", _L(f"Takeover yüzeyi: {sub}", f"Takeover surface: {sub}"), tr, en
    if cat == "spf_vendor":
        vendors, inc_count = f1, f2
        tr = (f"🔎 MAİL/VENDOR ALTYAPISI (SPF) — hedefin SPF zinciri şu sağlayıcıları açığa çıkarıyor: {vendors} "
              f"({inc_count} include). SALDIRI DEĞERİ: her vendor bir giriş noktası + phishing için taklit "
              f"hedefi. NE YAPILIR: vendor panellerini (SendGrid/Mailgun/Salesforce) hedefin kullandığı şekilde "
              f"incele, misconfig ara; include hedefleri yeni IP/asset'e çözülür.")
        en = (f"🔎 MAIL/VENDOR INFRA (SPF) — the target's SPF chain reveals: {vendors} ({inc_count} includes). VALUE: "
              f"each vendor is an entry point + impersonation target for phishing. Inspect vendor panels for "
              f"misconfig; include targets resolve to new IPs/assets.")
        return "info", "🔎", f"SPF vendor: {vendors[:40]}", tr, en
    if cat == "spf_infra":
        cnt, ranges = f1, f2
        tr = (f"🔎 SPF IP ALTYAPISI — SPF zincirinden {cnt} gönderim IP'si/bloğu çıkarıldı: {ranges}. Bunlar mail "
              f"altyapısı + bazen origin/kurumsal IP. NE YAPILIR: port tarama + servis parmak izi için origin "
              f"pipeline'ına gir; CDN arkasındaki gerçek IP olabilir.")
        en = (f"🔎 SPF IP INFRA — {cnt} sending IPs/ranges from the SPF chain: {ranges}. Mail infra + sometimes "
              f"origin/corp IP. Feed to port-scan + fingerprint; may be the real IP behind a CDN.")
        return "info", "🔎", _L(f"SPF IP altyapısı ({cnt})", f"SPF IP infrastructure ({cnt})"), tr, en
    if cat == "spf_weak":
        aq, lk = f1, f2
        _big = int(lk) if str(lk).isdigit() else 0
        _tr_all = "+all/?all = HERKES bu domain adına mail gönderebilir (spoofing açık). " if aq in ("+all", "?all") else ""
        _tr_lk = ">10 DNS lookup = SPF permerror (fail-open), bazı sunucular SPF kaydını yok sayar → spoofing. " if _big > 10 else ""
        _en_all = "+all/?all = ANYONE can send mail as this domain (spoofing open). " if aq in ("+all", "?all") else ""
        _en_lk = ">10 DNS lookups = SPF permerror (fail-open), some servers ignore SPF → spoofing. " if _big > 10 else ""
        tr = (f"🟠 SPF SPOOFING YÜZEYİ — qualifier '{aq}', lookup sayısı {lk}. {_tr_all}{_tr_lk}"
              f"ATTACK (yetkili): DMARC de zayıfsa, hedef adına phishing maili gönderilebilir (yetkili farkındalık "
              f"testi). Doğrula: kendi test kutuna hedef domaininden mail gönder, SPF/DMARC geçiyor mu bak.")
        en = (f"🟠 SPF SPOOFING SURFACE — qualifier '{aq}', lookups {lk}. {_en_all}{_en_lk}"
              f"ATTACK (authorized): if DMARC is also weak, phishing as the target is possible (authorized awareness "
              f"test). Verify: send mail from the target domain to your test inbox, check SPF/DMARC.")
        return "medium", "🟠", _L(f"SPF zayıf ({aq})", f"SPF weak ({aq})"), tr, en
    if cat == "spf_ok":
        aq, lk = f1, f2
        tr = (f"🟢 SPF DOĞRU YAPILANDIRILMIŞ — qualifier '{aq}', lookup sayısı {lk}. Spoofing yüzeyi minimal. "
              f"Bağlam: email güvenlik konfigürasyonu SAĞLAM. Bug bounty raporu: 'SPF present + strict qualifier'.")
        en = (f"🟢 SPF CORRECTLY CONFIGURED — qualifier '{aq}', lookups {lk}. Spoofing surface minimal. "
              f"Context: email security config is SOLID. Bug bounty report: 'SPF present + strict qualifier'.")
        return "info", "🟢", f"SPF ✓ ({aq})", tr, en
    if cat == "spf_missing":
        tr = ("🟠 SPF YOK — SPOOFING YÜZEYİ: hedefin SPF kaydı yok. Herkes hedef adına mail gönderebilir "
              "(alıcı sunucular reddedecek belirli sinyal yok). ATTACK (yetkili awareness): lookalike yerine "
              "doğrudan hedef domaininden mail gönderip teslim edilip edilmediğine bak.")
        en = ("🟠 NO SPF — SPOOFING SURFACE: target has no SPF record. Anyone can send mail as the target "
              "(receiving servers have no explicit reject signal). AUTHORIZED TEST: try direct spoof from "
              "the target domain to your inbox.")
        return "medium", "🟠", _L("SPF yok (spoofing)", "No SPF (spoofing)"), tr, en
    if cat == "dmarc_ok":
        pol, pct = f1, f2
        tr = (f"🟢 DMARC DOĞRU YAPILANDIRILMIŞ — policy '{pol}', {pct}. Bu policy alıcı sunuculara açık talimat: "
              f"'quarantine' (spam) veya 'reject' (bloke). Spoofing yüzeyi kapatılmış. Bug bounty: 'DMARC "
              f"present + strict policy'. NOT: 'p=none' zayıftır (sadece izler, reddetmez).")
        en = (f"🟢 DMARC CORRECTLY CONFIGURED — policy '{pol}', {pct}. Clear instruction to receiving servers: "
              f"'quarantine' (spam) or 'reject' (block). Spoofing surface closed. Bug bounty: 'DMARC present "
              f"+ strict policy'. NOTE: 'p=none' is weak (monitor only, no reject).")
        return "info", "🟢", f"DMARC ✓ (p={pol})", tr, en
    if cat == "dmarc_missing":
        tr = ("🟠 DMARC YOK — SPOOFING YÜZEYİ: hedefin DMARC politikası yok. SPF/DKIM olsa bile DMARC olmadan "
              "alıcı sunucular sahte maili reddetmeyebilir → hedef adına phishing (yetkili farkındalık testi). "
              "ATTACK (yetkili): lookalike yerine doğrudan hedef domaininden spoof dene; teslim olursa kritik "
              "bulgu. Doğrula: test kutuna hedef domaininden mail gönder.")
        en = ("🟠 NO DMARC — SPOOFING SURFACE: the target has no DMARC policy. Even with SPF/DKIM, without DMARC "
              "receivers may not reject spoofed mail → phishing as the target (authorized awareness test). "
              "Verify: send mail from the target domain to your test inbox.")
        return "medium", "🟠", _L("DMARC yok (spoofing)", "No DMARC (spoofing)"), tr, en
    if cat == "dmarc_weak":

        pol, reasons = f1, f2
        tr = (f"🟡 DMARC ZAYIF (p={pol}) — zayıf politika spoofing'i pratikte engellemez. "
              f"{'Sebep: '+reasons+'. ' if reasons else ''}"
              f"ATTACK (yetkili): p=none/pct<100/sp=none iken hedef adına phishing teslim olabilir; farkındalık testinde dene.")
        en = (f"🟡 WEAK DMARC (p={pol}) — a weak policy does not practically block spoofing. "
              f"{'Reason: '+reasons+'. ' if reasons else ''}"
              f"ATTACK (authorized): with p=none/pct<100/sp=none, phishing as the target may deliver; try in awareness testing.")
        return "low", "🟡", _L(f"DMARC zayıf (p={pol})", f"DMARC weak (p={pol})"), tr, en
    if cat == "dmarc_mails":
        pol, mails = f1, f2
        tr = (f"🔎 DMARC RAPORLAMA ADRESLERİ — p={pol}. rua/ruf adresleri: {mails}. Bunlar yeni domain/e-posta "
              f"sızdırır (3. parti DMARC analiz servisi veya hedefin iç adresi) → OSINT/scope genişletme.")
        en = (f"🔎 DMARC REPORTING ADDRESSES — p={pol}. rua/ruf: {mails}. Leak new domains/emails (3rd-party DMARC "
              f"analytics or the target's internal address) → OSINT/scope expansion.")
        return "info", "🔎", _L(f"DMARC raporlama ({pol})", f"DMARC reporting ({pol})"), tr, en
    if cat == "parked":
        tr = (f"⚪ PARK/SATILIK SİNYALİ — domain pazaryeri token'ı ({f1}). Bu apex muhtemelen park edilmiş/satılık "
              f"→ aktif uygulama olmayabilir. Bağlam bilgisi (kapsam önceliklendirme).")
        en = (f"⚪ PARKED/FOR-SALE SIGNAL — domain marketplace token ({f1}). This apex is likely parked/for-sale → "
              f"may not be an active app. Context for scope prioritization.")
        return "info", "⚪", _L("Park/satılık domain", "Parked/for-sale domain"), tr, en

    if cat == "caa":
        status = f1
        if status == "missing":
            tr = ("🟠 CAA YOK (RFC 6844) — HERHANGİ BİR CA hedef adına sertifika basabilir. Attack (yetkili farkındalık): "
                  "MITM veya phishing için sahte CA'dan (Let's Encrypt yerine küçük CA) cert alıp domain'i taklit et. "
                  "Doğrulama: `dig CAA <apex>` boş dönerse yok. Fix: `0 issue \"letsencrypt.org\"` kaydı öner.")
            en = ("🟠 NO CAA (RFC 6844) — ANY CA can issue certificates for this domain. Attack (authorized awareness): "
                  "for MITM or phishing, obtain a cert from a rogue CA (instead of Let's Encrypt) to impersonate. "
                  "Verify: `dig CAA <apex>` returns empty. Fix: add `0 issue \"letsencrypt.org\"` policy.")
            return "medium", "🟠", _L("CAA yok (cert issuance açık)", "No CAA (cert issuance open)"), tr, en
        if status == "present":
            issuers = f2
            tr = (f"🔎 CAA MEVCUT — yetkili CA'lar: {issuers}. Cert issuance kısıtlı → phishing için sahte cert alma "
                  f"zorlaşır. Bağlam: bu CA'lardan hedefin geçmiş cert history'sini crt.sh'dan kontrol et (issuance "
                  f"listesinde OLMAYAN cert varsa → policy bypass/incident sinyali).")
            en = (f"🔎 CAA PRESENT — authorized CAs: {issuers}. Cert issuance is restricted → harder to get a rogue cert. "
                  f"Check the target's cert history on crt.sh for CAs NOT in this list → policy bypass signal.")
            return "info", "🔎", f"CAA: {issuers[:60]}", tr, en
        if status == "blocked":
            tr = ("🔎 CAA STRICT — tüm CA'lar bloke (';' policy). Sıra dışı ama son derece güvenli konfig.")
            en = ("🔎 CAA STRICT — all CAs blocked (';' policy). Rare but very strict configuration.")
            return "info", "🔎", _L("CAA: hepsi bloke", "CAA: all blocked"), tr, en
    if cat == "mta_sts":
        if f1 == "missing":
            tr = ("🟡 MTA-STS YOK (RFC 8461) — hedef domain'ine mail gönderimi TLS zorunlu DEĞİL → aktif MITM ile "
                  "STARTTLS downgrade → mail içeriği plaintext. Attack (yetkili awareness): SMTP downgrade + "
                  "reader'da mail intercept. Fix: `_mta-sts.<apex>` TXT + `https://mta-sts.<apex>/.well-known/mta-sts.txt`.")
            en = ("🟡 NO MTA-STS (RFC 8461) — TLS to this domain's mail server is NOT enforced → active MITM can "
                  "downgrade STARTTLS → mail plaintext. Authorized awareness: SMTP downgrade + intercept. "
                  "Fix: `_mta-sts.<apex>` TXT + policy file.")
            return "low", "🟡", _L("MTA-STS yok (mail TLS downgrade)", "No MTA-STS (mail TLS downgrade)"), tr, en
        if f1 == "present":
            tr = (f"🔎 MTA-STS AKTİF — mail'e TLS zorunlu. Kayıt: `{f2}`. Bağlam: policy dosyası da mevcut mu? "
                  f"`curl https://mta-sts.<apex>/.well-known/mta-sts.txt` ile kontrol et (yalnızca DNS var, policy "
                  f"yok = broken config).")
            en = (f"🔎 MTA-STS ENABLED — TLS enforced for mail. Record: `{f2}`. Verify policy file also present at "
                  f"`https://mta-sts.<apex>/.well-known/mta-sts.txt`.")
            return "info", "🔎", _L("MTA-STS aktif", "MTA-STS active"), tr, en
    if cat == "tlsrpt":
        _mails = f2
        tr = (f"🔎 TLSRPT AKTİF — SMTP TLS ihlallerinin raporlandığı adresler: {_mails or '(bilgi)'}. Bu adresler "
              f"YENİ e-posta/domain sızıntısı (3. parti TLS analytics veya hedefin iç adresi) → OSINT değeri.")
        en = (f"🔎 TLSRPT ENABLED — TLS failure reports go to: {_mails or '(info)'}. These addresses may leak new "
              f"emails/domains (3rd-party TLS analytics or the target's internal address) → OSINT value.")
        return "info", "🔎", f"TLSRPT: {_mails or _L('aktif','active')}", tr, en
    if cat == "bimi":

        logo, vmc = f2, f3
        if vmc:
            tr = (f"🔎 BIMI AKTİF (VMC ile) — mail istemcileri hedefin logosunu gösterir. Logo: {logo}. VMC cert: {vmc}. "
                  f"Bağlam: doğru yapılandırılmış → phishing korunması etkin. VMC cert expired ise marka taklidi "
                  f"yüzeyi (cert-transparency ile kontrol et).")
            en = (f"🔎 BIMI ENABLED (with VMC) — mail clients show target's logo. Logo: {logo}. VMC cert: {vmc}. "
                  f"If VMC cert is expired → brand impersonation surface (check cert-transparency).")
        else:
            tr = (f"🟡 BIMI (VMC eksik) — logo tanımlı ({logo}) ama VMC sertifikası yok → mail istemcileri logo "
                  f"göstermeyebilir (Gmail VMC zorunlu). Fake logo URL ise marka taklidi yüzeyi.")
            en = (f"🟡 BIMI (missing VMC) — logo defined ({logo}) but no VMC certificate → many mail clients (Gmail) "
                  f"won't show it. If the logo URL is spoofable → brand impersonation surface.")
        return ("info" if vmc else "low"), ("🔎" if vmc else "🟡"), f"BIMI: {logo[:40]}", tr, en
    if cat == "dkim":
        selectors = f2
        tr = (f"🔎 DKIM SELECTOR PARMAK İZİ — aktif selector'lar: {selectors}. Bu, hedefin mail sağlayıcısını "
              f"açığa çıkarır (google → Google Workspace, k1/k2/k3 → SendGrid, selector1 → Microsoft 365, "
              f"mg/mailgun → Mailgun). SALDIRI DEĞERİ: sağlayıcıya özgü misconfig/CVE + phishing için mail "
              f"kaynağı imitasyonu. Doğrulama: `dig TXT <selector>._domainkey.<apex>` — 'v=DKIM1' TXT dönerse aktif.")
        en = (f"🔎 DKIM SELECTOR FINGERPRINT — active selectors: {selectors}. Reveals mail provider "
              f"(google → Google Workspace, k1/k2/k3 → SendGrid, selector1 → Microsoft 365, mg → Mailgun). "
              f"VALUE: provider-specific misconfig/CVE + mail-source impersonation for phishing.")
        return "info", "🔎", f"DKIM: {selectors[:60]}", tr, en
    if cat == "dnssec":
        if f1 == "enabled":
            tr = ("🔎 DNSSEC AKTİF — DNS yanıtları imzalı, cache poisoning/spoofing korunması var. Bağlam: "
                  "modern altyapı sinyali, sağlayıcının DNSSEC-uyumlu tenant kullandığını gösterir.")
            en = ("🔎 DNSSEC ENABLED — DNS responses are signed, cache poisoning/spoofing protection active. "
                  "Signal of modern infra and DNSSEC-capable provider tenant.")
            return "info", "🔎", _L("DNSSEC aktif", "DNSSEC active"), tr, en
        else:
            tr = ("🟡 DNSSEC YOK — DNS yanıtları imzasız → cache poisoning/spoofing yüzeyi. Attack (yetkili ağ "
                  "erişimi ile): on-path attacker DNS yanıtını değiştirip subdomain'i kendi sunucusuna yönlendirebilir "
                  "(phishing, session hijack). Kritik değil ama modern güvenlik best-practice eksik.")
            en = ("🟡 NO DNSSEC — DNS responses unsigned → cache poisoning/spoofing surface. On-path attacker can "
                  "alter DNS to redirect a subdomain (phishing, session hijack). Missing modern best-practice.")
            return "low", "🟡", _L("DNSSEC yok", "No DNSSEC"), tr, en
    if cat == "ns":
        provider, count = f1, f2
        tr = (f"🔎 DNS SAĞLAYICI — {provider} ({count} NS). SALDIRI DEĞERİ: sağlayıcı-spesifik tenant misconfig "
              f"(AWS Route53 dangling record, Cloudflare Worker takeover, Azure DNS orphan zone). Sağlayıcının "
              f"account/tenant konfigini incele.")
        en = (f"🔎 DNS PROVIDER — {provider} ({count} NS). VALUE: provider-specific tenant misconfig "
              f"(AWS Route53 dangling record, Cloudflare Worker takeover, Azure DNS orphan zone). Inspect the "
              f"provider account/tenant config.")
        return "info", "🔎", f"NS: {provider}", tr, en
    return "info", "🔎", f"DNS intel: {cat}", f"DNS intel: {cat} {f1} {f2}", f"DNS intel: {cat} {f1} {f2}"

def _origin_hosts(details):
    """(hosts, other signals) of an origin result."""
    first, _, rest = (details or "").partition(",")
    return (first[5:].replace(";", ", "), rest) if first.startswith("HOST=") else ("", details)

def _origin_why(p):
    """Text for `origin_unverified=ip|host|why|first-last`."""
    seen = f" ({p[3]})" if len(p) > 3 and p[3].strip("-") else ""
    if len(p) > 2 and p[2] == "other-content":
        return _L("bu ad için sertifikası ve özel cevabı var ama sayfası farklı", "has a certificate and an own answer for this name, but another page")
    return _L(f"DNS geçmişinde{seen}; bize bağlantı vermiyor: kapalı ya da yalnız CDN'e açık", f"from DNS history{seen}; lets us not connect: gone, or open to the CDN only")

def _origin_signals_disp(details):
    if not details:
        return details
    _en = details
    for _tr_tok, _en_tok in (
        ("SERVER-ESLESTI", "SERVER-MATCHED"),
        ("FAVICON-ESLESTI", "FAVICON-MATCHED"),
        ("ROBOTS-ESLESTI", "ROBOTS-MATCHED"),
        ("SSL-SAN-ESLESTI", "SSL-SAN-MATCHED"),
        ("SSL-CN-TAM", "SSL-CN-FULL"),
        ("NO-SNI-DEFAULT-VHOST-SIZINTISI", "NO-SNI-DEFAULT-VHOST-LEAK"),
        ("CERT-KANITI-YOK(kopya-olabilir)", "NO-CERT-PROOF(may-be-a-copy)"),
    ):
        _en = _en.replace(_tr_tok, _en_tok)
    _en = re.sub(r"(x\d+)-KAYNAK", r"\1-SOURCE", _en)
    return _L(details, _en)

def _supplychain_detail(risk, sc_type, sc_value, sc_reason):
    r = sc_reason.lower()
    tlabel_tr = "npm paketi" if sc_type == "package" else "harici script/CDN"
    tlabel_en = "npm package" if sc_type == "package" else "external script/CDN"

    if "sahipsiz" in r or "dependency confusion" in r:
        tr = (f"🔴 DEPENDENCY CONFUSION — '{sc_value}' paketi uygulamada kullanılıyor ama npm public "
              f"registry'de KAYITLI DEĞİL (404). Bu, saldırganın bu ismi npm'de yayınlayıp kurbanın "
              f"build sistemine kod sokabileceği anlamına gelir (RCE'ye kadar gider).\n\n"
              f"İKİ VARYANT: (a) İSİM SAHİPSİZ (bu bulgu): ismi npm'de kap → build çekince kodun çalışır. "
              f"(b) VERSİYON-HIJACK (Birsan saldırısı): paket private registry'de VAR ama build hem private hem "
              f"public'e bakıyorsa, public'e private'takinden DAHA YÜKSEK versiyon (ör. 99.9.9) yayınlarsan npm "
              f"resolver en yüksek versiyonu = SENİNKİNİ çeker → 'npm update' veya '^' aralığında kodun otomatik "
              f"yüklenir. Bu yüzden internal paketin public'te 'var olması' güvenli DEĞİLDİR.\n\n"
              f"NASIL DOĞRULANIR (yetkili test): 1) İsmi hemen zararsız bir placeholder olarak npm'de "
              f"rezerve et (başkası kapmasın). 2) package.json'a postinstall koyup 'eve telefon eden' "
              f"zararsız PoC hazırla (hostname + DNS callback, zarar verme). 3) Callback hedef ASN/ISP'den "
              f"gelirse doğrulanmış P1 rapor. Versiyon-hijack için: public versiyonu private'takinden yüksek "
              f"tut. Sadece yetkili kapsamda yap.\n"
              f"ÇÖZÜM (rapor için): private registry scope'u zorunlu kıl, public fallback'i engelle, versiyonları pinle.")
        en = (f"🔴 DEPENDENCY CONFUSION — package '{sc_value}' is used by the app but NOT registered on "
              f"npm public registry (404). An attacker could publish this name on npm and inject code into "
              f"the victim build (up to RCE).\n\nTWO VARIANTS: (a) NAME UNCLAIMED (this finding): claim it on npm → "
              f"your code runs when the build pulls it. (b) VERSION HIJACK (Birsan attack): the package EXISTS in a "
              f"private registry, but if the build checks both private and public, publishing a HIGHER version (e.g. "
              f"99.9.9) publicly makes npm's resolver pick the highest = YOURS → auto-installed on 'npm update' or a "
              f"'^' range. So an internal package 'existing' publicly is NOT safe.\n\nHOW TO VERIFY (authorized): "
              f"1) Reserve the name as a harmless placeholder on npm. 2) Add a benign postinstall PoC that phones home "
              f"(hostname + DNS callback, no harm). 3) If callback comes from target ASN/ISP → confirmed P1. For "
              f"version hijack: keep the public version higher than the private one. Authorized scope only.\n"
              f"FIX: enforce private registry scope, block public fallback, pin versions.")
        return tr, en

    if "scope sahipliğini" in r or "version-hijack" in r or "verify scope" in r:
        tr = (f"🟡 SCOPE SAHİPLİĞİ / VERSİYON-HIJACK YÜZEYİ — '{sc_value}' scoped paketi manifest'te (internal "
              f"gibi) ama public npm'de de VAR. İki risk: (a) biri senin internal scope'unu public'te squat etmiş "
              f"olabilir (build yanlış çekerse kod çalışır), (b) build hem private hem public'e bakıyorsa, public'e "
              f"private'takinden YÜKSEK versiyon yayınlayan biri 'npm update'te devreye girer (Birsan version-hijack).\n\n"
              f"NASIL DEĞERLENDİRİLİR (yetkili): 1) npm'de bu scope'un sahibi hedef org mu KONTROL et — değilse güçlü "
              f"sinyal. 2) Public paketin son yayıncısına/versiyon geçmişine bak (ani sahip değişimi, şüpheli "
              f"postinstall). 3) Build config'i private-scope'a pinliyor mu (yoksa version-hijack açık). Scope sahibi "
              f"hedefse ve pinliyse: düşük risk. Değilse: dependency-confusion/version-hijack adayı — PoC ile doğrula.")
        en = (f"🟡 SCOPE OWNERSHIP / VERSION-HIJACK SURFACE — scoped package '{sc_value}' is in the manifest (looks "
              f"internal) but ALSO exists on public npm. Two risks: (a) someone may have squatted your internal scope "
              f"publicly (code runs if the build resolves wrong), (b) if the build checks both private and public, "
              f"anyone publishing a HIGHER version publicly than the private one is pulled on 'npm update' (Birsan "
              f"version hijack).\n\nHOW TO ASSESS (authorized): 1) Check if the target org OWNS this scope on npm — if "
              f"not, strong signal. 2) Inspect the public package's latest publisher/version history (sudden owner "
              f"change, suspicious postinstall). 3) Does the build pin to the private scope (else version-hijack is "
              f"open). If the org owns the scope and pins: low risk. Otherwise: dependency-confusion/version-hijack "
              f"candidate — verify with a PoC.")
        return tr, en

    if "bilinen ele geçir" in r or "geçmiş supply" in r or "compromised cdn" in r or "known compromised" in r:
        tr = (f"🔴 RİSKLİ/GEÇMİŞTE ELE GEÇİRİLMİŞ CDN — GÖZLEM (senin exploit edeceğin bir vektör DEĞİL): hedef "
              f"'{sc_value}' script'ini, geçmişte ele geçirilmiş kötü şöhretli bir CDN'den yüklüyor (polyfill.io "
              f"2024'te sahip değişince tüm tüketicilere malware servis etti). Bu 3. tarafın altyapısı — SEN o CDN'i "
              f"ele geçiremezsin; bu, hedefin RİSKLİ bir bağımlılık taşıdığını gösteren raporlanabilir bir bulgu.\n\n"
              f"NE İŞE YARAR (yetkili): 1) Hedefin risk yüzeyi olarak raporla — 'kontrolü sizde olmayan, geçmişte "
              f"kompromize olmuş bir CDN'e bağımlısınız; tekrarında tüm ziyaretçileriniz etkilenir'. 2) CDN'in ŞU AN "
              f"ne servis ettiğini incele (beklenmedik/obfuscated JS → aktif kompromize kanıtı olabilir, O ZAMAN P1). "
              f"3) SRI var mı bak — yoksa CDN tekrar bozulursa tarayıcı fark etmez (zinciri belirt). Tek başına: "
              f"informational/medium risk bulgusu, doğrudan exploit değil.")
        en = (f"🔴 RISKY/HISTORICALLY-COMPROMISED CDN — OBSERVATION (NOT a vector you exploit): target loads "
              f"'{sc_value}' from a CDN with a compromise history (polyfill.io served malware to all consumers after "
              f"an ownership change in 2024). This is a 3rd party's infra — YOU can't compromise that CDN; it's a "
              f"reportable finding that the target carries a RISKY dependency.\n\nWHAT IT'S FOR (authorized): 1) Report "
              f"as the target's risk surface — 'you depend on a CDN you don't control that was compromised before; a "
              f"repeat affects all your visitors'. 2) Inspect what the CDN serves NOW (unexpected/obfuscated JS → "
              f"possible active compromise, then P1). 3) Check SRI — if missing, a re-compromise goes unnoticed (note "
              f"the chain). Alone: informational/medium risk finding, not a direct exploit.")
        return tr, en

    if "ölü" in r or "dead" in r or "404" in r and sc_type == "script":
        tr = (f"🔴 DANGLING (ÖLÜ) CDN — '{sc_value}' referansı 404 dönüyor (paket/versiyon artık yok). "
              f"Bu npm-tabanlı bir CDN ise (unpkg/jsdelivr), saldırgan o paket adını/versiyonunu yayınlayıp "
              f"sitenin yüklediği script'i ELE GEÇİREBİLİR → ziyaretçilerde kod çalıştırma.\n\n"
              f"NASIL DOĞRULANIR (yetkili): paket sahipsizse npm'de kap, zararsız kanıt script'i koy, "
              f"sitede çalıştığını göster. ÇÖZÜM: ölü referansı kaldır veya sabit/güvenli sürüme sabitle (SRI ile).")
        en = (f"🔴 DANGLING CDN — reference '{sc_value}' returns 404 (package/version gone). If npm-backed "
              f"(unpkg/jsdelivr), an attacker can publish that name/version and HIJACK the loaded script → "
              f"code execution on visitors.\n\nVERIFY (authorized): if unclaimed, claim on npm, add benign "
              f"proof script, show it runs. FIX: remove dead ref or pin to a safe version with SRI.")
        return tr, en

    if "http (şifresiz" in r or "mitm" in r or "şifresiz" in r:
        tr = (f"🔴 HTTP (ŞİFRESİZ) SCRIPT — SALDIRI YÜZEYİ: hedef '{sc_value}' script'ini http:// (TLS'siz) "
              f"yüklüyor. Aynı ağdaki saldırgan (public WiFi, ISP, ARP-spoof) yanıtı DEĞİŞTİRİP kendi JS'ini "
              f"enjekte edebilir → kurbanın tarayıcısında tam kod çalıştırma, oturum/çerez hırsızlığı.\n\n"
              f"NASIL EXPLOIT (yetkili): 1) MITM pozisyonu al (kendi lab ağında Bettercap/mitmproxy). 2) http:// "
              f"script yanıtını zararsız PoC JS ile değiştir (alert/DNS-callback). 3) Sayfayı yükleyip PoC'nin "
              f"çalıştığını göster. Etki: sayfayı bu script'le açan HERKES. Mixed-content olarak da raporlanır — "
              f"HTTPS sayfada http script çoğu tarayıcıda bloklanır ama HTTP sayfalarda/eski istemcilerde geçerli.")
        en = (f"🔴 HTTP (CLEARTEXT) SCRIPT — ATTACK SURFACE: target loads '{sc_value}' over http:// (no TLS). A "
              f"same-network attacker (public WiFi, ISP, ARP-spoof) can MODIFY the response and inject their own JS "
              f"→ full code execution in the victim's browser, session/cookie theft.\n\nHOW TO EXPLOIT (authorized): "
              f"1) Get a MITM position (Bettercap/mitmproxy in your lab). 2) Replace the http:// script with a benign "
              f"PoC JS (alert/DNS-callback). 3) Load the page, show the PoC runs. Impact: anyone opening the page "
              f"with this script. Also reportable as mixed content.")
        return tr, en

    if "typosquat" in r or "benzer" in r:
        tr = (f"🟡 OLASI TYPOSQUAT — SALDIRI YÜZEYİ: hedef '{sc_value}' paketini kullanıyor; bu popüler bir pakete "
              f"çok benziyor ({sc_reason}). İki senaryo: (a) geliştirici yanlış-isim kötü paket kurmuş (zaten "
              f"exploit edilmiş olabilir), (b) DOĞRU paket ama benzer-isim npm'de SAHİPSİZ → sen kapıp bu ismi "
              f"kuran başka hedefleri yakalayabilirsin.\n\n"
              f"NASIL DEĞERLENDİRİLİR (yetkili): 1) npm'de '{sc_value}' sahibine/indirmesine/son-güncellemesine bak. "
              f"2) Şüpheliyse install/postinstall script'lerini + kod içeriğini incele (obfuscation, harici çağrı, "
              f"exfil). 3) Benzer-isim varyantları npm'de sahipsizse dependency-confusion adayı olarak not et. "
              f"Etki: kötü paketse build/runtime'da RCE.")
        en = (f"🟡 POSSIBLE TYPOSQUAT — ATTACK SURFACE: target uses '{sc_value}', closely resembling a popular "
              f"package ({sc_reason}). Two cases: (a) a dev installed the malicious look-alike (may already be "
              f"exploited), (b) it's the right package but a look-alike name is UNCLAIMED on npm → you could claim it "
              f"and catch other targets.\n\nHOW TO ASSESS (authorized): 1) Check npm owner/downloads/last-update of "
              f"'{sc_value}'. 2) If suspicious, inspect install/postinstall scripts + code (obfuscation, external "
              f"calls, exfil). 3) If look-alike variants are unclaimed, note as dependency-confusion candidate. "
              f"Impact: if malicious, RCE at build/runtime.")
        return tr, en

    if "sri" in r:
        tr = (f"🟡 SRI (INTEGRITY) EKSİK — SALDIRI YÜZEYİ: hedef '{sc_value}' harici script'ini integrity hash'i "
              f"OLMADAN yüklüyor. Tek başına düşük etki, AMA asıl değeri ZİNCİRLEME: eğer bu CDN/host ele "
              f"geçirilebilir/dangling ise (ör. npm-tabanlı CDN'de paket sahipsiz, ya da alt-domain takeover), "
              f"SRI olmadığı için tarayıcı değişen kodu fark ETMEZ → enjekte ettiğin JS sorunsuz çalışır.\n\n"
              f"NASIL DEĞERLENDİRİLİR (yetkili): 1) Script'in host'unu incele — npm-CDN ise paket adını çıkar, npm'de "
              f"404 mü (dependency confusion)? Alt-domain mı, takeover'a açık mı? 2) Host ele geçirilebiliyorsa SRI "
              f"yokluğu exploit'i sessiz kılar → raporda bu ZİNCİRİ göster (SRI-eksik + dangling/takeover = kritik). "
              f"3) Tek başına: informational/low. Zincir varsa: high.")
        en = (f"🟡 MISSING SRI — ATTACK SURFACE: target loads external script '{sc_value}' WITHOUT an integrity "
              f"hash. Low impact alone, but the real value is CHAINING: if the CDN/host is compromisable/dangling "
              f"(e.g. unclaimed npm package on an npm-backed CDN, or subdomain takeover), the missing SRI means the "
              f"browser WON'T notice the changed code → your injected JS runs cleanly.\n\nHOW TO ASSESS (authorized): "
              f"1) Inspect the script host — if npm-CDN, extract the package name, is it 404 on npm (dependency "
              f"confusion)? Is it a subdomain open to takeover? 2) If the host is compromisable, missing SRI makes "
              f"the exploit silent → show this CHAIN in your report (missing-SRI + dangling/takeover = critical). "
              f"3) Alone: informational/low. Chained: high.")
        return tr, en

    if "belirsiz" in r or "kontrol edilemedi" in r or "uncertain" in r or "could not check" in r:
        tr = (f"🟡 DURUM BELİRSİZ — '{sc_value}' paketinin npm'deki durumu doğrulanamadı (ağ/rate-limit). "
              f"Manuel kontrol et: https://www.npmjs.com/package/{sc_value} — 404 ise dependency confusion adayı.")
        en = (f"🟡 STATUS UNKNOWN — could not verify '{sc_value}' on npm (network/rate-limit). Check manually: "
              f"https://www.npmjs.com/package/{sc_value} — if 404, it's a dependency-confusion candidate.")
        return tr, en

    if "build-alias" in r or "build alias" in r:
        tr = (f"🟡 SAHİPSİZ AMA MANİFEST'TE DEĞİL — '{sc_value}' npm'de 404 (sahipsiz) ama bir dependency "
              f"manifest'inde (package.json vb.) DEĞİL; bundle JS'inden çıkarıldı. İki ihtimal: (a) gerçek bir "
              f"internal bağımlılık → dependency-confusion riski (saldırgan ismi npm'de kapıp build'e kod sokabilir), "
              f"(b) sadece bir build/tsconfig alias'ı (webpack resolve.alias) → zararsız.\n\n"
              f"NASIL DEĞERLENDİRİLİR (yetkili): 1) İsmin gerçek bir paket mi yoksa proje-içi alias mı olduğunu "
              f"kaynak/build config'ten teyit et. 2) Gerçek paketse: npm'de placeholder olarak rezerve et + zararsız "
              f"postinstall PoC (DNS callback) → callback hedef ASN'den gelirse P1. 3) Alias'sa: FP, raporlama.")
        en = (f"🟡 UNCLAIMED BUT NOT IN A MANIFEST — '{sc_value}' is 404 on npm (unclaimed) but NOT in a dependency "
              f"manifest (package.json etc.); it was scraped from the bundle JS. Two possibilities: (a) a real internal "
              f"dependency → dependency-confusion risk (an attacker can claim the name on npm and inject code into the "
              f"build), (b) just a build/tsconfig alias (webpack resolve.alias) → harmless.\n\nHOW TO ASSESS "
              f"(authorized): 1) Confirm from source/build config whether the name is a real package or a project-local "
              f"alias. 2) If real: reserve it as a placeholder on npm + a benign postinstall PoC (DNS callback) → if the "
              f"callback comes from the target ASN it's P1. 3) If an alias: false positive, no report.")
        return tr, en

    tr = (f"🟢 GÜVENLİ ({tlabel_tr}) — '{sc_value}' bilinen/kayıtlı bir bağımlılık, bariz risk yok. "
          f"Bilgi amaçlı listelendi (envanter). İstersen versiyonunu bilinen CVE'lerle karşılaştırabilirsin.")
    en = (f"🟢 SAFE ({tlabel_en}) — '{sc_value}' is a known/registered dependency, no obvious risk. "
          f"Listed for inventory. Optionally compare its version against known CVEs.")
    return tr, en

def save_json(analysis, path):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(analysis, f, ensure_ascii=False, indent=2)

def save_markdown(analysis, path):
    L = []
    domain = analysis["domain"]
    L.append(f"# ReconCEPTOR Raporu — {analysis['domain']}")
    L.append(f"\n**Tarih:** {time.strftime('%Y-%m-%d %H:%M:%S')}")
    L.append(f"**Wildcard DNS:** {_L('⚠️ VAR','⚠️ YES') if analysis.get('wildcard') else _L('✓ Yok','✓ No')}\n")

    surf = analysis.get("attack_surface", {})
    if surf.get("hosts"):
        L.append("## 🎯 Bug Hunting Queue — " + _L("Önce Buraya Bak (Hunter Brain)","Start Here (Hunter Brain)") + "\n")
        for i, h in enumerate(surf["hosts"][:12], 1):
            L.append(f"### {i}. {h['host']} — {h['score']}/100 ({h['priority'].upper()}, ~{h.get('est_minutes','?')} {_L('dk', 'min')})\n")
            if h["features"]:
                L.append("**" + _L("Yüzey","Surface") + f":** {', '.join(h['features'])}\n")
            if h.get("roles"):
                L.append("**" + _L("RBAC rolleri", "RBAC roles") + f":** {', '.join(h['roles'])} → " + _L("yetki yükseltmeyi dene", "try privilege escalation") + "\n")
            L.append("**Neden:**")
            for r in h["reasons"][:8]:
                L.append(f"- {r}")
            if h.get("dev_mistake"):
                L.append("\n**⚠ " + _L("BAC adayı","BAC candidate") + f":** {h['dev_mistake']}")
            for title, bugs in h.get("scenarios", []):
                L.append(f"\n**↳ Senaryo:** {title} → {', '.join(bugs)}")
            if h["idor_candidates"]:
                L.append("\n**" + _L("IDOR adayı","IDOR candidate") + f":** {', '.join(h['idor_candidates'][:8])}")
            if h["tests"]:
                L.append("\n**" + _L("Test sırası","Test order") + ":**")
                for j, t in enumerate(h["tests"], 1):
                    L.append(f"{j}. {t}")
            L.append("")

    L.append("## " + _L("Genel Özet","General Summary") + "\n")
    L.append("| " + _L("Veri Tipi","Data Type") + " | " + _L("Unique Sayı","Unique Count") + " |\n|---|---|")
    for dtype, c in analysis["stats"].items():
        if c > 0:
            L.append(f"| {dtype} | {c} |")

    L.append("\n## " + _L("Subdomain Analizi","Subdomain Analysis") + "\n")
    by_p = {}
    for s in analysis["subdomains"]:

        by_p.setdefault(s.get("priority", "medium"), []).append(s)
    for pr in ["critical", "high", "medium", "low", "dead", "wildcard"]:
        entries = by_p.get(pr, [])
        if not entries:
            continue
        L.append(f"### {PRIORITY_ICONS.get(pr,'')} {pr.upper()} ({len(entries)})\n")
        if pr in ("dead", "wildcard"):

            L.append(", ".join(f"`{e.get('subdomain', e.get('host', '?'))}`" for e in entries) + "\n")
            continue
        for s in entries:
            sd_name = s.get('subdomain', s.get('host', '?'))
            L.append(f"#### `{sd_name}`")
            L.append(f"- IP: {s.get('ip') or '?'}" + (f" (CDN: {s['cdn']})" if s.get('cdn') else ""))
            L.append(f"- HTTP: {s.get('status') or '?'}" + (f" — {s['title']}" if s.get('title') else ""))
            if s.get("server"):
                L.append(f"- Server: {s['server']}")

            src_list = s.get('sources', [])
            src_str = ', '.join(src_list) if src_list else '?'
            score_val = s.get('score', 0)
            L.append("- " + _L("Kaynaklar","Sources") + f": {src_str} | " + _L("Skor","Score") + f": {score_val}")
            for f in s.get("findings", []):
                L.append(f"  - {f}")
            L.append("")

    flagged = [p for p in analysis["ports"] if p.get("flag")]
    if flagged:
        L.append("## " + _L("Dikkat Çeken Portlar","Notable Ports") + "\n")
        L.append("| Port | " + _L("Not","Note") + " | " + _L("Kaynaklar","Sources") + " |\n|---|---|---|")
        for p in flagged:

            L.append(f"| {p.get('port','?')} | {p.get('note','')} | {', '.join(p.get('sources', []))} |")
        L.append("")

    uinfo = analysis["urls"]
    iu = uinfo.get("interesting", [])
    if iu or any(uinfo.get(k) for k in ("same_answer_count", "unprobed_count", "dead_count", "blocked_count")):
        L.append("## " + _L("İlginç URL'ler","Interesting URLs") + f" ({_L('canlı','live')}: {len(iu)} / {uinfo['total']})\n")
        L.append("| " + _L("Öncelik","Priority") + " | " + _L("Bulgu","Finding") + " | Status | URL |\n|---|---|---|---|")
        pr = {3: _L("YÜKSEK","HIGH"), 2: _L("ORTA","MEDIUM"), 1: _L("DÜŞÜK","LOW")}
        for u in iu:
            L.append(f"| {pr.get(u.get('score', 1), '')} | {u['reason']} | "
                     f"{u.get('status', '')} | `{u['url']}` |")
        L.append("")
        notes = []
        if uinfo.get("same_answer_count"):
            notes.append(f"{uinfo['same_answer_count']} " + _L("uydurma adla aynı yanıt (login duvarı/SPA)",
                                                               "answered like a made-up name (login wall/SPA)") + " → `raw/_urls_same_answer.txt`")
        if uinfo.get("unprobed_count"):
            notes.append(f"{uinfo['unprobed_count']} " + _L("istek atılmadı", "not requested") + " → `raw/_urls_unprobed.txt`")
        if uinfo.get("dead_count"):
            notes.append(f"{uinfo['dead_count']} " + _L("ölü URL (404 vb)","dead URLs (404 etc)") + " → `raw/_urls_dead.txt`")
        if uinfo.get("blocked_count"):
            notes.append(f"{uinfo['blocked_count']} " + _L("CF/WAF bloklu", "CF/WAF blocked") + " → `raw/_urls_blocked.txt`")
        if notes:
            L.append("_" + _L("Gösterilmedi","Not shown") + ": " + " | ".join(notes) + "_\n")

    secrets = analysis.get("secrets", [])
    if secrets:
        L.append("## " + _L("Secret / Token Bulguları","Secret / Token Findings") + "\n")
        L.append("*" + _L("(tam değerler — yetkili kullanım)","(full values — authorized use)") + "*\n")
        for s in secrets:
            L.append(f"- {s['value']}  ({', '.join(s['sources'])})")
        L.append("")

    metas = analysis.get("meta_findings", [])
    js_secrets = [m for m in metas if m["kind"] == "js_secret"]
    js_eps = [m for m in metas if m["kind"] == "js_endpoint"]
    js_finds = [m for m in metas if m["kind"] == "js_finding"]
    if js_finds or js_eps or js_secrets:
        L.append("## " + _L("JS Analizi (host bazlı)","JS Analysis (by host)") + "\n")
        by_host = _js_group_by_host(domain, js_secrets, js_eps, js_finds)
        cat_label = {"sink": _L("Tehlikeli Kod (XSS/RCE)","Dangerous Code (XSS/RCE)"), "logic": _L("Yetki / İş Mantığı","Auth / Business Logic"),
                     "hidden": _L("Gizli Veri / Mesaj","Hidden Data / Message"), "infra": _L("Altyapı Sızıntısı","Infra Leak"),
                     "comment": _L("Geliştirici Yorumları","Developer Comments"), "dev": _L("Dev / Test İzi","Dev / Test Trace"),
                     "warning": _L("⚠️ Uyarılar (truncation / cap)","⚠️ Warnings (truncation / cap)")}
        for host in _host_order(domain, by_host):
            data = by_host[host]
            tag = _L("ANA DOMAIN", "MAIN DOMAIN") if host == domain else "subdomain"
            L.append(f"### {host}  ({tag})\n")
            if data["secrets"]:
                L.append("**" + _L("🔴 SIZAN SECRET'LAR (tam değer)", "🔴 LEAKED SECRETS (full value)") + ":**\n")
                for label, src, val in data["secrets"]:
                    L.append(f"- {label} = `{val}`  — {src}")
                L.append("")
            for cat in ("warning", "sink", "logic", "hidden", "infra", "comment", "dev"):
                items = data["findings"].get(cat, [])
                if not items:
                    continue
                L.append(f"**{cat_label.get(cat, cat)}:**\n")
                L.append("| " + _L("Bulgu","Finding") + " | " + _L("Kaynak JS","Source JS") + " | " + _L("Bağlam","Context") + " |\n|---|---|---|")
                for label, src, snip in items:
                    L.append(f"| {label} | {src} | `{snip.replace('|', '/')[:80]}` |")
                L.append("")
            if data["endpoints_interesting"]:
                L.append("**" + _L("İlginç Endpoint'ler","Interesting Endpoints") + ":**\n")
                for ep, src in data["endpoints_interesting"]:
                    L.append(f"- `{ep}`  — {src}")
                L.append("")
            n_all = data["endpoints_total"]
            if n_all > len(data["endpoints_interesting"]):
                L.append(f"_+ {n_all-len(data['endpoints_interesting'])} " + _L("diğer endpoint","more endpoints") + " → raw/_js_endpoints.txt_\n")

    js_ext = [m for m in analysis.get("meta_findings", []) if m["kind"] == "js_external"]
    if js_ext:
        L.append("## " + _L("Dış Referanslar (recon)", "External References (recon)") + "\n")
        L.append("_" + _L("JS'te geçen kapsam-dışı URL'ler (GitHub/S3/3.taraf) — test hedefi değil, altyapı ipucu.",
                          "Out-of-scope URLs referenced in JS (GitHub/S3/third-party) — not test targets, infra hints.") + "_\n")
        seen_ext = set()
        for m in js_ext:
            pp = m["value"].split("=", 1)[1].split("|", 2)
            u = pp[2] if len(pp) > 2 else ""
            if u and u not in seen_ext:
                seen_ext.add(u)
                L.append(f"- {u}")
        L.append("")

    js_live = [m for m in analysis.get("meta_findings", []) if m["kind"] == "js_live"]
    if js_live:
        L.append("## " + _L("Doğrulanmış Canlı JS Endpoint'leri","Verified Live JS Endpoints") + "\n")
        L.append("_" + _L("Host = endpoint'in CANLI olduğu yer (burayı test et); JS = bulunduğu dosya.","Host = where the endpoint is LIVE (test here); JS = the file it's in.") + "_\n")
        by_h = {}
        for m in js_live:
            p = m["value"].split("=", 1)[1].split("|", 3)
            if len(p) >= 3:
                by_h.setdefault(p[0], []).append((p[1], p[2], p[3] if len(p) > 3 else ""))
        for host in sorted(by_h, key=lambda h: (h != domain, h)):
            tag = _L("ANA DOMAIN", "MAIN DOMAIN") if host == domain else "subdomain"
            L.append(f"### {host} ({tag})\n")
            L.append("| Status | Endpoint | " + _L("Kaynak JS","Source JS") + " |\n|---|---|---|")
            for status, ep, src in sorted(by_h[host], key=lambda x: x[1]):
                L.append(f"| {status} | `{ep}` | {src} |")
            L.append("")

    js_param_md = [m for m in analysis.get("meta_findings", []) if m["kind"] == "js_param_endpoint"]
    if js_param_md:
        _pmseen = set(); _pmrows = []
        for m in js_param_md:
            p = m["value"].split("=", 1)[1].split("|", 2)
            if len(p) < 3 or p[2] in _pmseen:
                continue
            _pmseen.add(p[2])
            _pmrows.append((p[0] == "1", p[2], p[1]))
        if _pmrows:
            _pmrows.sort(key=lambda x: (not x[0], x[1])); _pm_hosts = _hosts_by_path(js_param_md, 2, 1)
            L.append("## 🔑 " + _L("Parametrik Endpoint'ler (IDOR/BOLA adayı)",
                                   "Parametric Endpoints (IDOR/BOLA candidate)") + "\n")
            L.append("_" + _L(
                "ID/parametre alan framework route tanımları — gerçek URL değil. Örnekte ID'yi değiştirip "
                "yetkisiz erişim dene.",
                "Framework route defs that take an ID/param — not real URLs. Change the ID in the sample and "
                "test unauthorized access.") + "_\n")
            L.append("| Endpoint | " + _L("İlginç","Interesting") + " | " + _L("Kaynak JS","Source JS") + " |\n|---|---|---|")
            for _intr, _ep, _src in _pmrows:
                _more = [h for h in _pm_hosts.get(_ep, []) if h != _host_url(_src)] if _ep[:1] == "/" else []
                L.append(f"| `{_ep}` | {'⚠️' if _intr else ''} | {_src}{' (+ ' + ', '.join(_more) + ')' if _more else ''} |")
            L.append("")

    js_live_md = [m for m in analysis.get("meta_findings", []) if m["kind"] == "js_candidate_live"]
    if js_live_md:
        L.append("## ✅ " + _L("Deep JS Doğrulanmış Endpointler","Deep JS Verified Endpoints") + "\n")
        L.append("_" + _L(
            "baseURL-aware canlı-doğrulama: 401/403=auth-gated (yetki/IDOR dene), 200=açık, 405=method (POST/PUT dene).",
            "baseURL-aware live verification: 401/403=auth-gated (try auth/IDOR), 200=open, 405=method (try POST/PUT).") + "_\n")
        L.append("| Status | " + _L("Tam URL","Full URL") + " | Pattern | " + _L("Kaynak JS","Source JS") + " |")
        L.append("|---|---|---|---|")
        _st_rank = {"401": 0, "403": 0, "405": 1, "500": 1, "200": 2}
        _parsed = []
        for m in js_live_md:
            p = m["value"].split("=", 1)[1].split("|", 3)
            if len(p) >= 2:
                _parsed.append((p[0], p[1], p[3] if len(p) > 3 else "", p[2] if len(p) > 2 else ""))
        _parsed.sort(key=lambda c: (_st_rank.get(c[0], 3), c[1]))
        _seen_ml = set()
        for st, url, pat, src in _parsed:
            if url in _seen_ml:
                continue
            _seen_ml.add(url)
            src_short = src.split("/")[-1] if src else "-"
            L.append(f"| {st} | `{url}` | {pat} | {src_short} |")
        L.append("")

    js_recon_md = [m for m in analysis.get("meta_findings", []) if m["kind"] == "js_reconstructed"]
    if js_recon_md:
        L.append("## 🧩 " + _L("Yeniden Kurulmuş Endpointler (manuel/authed test)",
                               "Reconstructed Endpoints (manual/authed test)") + "\n")
        L.append("_" + _L(
            "PROBE YOK — route+baseURL kaynak-JS eşleştirmesiyle kuruldu. Geçerli session ile aç (Burp/curl/--cookie): 200/401/403=canlı. verify WAF yüzünden 0 bulduğunda devreye girer.",
            "NOT probed — route+baseURL built via source-JS pairing. Open with a valid session (Burp/curl/--cookie): 200/401/403=live. Kicks in when verify finds 0 due to WAF.") + "_\n")
        L.append("| " + _L("Güven","Conf") + " | " + _L("Tam URL","Full URL") + " | Pattern | " + _L("Temel","Basis") + " |")
        L.append("|---|---|---|---|")
        _rrank = {"high": 0, "medium": 1, "low": 2}
        _rp = []
        for m in js_recon_md:
            p = m["value"].split("=", 1)[1].split("|", 4)
            if len(p) >= 2:
                _rp.append((p[0], p[1], p[3] if len(p) > 3 else "", p[4] if len(p) > 4 else ""))
        _rp.sort(key=lambda c: (_rrank.get(c[0], 3), c[1]))
        _seen_rm = set()
        for conf, url, pat, basis in _rp:
            if url in _seen_rm:
                continue
            _seen_rm.add(url)
            L.append(f"| {conf} | `{url}` | {pat} | {basis} |")
        L.append("")

    js_routes_md = [m for m in analysis.get("meta_findings", []) if m["kind"] == "js_route"]
    if js_routes_md:
        L.append("## 🧭 " + _L("SPA Sayfa Route'ları (gezinilebilir)", "SPA Page Routes (navigable)") + "\n")
        L.append("_" + _L(
            "Frontend router'dan gezinilebilir sayfalar (API DEĞİL). Gizli/hassas sayfa haritası → tarayıcıda aç, client-side yetki/IDOR test et. Nested olabilir.",
            "Navigable pages from the frontend router (NOT APIs). Hidden/sensitive page map → open in browser, test client-side authz/IDOR. May be nested.") + "_\n")
        L.append("| Route | Framework | " + _L("JS'in hostu", "Host of the JS") + " |")
        L.append("|---|---|---|")
        _seen_rt, _rt_hosts = set(), _hosts_by_path(js_routes_md, 0, 1)
        for m in sorted(js_routes_md, key=lambda x: x["value"]):
            p = m["value"].split("=", 1)[1].split("|", 2)
            _rt = p[0] if p else ""
            _fw = p[2] if len(p) > 2 else "router"
            if _rt in _seen_rt:
                continue
            _seen_rt.add(_rt)
            L.append(f"| `{_rt}` | {_fw} | {', '.join(_rt_hosts.get(_rt, []))} |")
        L.append("")

    js_cands = [m for m in analysis.get("meta_findings", []) if m["kind"] == "js_candidate"]
    if js_cands:
        L.append("## 🔍 " + _L("Manuel Review Adayları","Manual Review Candidates") + "\n")
        L.append("_" + _L(
            "jsanalyzer regex'inin yakalayamadığı endpoint kalıpları. jsluice AST + deep_js heuristic karma çıktısı. Manuel probe et.",
            "Endpoint patterns that jsanalyzer regex couldn't catch. jsluice AST + deep_js heuristic combined output. Manually probe them.") + "_\n")

        _rank = {"high": 0, "medium": 1, "low": 2}
        _rc_paths, _rc_hostpaths = _verified_recon_keys(analysis.get("meta_findings", []))
        parsed = []
        for m in js_cands:
            p = m["value"].split("=", 1)[1].split("|", 4)
            if len(p) < 4:
                continue
            if _is_recon_dup(p[3], _rc_paths, _rc_hostpaths):
                continue
            parsed.append({
                "conf": p[0], "pattern": p[1],
                "src_js": p[2], "url": p[3],
                "hint": p[4] if len(p) > 4 else "",
            })
        parsed.sort(key=lambda c: (_rank.get(c["conf"], 3), c["pattern"], c["url"]))

        _md_pat_labels = {
            "var_concat": _L("değişken + concat", "variable concat"),
            "concat_path": _L(".concat() path (template literal)", ".concat() path (template literal)"),
            "template_literal": _L("template literal", "template literal"),
            "pascal_route": _L("PascalCase route", "PascalCase route"),
            "relative_base": _L("relative base (baseURL ekle)", "relative base (add baseURL)"),
            "http_call": _L("HTTP çağrısı (literal)", "HTTP call (literal)"),
            "http_dotted": _L("HTTP çağrısı (dotted ref)", "HTTP call (dotted ref)"),
            "const_ref": _L("constant table referansı", "constant table ref"),
            "supabase_table": _L("Supabase tablo (/rest/v1)", "Supabase table (/rest/v1)"),
            "supabase_rpc": _L("Supabase RPC (/rest/v1/rpc)", "Supabase RPC (/rest/v1/rpc)"),
            "next_server_action": _L("Next.js Server Action (POST + Next-Action header)", "Next.js Server Action (POST + Next-Action header)"),
            "firestore_collection": _L("Firestore collection (/documents)", "Firestore collection (/documents)"),
            "jsluice_fetch": "jsluice fetch()",
            "jsluice_stringLiteral": _L("jsluice bare string", "jsluice bare string"),
            "jsluice_template_literal": _L("jsluice template", "jsluice template"),
            "jsluice_concatenation": _L("jsluice concat", "jsluice concat"),
        }
        L.append("| " + _L("Güven","Confidence") + " | " + _L("Endpoint","Endpoint") +
                 " | " + _L("Pattern","Pattern") + " | " + _L("Kaynak JS","Source JS") + " |")
        L.append("|---|---|---|---|")
        for c in parsed:
            src_short = c["src_js"].split("/")[-1] if c["src_js"] else "-"
            pat_label = _md_pat_labels.get(c["pattern"], c["pattern"])
            L.append(f"| {c['conf']} | `{c['url']}` | {pat_label} | {src_short} |")
        L.append("")

    try:
        _dmd, _vrows, _vsum = _html_dataset(analysis)
    except Exception:
        _vrows = []
    _VULN_LABELS = {
        "secret_verified": _L("Secret Doğrulama (canlı mı?)", "Secret Verification (live?)"),
        "asn_prefix": _L("Hedefin IP Blokları (ASN)", "Target IP Blocks (ASN)"),
        "takeover": _L("Subdomain Takeover", "Subdomain Takeover"),
        "exposure": _L("Hassas Dosya İfşası", "Sensitive File Exposure"),
        "exposure_info": _L("Public Build Dosyası (recon)", "Public Build File (recon)"),
        "bypass": _L("403/401 Bypass", "403/401 Bypass"),
        "cors": _L("CORS Yanlış Yapılandırma", "CORS Misconfiguration"),
        "graphql": "GraphQL",
        "oob_ssrf": "Blind SSRF (OOB)",
        "cloud_bucket": _L("Cloud Bucket (S3/GCS/Firebase)", "Cloud Bucket (S3/GCS/Firebase)"),
        "cachedeception": "Web Cache Deception",
        "cachepoisoning": "Cache Poisoning",
        "supplychain": "Supply Chain",
        "dnsintel": _L("DNS / E-posta Güvenliği", "DNS / Email Security"),
        "discovery": _L("İçerik Keşfi", "Content Discovery"),
        "openapi_op": _L("OpenAPI/Swagger Endpoint", "OpenAPI/Swagger Endpoint"),
        "auth_surface": _L("OIDC/OAuth Kimlik Yüzeyi", "OIDC/OAuth Identity Surface"),
        "origin_verified": _L("Origin IP (CDN arkası)", "Origin IP (behind CDN)"),
        "origin_unverified": _L("Origin: doğrulanamayan eski adres", "Origin: old address, not verifiable"),
        "favicon_origin": _L("Favicon Origin Eşleşmesi", "Favicon Origin Match"),
        "dalfox": "XSS (dalfox)",
        "fuzz": "Fuzzing",
        "js_blocked_host": _L("JS Çekilemeyen Host (WAF/bloklu)", "JS Unfetchable Host (WAF/blocked)"),
        "js_blocked_endpoint": _L("JS Bloklu Endpoint (WAF)", "JS Blocked Endpoint (WAF)"),
        "js_unreadable": _L("Çözülemeyen JS", "Undecoded JS"),
        "js_sourcemap": _L("JS Source Map", "JS Source Map"),
        "js_library": _L("JS Kütüphane (sürüm)", "JS Library (version)"),
    }
    _sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "": 5}
    _vuln_by_type = {}
    for _r in _vrows:
        _t = _r.get("type", "")
        if _t in _VULN_LABELS:
            _vuln_by_type.setdefault(_t, []).append(_r)
    if _vuln_by_type:
        L.append("## 🛡️ " + _L("Zafiyet / Güvenlik Bulguları", "Vulnerability / Security Findings") + "\n")
        def _type_min_sev(t):
            return min((_sev_rank.get(r.get("severity", ""), 5) for r in _vuln_by_type[t]), default=5)
        for _t in sorted(_vuln_by_type, key=lambda x: (_type_min_sev(x), x)):
            _items = sorted(_vuln_by_type[_t], key=lambda r: _sev_rank.get(r.get("severity", ""), 5))
            L.append(f"### {_VULN_LABELS[_t]} ({len(_items)})\n")
            L.append("| Severity | " + _L("Değer","Value") + " | " + _L("Detay","Detail") + " | " + _L("Kaynak","Source") + " |")
            L.append("|---|---|---|---|")
            for _r in _items:
                _val = str(_r.get("value", "")).replace("|", "/").replace("\n", " ")
                _det = str(_r.get("detail", "")).replace("|", "/").replace("\n", " ")
                if _r.get("extra"):
                    _det += " · " + str(_r["extra"]).replace("|", "/").replace("\n", " ")
                _src = str(_r.get("source", "")).replace("|", "/")
                _sev = _r.get("severity", "") or "-"
                L.append(f"| {_sev} | `{_val}` | {_det} | {_src} |")
            L.append("")

    nuclei = [m for m in analysis.get("meta_findings", []) if m["kind"] == "nuclei"]
    if nuclei:
        L.append("## " + _L("Nuclei Zafiyet Bulguları","Nuclei Vulnerability Findings") + "\n")
        L.append("| Severity | " + _L("Bulgu","Finding") + " | " + _L("Konum","Location") + " |\n|---|---|---|")
        rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        def _k(m):
            return rank.get(m["value"].split("=", 1)[1].split("|")[0], 9)
        for m in sorted(nuclei, key=_k):
            p = m["value"].split("=", 1)[1].split("|")
            sev = p[0] if p else "?"
            nm = p[2] if len(p) > 2 else "?"
            at = p[3] if len(p) > 3 else ""
            L.append(f"| {sev} | {nm} | {at} |")
        L.append("")

    leaks = [m for m in analysis.get("meta_findings", []) if m["kind"] == "github_leak"]
    if leaks:
        L.append("## " + _L("GitHub Sızıntı Adayları","GitHub Match Candidates") + "\n")
        for m in leaks:
            L.append(f"- `{m['value'].split('=',1)[1]}`")
        L.append("")

    nt = [t for t in analysis["technologies"] if t["notable"]]
    if nt:
        L.append("## Teknolojiler\n")
        for t in nt:
            L.append(f"- {t['technology']} ({', '.join(t['sources'])})")
        L.append("")

    L.append(f"---\n*ReconCEPTOR v{VERSION} — created by JRosecurity*")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(L))

def save_findings_jsonl(analysis, path):
    lines = []
    domain = analysis.get("domain", "")
    ts = time.strftime("%Y-%m-%dT%H:%M:%S")

    for h in analysis.get("attack_surface", {}).get("hosts", []):
        lines.append(json.dumps({"type": "attack_surface", "domain": domain,
            "host": h["host"], "score": h["score"], "priority": h["priority"],
            "est_minutes": h.get("est_minutes"), "features": h["features"],
            "roles": h.get("roles", []), "reasons": h["reasons"], "tests": h["tests"],
            "scenarios": [s[0] for s in h.get("scenarios", [])],
            "dev_mistake": h.get("dev_mistake"),
            "idor_candidates": h["idor_candidates"], "ts": ts}, ensure_ascii=False))

    for s in analysis.get("subdomains", []):
        if s.get("priority") in ("critical", "high", "medium"):

            lines.append(json.dumps({"type": "subdomain", "domain": domain,
                "value": s.get("subdomain", s.get("host", "?")),
                "priority": s.get("priority", "medium"),
                "score": s.get("score", 0),
                "ip": s.get("ip"), "status": s.get("status"), "server": s.get("server"),
                "title": s.get("title"), "cdn": s.get("cdn"),
                "findings": s.get("findings", []), "sources": s.get("sources", []),
                "ts": ts}, ensure_ascii=False))

    for u in analysis.get("urls", {}).get("interesting", []):
        lines.append(json.dumps({"type": "url", "domain": domain, "value": u["url"],
            "reason": u.get("reason", ""), "score": u.get("score"), "status": u.get("status"),
            "historical": u.get("historical", False), "ts": ts}, ensure_ascii=False))

    for p in analysis.get("ports", []):
        if p.get("flag"):
            lines.append(json.dumps({"type": "port", "domain": domain, "value": p["port"],
                "note": p["note"], "sources": p["sources"], "ts": ts}, ensure_ascii=False))

    _seen_params = set()
    for p in analysis.get("parameters", {}).get("interesting", []):
        for v in p.get("vulns", []):
            _seen_params.add(p["param"])
            lines.append(json.dumps({"type": "parameter", "domain": domain,
                "value": p["param"], "vuln": v["desc"], "url": v.get("url", "")
                    or (p.get("urls") or [""])[0],
                "ts": ts}, ensure_ascii=False))

    for p in analysis.get("parameters", {}).get("all", []):
        pname = p["param"] if isinstance(p, dict) else p
        if pname in _seen_params:
            continue
        _seen_params.add(pname)
        _purl = ""
        if isinstance(p, dict):
            _purl = (p.get("urls") or [""])[0]
        lines.append(json.dumps({"type": "parameter", "domain": domain,
            "value": pname, "vuln": "", "url": _purl, "ts": ts}, ensure_ascii=False))

    for s in analysis.get("secrets", []):
        lines.append(json.dumps({"type": "secret", "domain": domain,
            "value": s["value"], "sources": s["sources"], "ts": ts}, ensure_ascii=False))

    _jl_paths, _jl_hostpaths = _verified_recon_keys(analysis.get("meta_findings", []))

    for m in analysis.get("meta_findings", []):
        if m["kind"] == "nuclei":
            p = m["value"].split("=", 1)[1].split("|")
            lines.append(json.dumps({"type": "nuclei", "domain": domain,
                "severity": p[0] if p else "", "template": p[1] if len(p) > 1 else "",
                "name": p[2] if len(p) > 2 else "", "matched_at": p[3] if len(p) > 3 else "",
                "ts": ts}, ensure_ascii=False))
        elif m["kind"] == "fuzz":
            p = m["value"].split("=", 1)[1].split("|", 2)
            if len(p) == 3:
                lines.append(json.dumps({"type": "fuzz", "domain": domain,
                    "tool": p[0], "status": p[1], "value": p[2], "ts": ts}, ensure_ascii=False))
        elif m["kind"] == "secret_verified":
            p = m["value"].split("=", 1)[1].split("|", 3)
            if len(p) == 4:
                lines.append(json.dumps({"type": "secret_verified", "domain": domain,
                    "provider": p[0], "status": p[1], "info": p[2], "key_masked": p[3],
                    "ts": ts}, ensure_ascii=False))
        elif m["kind"] == "js_live":
            p = m["value"].split("=", 1)[1].split("|", 3)
            if len(p) >= 3:
                lines.append(json.dumps({"type": "js_live_endpoint", "domain": domain,
                    "host": p[0], "status": p[1], "value": p[2],
                    "source_js": p[3] if len(p) > 3 else "", "ts": ts}, ensure_ascii=False))
        elif m["kind"] == "js_secret":
            p = m["value"].split("=", 1)[1].split("|", 2)
            lines.append(json.dumps({"type": "js_secret", "domain": domain,
                "label": p[0] if p else "", "severity": _secret_severity(p[0]), "source": p[1] if len(p) > 1 else "",
                "value": p[2] if len(p) > 2 else "", "ts": ts}, ensure_ascii=False))
        elif m["kind"] == "js_finding":
            p = m["value"].split("=", 1)[1].split("|", 3)
            lines.append(json.dumps({"type": "js_finding", "domain": domain,
                "category": p[0] if p else "", "label": p[1] if len(p) > 1 else "",
                "source": p[2] if len(p) > 2 else "", "snippet": p[3] if len(p) > 3 else "",
                "ts": ts}, ensure_ascii=False))
        elif m["kind"] == "js_candidate_live":

            p = m["value"].split("=", 1)[1].split("|", 3)
            if len(p) >= 2:
                lines.append(json.dumps({"type": "js_candidate_live", "domain": domain,
                    "status": p[0], "value": p[1],
                    "source_js": p[2] if len(p) > 2 else "",
                    "pattern": p[3] if len(p) > 3 else "",
                    "source_tool": "deep_js_verify",
                    "ts": ts}, ensure_ascii=False))
        elif m["kind"] == "js_candidate":

            p = m["value"].split("=", 1)[1].split("|", 4)
            if len(p) >= 4 and not _is_recon_dup(p[3], _jl_paths, _jl_hostpaths):
                lines.append(json.dumps({"type": "js_candidate", "domain": domain,
                    "confidence": p[0], "pattern": p[1],
                    "source_js": p[2], "value": p[3],
                    "hint": p[4] if len(p) > 4 else "",
                    "source_tool": "jsluice" if p[1].startswith("jsluice_") else "deep_js",
                    "ts": ts}, ensure_ascii=False))
        elif m["kind"] == "js_reconstructed":

            p = m["value"].split("=", 1)[1].split("|", 4)
            if len(p) >= 2:
                lines.append(json.dumps({"type": "js_reconstructed", "domain": domain,
                    "confidence": p[0], "value": p[1],
                    "source_js": p[2] if len(p) > 2 else "",
                    "pattern": p[3] if len(p) > 3 else "",
                    "basis": p[4] if len(p) > 4 else "",
                    "source_tool": "deep_js_reconstruct", "ts": ts}, ensure_ascii=False))
        elif m["kind"] == "js_endpoint":
            p = m["value"].split("=", 1)[1].split("|", 2)
            if len(p) == 3:
                lines.append(json.dumps({"type": "js_endpoint", "domain": domain,
                    "interesting": p[0] == "1", "source": p[1], "value": p[2],
                    "ts": ts}, ensure_ascii=False))
        elif m["kind"] in ("github_leak", "favicon", "favicon_query", "asn", "org"):

            _raw = m["value"]
            _body = _raw.split("=", 1)[1] if "=" in _raw else _raw
            lines.append(json.dumps({"type": m["kind"], "domain": domain,
                "value": _body, "sources": m.get("sources", []), "ts": ts}, ensure_ascii=False))
        else:

            raw = m["value"]
            body = raw.split("=", 1)[1] if "=" in raw else raw
            rec = {"type": m["kind"], "domain": domain, "value": body,
                   "sources": m.get("sources", []), "ts": ts}

            if m["kind"] == "origin_verified":
                parts = body.split("|")
                if len(parts) >= 3:
                    rec["score"] = parts[0]
                    rec["verdict"] = parts[1]
                    rec["ip"] = parts[2]
                    rec["signals"] = parts[3] if len(parts) > 3 else ""
                    rec["value"] = parts[2]
            lines.append(json.dumps(rec, ensure_ascii=False))

    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
        if lines:
            f.write("\n")

def _sub_host(url):
    from core.normalizer import safe_host
    try:
        return (safe_host(url) or (url or "")).lower()
    except Exception:
        return (url or "").lower()

def _mark_new_rows(rows, new_findings):
    if not new_findings:
        return
    from urllib.parse import urlparse as _up
    exact = set()
    for k in ("subdomains", "live_hosts", "takeovers", "urls", "parameters",
              "technologies", "secrets", "sourcemaps"):
        for x in new_findings.get(k, []):
            if x:
                exact.add(str(x).lower())

    for x in new_findings.get("js_secrets", []):        # "file|value": the file itself is not new
        exact.add(str(x).lower().split("|", 1)[-1])
    for k in ("exposures", "cors", "bypasses", "graphql", "oob_ssrf",
              "cloud_buckets", "nuclei", "supplychain", "js_verified"):
        for x in new_findings.get(k, []):
            if not x:
                continue
            xs = str(x).lower()
            exact.add(xs)
            for _tok in xs.split("|"):
                _tok = _tok.strip()
                if len(_tok) >= 5 or _tok.startswith(("/", "http")):
                    exact.add(_tok)
    paths = {str(x).lower() for x in new_findings.get("js_endpoints", []) if x}
    hostpath = {str(x).lower() for x in new_findings.get("js_live", []) if x}
    for r in rows:
        v = str(r.get("value", "")).lower()
        link = str(r.get("link", "")).lower()
        is_new = False
        if v and (v in exact or v.lstrip("🔴🟡🟢⚪ ") in exact):
            is_new = True
        elif link and link in exact:
            is_new = True
        else:
            for cand in (link, v):
                if not cand:
                    continue
                try:
                    from core.normalizer import safe_host as _sh
                    pr = _up(cand if cand.startswith(("http", "ws")) else "https://" + cand)
                    path = (pr.path or "") + (f"?{pr.query}" if pr.query else "")
                    host = _sh(cand)
                except Exception:
                    path, host = "", ""
                if path and path in paths and str(r.get("type", "")).startswith("js_"):
                    is_new = True
                    break
                if path and {f"{host}|{path}", f"{str(r.get('host', '')).lower()}|{path}"} & hostpath:
                    is_new = True
                    break
            if not is_new and v in paths:
                is_new = True
        if is_new:
            r["isNew"] = True

def _verified_recon_keys(meta_findings):
    from urllib.parse import urlparse as _up
    paths, hostpaths = set(), set()
    for _m in meta_findings or []:
        if _m.get("kind") != "js_reconstructed":
            continue
        _v = _m.get("value", "")
        _p = (_v.split("=", 1)[1] if "=" in _v else _v).split("|", 4)
        if len(_p) < 5:
            continue
        _url, _basis = _p[1], _p[4]
        if not _basis.startswith("✅"):
            continue
        try:
            _pr = _up(_url)
        except Exception:
            continue
        _pa = (_pr.path or "").rstrip("/")
        if not _pa:
            continue
        paths.add(_pa)
        if _pr.hostname:
            hostpaths.add((_pr.hostname.lower(), _pa))
    return paths, hostpaths


def _is_recon_dup(url_or_path, paths, hostpaths):
    if not url_or_path or (not paths and not hostpaths):
        return False
    from urllib.parse import urlparse as _up
    s = url_or_path.strip()
    if s.startswith("/"):
        return s.split("?", 1)[0].split("#", 1)[0].rstrip("/") in paths
    if s.startswith(("http://", "https://")):
        try:
            _pr = _up(s)
        except Exception:
            return False
        _pa = (_pr.path or "").rstrip("/")
        return bool(_pr.hostname) and (_pr.hostname.lower(), _pa) in hostpaths
    return False


def _html_dataset(analysis):
    domain = analysis.get("domain", "")
    rows = []

    try:
        from core.datastore import DataStore as _DS_rep
        _ds_rep = _DS_rep._instance
        _scope_spec_rep = getattr(_ds_rep, "_scope_spec", None) if _ds_rep is not None else None
    except Exception:
        _ds_rep = None; _scope_spec_rep = None

    def _ep_in_scope(host):
        if not host or host == "?":
            return False
        if host == domain or host.endswith("." + domain):
            return True
        if _ds_rep is not None and isinstance(_scope_spec_rep, list):
            try:
                return bool(_ds_rep._host_in_scope(host))
            except Exception:
                return False
        return False

    # http:// for a host that answers only there; a path of a script belongs to the page that loads it.
    from core.normalizer import origin_of, page_origins, plain_http_hosts, source_file
    from core.url_constructor import fill_placeholders
    _base_of = {s.get("subdomain"): s["base"] for s in analysis.get("subdomains", []) if s.get("base")}
    _plain, _pages_of = set(), {}
    if _ds_rep is not None:
        try:
            _plain, _pages_of = plain_http_hosts(_ds_rep), page_origins(_ds_rep.get_values("meta"))
        except Exception:
            log_exception("report: the addresses of the hosts could not be read")

    def _at(host):
        return _base_of.get(host) or ("http://" if host in _plain else "https://") + str(host)

    def _sites(src):
        """Origins on which a path from this source is asked for."""
        f = source_file(src)
        on = [o for o in _pages_of.get(f) or [origin_of(f)] if o and _ep_in_scope(_sub_host(o))]
        return on or [_at(domain)]

    def _links(src, path):
        path = fill_placeholders(path) if path.startswith("/") else ""
        return [o + path for o in _sites(src)] if path else []

    def add(**kw):
        kw.setdefault("priority", "")
        kw.setdefault("severity", "")
        kw.setdefault("detail", "")
        kw.setdefault("extra", "")
        kw.setdefault("source", "")
        kw.setdefault("link", "")
        kw.setdefault("links", [])
        rows.append(kw)

    for h in analysis.get("attack_surface", {}).get("hosts", []):
        add(type="attack_surface", value=h.get("host", ""), priority=h.get("priority", ""),
            link=_at(h.get("host", "")),
            detail=_L("saldırı yüzeyi skoru","attack surface score") + f" {h.get('score', '')} · "
                   f"{', '.join(h.get('features', [])[:6])}",
            extra=" | ".join(h.get("tests", [])[:4]))

    for s in analysis.get("subdomains", []):
        det = []
        if s.get("status"):
            det.append(f"HTTP {s['status']}")
        if s.get("ip"):
            det.append(s["ip"])
        if s.get("server"):
            det.append(s["server"])
        if s.get("cdn"):
            det.append("CDN")
        if s.get("title"):
            det.append(str(s["title"])[:70])
        add(type="subdomain", value=s.get("subdomain", ""), priority=s.get("priority", ""),
            link=_at(s.get("subdomain", "")),
            detail=" · ".join(det),
            extra=_L("kaynak: ", "source: ") + ", ".join(s.get("sources", [])[:6]))

    for u in analysis.get("urls", {}).get("interesting", []):

        _ex = u.get("reason", "")
        _pri = ""
        if u.get("historical"):
            _ex = _L("📜 geçmiş arşiv (hâlâ CANLI) · ", "📜 historical archive (still LIVE) · ") + _ex
            _pri = "high"
        add(type="url", value=u.get("url", ""), link=u.get("url", ""),
            detail=(f"HTTP {u['status']}" if u.get("status") else ""),
            extra=_ex, priority=_pri)

    for p in analysis.get("ports", []):
        if p.get("flag"):
            add(type="port", value=str(p.get("port", "")), detail=p.get("note", ""),
                extra=_L("kaynak: ", "source: ") + ", ".join(p.get("sources", [])[:4]))

    for t in analysis.get("technologies", []):
        if t.get("notable"):
            srcs = t.get("sources", [])
            hosts = t.get("hosts", [])
            if hosts:
                where = _L(f"{len(hosts)} host'ta", f"on {len(hosts)} host(s)") + (f": {', '.join(hosts[:6])}" +
                        ("…" if len(hosts) > 6 else "") if len(hosts) <= 6 else "")
            else:
                where = (_L("apex (ana domain)", "apex (main domain)") if any(s in ("wafw00f", "whatweb", "testssl")
                         for s in srcs) else _L("canlı hostlar (httpx)", "live hosts (httpx)"))
            add(type="technology", value=t.get("technology", ""),
                detail=_L("dikkat çekici · nerede","notable · where") + f": {where}",
                extra=_L("kaynak: ", "source: ") + ", ".join(srcs[:4]),
                links=[_at(h) for h in hosts[:12]])

    for s in analysis.get("secrets", []):
        add(type="secret", value=s.get("value", ""),
            extra=_L("kaynak: ", "source: ") + ", ".join(s.get("sources", [])[:4]))

    for e in analysis.get("ips", []):
        add(type="ip", value=e.get("value", ""),
            extra=_L("kaynak: ", "source: ") + ", ".join(e.get("sources", [])[:4]))
    for e in analysis.get("emails", []):
        add(type="email", value=e.get("value", ""),
            extra=_L("kaynak: ", "source: ") + ", ".join(e.get("sources", [])[:4]))

    _html_seen_p = set()
    for p in analysis.get("parameters", {}).get("interesting", []):
        vulns = "; ".join(v.get("desc", "") for v in p.get("vulns", []))
        _html_seen_p.add(p.get("param", ""))
        add(type="parameter", value=p.get("param", ""), detail=vulns,
            links=p.get("urls", [])[:8])

    for p in analysis.get("parameters", {}).get("all", []):
        pname = p.get("param", "") if isinstance(p, dict) else p
        if pname in _html_seen_p:
            continue
        _html_seen_p.add(pname)
        add(type="parameter", value=pname,
            detail=_L("keşfedilen parametre (zafiyet ipucu yok)", "discovered parameter (no vuln hint)"),
            links=(p.get("urls", [])[:5] if isinstance(p, dict) else []))

    _verified_origin_ips = set()
    for _m in analysis.get("meta_findings", []):
        if _m.get("kind") == "origin_verified":
            _p = _m.get("value", "").split("=", 1)[-1].split("|")
            if len(_p) > 2 and _p[2].strip():
                _verified_origin_ips.add(_p[2].strip())

    _recon_paths, _recon_hostpaths = _verified_recon_keys(analysis.get("meta_findings", []))
    _js_live_seen = {}

    def _add_finding(m):
        k = m.get("kind"); v = m.get("value", "")
        try:
            body = v.split("=", 1)[1] if "=" in v else v
        except Exception:
            body = v
        if k == "nuclei":
            p = body.split("|")
            add(type="nuclei",
                value=(p[2] if len(p) > 2 else (p[1] if len(p) > 1 else "")),
                severity=(p[0] if p else ""), detail=(p[0] if p else ""),
                extra=(p[3] if len(p) > 3 else ""))
        elif k == "js_live":
            p = body.split("|", 3)
            if len(p) >= 3:
                host, status, ep = p[0], p[1], p[2]
                js_url_raw = p[3] if len(p) > 3 else ""

                _is_dyn = js_url_raw.startswith("[dyn] ")
                js_url = js_url_raw[6:] if _is_dyn else js_url_raw
                _dyn_badge = _L("🧩 dinamik-kurulum · ", "🧩 dynamic-build · ") if _is_dyn else ""
                lnk = _at(host) + ep if ep.startswith("/") else ep

                _ep_low = ep.lower()
                _crit_pats = [
                    ("sql_dump", _L("🔴 SQL DUMP DIŞA AÇIK — VERİTABANI SIZINTISI (canlı 200)", "🔴 SQL DUMP EXPOSED — DATABASE LEAK (live 200)")),
                    ("dump.sql", _L("🔴 SQL DUMP DIŞA AÇIK", "🔴 SQL DUMP EXPOSED")),
                    ("dump.txt", _L("🔴 DB DUMP (.txt formatında) — canlı, indir/incele", "🔴 DB DUMP (.txt format) — live, download/review")),
                    ("_dump.", _L("🔴 Dump dosyası dışa açık", "🔴 Dump file exposed")),
                    ("backup.", _L("🔴 Backup dosyası dışa açık", "🔴 Backup file exposed")),
                    (".sqlite", _L("🔴 SQLite DB dosyası dışa açık", "🔴 SQLite DB file exposed")),
                    (".sql.gz", _L("🔴 Sıkıştırılmış SQL dump", "🔴 Compressed SQL dump")),
                    ("/.env", _L("🔴 .env config dışa açık — API key/DB cred sızıntısı", "🔴 .env config exposed — API key/DB cred leak")),
                    ("/.git/", _L("🔴 .git ifşası — kaynak kodu çekilebilir", "🔴 .git exposure — source code retrievable")),
                    ("wp-config", _L("🔴 wp-config sızıntısı — DB kimlik bilgileri", "🔴 wp-config leak — DB credentials")),
                    (".aws/credentials", _L("🔴 Credentials dosyası — API/AWS key sızıntısı", "🔴 Credentials file — API/AWS key leak")),
                    ("/backup/", _L("🟠 Backup dizini — dump içerebilir", "🟠 Backup directory — may contain dumps")),
                    ("phpinfo", _L("🟠 phpinfo — sistem bilgi ifşası", "🟠 phpinfo — system info disclosure")),
                    ("swagger", _L("🟡 Swagger docs — API endpoint listesi", "🟡 Swagger docs — API endpoint list")),
                    ("openapi", _L("🟡 OpenAPI docs — endpoint şeması", "🟡 OpenAPI docs — endpoint schema")),
                ]
                _crit_note = None
                for pat, note in _crit_pats:
                    if pat in _ep_low:
                        _crit_note = note
                        break
                try:
                    _st_int = int(str(status).strip())
                except Exception:
                    _st_int = 0
                _is_open = 200 <= _st_int < 300
                _sev = "medium"
                if _crit_note:
                    if "🔴" in _crit_note:
                        _sev = "critical" if _is_open else "high"
                    elif "🟠" in _crit_note:
                        _sev = "high" if _is_open else "medium"
                    elif "🟡" in _crit_note:
                        _sev = "medium"
                    if not _is_open:
                        for _c200 in (" (canlı 200)", "(canlı 200)", " (live 200)", "(live 200)"):
                            _crit_note = _crit_note.replace(_c200, "")
                        _crit_note = _crit_note.rstrip()
                        if _st_int in (401, 403):
                            _gate = _L(f" — erişim engelli (HTTP {status}), endpoint VAR ama yetki gerekiyor",
                                       f" — access-gated (HTTP {status}), endpoint EXISTS but requires auth")
                        elif _st_int == 405:
                            _gate = _L(" — endpoint VAR (HTTP 405, method reddedildi)",
                                       " — endpoint EXISTS (HTTP 405, method not allowed)")
                        elif 500 <= _st_int < 600:
                            _gate = _L(f" — endpoint VAR (HTTP {status}, sunucu hatası)",
                                       f" — endpoint EXISTS (HTTP {status}, server error)")
                        elif 300 <= _st_int < 400:
                            _gate = _L(f" — yönlendirme (HTTP {status})",
                                       f" — redirect (HTTP {status})")
                        else:
                            _gate = _L(f" — endpoint VAR (HTTP {status}, 2xx değil)",
                                       f" — endpoint EXISTS (HTTP {status}, non-2xx)")
                        _crit_note = _crit_note + _gate
                elif _is_dyn:
                    _sev = "high"
                _detail = _dyn_badge + f"{host} [HTTP {status}]  ·  " + _L(
                    "script'in seçtiği host (doğrulanmış canlı)",
                    "script's chosen host (verified live)")
                if _crit_note:
                    _detail = _crit_note + "  ·  " + _detail
                _jl_key = (host, ep, str(status))
                if _jl_key in _js_live_seen:
                    _ri, _srcs = _js_live_seen[_jl_key]
                    if js_url and js_url not in _srcs:
                        _srcs.append(js_url)
                        _shown = " · ".join("JS: " + u for u in _srcs[:4])
                        if len(_srcs) > 4:
                            _shown += "  (+%d JS)" % (len(_srcs) - 4)
                        rows[_ri]["extra"] = _shown
                    return
                add(type="js_live", value=ep, host=host, link=lnk,
                    detail=_detail,
                    extra=(("JS: " + js_url) if js_url else ""),
                    priority=_sev, severity=_sev)
                _js_live_seen[_jl_key] = (len(rows) - 1, [js_url] if js_url else [])
        elif k == "js_blocked_host":

            p = body.split("|", 2)
            if len(p) >= 2:
                _tag, _bhost = p[0], p[1]
                _cnt = p[2] if len(p) > 2 else "?"
                _sev = "high" if _tag == "WAF_BLOCKED" else ("low" if _tag == "PARTIAL" else "medium")
                _dt = {
                    "WAF_BLOCKED": _L(f"🚫 {_cnt} JS WAF/CF-bloklu → tarayıcıda (challenge geçilmiş) topla, --js-urls ile besle",
                                      f"🚫 {_cnt} JS WAF/CF-blocked → collect in browser (challenge passed), feed via --js-urls"),
                    "UNFETCHED": _L(f"⚪ {_cnt} JS çekilemedi (WAF kanıtı YOK — çoğu 404/ölü/ağ-hatası)",
                                    f"⚪ {_cnt} JS unfetchable (no WAF evidence — mostly 404/dead/network)"),
                    "PARTIAL": _L(f"🟡 {_cnt} JS başarısız (host'un bazısı geldi — boş/hata olabilir)",
                                  f"🟡 {_cnt} JS failed (host partly worked — may be empty/error)"),
                }.get(_tag, f"{_cnt} JS")
                _tagL = {
                    "WAF_BLOCKED": _L("WAF-BLOKLU", "WAF-BLOCKED"),
                    "UNFETCHED": _L("ÇEKİLEMEDİ", "UNFETCHED"),
                    "PARTIAL": _L("KISMİ", "PARTIAL"),
                }.get(_tag, _tag)
                add(type="js_blocked_host", value=_bhost, link=_at(_bhost),
                    detail=f"[{_tagL}] " + _dt, priority=_sev, severity=_sev,
                    extra=_L("→ raw/_js_files_blocked.txt (tam JS URL listesi)",
                             "→ raw/_js_files_blocked.txt (full JS URL list)"))
        elif k == "js_unreadable":
            _why, _, _usrc = body.partition("|")
            _whyL = {"symbols": _L("kod yalnızca simgelerden oluşuyor (JSFuck/AAEncode benzeri)", "the code is written in symbols only (like JSFuck/AAEncode)"),
                     "strings": _L("metinler tanınmayan bir çözücüden geliyor", "its strings come from an unknown decoder"),
                     "packed": _L("kodun kendisi şifreli bir metin, eval ile çalışıyor", "the code itself is a coded text that runs through eval")}.get(_why, _why)
            add(type="js_unreadable", value=_usrc, link=_usrc if _usrc.startswith("http") else "", priority="low", severity="info",
                detail=_L(f"🔒 Çözülemedi: {_whyL}. İçindeki adresler bu raporda eksik olabilir (bulgu değil, kapsam uyarısı)",
                          f"🔒 Not decoded: {_whyL}. Addresses in it may be missing from this report (a note on coverage, not a finding)"),
                extra=_L("→ elle incele veya --headless ile tara", "→ look at it by hand or scan with --headless"))
        elif k == "js_blocked_endpoint":

            p = body.split("|", 2)
            _bep = p[0] if p else ""
            _bh = p[1] if len(p) > 1 else ""
            _bsrc = p[2] if len(p) > 2 else ""

            _lnk = _at(_bh) + _bep if _bep.startswith("/") and _bh else \
                   (_bep if _bep.startswith(("http", "ws")) else "")
            add(type="js_blocked_endpoint", value=_bep, host=_bh, link=_lnk, priority="high", severity="high",
                detail=_L(f"🚫 WAF/CF-bloklu (denendi, canlı/ölü belirlenemedi){' · host: ' + _bh if _bh else ''} "
                          "— cookie ölü/rate-limit olabilir; taze oturumla --js-urls veya elle tekrar dene",
                          f"🚫 WAF/CF-blocked (probed, live/dead undetermined){' · host: ' + _bh if _bh else ''} "
                          "— cookie dead/rate-limit possible; retry with fresh session via --js-urls or manually"),
                extra=(("JS: " + _bsrc) if _bsrc else "") + " · raw/_js_endpoints_blocked.txt")
        elif k == "js_external":
            p = body.split("|", 2)
            ep = p[2] if len(p) > 2 else ""
            js_host = _sub_host(p[1]) if len(p) > 1 else ""
            add(type="js_external", value=ep, link=(ep if ep.startswith("http") else ""),
                detail=_L("dış referans — recon için (kapsam içi test endpoint'i DEĞİL)",
                          "external reference — for recon (NOT an in-scope test endpoint)"),
                extra="JS: " + js_host)
        elif k == "js_endpoint":
            p = body.split("|", 2)
            if len(p) == 3:

                _src_raw = p[1]
                _is_dyn = _src_raw.startswith("[dyn] ")
                if _is_dyn:
                    _src_raw = _src_raw[6:]
                js_host = _sub_host(_src_raw); ep = p[2]
                interesting = (p[0] == "1")
                _dyn_badge = _L("🧩 dinamik-kurulum · ", "🧩 dynamic-build · ") if _is_dyn else ""
                _dyn_pri = "high" if _is_dyn else ""
                _dyn_extra = _L(" (regex kaçırırdı)", " (regex would miss)") if _is_dyn else ""
                if ep.startswith("http"):
                    ep_host = _sub_host(ep)
                    if _ep_in_scope(ep_host):

                        add(type="js_endpoint", value=ep, link=ep, priority=_dyn_pri,
                            detail=_dyn_badge + (_L("ilginç", "interesting") if interesting else ""),
                            extra="JS: " + js_host + _dyn_extra)
                    else:

                        add(type="js_external", value=ep, link=ep,
                            detail=_L("dış referans — recon için (kapsam içi test endpoint'i DEĞİL)",
                                      "external reference — for recon (NOT an in-scope test endpoint)"),
                            extra="JS: " + js_host)
                elif ep.startswith("/"):

                    _on = _links(_src_raw, ep)
                    add(type="js_endpoint", value=ep, link=_on[0] if _on else "", links=_on[1:], priority=_dyn_pri,
                        detail=_dyn_badge + (_L("ilginç", "interesting") if interesting else ""),
                        extra="JS: " + js_host + _dyn_extra)
                else:
                    add(type="js_endpoint", value=ep, priority=_dyn_pri,
                        detail=_dyn_badge + (_L("ilginç", "interesting") if interesting else ""),
                        extra="JS: " + js_host + _dyn_extra)
        elif k == "js_param_endpoint":
            p = body.split("|", 2)
            if len(p) == 3:

                _src_raw = p[1]
                _is_dyn = _src_raw.startswith("[dyn] ")
                if _is_dyn:
                    _src_raw = _src_raw[6:]
                js_host = _sub_host(_src_raw); ep = p[2]
                interesting = (p[0] == "1")
                _dyn_badge = _L("🧩 dinamik-kurulum · ", "🧩 dynamic-build · ") if _is_dyn else ""
                _dyn_pri_pe = "high" if _is_dyn else ""

                sample = re.sub(r"\[\[?\.\.\.[^\]]*\]\]?", "test", ep)
                sample = re.sub(r"/:[A-Za-z_]\w*\(([^|)]+)[^)]*\)", lambda m: "/" + (m.group(1) if re.fullmatch(r"[\w\-]+", m.group(1)) else "1"), sample)
                sample = re.sub(r"/:[A-Za-z_]\w*\??", "/1", sample)
                sample = re.sub(r":[A-Za-z_]\w*", "1", sample)
                sample = re.sub(r"\[[^\]]+\]|<[^>]+>|\{[^}]+\}", "1", sample)
                sample = re.sub(r"(?<!:)//+", "/", re.sub(r"/\*+", "/test", sample))
                link = ""
                extra_links = []
                if sample.startswith("/"):

                    link, *extra_links = [o + sample for o in _sites(_src_raw)]
                elif sample.startswith("http"):
                    link = sample
                add(type="js_param_endpoint", value=ep, link=link, links=extra_links, priority=_dyn_pri_pe,
                    detail=_dyn_badge + _L("parametrik endpoint (ID/parametre alıyor) — gerçek URL değil, framework "
                              "route tanımı. IDOR/BOLA/erişim-kontrolü adayı: örnek link'te ID'yi değiştir, "
                              "yetkisiz erişimi dene." + (" ⚠️ ilginç" if interesting else ""),
                              "parametric endpoint (takes an ID/param) — not a real URL, a framework route "
                              "definition. IDOR/BOLA/access-control candidate: change the ID in the sample "
                              "link and test for unauthorized access." + (" ⚠️ interesting" if interesting else "")),
                    extra="JS: " + js_host)
        elif k == "js_finding":
            p = body.split("|", 3)
            js_url = p[2] if len(p) > 2 else ""
            cat = p[0] if p else ""
            label = p[1] if len(p) > 1 else ""
            add(type="js_finding", value=label,
                detail=_js_test_hint(cat, label),
                source=(_sub_host(js_url) if js_url else ""),
                extra=(_L("kod: ", "code: ") + p[3]) if len(p) > 3 and p[3] else "",
                links=([js_url] if js_url.startswith("http") else []))
        elif k == "js_secret":
            p = body.split("|", 2)
            label = p[0] if p else ""
            src_js = p[1] if len(p) > 1 else ""
            val = p[2] if len(p) > 2 else ""

            _csev, _crit = _secret_severity(label), _secret_crit_label(label)
            _disp_label = _jwt_disp_label(label)
            add(type="js_secret", value=val, severity=_csev,
                detail=_L(f"{_crit} {_disp_label} — bulunduğu JS: {src_js}",
                          f"{_crit} {_disp_label} — found in JS: {src_js}"),
                source=_sub_host(src_js),
                link=(src_js if src_js.startswith("http") else ""))
        elif k == "js_library":
            p = body.split("|", 2)
            nm = p[0] if p else ""
            ver = p[1] if len(p) > 1 else ""
            src = p[2] if len(p) > 2 else ""
            add(type="js_library", value=f"{nm} {ver}".strip(),
                detail=(_L("3. taraf kütüphane — bu versiyonda bilinen CVE var mı araştır","third-party library — check this version for known CVEs") if ver
                        else _L("3. taraf kütüphane (versiyon tespit edilemedi) — kullanılıyor", "third-party library (version undetected) — in use")),
                source=(_sub_host(src) if src else ""),
                link=(src if src.startswith("http") else ""))
        elif k == "js_candidate_live":

            p = body.split("|", 3)
            _st = p[0] if p else "?"
            _full = p[1] if len(p) > 1 else ""
            _src = p[2] if len(p) > 2 else ""
            _pat = p[3] if len(p) > 3 else ""

            _lsev = "high" if _st in ("401", "403") else ("medium" if _st in ("200", "405", "500") else "low")
            _lsrc = _sub_host(_src) if _src and _src.startswith("http") else "-"
            add(type="js_candidate_live", value=_full, severity=_lsev, priority=_lsev,
                link=(_full if _full.startswith("http") else ""),
                detail=_L(
                    f"✅ CANLI [{_st}] — deep_js baseURL-aware doğrulama · pattern: {_pat} · kaynak JS: {_lsrc} · "
                    f"YAP: bu tam URL doğrulandı ({_st}=canlı), yetki/IDOR/method testine geç",
                    f"✅ LIVE [{_st}] — deep_js baseURL-aware verification · pattern: {_pat} · source JS: {_lsrc} · "
                    f"DO: this full URL is confirmed ({_st}=live), proceed to auth/IDOR/method testing"),
                extra="JS: " + _lsrc)
        elif k == "js_reconstructed":

            p = body.split("|", 4)
            _conf = p[0] if p else "low"
            _full = p[1] if len(p) > 1 else ""
            _src = p[2] if len(p) > 2 else ""
            _pat = p[3] if len(p) > 3 else ""
            _basis = p[4] if len(p) > 4 else ""
            _rsev = "high" if _conf == "high" else ("medium" if _conf == "medium" else "low")
            _rsrc = _sub_host(_src) if _src and _src.startswith("http") else "-"
            _todo = (_L("istek atılarak doğrulandı", "confirmed with a request") if _basis.startswith("✅") else
                     _L("YAP: PROBE EDİLMEDİ — geçerli session ile aç (Burp/curl/--cookie), 200/401/403 = canlı",
                        "DO: NOT probed — open with a valid session (Burp/curl/--cookie), 200/401/403 = live"))
            add(type="js_reconstructed", value=_full, severity=_rsev, priority=_rsev,
                link=(_full if _full.startswith("http") else ""),
                detail=_L(
                    f"🧩 YENİDEN KURULDU [{_conf}] — baseURL eşleştirme ({_basis}) · pattern: {_pat} · kaynak JS: {_rsrc} · {_todo}",
                    f"🧩 RECONSTRUCTED [{_conf}] — baseURL pairing ({_basis}) · pattern: {_pat} · source JS: {_rsrc} · {_todo}"),
                extra="JS: " + _rsrc)
        elif k == "js_route":

            p = body.split("|", 2)
            _route = p[0] if p else ""
            _src = p[1] if len(p) > 1 else ""
            _fw = p[2] if len(p) > 2 else "router"
            _rsrc = _sub_host(_src) if _src and _src.startswith("http") else "-"
            _rpath = _route if _route.startswith("/") else ("/" + _route)
            _rlink, *_rmore = [o + _rpath for o in _sites(_src)]
            add(type="js_route", value=_route, severity="low", priority="low",
                link=_rlink, links=_rmore,
                detail=_L(
                    f"🧭 SPA SAYFA-ROUTE'U ({_fw}) — frontend router'dan · kaynak JS: {_rsrc} · "
                    f"YAP: API endpoint DEĞİL, gezinilebilir sayfa. Tarayıcıda aç → client-side yetki/IDOR test et "
                    f"(nested olabilir: üst-route ön-eki gerekebilir)",
                    f"🧭 SPA PAGE ROUTE ({_fw}) — from frontend router · source JS: {_rsrc} · "
                    f"DO: not an API endpoint, a navigable page. Open in browser → test client-side authz/IDOR "
                    f"(may be nested: a parent-route prefix might be needed)"),
                extra="JS: " + _rsrc)
        elif k == "js_candidate":

            p = body.split("|", 4)
            conf = p[0] if p else "low"
            pattern = p[1] if len(p) > 1 else "unknown"
            src_js = p[2] if len(p) > 2 else ""
            url_or_path = p[3] if len(p) > 3 else ""
            hint = p[4] if len(p) > 4 else ""

            if _is_recon_dup(url_or_path, _recon_paths, _recon_hostpaths):
                return

            _sev_map = {"high": "high", "medium": "medium", "low": "low", "info": "info"}
            _sev = _sev_map.get(conf, "low")

            _lnk = url_or_path if url_or_path.startswith("http") else ""

            _src_host = _sub_host(src_js) if src_js and src_js.startswith("http") else "-"
            _src_filename = ""
            if src_js and "/" in src_js:
                _src_filename = src_js.rstrip("/").rsplit("/", 1)[-1]

                _src_filename = _src_filename.split("?")[0].split("#")[0]
                if len(_src_filename) > 50:
                    _src_filename = _src_filename[:47] + "..."
            _src_display = f"{_src_host}/{_src_filename}" if _src_filename else _src_host

            _pat_label_tr = {
                "var_concat": "değişken + concat",
                "concat_path": ".concat() path (minified template literal)",
                "template_literal": "template literal",
                "pascal_route": "PascalCase route",
                "relative_base": "relative base (manuel: baseURL ekle)",
                "http_call": "HTTP çağrısı (literal)",
                "http_dotted": "HTTP çağrısı (dotted ref — manuel grep)",
                "const_ref": "constant table referansı (manuel grep)",
                "supabase_table": "Supabase tablo → /rest/v1 (RLS/IDOR test)",
                "supabase_rpc": "Supabase RPC → /rest/v1/rpc (anon abuse test)",
                "firestore_collection": "Firestore collection → /documents (Security Rules test)",
                "ws_call": "WebSocket / EventSource / Worker",
                "next_server_action": "Next.js Server Action (POST + Next-Action header → auth/IDOR)",
                "trpc_call": "tRPC procedure çağrısı",
                "rtkq_baseurl": "RTK Query baseUrl",
                "graphql": "GraphQL endpoint (Apollo/urql/graphql-request)",
                "ember_store": "Ember Data store çağrısı",
                "jsluice_fetch": "fetch() çağrısı",
                "jsluice_axios_get": "axios.get çağrısı",
                "jsluice_axios_post": "axios.post çağrısı",
                "jsluice_xhr_open": "XHR açılışı",
                "jsluice_stringLiteral": "string literal (bare)",
                "jsluice_template_literal": "template literal (jsluice)",
                "jsluice_concatenation": "concatenation (jsluice)",
                "jsluice_import": "dinamik import()",
            }
            _pat_label_en = {
                "var_concat": "variable concat",
                "concat_path": ".concat() path (minified template literal)",
                "template_literal": "template literal",
                "pascal_route": "PascalCase route",
                "relative_base": "relative base (manual: prepend baseURL)",
                "http_call": "HTTP call (literal)",
                "http_dotted": "HTTP call (dotted ref — manual grep)",
                "const_ref": "constant table ref (manual grep)",
                "supabase_table": "Supabase table → /rest/v1 (RLS/IDOR test)",
                "supabase_rpc": "Supabase RPC → /rest/v1/rpc (anon abuse test)",
                "firestore_collection": "Firestore collection → /documents (Security Rules test)",
                "ws_call": "WebSocket / EventSource / Worker",
                "next_server_action": "Next.js Server Action (POST + Next-Action header → auth/IDOR)",
                "trpc_call": "tRPC procedure call",
                "rtkq_baseurl": "RTK Query baseUrl",
                "graphql": "GraphQL endpoint (Apollo/urql/graphql-request)",
                "ember_store": "Ember Data store call",
                "jsluice_fetch": "fetch() call",
                "jsluice_axios_get": "axios.get call",
                "jsluice_axios_post": "axios.post call",
                "jsluice_xhr_open": "XHR open",
                "jsluice_stringLiteral": "bare string literal",
                "jsluice_template_literal": "template literal (jsluice)",
                "jsluice_concatenation": "concatenation (jsluice)",
                "jsluice_import": "dynamic import()",
            }
            _pat_tr = _pat_label_tr.get(pattern, pattern)
            _pat_en = _pat_label_en.get(pattern, pattern)

            if url_or_path.startswith(("[const-ref]", "[dotted-ref]")):
                _act_tr = ("🔵 YAP: bu ismi tüm JS'lerde grep'le (grep -rn '"
                           + url_or_path.split(']', 1)[-1].strip() + ":' *.js) → literal "
                           "string değerini bul → baseURL ile birleştir")
                _act_en = ("🔵 DO: grep this name across all JS (grep -rn '"
                           + url_or_path.split(']', 1)[-1].strip() + ":' *.js) → find the literal "
                           "string value → combine with baseURL")
            elif url_or_path.startswith("[relative]"):
                _act_tr = ("🟡 YAP: kaynak JS'te baseURL / axios.create({baseURL}) / "
                           "VITE_API_URL / REACT_APP_API_URL grep'le → önüne ekle → probe et")
                _act_en = ("🟡 DO: grep baseURL / axios.create({baseURL}) / VITE_API_URL / "
                           "REACT_APP_API_URL in source JS → prepend it → probe")
            elif pattern in ("pascal_route", "rtkq_baseurl") and not url_or_path.startswith(("http", "/")):
                _act_tr = "🟡 YAP: bu bir route adı/baseURL — API kökü ile birleştirip probe et"
                _act_en = "🟡 DO: this is a route name/baseURL — combine with API root and probe"
            else:
                _act_tr = "🟢 YAP: URL'yi curl/tarayıcı ile aç (401/403/200 = canlı endpoint)"
                _act_en = "🟢 DO: open the URL with curl/browser (401/403/200 = live endpoint)"
            _detail_tr = f"🔍 {_pat_tr} · kaynak: {_src_display} · {_act_tr}"
            _detail_en = f"🔍 {_pat_en} · source: {_src_display} · {_act_en}"
            if hint:
                _detail_tr += f" · ipucu: {hint}"
                _detail_en += f" · hint: {hint}"

            _source_tag = "jsluice" if pattern.startswith("jsluice_") else "deep_js"

            _ep_host = ""
            if url_or_path.startswith("http"):
                try:
                    from urllib.parse import urlparse as _up
                    _ep_host = _up(url_or_path).netloc
                except Exception:
                    pass
            add(type="js_candidate", value=url_or_path, severity=_sev, priority=_sev,
                detail=_L(_detail_tr, _detail_en),
                source=_source_tag,
                host=_ep_host,
                extra=(f"JS: {src_js}" if src_js else ""),
                link=_lnk)
        elif k == "graphql":
            add(type="graphql", value=body, severity="medium",
                detail=_L("⚠ GraphQL introspection AÇIK — tüm API şeması okunabilir (POST introspection query)", "⚠ GraphQL introspection OPEN — the whole API schema is readable (POST introspection query)"),
                source="graphql",
                link=(body if body.startswith("http") else ""))
        elif k == "origin_verified":
            p = body.split("|")
            score = p[0] if len(p) > 0 else "?"
            verdict = p[1] if len(p) > 1 else ""
            ip = p[2] if len(p) > 2 else ""
            details = p[3] if len(p) > 3 else ""
            srcs = p[4] if len(p) > 4 else ""
            sev = "critical" if verdict == "confirmed" else "medium"
            tag = _L("DOĞRULANDI", "CONFIRMED") if verdict == "confirmed" else _L("OLASI", "LIKELY")
            _for, details = _origin_hosts(details)
            _sig = _origin_signals_disp(details)
            _for = f"{_for}: " if _for else ""
            _how = (("CDN/WAF arkasındaki GERÇEK sunucu: CDN'in gösterdiği sayfanın aynısını doğrudan veriyor", "the REAL server behind CDN/WAF: "
                     "it directly sends the same page as the CDN") if verdict == "confirmed" else
                    ("OLASI origin: bu ada özel cevap veriyor ama sayfa tam karşılaştırılamadı → elle doğrula", "LIKELY origin: it has an own answer "
                     "for this name, but the page could not be compared completely → verify by hand"))
            add(type="origin_verified", value=ip, severity=sev,
                detail=_L(f"🎯 ORIGIN IP [{tag}] {_for}(skor {score}) — {_how[0]}. Sinyaller: {_sig}. Kaynaklar: {srcs}. "
                          f"Doğrudan bağlanıp WAF'ı bypass etmeyi dene.",
                          f"🎯 ORIGIN IP [{tag}] {_for}(score {score}) — {_how[1]}. Signals: {_sig}. Sources: {srcs}. "
                          f"Try connecting directly to bypass the WAF."),
                source="origin")
        elif k == "origin_unverified":
            p = body.split("|")
            add(type="origin_unverified", value=p[0], severity="info", detail=f"{p[1] if len(p) > 1 else ''}: {_origin_why(p)}", source="origin")
        elif k == "favicon_origin":
            p = body.split("|", 1)
            ip = (p[0] if p else "").strip()

            if ip and ip not in _verified_origin_ips:
                add(type="favicon_origin", value=ip, severity="low",
                    detail=_L("🎯 ORIGIN ADAYI (favicon→Shodan, DOĞRULANMAMIŞ) — aynı favicon'a sahip "
                              "Shodan IP'si; CDN-edge'ler elendi ama bu IP hedefin origin'i OLMAYABİLİR "
                              "(ortak/varsayılan favicon FP'si). `--origin` ile doğrula ya da Host header'ıyla elle bağlan.",
                              "🎯 ORIGIN CANDIDATE (favicon→Shodan, UNVERIFIED) — a Shodan IP sharing the same "
                              "favicon; CDN edges filtered out but this IP MAY NOT be the target's origin "
                              "(shared/default-favicon FP). Verify with `--origin` or connect manually with a Host header."),
                    source="favicon")
        elif k == "dalfox":
            p = body.split("|", 3)
            typ = p[0] if p else ""
            sev = p[1] if len(p) > 1 else "high"
            param = p[2] if len(p) > 2 else ""
            url = p[3] if len(p) > 3 else ""
            add(type="dalfox", value=url,
                severity=("high" if (typ == "V" or sev in ("high", "critical")) else "medium"),
                detail=_L(f"⚠ XSS ({'DOĞRULANMIŞ' if typ == 'V' else 'yansıma'}) — param: {param} — "
                          f"dalfox doğruladı, PoC URL'yi tarayıcıda aç",
                          f"⚠ XSS ({'VERIFIED' if typ == 'V' else 'reflected'}) — param: {param} — "
                          f"verified by dalfox, open the PoC URL in a browser"),
                source="dalfox",
                link=(url if url.startswith("http") else ""))
        elif k == "discovery":
            p = body.split("|", 2)
            path = p[0] if p else ""
            url = p[1] if len(p) > 1 else ""
            status = p[2] if len(p) > 2 else ""
            _sensitive = re.search(r"\.git|\.env|\.svn|\.sql|backup|dump|credential|id_rsa|"
                                   r"\.aws|config\.|web\.config|wp-config|\.bak|secret|actuator/env|"
                                   r"heapdump|telescope|phpinfo|\.htaccess", path, re.I)
            add(type="discovery", value=f"/{path}", severity=("high" if _sensitive else "info"),
                link=(url if url.startswith("http") else ""),
                detail=_L(f"İçerik keşfi (HTTP {status}) — {'⚠️ hassas dosya' if _sensitive else 'erişilebilir yol'}. "
                          "soft-404 baseline ile doğrulandı (FP değil).",
                          f"Content discovery (HTTP {status}) — {'⚠️ sensitive file' if _sensitive else 'accessible path'}. "
                          "Verified against soft-404 baseline (not a FP)."),
                source="discovery")
        elif k == "openapi_op":

            p = body.split("|", 5)
            verb = p[0] if p else ""
            opath = p[1] if len(p) > 1 else ""
            prm = p[2] if len(p) > 2 else ""
            oauth = p[3] if len(p) > 3 else ""
            spec = p[4] if len(p) > 4 else ""
            _ostate = p[5] if len(p) > 5 else ""
            _sens = re.search(r"admin|internal|debug|token|secret|password|account|payment|invoice|"
                              r"refund|delete|export|impersonat|privilege|role|config", opath, re.I)
            _on = {"live": _L("CANLI", "LIVE"), "dead": _L("bu sunucuda yok", "not on this server"),
                   "same": _L("uydurma adla aynı yanıt", "answers like a made-up name")}
            _ostate = " ".join(_on.get(x, x) for x in _ostate.split(":"))
            add(type="openapi_op", value=f"{verb} {opath}" + (f"  [{_ostate}]" if _ostate else ""),
                severity=("medium" if _sens else "info"),
                link=(spec if spec.startswith("http") else ""),
                detail=_L(f"OpenAPI dokümante endpoint"
                          f"{(' · param: ' + prm) if prm else ''}"
                          f"{(' · auth: ' + oauth) if oauth else ''} · spec: {spec}",
                          f"OpenAPI documented endpoint"
                          f"{(' · params: ' + prm) if prm else ''}"
                          f"{(' · auth: ' + oauth) if oauth else ''} · spec: {spec}"),
                source="apispec")
        elif k == "auth_surface":

            p = body.split("|", 2)
            afield = p[0] if p else ""
            aval = p[1] if len(p) > 1 else ""
            aiss = p[2] if len(p) > 2 else ""
            _hi = (afield == "registration_endpoint")
            add(type="auth_surface", value=f"{afield}: {aval}",
                severity=("medium" if _hi else "info"),
                link=(aval if aval.startswith("http") else ""),
                detail=_L(f"OIDC/OAuth kimlik yüzeyi (issuer: {aiss})"
                          f"{' — Dynamic Client Registration AÇIK (yetki/SSRF inceleme yüzeyi)' if _hi else ''}",
                          f"OIDC/OAuth identity surface (issuer: {aiss})"
                          f"{' — Dynamic Client Registration OPEN (authz/SSRF review surface)' if _hi else ''}"),
                source="apispec")
        elif k == "cachedeception":

            p = body.split("|", 3)
            tech = p[1] if len(p) > 1 else ""
            cd_url = p[2] if len(p) > 2 else ""
            cd_ev = p[3] if len(p) > 3 else ""
            add(type="cachedeception", value=f"🔴 {cd_url}", severity="high",
                link=(cd_url if cd_url.startswith("http") else ""),
                detail=_L(f"Web Cache Deception adayı (teknik: {tech}; kanıt: {cd_ev}). "
                          "MANUEL DOĞRULA: oturum açıp bu URL'yi ziyaret et, sonra oturumsuz "
                          "iste — kişisel veri (API key, e-posta, token) cache'ten geliyorsa onaylanır.",
                          f"Web Cache Deception candidate (technique: {tech}; evidence: {cd_ev}). "
                          "MANUAL VERIFY: visit authenticated, then request without session — "
                          "if personal data (API key, email, token) is served from cache, confirmed."),
                source="cachedeceptor")
        elif k == "cachepoisoning":

            p = body.split("|", 3)
            hdr = p[1] if len(p) > 1 else ""
            cp_url = p[2] if len(p) > 2 else ""
            cp_ev = p[3] if len(p) > 3 else ""
            add(type="cachepoisoning", value=f"🟡 {cp_url}", severity="medium",
                link=(cp_url if cp_url.startswith("http") else ""),
                detail=_L(f"Cache Poisoning adayı: '{hdr}' unkeyed header'ı yanıta yansıyor "
                          f"({cp_ev}) ve yanıt cache'lenebilir. MANUEL DOĞRULA: cache-buster'sız "
                          "zehirleme etkisini (XSS/redirect/DoS) kontrol et — dikkatli, prod cache'i etkiler.",
                          f"Cache Poisoning candidate: unkeyed header '{hdr}' reflected ({cp_ev}) "
                          "and response is cacheable. MANUAL VERIFY: check poisoning impact "
                          "(XSS/redirect/DoS) without cache-buster — carefully, affects prod cache."),
                source="cachedeceptor")
        elif k == "supplychain":

            p = body.split("|", 3)
            risk = p[0] if p else "yellow"
            sc_type = p[1] if len(p) > 1 else "package"
            sc_value = p[2] if len(p) > 2 else ""
            sc_reason = p[3] if len(p) > 3 else ""
            _sev = {"red": "high", "yellow": "low", "green": "info"}.get(risk, "info")
            _dot = {"red": "🔴", "yellow": "🟡", "green": "🟢"}.get(risk, "⚪")
            _tlabel = "npm paketi" if sc_type == "package" else "harici script"
            _detail_tr, _detail_en = _supplychain_detail(risk, sc_type, sc_value, sc_reason)
            add(type="supplychain", value=f"{_dot} {sc_value}", severity=_sev,
                link=(sc_value if sc_value.startswith("http") else ""),
                detail=_L(_detail_tr, _detail_en),
                source="supplychain")
        elif k == "dnsintel":

            p = body.split("|", 3)
            cat = p[0] if p else ""
            f1 = p[1] if len(p) > 1 else ""
            f2 = p[2] if len(p) > 2 else ""
            f3 = p[3] if len(p) > 3 else ""
            _di_sev, _di_dot, _di_val, _tr, _en = _dnsintel_detail(cat, f1, f2, f3)
            add(type="dnsintel", value=f"{_di_dot} {_di_val}", severity=_di_sev,
                detail=_L(_tr, _en), source="dnsintel")
        elif k == "cloud":

            p = body.split("|", 4)
            provider = p[0] if p else ""
            bucket = p[1] if len(p) > 1 else ""
            access = p[2] if len(p) > 2 else ""
            url = p[3] if len(p) > 3 else ""
            origin = p[4] if len(p) > 4 else "guess"
            _pub = (access == "public")
            _maybe_foreign = (access == "public_maybe_foreign")
            _real = (origin == "js")
            _src = ("uygulamada HARDCODED (JS/crawl'dan) — tahmin değil" if _real
                    else "isim tahmini (permütasyon)")
            _src_en = ("HARDCODED in the app (from JS/crawl) — not a guess" if _real
                       else "name guess (permutation)")

            if _maybe_foreign:
                _sev = "low"
                _access_label = "public — HEDEFE AİT OLMAYABİLİR (isim çakışması)"
                _access_label_en = "public — MAY NOT BELONG TO TARGET (name collision)"
                _detail_tr = (f"☁️ Cloud bucket ({provider.upper()}) — {_src}. "
                              f"⚠️ PUBLIC ama içerikte hedefin ({domain}) domain/apex izi YOK. "
                              f"Yaygın isim çakışması ihtimali yüksek — bu bucket başka bir şirkete ait olabilir. "
                              f"Doğrulama: bucket'a manuel bak (JS/apps referansı, dosya adları, policy owner). "
                              f"Hedefinse yine PUBLIC bulgu (kritik). Değilse yoksay.")
                _detail_en = (f"☁️ Cloud bucket ({provider.upper()}) — {_src_en}. "
                              f"⚠️ PUBLIC but content lacks target ({domain}) domain/apex trace. "
                              f"Likely a common-name collision — bucket may belong to another company. "
                              f"Verify: inspect manually (JS/app references, file names, policy owner). "
                              f"If actually target's, still a PUBLIC finding (critical). Otherwise ignore.")
            else:
                _sev = ("critical" if _pub else ("medium" if _real else "info"))
                _access_label = access
                _access_label_en = access
                _detail_tr = (f"☁️ Cloud bucket ({provider.upper()}) — {_src}. "
                              f"{'⚠️ PUBLIC/listelenebilir: dosya listesi açık (veri sızıntısı, hemen incele)' if _pub else 'MEVCUT ama erişim reddedildi (AccessDenied) — varlığı kesin'}. "
                              "Kanıt-tabanlı (HTTP imzası), FP değil. Salt-okuma.")
                _detail_en = (f"☁️ Cloud bucket ({provider.upper()}) — {_src_en}. "
                              f"{'⚠️ PUBLIC/listable: file listing exposed (data leak, review now)' if _pub else 'EXISTS but access denied (AccessDenied) — existence confirmed'}. "
                              "Evidence-based (HTTP signature), not a FP. Read-only.")
            add(type="cloud_bucket",
                value=f"{provider.upper()} · {bucket} ({_L(_access_label, _access_label_en)}{(_L(', JS-kaynaklı', ', JS-sourced') if _real else '')})",
                severity=_sev,
                link=(url if url.startswith("http") else ""),
                detail=_L(_detail_tr, _detail_en),
                source="cloud")
        elif k == "oob_ssrf":
            p = body.split("|", 3)
            param = p[0] if p else ""
            url = p[1] if len(p) > 1 else ""
            proto = p[2] if len(p) > 2 else "oob"
            variant = p[3] if len(p) > 3 else ""
            vtxt = f", {variant}" if variant else ""
            if proto == "dns":          # a log analyser or a mail filter also looks names up
                add(type="oob_ssrf", value=f"{param} @ {url}", severity="medium", link=(url if url.startswith("http") else ""),
                    detail=_L(f"🟠 YALNIZCA DNS SORGUSU ({variant}) — '{param}' içindeki alan adı çözüldü ama sunucudan istek gelmedi. "
                              f"SSRF olabilir (çıkış filtreli) ya da yalnızca bir log/WAF ürünü adı çözmüştür. Elle doğrula.",
                              f"🟠 DNS QUERY ONLY ({variant}) — the name in '{param}' was resolved, but no request came from the server. "
                              f"May be SSRF with filtered egress, or only a log/WAF product resolving names. Verify by hand."),
                    source="oob")
                return
            add(type="oob_ssrf", value=f"{param} @ {url}", severity="critical",
                link=(url if url.startswith("http") else ""),
                detail=_L(f"🎯 DOĞRULANMIŞ Blind SSRF ({proto} callback{vtxt}) — '{param}' parametresi "
                          f"sunucu-tarafı istek tetikliyor. Callback = kesin kanıt, FP yok. Hemen bildir.",
                          f"🎯 CONFIRMED Blind SSRF ({proto} callback{vtxt}) — parameter '{param}' triggers a "
                          f"server-side request. Callback = definitive proof, no FP. Report immediately."),
                source="oob")
        elif k == "cors":
            p = body.split("|", 2)
            level = p[0] if p else "medium"
            url = p[1] if len(p) > 1 else ""
            det = p[2] if len(p) > 2 else ""
            add(type="cors", value=url,
                severity=("high" if level == "critical" else "medium" if level == "medium" else "low"),
                detail=_L(f"CORS ({level}): {det}", f"CORS ({level}): {det}"),
                source="cors",
                link=(url if url.startswith("http") else ""))
        elif k == "exposure":
            p = body.split("|", 1)
            typ = p[0] if p else ""
            url = p[1] if len(p) > 1 else ""
            add(type="exposure", value=url, severity="high",
                detail=_L(f"⚠ HASSAS DOSYA İFŞASI ({typ}) — içerik doğrulandı, doğrudan aç/incele", f"⚠ SENSITIVE FILE EXPOSURE ({typ}) — content verified, open/inspect directly"),
                source=typ,
                link=(url if url.startswith("http") else ""))
        elif k == "exposure_info":
            p = body.split("|", 1)
            typ = p[0] if p else ""
            url = p[1] if len(p) > 1 else ""
            add(type="exposure_info", value=url, severity="info",
                detail=_L(f"ℹ️ Public build dosyası ({typ}) — recon, HASSAS DEĞİL (her CRA/webpack/Next.js public servis eder, asset/chunk listesi)", f"ℹ️ Public build file ({typ}) — recon, NOT sensitive (served public by every CRA/webpack/Next.js app, asset/chunk list)"),
                source=typ,
                link=(url if url.startswith("http") else ""))
        elif k == "bypass":
            p = body.split("|", 1)
            technique = p[0] if p else ""
            url = p[1] if len(p) > 1 else ""
            add(type="bypass", value=url, severity="critical",
                detail=_L(f"🔓 403/401 BYPASS ({technique}) — erişim engeli aşıldı, içerik doğrulandı. Hassas dosyaya bu teknikle erişilebilir.",
                          f"🔓 403/401 BYPASS ({technique}) — access block bypassed, content verified. Sensitive file reachable via this technique."),
                source="bypass",
                link=(url if url.startswith("http") else ""))
        elif k == "takeover":
            p = body.split("|", 2)
            service = p[0] if p else ""
            sub = p[1] if len(p) > 1 else ""
            cname = p[2] if len(p) > 2 else ""
            add(type="takeover", value=sub, severity="high",
                detail=_L(f"⚠ OLASI SUBDOMAIN TAKEOVER — {service} (CNAME + parmak izi eşleşti)", f"⚠ POSSIBLE SUBDOMAIN TAKEOVER — {service} (CNAME + fingerprint matched)"),
                extra=f"CNAME: {cname}",
                source=service,
                link=(_at(sub) if sub else ""))
        elif k == "js_sourcemap":
            p = body.split("|", 2)
            has_src = p[0] == "1" if p else False
            map_url = p[1] if len(p) > 1 else ""
            src_js = p[2] if len(p) > 2 else ""
            add(type="js_sourcemap", value=map_url,
                detail=(_L("⚠ ORİJİNAL KAYNAK KOD gömülü (sourcesContent) — yüksek değer","⚠ ORIGINAL SOURCE CODE embedded (sourcesContent) — high value")
                        if has_src else _L("source map açıkta — orijinal yollar/yapı sızıyor", "source map exposed — original paths/structure leaking")),
                source=(_sub_host(map_url) if map_url else ""),
                link=(map_url if map_url.startswith("http") else ""))
        elif k == "github_leak":
            p = body.split(":", 2)
            repo = p[0] if p else ""
            fname = p[1] if len(p) > 1 else ""
            furl = p[2] if len(p) > 2 else ""
            add(type="github_leak", value=repo,
                detail=_L(f"dosya: {fname} — GitHub'da domaini anan dosya, MANUEL İNCELE (otomatik doğrulanmadı)", f"file: {fname} — a GitHub file mentioning the domain, REVIEW MANUALLY (not auto-verified)"),
                source="github",
                link=(furl if furl.startswith("http") else ""))
        elif k == "fuzz":
            p = body.split("|", 2)
            tool = p[0] if p else ""
            status = p[1] if len(p) > 1 else ""
            fu = p[2] if len(p) > 2 else ""
            add(type="fuzz", value=fu,
                severity=("medium" if status.startswith("2") else "low"),
                detail=_L(f"Keşfedilen dizin/dosya [{status}] ({tool})",
                          f"Discovered dir/file [{status}] ({tool})"),
                source=tool, link=(fu if fu.startswith("http") else ""))
        elif k == "secret_verified":

            p = body.split("|", 3)
            provider = p[0] if p else ""
            status = (p[1] if len(p) > 1 else "").lower()
            info = p[2] if len(p) > 2 else ""
            masked = p[3] if len(p) > 3 else (p[2] if len(p) > 2 else "")
            sev = "high" if status == "valid" else ("low" if status == "invalid" else "medium")
            _info_sfx = f" · {info}" if info else ""
            add(type="secret_verified", value=f"{provider}: {masked}", severity=sev,
                detail=_L(f"🔑 Secret doğrulama: {status.upper()} — {provider} "
                          f"({'CANLI, hemen bildir!' if status == 'valid' else 'elle kontrol et'}){_info_sfx}",
                          f"🔑 Secret verification: {status.upper()} — {provider} "
                          f"({'LIVE, report now!' if status == 'valid' else 'check manually'}){_info_sfx}"),
                source="verify")
        elif k == "asn_prefix":
            add(type="asn_prefix", value=body,
                detail=_L("🌐 Hedefin IP bloğu (ASN) — DNS'te görünmeyen sunucular burada olabilir; "
                          "port taraması için scope'unu doğrulayıp kullan.",
                          "🌐 Target's IP block (ASN) — servers not in DNS may live here; "
                          "verify scope and use for port scanning."),
                source="asn")
        elif k in ("favicon", "asn", "org", "favicon_query"):
            add(type=k, value=v, extra=_L("kaynak: ", "source: ") + ", ".join(m.get("sources", [])[:4]))

    for m in analysis.get("meta_findings", []):
        try:
            _add_finding(m)
        except Exception:       # one odd value must not cost the whole report
            log_exception(f"report: finding of the kind {m.get('kind')} could not be formatted")
            add(type=str(m.get("kind") or "other"), value=str(m.get("value", "")), source=", ".join(m.get("sources", [])[:4]))

    _mark_new_rows(rows, analysis.get("new_findings"))
    stats = analysis.get("stats", {})
    summary = {
        "subdomain": stats.get("subdomain", 0),
        "live": sum(1 for s in analysis.get("subdomains", []) if s.get("alive")),
        "url": analysis.get("urls", {}).get("total", 0),
        "secret": len(analysis.get("secrets", [])) + sum(
            1 for r in rows if r["type"] == "js_secret" and r.get("severity") != "info"),
        "nuclei": sum(1 for r in rows if r["type"] == "nuclei"),
        "js": sum(1 for r in rows if r["type"].startswith("js_")),
        "new": sum(1 for r in rows if r.get("isNew")),
    }
    return domain, rows, summary

def _new_findings_html(analysis):
    diff = analysis.get("new_findings")
    if not diff:
        return ""
    try:
        from core.monitor import CATEGORIES
    except Exception:
        return ""
    total = sum(len(v) for v in diff.values())
    if total == 0:
        return ""
    blocks = []
    for key, _tr, _en in CATEGORIES:
        label = _L(_tr, _en)
        items = diff.get(key, [])
        if not items:
            continue
        crit = key in ("takeovers", "secrets")
        color = "#ff5c6c" if crit else "#63b3ed"
        lis = "".join(f"<li style='margin:2px 0'>{_esc(str(x))}</li>" for x in items[:60])
        more = f"<li style='color:#888'>… +{len(items) - 60} daha</li>" if len(items) > 60 else ""
        blocks.append(
            f"<div style='margin:8px 0'>"
            f"<div style='color:{color};font-weight:600;margin-bottom:3px'>{_esc(label)} ({len(items)})</div>"
            f"<ul style='margin:0 0 0 18px;padding:0;max-height:180px;overflow:auto;"
            f"font-family:monospace;font-size:12px;color:#cbd5e0'>{lis}{more}</ul></div>")

    changed = diff.get("changed_js", [])
    if changed:
        clabel = _L(f"İçeriği Değişen JS Bundle ({len(changed)})", f"Changed JS Bundles ({len(changed)})")
        clis = "".join(f"<li style='margin:2px 0'>{_esc(str(x))}</li>" for x in changed[:60])
        cmore = f"<li style='color:#888'>… +{len(changed) - 60}</li>" if len(changed) > 60 else ""
        blocks.append(
            f"<div style='margin:8px 0'>"
            f"<div style='color:#f6c343;font-weight:600;margin-bottom:3px'>{_esc(clabel)}</div>"
            f"<ul style='margin:0 0 0 18px;padding:0;max-height:180px;overflow:auto;"
            f"font-family:monospace;font-size:12px;color:#cbd5e0'>{clis}{cmore}</ul></div>")
    bt = _esc(str(analysis.get("baseline_time", "?")))
    return (
        "<div style='background:#1a2332;border:2px solid #f6c343;border-radius:10px;"
        "padding:14px 18px;margin:16px 0'>"
        f"<div style='color:#f6c343;font-size:16px;font-weight:700;margin-bottom:4px'>"
        + _L(f"YENİ BULGULAR — önceki taramadan bu yana ({total})", f"NEW FINDINGS — since the last scan ({total})") + "</div>"
        "<div style='color:#888;font-size:12px;margin-bottom:8px'>"
        + _L(f"Baseline: {bt} · aşağıdakiler önceki taramada YOKTU.", f"Baseline: {bt} · these were NOT in the previous scan.") + "</div>"
        + "".join(blocks) + "</div>")


_TEMPLATE_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "report_template.html")


def _json_for_html(obj):
    return (json.dumps(obj, ensure_ascii=False)
            .replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
            .replace("\u2028", "\\u2028").replace("\u2029", "\\u2029"))


def save_html(analysis, path):
    domain, rows, _summary = _html_dataset(analysis)
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for r in rows:
        s = (r.get("severity") or "").lower()
        if s in counts:
            counts[s] += 1
    counts["total"] = len(rows)
    meta = {"domain": domain, "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "lang": _L("tr", "en"), "counts": counts}
    injection = "const META=%s;const UI={};const DATA=%s;" % (
        _json_for_html(meta), _json_for_html(rows))

    with open(_TEMPLATE_PATH, encoding="utf-8") as f:
        html = f.read()
    html = html.replace("/*__RECONCEPTOR_DATA__*/", injection)
    html = html.replace("<!--__RECONCEPTOR_NEWFINDINGS__-->", _new_findings_html(analysis))
    with open(path, "w", encoding="utf-8") as f:
        f.write(html)

def _esc(s):
    return (str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;").replace("'", "&#39;"))

def save_dirty_log(dirty_entries, path):
    if not dirty_entries:
        return
    with open(path, "w", encoding="utf-8") as f:
        for e in dirty_entries:
            f.write(f"[{e['time']}] [{e['type']}] [{e['source']}] "
                    f"{e['value']!r} → {e['reason']}\n")

def _host_url(url):
    from core.normalizer import safe_host
    try:
        return safe_host(url) or "?"
    except Exception:
        return "?"

def _print_hunter_brain(analysis):
    surf = analysis.get("attack_surface", {})
    hosts = surf.get("hosts", [])
    if not hosts:
        return
    pc = {"critical": C["red"], "high": C["red"], "medium": C["yellow"], "low": C["blue"]}
    print(f"\n{C['bold']}{C['cyan']}{'═'*64}{C['reset']}")
    print(f"{C['bold']}{C['white']}  🎯 BUG HUNTING QUEUE — " + _L("önce buraya bak (Hunter Brain)","start here (Hunter Brain)") + f"{C['reset']}")
    print(f"{C['bold']}{C['cyan']}{'═'*64}{C['reset']}")
    print(f"  {C['gray']}" + _L("10.000 URL değil — sıradaki saatini şu sırayla harca:","Not 10,000 URLs — spend your next hour in this order:") + f"{C['reset']}")
    for i, h in enumerate(hosts[:10], 1):
        col = pc.get(h["priority"], C["blue"])
        bar = "█" * (h["score"] // 5) + "░" * (20 - h["score"] // 5)
        print(f"\n  {C['bold']}{i}. {col}{h['host']}{C['reset']}  {col}[{bar}] {h['score']}/100  "
              f"{h['priority'].upper()}{C['reset']}  {C['gray']}~{h['est_minutes']}" + _L("dk","min") + f"{C['reset']}")
        if h["features"]:
            print(f"     {C['gray']}" + _L("Yüzey","Surface") + f": {', '.join(h['features'])}{C['reset']}")
        if h.get("roles"):
            print(f"     {C['white']}RBAC rolleri: {', '.join(h['roles'])}{C['reset']}  "
                  f"{C['gray']}→ role escalation dene{C['reset']}")
        print(f"     {C['white']}Neden:{C['reset']} " +
              f"{C['gray']}|{C['reset']} ".join(h["reasons"][:4]))
        if h.get("dev_mistake"):
            print(f"     {C['red']}⚠ BAC ADAYI:{C['reset']} {h['dev_mistake']}")
        for title, bugs in h.get("scenarios", [])[:2]:
            print(f"     {C['yellow']}↳ Senaryo:{C['reset']} {title}  "
                  f"{C['gray']}→ {', '.join(bugs)}{C['reset']}")
        if h["idor_candidates"]:
            print(f"     {C['yellow']}" + _L("IDOR adayı","IDOR candidate") + f":{C['reset']} {', '.join(h['idor_candidates'][:4])}")
        if h["tests"]:
            order = ["1. test", "2. test", "3. test"]
            seq = "  ".join(f"{C['cyan']}{order[j] if j < 3 else f'{j+1}.'}:{C['reset']} {t}"
                            for j, t in enumerate(h["tests"][:3]))
            print(f"     {seq}")
            if len(h["tests"]) > 3:
                print(f"     {C['gray']}+ sonra: {', '.join(h['tests'][3:])}{C['reset']}")
    if len(hosts) > 10:
        print(f"\n  {C['gray']}+ {len(hosts)-10} host daha (report.json → attack_surface){C['reset']}")

def _js_group_by_host(domain, js_secrets, js_eps, js_finds):
    hosts = {}

    def _h(host):
        return hosts.setdefault(host, {"secrets": [], "findings": {},
                                       "endpoints_interesting": [], "endpoints_total": 0})

    for m in js_secrets:
        parts = m["value"].split("=", 1)[1].split("|", 2)
        if len(parts) == 3:
            label, src, val = parts

            label = f"{_secret_crit_label(label)} {_jwt_disp_label(label)}"
            _h(_host_url(src))["secrets"].append((label, src, val))
            _h(_host_url(src))["secrets"].sort(key=lambda x: next((n for n, i in enumerate("🔴🟠🟡🔵") if x[0].startswith(i)), 9))     # the worst first
    for m in js_finds:
        p = m["value"].split("=", 1)[1].split("|", 3)
        if len(p) >= 3:
            cat, label, src = p[0], p[1], p[2]
            snip = p[3] if len(p) > 3 else ""
            _h(_host_url(src))["findings"].setdefault(cat, []).append((label, src, snip))
    for m in js_eps:
        p = m["value"].split("=", 1)[1].split("|", 2)
        if len(p) == 3:
            flag, src, ep = p
            d = _h(_host_url(src))
            d["endpoints_total"] += 1
            if flag == "1":
                d["endpoints_interesting"].append((ep, src))
    return hosts

def _host_order(domain, by_host):
    hosts = list(by_host.keys())
    hosts.sort(key=lambda h: (h != domain, h))
    return hosts

def _sep():
    print(f"\n{C['cyan']}{'═'*64}{C['reset']}")

def _header(title):
    print(f"{C['bold']}{C['white']}  {title}{C['reset']}")

