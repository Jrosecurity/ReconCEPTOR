
from core.i18n import t
import hashlib

def _target_favicon_hashes(domain, timeout=6):
    out = {"mmh3": None, "md5": None}
    try:
        from modules.active.origin.verify import _probe_ip
        fr = _probe_ip(domain, domain, "https", path="/favicon.ico", timeout=timeout, raw=True)
        body = fr.get("body") if fr else None
        if not body or len(body) <= 20:
            return out
        out["md5"] = hashlib.md5(body).hexdigest()

        from modules.passive.favicon import _is_valid_favicon, _mmh3_hash
        if not _is_valid_favicon(body, "image/x-icon"):     # a page instead of an icon
            return {"mmh3": None, "md5": None}
        out["mmh3"] = _mmh3_hash(body)
    except Exception:
        pass
    return out

def _q(s):
    return (s or "").replace("\\", "\\\\").replace('"', '\\"')

def build_dork_lines(domain, fp, timeout=6):
    title = (fp.get("title") or "").strip()
    cn = (fp.get("cert_cn") or "").strip()
    favs = _target_favicon_hashes(domain, timeout=timeout)
    lines = []

    if favs["mmh3"] is not None:
        lines.append(("Shodan  favicon", f'http.favicon.hash:{favs["mmh3"]}'))
        lines.append(("Censys  favicon", f'host.services.endpoints.http.favicons.hash_shodan: {favs["mmh3"]}'))
        lines.append(("ZoomEye favicon", f'iconhash:"{favs["mmh3"]}"'))
    if favs["md5"]:
        lines.append(("Censys  favicon(md5)", f'host.services.endpoints.http.favicons.hash_md5: "{favs["md5"]}"'))
    if favs["mmh3"] is None and not favs["md5"]:
        lines.append(("Favicon", t("(favicon alınamadı — hedef /favicon.ico vermiyor)", "(favicon unavailable — target /favicon.ico returns nothing)")))

    if title:
        _tt = _q(title[:80])
        lines.append(("Shodan  title", f'http.title:"{_tt}"'))
        lines.append(("Censys  title", f'host.services.endpoints.http.html_title: "{_tt}"'))

    if cn:
        c = _q(cn)
        lines.append(("Shodan  cert-CN", f'ssl.cert.subject.cn:"{c}"'))
        lines.append(("Censys  cert-CN", f'host.services.cert.names: "{c}"'))

    lines.append((t("Body    (manuel)", "Body    (manual)"), t('Shodan http.html:"<özgün satır>"  ·  Censys host.services.endpoints.http.body: "<özgün satır>"', 'Shodan http.html:"<unique line>"  ·  Censys host.services.endpoints.http.body: "<unique line>"')))
    lines.append(("", t("   → sayfadan özgün bir string seç: copyright satırı / GTM-ID / özel response header", "   → pick a unique string from the page: copyright line / GTM-ID / custom response header")))

    return lines

def print_dorks(domain, fp, progress, timeout=6):
    try:
        lines = build_dork_lines(domain, fp, timeout=timeout)
    except Exception:
        return

    has_signal = any(lbl.strip() and "manuel" not in lbl and lbl != "Favicon" and lbl != "Body" for lbl, _ in lines) \
                 or fp.get("title") or fp.get("cert_cn")
    try:
        progress.info("")
        progress.info(t("─── ORIGIN DORK'LARI (manuel arama için — Shodan/Censys/ZoomEye'a yapıştır) ───", "─── ORIGIN DORKS (for manual search — paste into Shodan/Censys/ZoomEye) ───"))
        if not has_signal:
            progress.info(t("  (hedef imzası zayıf: title/cert/favicon alınamadı → aşağıdaki body şablonunu kullan)", "  (weak target signature: title/cert/favicon unavailable → use the body template below)"))
        for lbl, dork in lines:
            if lbl:
                progress.info(f"  {lbl:<20}: {dork}")
            else:
                progress.info(f"  {dork}")
        progress.info(t("  Sonuç IP'lerini doğrula:  curl -sk -H \"Host: ", "  Verify result IPs:  curl -sk -H \"Host: ") + domain + t("\" https://<IP>/  (hedef içeriği → origin)", "\" https://<IP>/  (target content → origin)"))
        progress.info("────────────────────────────────────────────────────────────────────────────")
    except Exception:
        pass
