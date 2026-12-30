
import ssl
import http.client
import threading
from urllib.parse import urlparse
from concurrent.futures import ThreadPoolExecutor
from core import cf_gate
from core.i18n import t
from core.runner import skip_requested, reset_skip
from core.normalizer import safe_host
from core.url_constructor import destructive
from modules.active.live_judge import host_state
from modules.active.takeover import _registrable_apex

try:
    from core.ssl_context import make_ssl_context
except Exception:
    def make_ssl_context():
        c = ssl.create_default_context()
        c.check_hostname = False
        c.verify_mode = ssl.CERT_NONE
        return c

_EVIL_ORIGIN = "https://evil-recon-probe.example"

def _fetch_acao(url, evil=None, timeout=8):
    origin = evil or _EVIL_ORIGIN
    conn, since = None, cf_gate.mark()
    try:
        from core.normalizer import safe_host_port
        p = urlparse(url)
        scheme = p.scheme or "https"
        host, port = safe_host_port(url, scheme)
        path = (p.path or "/") + (f"?{p.query}" if p.query else "")
        if scheme == "https":
            conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=make_ssl_context())
        else:
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
        try:
            from core.http_client import auth_headers_for as _ah4
            _ch = _ah4(host)
        except Exception:
            _ch = {}

        _ch.setdefault("User-Agent", "Mozilla/5.0")
        _ch["Origin"] = origin
        conn.request("GET", path, headers=_ch)
        resp = conn.getresponse()
        if cf_gate.on() and cf_gate.is_challenge(resp.status, resp.headers) and cf_gate.passed(url, since):
            return _fetch_acao(url, evil, timeout)
        acao = resp.getheader("Access-Control-Allow-Origin")
        acac = resp.getheader("Access-Control-Allow-Credentials")
        try:
            resp.read(1)
        except Exception:
            pass
        conn.close()
        return acao, acac
    except Exception:
        return None, None
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

def check_cors(live_urls, datastore, progress, threads=20, limit=500):
    try:
        progress.section(t("CORS Yanlış Yapılandırması", "CORS Misconfiguration"))
    except Exception:
        pass
    hosts = list(live_urls)[:limit]
    if not hosts:
        try:
            progress.finish("cors", "skipped", t("canli host yok","no live hosts"))
        except Exception:
            pass
        return {"found": 0, "items": []}

    found = []
    lock = threading.Lock()

    # An API often sets the headers for its routes only, not for the start page: add some routes known to answer.
    routes = {}
    for v in datastore.get_values("meta"):
        h, st, ep = (v[8:].split("|") + ["", "", ""])[:3] if v.startswith("js_live=") else ("", "", "")
        if ep.startswith("/") and st in ("200", "201", "204", "401", "403") and not destructive(ep):
            routes.setdefault(h, []).append((st[0] != "2", ep))

    def _check_host(base):
        base = base.rstrip("/")
        urls = [base] + [base + ep for _no_data, ep in sorted(routes.get(base.partition("://")[2], []))[:3]]
        got = []
        if host_state(datastore, base).slow:
            with ThreadPoolExecutor(max_workers=2) as few:
                got = [x for x in few.map(lambda u: _check(u, slow=True), urls[:2]) if x]
        else:
            for url in urls:
                if skip_requested() or got and got[-1][0] == "critical":
                    break
                got += filter(None, [_check(url)])
        if got:                 # a harmless one on the start page must not hide a bad one on a route
            worst = min(got, key=lambda x: ("critical", "medium", "low").index(x[0]))
            with lock:
                found.append(worst)
                datastore.add("meta", "cors=" + "|".join(worst), "cors")

    def _check(base, slow=False):
        """(level, address, text) or None"""
        if skip_requested():
            return None
        ask = _fetch_acao
        if slow:                # all variants side by side instead of one after the other
            _h = safe_host(base)
            origins = (None, f"https://{_h}.evil-recon-probe.example", f"https://evilreconprobe{_registrable_apex(_h)}", "null")
            with ThreadPoolExecutor(max_workers=4) as few:
                known = dict(zip(origins, few.map(lambda o: _fetch_acao(base, evil=o, timeout=15), origins)))
            ask = lambda _url, evil=None: known[evil]
        acao, acac = ask(base)

        creds = (acac or "").strip().lower() == "true"
        level = detail = None

        if acao and acao.strip() == _EVIL_ORIGIN:
            if creds:
                level = "critical"
                detail = t("keyfi Origin yansitiliyor + credentials:true (kimlikli veri sizar)",
                           "arbitrary Origin reflected + credentials:true (authenticated data leaks)")
            else:
                level = "medium"
                detail = t("keyfi Origin yansitiliyor (kimliksiz veri okunabilir)",
                           "arbitrary Origin reflected (unauthenticated data readable)")

        elif acao and acao.strip() == "*" and creds:
            level = "low"
            detail = t("ACAO:* + credentials:true (hatali config; tarayici bloklar ama incele)",
                       "ACAO:* + credentials:true (invalid config; browser blocks but inspect)")

        if level:
            return level, base, detail

        host = safe_host(base)
        if host:
            sub_evil = f"https://{host}.evil-recon-probe.example"
            a2, c2 = ask(base, evil=sub_evil)
            if a2 and a2.strip() == sub_evil:
                cr2 = (c2 or "").strip().lower() == "true"
                lvl = "critical" if cr2 else "medium"
                det = (t("substring/suffix-match: hedef-host iceren keyfi Origin yansitiliyor",
                         "substring/suffix-match: arbitrary Origin containing target-host is reflected")
                       + (" + credentials:true" if cr2 else ""))
                return lvl, base, det
            apex = _registrable_apex(host)
            pre_evil = f"https://evilreconprobe{apex}"       # "ends with acme.com" without the dot in front
            a4, c4 = ask(base, evil=pre_evil)
            if a4 and a4.strip() == pre_evil:
                cr4 = (c4 or "").strip().lower() == "true"
                lvl = "critical" if cr4 else "medium"
                det = (t("suffix-match: 'evil<alan adı>' biçimindeki Origin yansıtılıyor",
                         "suffix-match: an Origin of the form 'evil<domain>' is reflected")
                       + (" + credentials:true" if cr4 else ""))
                return lvl, base, det

        a3, c3 = ask(base, evil="null")
        if a3 and a3.strip().lower() == "null":
            cr3 = (c3 or "").strip().lower() == "true"
            lvl = "critical" if cr3 else "low"
            det = t("null Origin kabul ediliyor", "null Origin is accepted") + (t(" + credentials:true (sandboxed iframe sizar)", " + credentials:true (sandboxed iframe leaks)") if cr3 else t(" (dusuk risk)", " (low risk)"))
            return lvl, base, det
        return None

    try:
        reset_skip()
        with ThreadPoolExecutor(max_workers=max(4, threads)) as pool:
            list(pool.map(_check_host, hosts))
    except Exception:
        pass

    try:
        progress.finish("cors", "ok" if found else "empty",
                        f"{len(found)} " + t("CORS bulgusu","CORS findings") if found else t("CORS sorunu yok","no CORS issues"))
    except Exception:
        pass
    return {"found": len(found), "items": found}
