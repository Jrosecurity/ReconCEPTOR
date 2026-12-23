
import ssl
import http.client
import threading
from urllib.parse import urlparse
from concurrent.futures import ThreadPoolExecutor
from core.i18n import t
from core.runner import skip_requested, reset_skip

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
    conn = None
    try:
        from core.normalizer import safe_host_port
        p = urlparse(url)
        scheme = p.scheme or "https"
        host, port = safe_host_port(url, scheme)
        path = p.path or "/"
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
        progress.section("CORS Yanlis Yapilandirmasi")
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

    def _check(base):
        if skip_requested():
            return
        acao, acac = _fetch_acao(base)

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
            with lock:
                found.append((level, base, detail))
                datastore.add("meta", f"cors={level}|{base}|{detail}", "cors")
            return

        from core.normalizer import safe_host
        host = safe_host(base)
        if host:
            sub_evil = f"https://{host}.evil-recon-probe.example"
            a2, c2 = _fetch_acao(base, evil=sub_evil)
            if a2 and a2.strip() == sub_evil:
                cr2 = (c2 or "").strip().lower() == "true"
                lvl = "critical" if cr2 else "medium"
                det = (t("substring/suffix-match: hedef-host iceren keyfi Origin yansitiliyor",
                         "substring/suffix-match: arbitrary Origin containing target-host is reflected")
                       + (" + credentials:true" if cr2 else ""))
                with lock:
                    found.append((lvl, base, det))
                    datastore.add("meta", f"cors={lvl}|{base}|{det}", "cors")
                return

        a3, c3 = _fetch_acao(base, evil="null")
        if a3 and a3.strip().lower() == "null":
            cr3 = (c3 or "").strip().lower() == "true"
            lvl = "critical" if cr3 else "low"
            det = t("null Origin kabul ediliyor", "null Origin is accepted") + (t(" + credentials:true (sandboxed iframe sizar)", " + credentials:true (sandboxed iframe leaks)") if cr3 else t(" (dusuk risk)", " (low risk)"))
            with lock:
                found.append((lvl, base, det))
                datastore.add("meta", f"cors={lvl}|{base}|{det}", "cors")

    try:
        reset_skip()
        with ThreadPoolExecutor(max_workers=max(4, threads)) as pool:
            list(pool.map(_check, hosts))
    except Exception:
        pass

    try:
        progress.finish("cors", "ok" if found else "empty",
                        f"{len(found)} " + t("CORS bulgusu","CORS findings") if found else t("CORS sorunu yok","no CORS issues"))
    except Exception:
        pass
    return {"found": len(found), "items": found}
