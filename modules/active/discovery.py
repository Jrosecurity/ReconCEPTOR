
import re
import os
import http.client
import threading
from urllib.parse import urlparse
from concurrent.futures import ThreadPoolExecutor, as_completed

from core import cf_gate
from core.i18n import t
from core.logger import log_exception
from core.normalizer import safe_host, safe_urlparse
from core.url_constructor import destructive
from core.http_client import get_text

from modules.active.analyzer import _probe_sig, _is_live_ep
from modules.active.live_judge import host_state
from core.runner import skip_requested, reset_skip
from core.ssl_context import make_ssl_context

_GENERIC_PATHS = [
    ".git/config", ".git/HEAD", ".env", ".env.local", ".env.production", ".env.bak",
    ".svn/entries", ".DS_Store", ".hg/store", ".bzr/",
    ".well-known/security.txt",
    "backup.zip", "backup.tar.gz", "backup.sql", "db.sql", "dump.sql", "database.sql",
    "admin", "administrator", "login", "dashboard", "api", "api/v1", "api/v2", "api/docs",
    "config.json", "settings.json", "credentials.json", "secrets.json",
    "swagger.json", "swagger-ui", "swagger-ui.html", "openapi.json", "graphql", "graphiql",
    ".gitlab-ci.yml", ".github/workflows", "docker-compose.yml", "Dockerfile",
    "server-status", "server-info", "metrics", "actuator", "health", "status",
    ".git-credentials", "id_rsa", ".aws/credentials", "phpinfo.php", "info.php",

    "phpmyadmin", "pma", "adminer.php", "dbadmin",

    ".vscode/settings.json", ".idea/workspace.xml",

    "backup", "old", "redoc", "api-docs", "v2/api-docs", "v3/api-docs",

    "_ignition/health-check", "telescope", "horizon", "_profiler", "_debugbar",
    "debug/pprof", "wp-json/wp/v2/users", "xmlrpc.php", "actuator/mappings",
    "actuator/health", "rails/info/routes",

    "api/health", "api/status", "api/version", "api/info", "api/metrics",
    "healthz", "livez", "readyz", "ping", "heartbeat", "_health", "_status",

    "graphql/playground", "altair", "voyager", "graphql/console",

    "argocd", "argo", "jenkins", "gitlab-ce", "grafana", "prometheus",
    "kibana", "harbor", "portainer", "rancher", "kubeconfig",

    "console", "manage", "manager", "plesk", "cpanel", "whm", "directadmin",
    "roundcube", "webmail", "rainloop",

    "_next/data", "_next/image", "_next/static",

    "api/schema/redoc", "api/schema/swagger-ui",

    "__nuxt__", ".nuxt", ".astro", ".svelte-kit", "vite.config.js",

    "backup~", ".backup", "_backup", "backup-old", "old-backup",

    "logs", "log", "var/log", "storage/logs",

    "manifest.json",

    ".s3cfg", "s3-config.json",

    ".well-known/openid-configuration",
    "debug/vars",
]

_TECH_PATHS = {
    "php":       [".htaccess", "config.php", "configuration.php", "adminer.php", "phpinfo.php",
                  "config.php.bak", "config.php~", ".php_cs.cache", "vendor/composer/installed.json"],
    "wordpress": ["wp-admin/", "wp-login.php", "wp-json", "wp-json/wp/v2/users", "xmlrpc.php",
                  "wp-config.php.bak", "wp-config.php~", "wp-content/debug.log", "wp-content/uploads/"],
    "laravel":   ["telescope", "horizon", "storage/logs/laravel.log", ".env", "_ignition/health-check",
                  "vendor/composer/installed.json"],
    "java":      ["actuator", "actuator/health", "actuator/env", "actuator/heapdump", "actuator/mappings",
                  "api-docs", "v2/api-docs", "swagger-ui.html", "console", "jolokia"],
    "dotnet":    ["web.config", "trace.axd", "elmah.axd", "glimpse.axd", "web.config.bak",
                  "appsettings.json", "appsettings.Development.json"],
    "express":   [".env", "package.json", ".npmrc", "yarn.lock", "server.js", "app.js"],
    "nextjs":    ["_next/static/", "api", "_next/data", ".env", "next.config.js"],
    "nuxt":      ["_nuxt/", ".nuxt/", "api", ".env"],
    "django":    ["admin/", "static/admin/", "api/schema", "api/schema/swagger-ui", "__debug__/"],
    "rails":     ["rails/info/routes", "rails/info/properties", "config/database.yml",
                  "sidekiq", "assets/manifest.json"],
}

_JS_PREFIX_SUFFIXES = ["", "users", "admin", "config", "health", "status", "debug",
                       "swagger", "docs", "v1", "v2", "internal", "test", "backup"]

_MAX_HOSTS = 25

_MAX_CANDS = 160
_MAX_PREFIX_CANDS = 45
_PROBE_UA = "Mozilla/5.0 (compatible; ReconCEPTOR-discovery/1.0)"

def _fingerprint(host, timeout=8, scheme="https"):
    cookies, powered, server = [], "", ""
    conn, since = None, cf_gate.mark()
    try:
        conn = http.client.HTTPConnection(host, 80, timeout=timeout) if scheme == "http" else \
            http.client.HTTPSConnection(host, 443, timeout=timeout, context=make_ssl_context())
        try:
            from core.http_client import auth_headers_for as _ah4
            _fh = _ah4(host)
        except Exception:
            _fh = {}
        _fh.setdefault("User-Agent", _PROBE_UA)
        conn.request("GET", "/", headers=_fh)
        resp = conn.getresponse()
        resp.read(256)
        if cf_gate.on() and cf_gate.is_challenge(resp.status, resp.headers) and cf_gate.passed(f"{scheme}://{host}/", since):
            return _fingerprint(host, timeout, scheme)
        for k, v in resp.getheaders():
            kl = k.lower()
            if kl == "set-cookie":
                cookies.append(v)
            elif kl == "x-powered-by":
                powered = v
            elif kl == "server":
                server = v
    except Exception:
        pass
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
    return cookies, powered, server

def _global_tech_signals(datastore):
    techs = set()
    try:
        urls = " ".join(datastore.get_values("url")).lower()
        metas = " ".join(datastore.get_values("meta")).lower()
    except Exception:
        return techs
    both = urls + " " + metas
    if "/_next/" in both:
        techs.add("nextjs")
    if "/_nuxt/" in both or "/.nuxt/" in both:
        techs.add("nuxt")
    if "wp-content" in both or "wp-includes" in both or "wp-json" in both:
        techs.update(("wordpress", "php"))
    if ".php" in urls:
        techs.add("php")
    if ".aspx" in urls or ".asmx" in urls or ".ashx" in urls:
        techs.add("dotnet")
    if ".jsp" in urls or ".jspx" in urls:
        techs.add("java")
    return techs

def _effective_tech(datastore, host, global_techs=None, scheme="https"):
    techs = set(global_techs) if global_techs else _global_tech_signals(datastore)
    cookies, powered, server = _fingerprint(host, scheme=scheme)
    blob = (" ".join(cookies) + " " + powered + " " + server).lower()
    if "phpsessid" in blob or "php" in powered.lower():
        techs.add("php")
    if "laravel_session" in blob:
        techs.update(("laravel", "php"))
    if "jsessionid" in blob:
        techs.add("java")
    if "connect.sid" in blob or "express" in blob:
        techs.add("express")
    if "_rails" in blob or "rack.session" in blob:
        techs.add("rails")
    if "asp.net" in blob or "aspxauth" in blob or "asp.net_sessionid" in blob:
        techs.add("dotnet")
    if "django" in blob or ("csrftoken" in blob and "sessionid" in blob):
        techs.add("django")
    if "ci_session" in blob:
        techs.add("php")
    if "cakephp" in blob or "symfony" in blob:
        techs.add("php")
    return techs

_ROBOTS_LINE = re.compile(r"(?im)^\s*(?:dis)?allow\s*:\s*(\S+)")
_SITEMAP_LOC = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.I)

def _robots_sitemap_paths(host, timeout=6, cap=40, scheme="https"):
    paths = {}                  # in order: what robots.txt hides says more than the sitemap
    try:
        rb = get_text(f"{scheme}://{host}/robots.txt", timeout=timeout, retries=1)
        if rb and "<html" not in rb[:200].lower():
            for m in _ROBOTS_LINE.finditer(rb[:20000]):
                p = m.group(1).strip()
                if "*" in p or "$" in p or "://" in p:
                    continue
                p = p.split("?")[0].split("#")[0].strip("/")
                if p and len(p) < 100 and not _is_degenerate_path(p):
                    paths[p] = 1
    except Exception:
        pass
    try:
        sm = get_text(f"{scheme}://{host}/sitemap.xml", timeout=timeout, retries=1) if len(paths) < cap else ""
        if sm:
            for m in _SITEMAP_LOC.finditer(sm[:100000]):
                loc = m.group(1).strip()
                if safe_host(loc) not in ("", host):
                    continue
                pp = safe_urlparse(loc).path or ""
                pp = pp.split("?")[0].split("#")[0].strip("/")
                if pp and len(pp) < 100 and not _is_degenerate_path(pp):
                    paths[pp] = 1
                if len(paths) >= cap:
                    break
    except Exception:
        pass
    return [p for p in paths if not destructive(p)][:cap]

def _crawl_prefix_paths(datastore, cap=40):
    dirs = set()
    for u in datastore.get_values("url"):
        try:
            pr = safe_urlparse(u)
            path = pr.path or "/"
        except Exception:
            continue
        path = path.split("?")[0].split("#")[0]

        d = path.rsplit("/", 1)[0]
        if not d or d == "/" or len(d) <= 1:
            continue
        d = d.strip("/")
        if d.count("/") > 4:
            continue
        if _is_degenerate_path(d):
            continue
        dirs.add(d)
    out = []
    for d in sorted(dirs):
        for suf in _JS_PREFIX_SUFFIXES:
            p = f"{d}/{suf}" if suf else d
            out.append(p)
            if len(out) >= cap:
                return out
    return out

def _js_prefix_paths(datastore, cap=30):
    dirs = set()
    for v in datastore.get_values("meta"):
        if not (v.startswith("js_endpoint=") or v.startswith("js_live=")):
            continue
        try:
            ep = v.split("|")[-1] if v.startswith("js_endpoint=") else v.split("|")[2]
        except Exception:
            continue
        ep = ep.split("?")[0].split("#")[0]
        if "{}" in ep or "/999999999" in ep or not ep.startswith("/"):
            continue
        d = ep.rsplit("/", 1)[0]
        if d and len(d) > 1 and d.count("/") <= 4:
            dirs.add(d.strip("/"))
    out = []
    for d in sorted(dirs):
        for suf in _JS_PREFIX_SUFFIXES:
            p = f"{d}/{suf}" if suf else d
            out.append(p)
            if len(out) >= cap:
                return out
    return out

def _is_degenerate_path(pp):
    s = (pp or "").strip()
    if not s:
        return True
    if set(s) <= {".", "/"}:
        return True
    if s.startswith("./") or s.startswith("../"):
        return True
    return False

def _candidates(datastore, host, global_techs=None, js_prefixes=None, scheme="https"):
    techs = _effective_tech(datastore, host, global_techs, scheme)

    base = []
    for tch in sorted(techs):
        base += _TECH_PATHS.get(tch, [])
    base += list(_GENERIC_PATHS)

    prefixes = list(js_prefixes if js_prefixes is not None else _js_prefix_paths(datastore))
    prefixes += _crawl_prefix_paths(datastore)
    out = _robots_sitemap_paths(host, scheme=scheme)        # named by the host itself: on top of the limits below
    seen, named = set(out), len(out)

    for p in base:
        pp = p.lstrip("/").split("?")[0].split("#")[0]
        if _is_degenerate_path(pp):
            continue
        if pp and pp not in seen:
            seen.add(pp)
            out.append(pp)
            if len(out) - named >= _MAX_CANDS:
                break

    pref_added = 0
    for p in prefixes:
        pp = p.lstrip("/").split("?")[0].split("#")[0]
        if _is_degenerate_path(pp):
            continue
        if pp and pp not in seen:
            seen.add(pp)
            out.append(pp)
            pref_added += 1
            if pref_added >= _MAX_PREFIX_CANDS or len(out) - named >= _MAX_CANDS + _MAX_PREFIX_CANDS:
                break
    return out, techs

def _live_hosts(datastore, cap=_MAX_HOSTS):
    """Hosts that answered in the analysis; if there was none (module used alone), those of the known URLs."""
    allh = list(getattr(datastore, "host_bases", {}))
    if not allh:
        allh = list(dict.fromkeys(filter(None, (safe_host(u) for u in datastore.get_values("url") if u.startswith("http")))))
    if len(allh) <= cap:
        return allh

    _HI = ("api", "admin", "internal", "gateway", "backend", "dev", "staging", "test",
           "vpn", "portal", "secure", "auth", "graphql", "svc", "gw")
    def _rank(h):
        hl = h.lower()
        return (0 if any(k in hl for k in _HI) else 1, h)
    return sorted(allh, key=_rank)[:cap]

def _calibrate(host, allow_host=None, scheme="https"):
    p1 = os.urandom(6).hex()
    p2 = os.urandom(7).hex()
    pd = os.urandom(6).hex()
    pd2 = os.urandom(4).hex()

    b1 = _probe_sig(f"{scheme}://{host}/zz9{p1}-notfound")
    b2 = _probe_sig(f"{scheme}://{host}/qq8{p2}-missing.aspx")
    dot_base = _probe_sig(f"{scheme}://{host}/.zz9{pd}/{pd2}")

    if b1 is None and b2 is None and scheme == "https":
        b1 = _probe_sig(f"http://{host}/zz9{p1}-notfound")
        b2 = _probe_sig(f"http://{host}/qq8{p2}-missing.aspx")
        if dot_base is None:
            dot_base = _probe_sig(f"http://{host}/.zz9{pd}/{pd2}")
        scheme = "http"
    if b1 is None and b2 is None:
        return None, None, dot_base, "https", None, None, None, None
    base = b1 or b2
    base2 = b2 if (b1 and b2) else None
    catchall = None
    if b1 and b2 and b1["status"] == b2["status"] and b1["status"] != 404:
        catchall = b1["status"]
    elif base and base["status"] != 404 and not base.get("body404"):
        catchall = base["status"]

    _rr = os.urandom(5).hex()
    def _pick_live(*probes):
        for _c in probes:
            if _c and (_c.get("redirect_generic") or (200 <= (_c.get("status") or 0) < 400)):
                return _c
        return None
    rl_base = _pick_live(_probe_sig(f"{scheme}://{host}/{_rr}"),
                         _probe_sig(f"{scheme}://{host}/{_rr}.json"))
    rl_dot = _pick_live(_probe_sig(f"{scheme}://{host}/.{_rr}"),
                        _probe_sig(f"{scheme}://{host}/.{_rr}.bak"))

    home_base = _probe_sig(f"{scheme}://{host}/", allow_host=allow_host)
    return base, catchall, dot_base, scheme, base2, rl_base, rl_dot, home_base

_DOT_PATH = re.compile(r"(^|/)\.[A-Za-z0-9_]")

def _is_dot_path(path):
    return bool(_DOT_PATH.search(path or ""))

_WEB_PAGE_EXT = re.compile(r"\.(?:html?|php\d?|aspx?|axd|ashx|asmx|jspx?|cfm|cgi|do|action|shtml|phtml)$", re.I)

_DATA_FILE_EXT = re.compile(
    r"\.(?:json|ya?ml|env|ini|toml|conf|config|cfg|properties|sql|sqlite3?|db|bak|backup|old|orig|save|swp|"
    r"key|pem|crt|cer|der|p12|pfx|jks|keystore|ppk|pub|asc|gpg|kdbx|ovpn|rdp|netrc|htpasswd|htaccess|npmrc|"
    r"log|csv|tsv|pkl|dump|lock|sum|mod|dist|example|sample|secret|secrets|credentials|token|passwd)$", re.I)

def _is_nonhtml_target(path):
    p = (path or "").split("?", 1)[0].split("#", 1)[0]
    seg = p.rsplit("/", 1)[-1]
    if _WEB_PAGE_EXT.search(seg):
        return False
    if _DATA_FILE_EXT.search(seg):
        return True
    if re.match(r"(?:id_rsa|id_dsa|id_ecdsa|id_ed25519)$", seg, re.I):
        return True
    if _is_dot_path(p):
        return True
    return False

def _confirmed(sig, base, catchall, dot_base=None, path="", base2=None, rl_base=None, rl_dot=None, home_base=None):
    if not sig or base is None:
        return False
    if not _is_live_ep(sig, base):
        return False

    _rl = rl_dot if _is_dot_path(path) else rl_base
    if _rl:
        _st_eq = sig.get("status") == _rl.get("status")
        _title_eq = (sig.get("title") or "") == (_rl.get("title") or "")

        if _rl.get("redirect_generic") and sig.get("redirect_generic") and _st_eq and _title_eq:
            return False

        if _rl.get("is_html") and sig.get("is_html") and _st_eq and _title_eq:
            _rllen = _rl.get("length", 0) or 0
            if abs((sig.get("length") or 0) - _rllen) <= max(500, int(_rllen * 0.40)):
                return False

    if home_base and 200 <= (sig.get("status") or 0) < 300 and sig.get("is_html") \
            and 200 <= (home_base.get("status") or 0) < 300 and home_base.get("is_html") \
            and (sig.get("title") or "") == (home_base.get("title") or ""):
        _hl = home_base.get("length", 0) or 0
        _cl = sig.get("length", 0) or 0

        if _hl and not (sig.get("truncated") or home_base.get("truncated")) \
                and abs(_cl - _hl) <= max(256, int(_hl * 0.05)):
            return False

    if 200 <= (sig.get("status") or 0) < 300 and sig.get("is_html") and _is_nonhtml_target(path):
        return False

    if dot_base and _is_dot_path(path) and dot_base.get("status") == sig["status"] \
            and sig["status"] in (401, 403, 200, 301, 302, 308):
        bl = dot_base.get("length", 0) or 0
        if abs(sig["length"] - bl) <= max(400, int(bl * 0.40)):
            return False
    if catchall is not None:

        if sig["status"] == base["status"]:
            l1 = base.get("length", 0) or 0
            _l2 = (base2.get("length", 0) or 0) if base2 else 0
            l2 = _l2 if _l2 > 0 else l1

            lo, hi = min(l1, l2), max(l1, l2)
            margin = max(400, hi - lo, int(hi * 0.40))
            if (lo - margin) <= sig["length"] <= (hi + margin):
                return False
    return True

def check_discovery(datastore, domain, progress, threads=20, delay=0.0):
    reset_skip()
    try:
        hosts = _live_hosts(datastore)
        global_techs = _global_tech_signals(datastore)
        js_prefixes = _js_prefix_paths(datastore)
    except Exception:
        hosts, global_techs, js_prefixes = [], set(), []
    if not hosts:
        try:
            progress.finish("discover", "ok", t("taranacak canli host yok", "no live hosts to scan"))
        except Exception:
            pass
        return {"found": 0}

    found = 0
    skipped = 0
    slow = [h for h in hosts if any(host_state(datastore, f"{s}://{h}").slow for s in ("https", "http"))]
    hosts = [h for h in hosts if h not in slow]         # 250 requests of several seconds each
    lock = threading.Lock()

    def _scan_host(host):
        nonlocal found, skipped
        if skip_requested():
            return
        base, catchall, dot_base, scheme, base2, rl_base, rl_dot, home_base = _calibrate(
            host, allow_host=datastore._host_in_scope,
            scheme="http" if getattr(datastore, "host_bases", {}).get(host, "").startswith("http:") else "https")
        # A firewall that refuses made-up names and the start page alike shows nothing.
        if base is None or all(x and x.get("blocked") for x in (base, base2 or base, home_base)):
            with lock:
                skipped += 1
            return
        try:
            cands, techs = _candidates(datastore, host, global_techs, js_prefixes, scheme)
        except Exception:
            log_exception(f"discovery: {host}")
            return

        for p in cands:
            if skip_requested():
                break
            if delay > 0:
                import time
                time.sleep(delay)
            url = f"{scheme}://{host}/{p}"
            sig = _probe_sig(url)
            if _confirmed(sig, base, catchall, dot_base, "/" + p, base2, rl_base, rl_dot, home_base):
                with lock:
                    datastore.add("meta", f"discovery={p}|{url}|{sig['status']}", "discovery")
                    found += 1

    with ThreadPoolExecutor(max_workers=threads) as pool:
        list(as_completed([pool.submit(_scan_host, h) for h in hosts]))

    try:
        _all = len(getattr(datastore, "host_bases", {})) or len(hosts)
        if _all > len(hosts):
            progress.info(t(f"discovery: {_all} canlı hosttan en öncelikli {len(hosts)} tanesi tarandı",
                            f"discovery: the {len(hosts)} most promising of {_all} live hosts were scanned"))
        msg = t(f"{len(hosts)-skipped}/{len(hosts)} host tarandi → {found} icerik bulundu",
                f"{len(hosts)-skipped}/{len(hosts)} hosts scanned → {found} content found")
        if slow:
            msg += t(f" · {len(slow)} host çok yavaş → atlandı", f" · {len(slow)} hosts too slow → skipped")
        progress.finish("discover", "ok", msg)
    except Exception:
        pass
    return {"found": found}
