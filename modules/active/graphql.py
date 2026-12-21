
import json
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

PATHS = ["/graphql", "/api/graphql", "/graphql/v1", "/v1/graphql", "/v2/graphql",
         "/query", "/api/gql", "/gql", "/graphql/console", "/graphiql",
         "/playground", "/api/v1/graphql", "/subscriptions", "/index.php?graphql"]

_INTROSPECT = json.dumps({"query": "{__schema{queryType{name}}}"})
_INTROSPECT_GET = "query=%7B__schema%7BqueryType%7Bname%7D%7D%7D"

def _confirm_schema(raw, status):
    if status != 200:
        return False
    try:
        data = json.loads(raw.decode("utf-8", "ignore"))
    except Exception:
        return False
    d = data.get("data") if isinstance(data, dict) else None
    return bool(isinstance(d, dict) and isinstance(d.get("__schema"), dict)
                and d["__schema"].get("queryType"))

def _introspect(url, method="POST", timeout=8):
    conn = None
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
            _auth = _ah4(host)
        except Exception:
            _auth = {}

        if method == "GET":
            sep = "&" if ("?" in path) else "?"
            _gh = dict(_auth)
            _gh.setdefault("User-Agent", "Mozilla/5.0")
            _gh["Accept"] = "application/json"
            conn.request("GET", f"{path}{sep}{_INTROSPECT_GET}", headers=_gh)
        else:
            _ph = dict(_auth)
            _ph.setdefault("User-Agent", "Mozilla/5.0")
            _ph["Content-Type"] = "application/json"
            _ph["Accept"] = "application/json"
            conn.request("POST", path, body=_INTROSPECT, headers=_ph)
        resp = conn.getresponse()
        raw = resp.read(20000)
        status = resp.status
        conn.close()
        return _confirm_schema(raw, status)
    except Exception:
        return False
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

def _post_introspect(url, timeout=8):
    if _introspect(url, "POST", timeout):
        return True
    return _introspect(url, "GET", timeout)

def check_graphql(live_urls, datastore, progress, threads=20, limit=500):
    try:
        progress.section("GraphQL Introspection")
    except Exception:
        pass
    hosts = list(live_urls)[:limit]
    if not hosts:
        try:
            progress.finish("graphql", "skipped", t("canli host yok","no live hosts"))
        except Exception:
            pass
        return {"found": 0, "items": []}

    found = []
    lock = threading.Lock()
    from modules.active.analyzer import _probe_once

    def _check(base):
        if skip_requested():
            return
        base = base.rstrip("/")

        try:
            if _probe_once(base) is None:
                return
        except Exception:
            pass
        for path in PATHS:
            if skip_requested():
                break
            url = base + path
            if _post_introspect(url):
                with lock:
                    found.append(url)
                    datastore.add("meta", f"graphql={url}", "graphql")
                break

    try:
        reset_skip()
        with ThreadPoolExecutor(max_workers=max(4, threads)) as pool:
            list(pool.map(_check, hosts))
    except Exception:
        pass

    try:
        progress.finish("graphql", "ok" if found else "empty",
                        f"{len(found)} " + t("acik introspection","open introspection") if found else t("acik GraphQL yok","no open GraphQL"))
    except Exception:
        pass
    return {"found": len(found), "items": found}
