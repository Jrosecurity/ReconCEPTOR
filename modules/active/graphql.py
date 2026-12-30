
import json
import re
import ssl
import http.client
import threading
from urllib.parse import urlparse
from concurrent.futures import ThreadPoolExecutor
from core import cf_gate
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
        if cf_gate.on() and cf_gate.is_challenge(status, resp.headers) and cf_gate.passed(url, since):
            return _introspect(url, method, timeout)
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
    from modules.active.analyzer import SLOW_TIMEOUT, answers
    from core.normalizer import safe_urlparse

    # GraphQL addresses seen in the JS and in the crawled URLs come before the usual names.
    known = {}
    for v in datastore.get_values("url") + datastore.get_values("meta"):
        if v.startswith("js_live="):
            h, _st, path = (v[8:].split("|") + ["", "", ""])[:3]
        elif v.startswith("http"):
            p = safe_urlparse(v)
            h, path = p.netloc.lower(), p.path
        else:
            continue
        path = path.partition("?")[0].rstrip("/")
        if re.search(r"(?i)/[\w.-]*(?:graphql|gql)[\w.-]*$", path) and not re.search(r"(?i)\.(?:js|css|map|html?|png|svg)$", path):
            if path not in known.setdefault(h, []) and len(known[h]) < 6:
                known[h].append(path)

    def _check(base):
        if skip_requested():
            return
        base = base.rstrip("/")

        how = answers(base, datastore)
        if not how:
            return
        paths = list(dict.fromkeys(known.get(base.partition("://")[2], []) + PATHS))
        if how == 2:
            with ThreadPoolExecutor(max_workers=4) as few:
                ok = list(few.map(lambda p: _post_introspect(base + p, SLOW_TIMEOUT), paths[:4]))
            paths = [p for p, good in zip(paths, ok) if good][:1]
        for path in paths:
            if skip_requested():
                break
            url = base + path
            if how == 2 or _post_introspect(url):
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
