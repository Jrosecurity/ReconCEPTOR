from __future__ import annotations

import json
import re
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed

from core.http_client import get_text
from core.i18n import t
from core.logger import log_exception
from core.normalizer import origin_of, safe_host
from core.url_constructor import FILL_ID, changes_state, destructive, fill_placeholders

try:
    from core.runner import skip_requested, reset_skip
except Exception:
    def skip_requested():
        return False
    def reset_skip():
        pass

try:
    import yaml
    _HAS_YAML = True
except Exception:
    _HAS_YAML = False

_OPENAPI_PATHS = (
    "/openapi.json", "/swagger.json", "/v2/api-docs", "/v3/api-docs",
    "/swagger/v1/swagger.json", "/api-docs", "/api/swagger.json",
    "/openapi.yaml", "/swagger.yaml", "/api/openapi.json",
)

_OIDC_PATHS = (
    "/.well-known/openid-configuration",
    "/.well-known/oauth-authorization-server",
)

_SPEC_URL = re.compile(r"(?i)/(?:[\w.-]*(?:swagger|openapi)[\w.-]*\.(?:json|ya?ml)|(?:v\d+/)?api-docs(?:/[\w.-]+)?|openapi)$")

_HTTP_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")

def _san(s) -> str:
    if s is None:
        return ""
    return str(s).replace("|", "¦").replace("\n", " ").replace("\r", " ").strip()

def _try_parse_doc(text: str):
    if not text:
        return None

    if text[:1] == "﻿":
        text = text[1:]
    t2 = text.lstrip()

    if t2[:1] in "{[":
        try:
            d = json.loads(text)
            return d if isinstance(d, dict) else None
        except Exception:
            pass

    if _HAS_YAML:
        try:
            d = yaml.safe_load(text)
            return d if isinstance(d, dict) else None
        except Exception:
            return None
    return None

def _is_openapi(doc) -> bool:
    if not isinstance(doc, dict):
        return False
    has_ver = isinstance(doc.get("openapi"), str) or isinstance(doc.get("swagger"), str)
    has_paths = isinstance(doc.get("paths"), dict)
    return has_ver and has_paths

def _base_from_servers(doc, spec_url: str):
    bases = []

    _so = re.match(r"^(https?://[^/]+)", spec_url or "")
    spec_origin = _so.group(1) if _so else None
    servers = doc.get("servers")
    if isinstance(servers, list):
        for s in servers:
            if isinstance(s, dict):
                u = s.get("url")
                if isinstance(u, str) and u.strip():
                    uu = u.strip()
                    if uu.startswith(("http://", "https://")):
                        bases.append(uu)
                    elif spec_origin:

                        bases.append(spec_origin + (uu if uu.startswith("/") else "/" + uu))

    host = doc.get("host")
    if isinstance(host, str) and host.strip():
        base_path = doc.get("basePath") if isinstance(doc.get("basePath"), str) else ""
        schemes = doc.get("schemes") if isinstance(doc.get("schemes"), list) else ["https"]
        for sc in schemes:
            if isinstance(sc, str):
                bases.append(f"{sc}://{host}{base_path}")
    if not bases:

        m = re.match(r"^(https?://[^/]+)", spec_url or "")
        if m:
            bases.append(m.group(1))

    seen, out = set(), []
    for b in bases:
        if b not in seen:
            seen.add(b)
            out.append(b)
    return out

def _resolve_url(base: str, path: str) -> str | None:
    if not isinstance(path, str) or not path:
        return None
    if path.startswith(("http://", "https://")):
        return path
    bm = re.match(r"^(https?://[^/]+)(/.*)?$", base or "")
    if not bm:
        return None
    origin = bm.group(1)

    _hostpart = origin.split("://", 1)[-1]
    if any(c in _hostpart for c in "{}$"):
        return None
    bpath = (bm.group(2) or "").rstrip("/")
    p = path if path.startswith("/") else "/" + path
    return origin + bpath + p

def _auth_label(doc) -> str:
    schemes = {}
    comp = doc.get("components")
    if isinstance(comp, dict) and isinstance(comp.get("securitySchemes"), dict):
        schemes = comp["securitySchemes"]
    elif isinstance(doc.get("securityDefinitions"), dict):
        schemes = doc["securityDefinitions"]
    labels = []
    for _, sc in schemes.items():
        if isinstance(sc, dict):
            typ = sc.get("type")
            sch = sc.get("scheme")
            if typ == "http" and isinstance(sch, str):
                labels.append(sch.lower())
            elif isinstance(typ, str):
                labels.append(typ.lower())

    out, seen = [], set()
    for l in labels:
        if l not in seen:
            seen.add(l)
            out.append(l)
    return ",".join(out[:4])

def _parse_openapi(doc, spec_url, datastore, scope_host_fn):
    """Adds URLs and parameters; returns the operations: (VERB, path, parameters, auth, address or None)."""
    paths = doc.get("paths")
    if not isinstance(paths, dict):
        return []
    bases = _base_from_servers(doc, spec_url)
    auth = _auth_label(doc)
    out = []

    def _deref(x):
        """{"$ref": "#/components/parameters/Tid"} -> the parameter itself"""
        for _ in range(5):
            ref = x.get("$ref") if isinstance(x, dict) else None
            if not isinstance(ref, str) or not ref.startswith("#/"):
                return x
            x = doc
            for key in ref[2:].split("/"):
                x = x.get(key.replace("~1", "/").replace("~0", "~")) if isinstance(x, dict) else None
        return x
    for path, item in paths.items():
        item = _deref(item)
        if not isinstance(path, str) or not isinstance(item, dict):
            continue
        for method, op in item.items():
            if not isinstance(method, str) or method.lower() not in _HTTP_METHODS:
                continue
            if not isinstance(op, dict) and op is not None:
                continue
            verb = method.upper()

            pnames = []
            param_sources = []
            if isinstance(op, dict) and isinstance(op.get("parameters"), list):
                param_sources.append(op["parameters"])
            if isinstance(item.get("parameters"), list):
                param_sources.append(item["parameters"])
            has_body = isinstance(op, dict) and isinstance(op.get("requestBody"), dict)
            for plist in param_sources:
                for pr in map(_deref, plist):
                    if isinstance(pr, dict) and isinstance(pr.get("name"), str):
                        pnames.append(pr["name"])

            seen, pn = set(), []
            for x in pnames:
                if x not in seen:
                    seen.add(x)
                    pn.append(x)
            pstr = ",".join(_san(x) for x in pn[:12])
            if has_body:
                pstr = (pstr + ",<body>") if pstr else "<body>"

            full_url = None
            for b in bases:
                u = _resolve_url(b, path)
                if u:
                    if full_url is None:
                        full_url = u

                    try:
                        datastore.add("url", u, "apispec")
                    except Exception:
                        pass

                    for pname in pn[:12]:
                        try:
                            datastore.add("parameter", pname, "apispec")
                        except Exception:
                            pass

            own = [u for u in (_resolve_url(b, path) for b in bases) if u and scope_host_fn(safe_host(u))]
            out.append((verb, path, pstr, auth, own[0] if own else None))
    return out

def _check_ops(ops, datastore, threads, cap=300):
    """{index: state} of the documented operations, by the rule of the JS endpoints: "live:200", "dead", "same".
    Only GET is sent, and only to addresses whose name does not say that they change something."""
    from modules.active.analyzer import _probe_once, _probe_sig
    from modules.active.live_judge import Judge, hosts_of
    judge = Judge(lambda u, **k: _probe_sig(u, allow_host=datastore._host_in_scope, **k), lambda u, **k: _probe_once(u, **k),
                  hosts_of(datastore))
    todo = []
    for i, (verb, _path, _params, _auth, url) in enumerate(ops):
        filled = fill_placeholders(url) if url and verb == "GET" else ""
        if filled and not changes_state(filled) and not destructive(filled):
            todo.append((i, filled))

    def _state(job):
        if skip_requested():
            return ""
        base = origin_of(job[1])
        path = job[1][len(base):] or "/"
        sig = judge.ask(base, path)
        kind = judge.verdict(base, path, sig)
        if kind == "live":
            return f"live:{sig.get('orig_status') or sig.get('status')}"
        if kind == "dead" and (FILL_ID in path or judge.own_404(base, path, sig)):
            return ""               # "no such object" says nothing about the route
        return kind if kind in ("dead", "same") else ""
    with ThreadPoolExecutor(max_workers=max(1, min(threads, 16))) as pool:
        return {i: s for (i, _u), s in zip(todo[:cap], pool.map(_state, todo[:cap])) if s}

def _parse_oidc(doc, cfg_url, datastore, scope_host_fn):
    issuer = doc.get("issuer")
    if not (isinstance(issuer, str) or isinstance(doc.get("authorization_endpoint"), str)):
        return 0
    iss = _san(issuer) if isinstance(issuer, str) else _san(cfg_url)
    n = 0

    def _emit(field, value):
        nonlocal n
        try:
            datastore.add("meta", f"auth_surface={_san(field)}|{_san(value)}|{iss}", "apispec")
            n += 1
        except Exception:
            pass

    _endpoint_fields = (
        "authorization_endpoint", "token_endpoint", "userinfo_endpoint",
        "registration_endpoint", "jwks_uri", "introspection_endpoint",
        "revocation_endpoint", "end_session_endpoint", "device_authorization_endpoint",
    )
    for f in _endpoint_fields:
        v = doc.get(f)
        if isinstance(v, str) and v.strip():
            _emit(f, v.strip())

            m = re.match(r"^https?://([^/:]+)", v.strip())
            if m:
                host = m.group(1).lower()
                try:
                    if scope_host_fn(host):
                        datastore.add("subdomain", host, "apispec")
                except Exception:
                    pass

    for f in ("scopes_supported", "grant_types_supported", "response_types_supported",
              "token_endpoint_auth_methods_supported", "code_challenge_methods_supported"):
        v = doc.get(f)
        if isinstance(v, list) and v:
            vals = ",".join(_san(x) for x in v[:20] if isinstance(x, (str, int)))
            if vals:
                _emit(f, vals)
    return n

def check_apispec(live_urls, datastore, progress, threads=8, domain=None):
    try:
        reset_skip()
    except Exception:
        pass

    def _scope_host(host):
        try:
            return bool(datastore._host_in_scope(host))
        except Exception:
            return False

    host_roots = []
    seen_roots = set()
    for u in (live_urls or []):
        m = re.match(r"^(https?://[^/]+)", u or "")
        if not m:
            continue
        root = m.group(1)
        hm = re.match(r"^https?://([^/:]+)", root)
        if not hm:
            continue
        if not _scope_host(hm.group(1).lower()):
            continue
        if root not in seen_roots:
            seen_roots.add(root)
            host_roots.append(root)

    spec_urls = []
    seen_spec = set()

    def _add_spec(u):
        if u and u not in seen_spec:
            seen_spec.add(u)
            spec_urls.append(u)

    try:
        for e in datastore.get_all("meta"):
            v = e.get("value", "") if isinstance(e, dict) else ""
            if v.startswith("exposure="):
                body = v.split("=", 1)[1]
                typ, _, url = body.partition("|")
                if typ in ("swagger", "openapi", "apidocs-v2", "apidocs-v3") and url:
                    _add_spec(url)
    except Exception:
        pass

    for root in host_roots[:50]:
        for p in _OPENAPI_PATHS:
            _add_spec(root + p)
    if len(host_roots) > 50:
        progress.info(t(f"apispec: {len(host_roots)} hosttan en öncelikli 50 tanesinde tüm spec adları denenecek",
                        f"apispec: all names of specs are tried on the 50 most promising of {len(host_roots)} hosts"))
    for u in datastore.get_values("url"):           # a spec with a name of its own that a crawler or an archive knows
        if _SPEC_URL.search(u.partition("?")[0]) and _scope_host(safe_host(u)) and len(spec_urls) < 1000:
            _add_spec(u)

    oidc_urls = []
    seen_oidc = set()
    for root in host_roots[:50]:
        for p in _OIDC_PATHS:
            if root + p not in seen_oidc:
                seen_oidc.add(root + p)
                oidc_urls.append(root + p)

    if not spec_urls and not oidc_urls:
        return {"openapi_ops": 0, "oidc_fields": 0, "specs": 0}

    try:
        progress.section(t("API Spec / OIDC Parse", "API Spec / OIDC Parse"))
        progress.start("apispec")
    except Exception:
        pass

    total_ops = [0]
    total_oidc = [0]
    specs_found = [0]
    oidc_found = [0]
    all_ops, lock_obj = [], threading.Lock()

    def _inc(counter, k):
        with lock_obj:
            counter[0] += k

    def _do_openapi(url):
        if skip_requested():
            return
        txt = get_text(url, timeout=12)
        if not txt:
            return
        doc = _try_parse_doc(txt)
        if not _is_openapi(doc):
            return
        ops = _parse_openapi(doc, url, datastore, _scope_host)
        if ops:
            with lock_obj:
                all_ops.extend((*op, url) for op in ops)
            _inc(specs_found, 1)

    def _do_oidc(url):
        if skip_requested():
            return
        txt = get_text(url, timeout=10)
        if not txt:
            return
        doc = _try_parse_doc(txt)
        if not isinstance(doc, dict):
            return
        fields = _parse_oidc(doc, url, datastore, _scope_host)
        if fields:
            _inc(total_oidc, fields)
            _inc(oidc_found, 1)

    try:
        with ThreadPoolExecutor(max_workers=max(1, min(threads, 16))) as ex:
            futs = []
            for u in spec_urls:
                if skip_requested():
                    break
                futs.append(ex.submit(_do_openapi, u))
            for u in oidc_urls:
                if skip_requested():
                    break
                futs.append(ex.submit(_do_oidc, u))
            for f in as_completed(futs):
                try:
                    f.result()
                except Exception:
                    pass
    except Exception:
        pass

    states = {}
    try:
        states = _check_ops([op[:5] for op in all_ops], datastore, threads)
    except Exception:
        log_exception("apispec: the documented endpoints could not be checked")
    for i, (verb, path, pstr, auth, _url, spec_url) in enumerate(all_ops):
        datastore.add("meta", f"openapi_op={_san(verb)}|{_san(path)}|{pstr}|{_san(auth)}|{_san(spec_url)}"
                              + (f"|{states[i]}" if i in states else ""), "apispec")
    total_ops[0] = len(all_ops)

    msg_parts = []
    if specs_found[0]:
        _nlive = sum(s.startswith("live") for s in states.values())
        msg_parts.append(t(f"{specs_found[0]} spec · {total_ops[0]} endpoint ({_nlive} canlı doğrulandı)",
                           f"{specs_found[0]} spec · {total_ops[0]} endpoints ({_nlive} verified live)"))
    if oidc_found[0]:
        msg_parts.append(t(f"{oidc_found[0]} OIDC · {total_oidc[0]} alan",
                           f"{oidc_found[0]} OIDC · {total_oidc[0]} fields"))
    msg = " | ".join(msg_parts) if msg_parts else t("bulgu yok", "no findings")
    try:
        progress.finish("apispec", "ok" if msg_parts else "empty", msg)
    except Exception:
        pass
    return {"openapi_ops": total_ops[0], "oidc_fields": total_oidc[0], "specs": specs_found[0]}
