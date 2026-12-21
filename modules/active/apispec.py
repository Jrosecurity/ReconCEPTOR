from __future__ import annotations

import json
import re
from concurrent.futures import ThreadPoolExecutor, as_completed

from core.http_client import get_text
from core.i18n import t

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
    paths = doc.get("paths")
    if not isinstance(paths, dict):
        return 0
    bases = _base_from_servers(doc, spec_url)
    auth = _auth_label(doc)
    n = 0
    for path, item in paths.items():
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
                for pr in plist:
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

            try:
                datastore.add("meta",
                              f"openapi_op={_san(verb)}|{_san(path)}|{pstr}|{_san(auth)}|{_san(spec_url)}",
                              "apispec")
                n += 1
            except Exception:
                pass
    return n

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
    lock_obj = None
    try:
        import threading
        lock_obj = threading.Lock()
    except Exception:
        pass

    def _inc(counter, k):
        if lock_obj:
            with lock_obj:
                counter[0] += k
        else:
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
            _inc(total_ops, ops)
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

    msg_parts = []
    if specs_found[0]:
        msg_parts.append(t(f"{specs_found[0]} spec · {total_ops[0]} endpoint",
                           f"{specs_found[0]} spec · {total_ops[0]} endpoints"))
    if oidc_found[0]:
        msg_parts.append(t(f"{oidc_found[0]} OIDC · {total_oidc[0]} alan",
                           f"{oidc_found[0]} OIDC · {total_oidc[0]} fields"))
    msg = " | ".join(msg_parts) if msg_parts else t("bulgu yok", "no findings")
    try:
        progress.finish("apispec", "ok" if msg_parts else "empty", msg)
    except Exception:
        pass
    return {"openapi_ops": total_ops[0], "oidc_fields": total_oidc[0], "specs": specs_found[0]}
