
import json
import re
import time
import urllib.request
import urllib.error
import urllib.parse
from core.i18n import t

_PM_BASE = "https://www.postman.com"
_PM_PROXY = _PM_BASE + "/_api/ws/proxy"
_PM_COLLECTION = _PM_BASE + "/_api/collection/"
_PM_WORKSPACE = _PM_BASE + "/_api/workspace/"

_PM_HEADERS = {
    "Content-Type": "application/json",
    "Accept": "application/json",
    "X-App-Version": "11.0.0",
    "X-Entity-Team-Id": "0",
    "Origin": _PM_BASE,
    "Referer": _PM_BASE + "/search",
    "User-Agent": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                   "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"),
}

_SEARCH_SIZE = 100
_MAX_COLLECTIONS = 40
_MAX_WS_EXPAND = 12
_MAX_ITEM_DEPTH = 8
_REQ_TIMEOUT = 15
_REQ_RETRIES = 2
_FETCH_DELAY = 0.15

_SECRET_HEADERS = {
    "authorization", "x-api-key", "x-apikey", "api-key", "apikey",
    "x-auth-token", "x-access-token", "access-token", "token", "x-token",
    "private-token", "x-private-token", "x-secret", "x-secret-key",
    "x-amz-security-token", "x-functions-key", "x-goog-api-key", "auth-token",
    "x-session-token", "session-token", "x-csrf-token", "x-xsrf-token",
    "proxy-authorization", "x-app-token", "x-refresh-token",
}

_SECRET_WORDS = frozenset({
    "secret", "secrets", "token", "tokens", "password", "passwd", "pwd",
    "bearer", "apikey", "apisecret", "apitoken", "accesstoken", "refreshtoken",
    "idtoken", "privatekey", "clientsecret", "consumersecret", "consumerkey",
    "authtoken", "sessiontoken", "sessionid", "accesskey", "secretkey", "authkey",
    "credential", "credentials", "signature", "jwt", "oauth", "authorization",
    "clienttoken", "xapikey", "apikeysecret",
})

_SECRET_SUFFIX_WORDS = frozenset({
    "key", "secret", "token", "password", "auth", "apikey", "pwd",
    "credential", "credentials", "signature",
})

def _split_key_words(k: str) -> list:
    words = []
    for p in re.split(r"[^A-Za-z0-9]+", k):
        if p:
            words += re.findall(r"[A-Z]+(?![a-z])|[A-Z][a-z]+|[a-z]+|[0-9]+", p) or [p]
    return [w.lower() for w in words if w]

def _key_is_secret(k) -> bool:
    if not isinstance(k, str) or not k:
        return False
    norm = re.sub(r"[^a-z0-9]", "", k.lower())
    if norm in _SECRET_WORDS:
        return True
    words = _split_key_words(k)
    if not words:
        return False
    if any(w in _SECRET_WORDS for w in words):
        return True

    return len(words) >= 2 and words[-1] in _SECRET_SUFFIX_WORDS

_TEMPLATE_RE = re.compile(r"\{\{\s*([A-Za-z0-9_\-.]+)\s*\}\}")

_PLACEHOLDER_RE = re.compile(
    r"(?i)^"
    r"(?:(?:your|my|the|a|an|some|insert|replace|paste|enter|put|add|type|provide|set|use)"
    r"[_\-\s]?)*"
    r"(?:api[_\-]?key|apikey|access[_\-]?token|access[_\-]?key|refresh[_\-]?token|"
    r"client[_\-]?(?:id|secret)|bearer|token|secret|password|passwd|pwd|username|user|"
    r"key|value|example|sample|placeholder|changeme|dummy|test|foo|bar|foobar|lorem|"
    r"xxx+|todo|tbd|redacted|none|null|nil|string|abc123|123456)"
    r"(?:[_\-\s]?(?:here|value|goes[_\-]?here|string|xxx+))*$"
)
_ANGLE_PLACEHOLDER_RE = re.compile(r"^<[^>]*>$")

_INSTR_PH_RE = re.compile(
    r"(?i)^(your|my|the|insert|replace|change|paste|enter|set|put|add|use|provide|type|fill|"
    r"generate|create)[_\-\s].{0,48}?"
    r"(key|token|secret|pass(?:word)?|value|here|credentials?|id)s?$")

def _norm_host(host: str) -> str:
    if not host:
        return ""
    host = host.strip().lower().rstrip(".").lstrip("*.")
    host = host.split("/")[0].split("?")[0].split("@")[-1].split(":")[0]
    return host

def _host_in_scope(host: str, domain: str) -> str | None:
    h = _norm_host(host)
    if not h:
        return None
    d = (domain or "").strip().lower().rstrip(".")
    if not d:
        return None
    if h == d or h.endswith("." + d):

        if re.match(r"^([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$", h):
            return h
    return None

def _is_placeholder(v: str) -> bool:
    if not v:
        return True
    s = v.strip()

    _low = s.lower()
    for _pfx in ("bearer ", "basic ", "token ", "apikey ", "api-key ", "x-api-key "):
        if _low.startswith(_pfx):
            s = s[len(_pfx):].strip()
            break
    if "{{" in s or "}}" in s:
        return True
    if _ANGLE_PLACEHOLDER_RE.match(s):
        return True
    if _PLACEHOLDER_RE.match(s):
        return True
    if _INSTR_PH_RE.match(s):
        return True

    core = re.sub(r"[\s_\-.*]", "", s)
    if not core:
        return True
    if len(set(core)) <= 1:
        return True
    return False

def _looks_secretish(v: str) -> bool:
    s = (v or "").strip()
    if len(s) < 8 or len(s) > 4096:
        return False
    if _is_placeholder(s):
        return False

    if s.isalpha() and len(s) < 16:
        return False

    has_digit = bool(re.search(r"[0-9]", s))
    has_mixed_case = bool(re.search(r"[A-Z]", s)) and bool(re.search(r"[a-z]", s))
    has_special = bool(re.search(r"[._\-/+=]", s))
    if has_digit or has_mixed_case or has_special:
        return True

    return len(s) >= 24

def _sanitize_label(s: str) -> str:
    s = (s or "").replace(":", "-").replace("|", "-").replace("\n", " ").strip()
    s = re.sub(r"\s+", " ", s)
    return s[:80] or "postman"

def _clean_secret_value(v: str) -> str:
    return (v or "").replace("\n", " ").replace("\r", " ").strip()[:400]

def _resolve_templates(s: str, varmap: dict) -> str:
    if not s or "{{" not in s:
        return s or ""

    def _sub(m):
        k = m.group(1)
        val = varmap.get(k) or varmap.get(k.lower())
        return val if isinstance(val, str) and val else m.group(0)

    out = s
    for _ in range(2):
        new = _TEMPLATE_RE.sub(_sub, out)
        if new == out:
            break
        out = new
    return out

def _url_to_str(url_field, varmap: dict) -> str:
    if isinstance(url_field, str):
        return _resolve_templates(url_field, varmap)
    if not isinstance(url_field, dict):
        return ""
    raw = url_field.get("raw")
    if isinstance(raw, str) and raw:
        return _resolve_templates(raw, varmap)

    proto = url_field.get("protocol") if isinstance(url_field.get("protocol"), str) else "https"
    host = url_field.get("host")
    if isinstance(host, list):
        host = ".".join(str(x) for x in host if isinstance(x, (str, int)))
    elif not isinstance(host, str):
        host = ""
    path = url_field.get("path")
    if isinstance(path, list):
        path = "/".join(str(x) for x in path if isinstance(x, (str, int)))
    elif not isinstance(path, str):
        path = ""
    if not host:
        return ""
    built = f"{proto}://{host}"
    if path:
        built += "/" + path.lstrip("/")
    return _resolve_templates(built, varmap)

def _host_of_url(u: str) -> str:
    if not u or "{{" in u:
        return ""
    m = re.match(r"^\s*[a-zA-Z][a-zA-Z0-9+.\-]*://([^/?#]+)", u)
    if m:
        return _norm_host(m.group(1))

    m = re.match(r"^\s*([a-zA-Z0-9.\-]+\.[a-zA-Z]{2,})(?:[:/?#]|$)", u)
    return _norm_host(m.group(1)) if m else ""

def _pm_request(url: str, body: bytes | None = None):
    last_status = None
    for attempt in range(_REQ_RETRIES + 1):
        try:
            req = urllib.request.Request(url, data=body, headers=_PM_HEADERS,
                                         method=("POST" if body is not None else "GET"))
            with urllib.request.urlopen(req, timeout=_REQ_TIMEOUT) as resp:
                data = resp.read(8 * 1024 * 1024)
            if not data:
                return None
            try:
                return json.loads(data.decode("utf-8", "replace"))
            except (ValueError, UnicodeDecodeError):
                return None
        except urllib.error.HTTPError as e:
            last_status = e.code

            if e.code in (429, 503):
                time.sleep(1.0 + attempt)
                continue
            return None
        except (urllib.error.URLError, TimeoutError, OSError, ValueError):
            if attempt < _REQ_RETRIES:
                time.sleep(0.5 + attempt)
                continue
            return None
    _ = last_status
    return None

def _search(query: str):
    payload = {
        "service": "search",
        "method": "POST",
        "path": "/search-all",
        "body": {
            "queryIndices": ["collaboration.workspace", "runtime.collection"],
            "queryText": query,
            "size": _SEARCH_SIZE,
            "from": 0,
            "domain": "public",
        },
    }
    try:
        body = json.dumps(payload).encode("utf-8")
    except (TypeError, ValueError):
        return []
    resp = _pm_request(_PM_PROXY, body=body)
    if not isinstance(resp, dict):
        return None
    data = resp.get("data")

    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        hits = []
        for key in ("workspace", "collection", "request", "api", "apiDefinition"):
            v = data.get(key)
            if isinstance(v, list):
                hits.extend(v)
        return hits
    return []

def _build_varmap(*var_lists) -> dict:
    vm = {}
    for vlist in var_lists:
        if not isinstance(vlist, list):
            continue
        for v in vlist:
            if not isinstance(v, dict):
                continue
            k = v.get("key")
            val = v.get("value")
            if isinstance(k, str) and k and isinstance(val, (str, int, float, bool)):
                vm[k] = str(val)
    return vm

_AUTH_SECRET_KEYS = {
    "bearer":   {"token"},
    "basic":    {"password", "username"},
    "apikey":   {"value"},
    "oauth1":   {"consumersecret", "consumerkey", "token", "tokensecret", "verifier"},
    "oauth2":   {"accesstoken", "refreshtoken"},
    "awsv4":    {"secretkey", "accesskey", "sessiontoken"},
    "digest":   {"password"},
    "ntlm":     {"password"},
    "hawk":     {"authkey"},
    "edgegrid": {"clienttoken", "accesstoken", "clientsecret"},
    "jwt":      {"secret", "privatekey", "token"},
}

def _extract_auth_secrets(auth, where: str, out_secrets, coll: str):
    if not isinstance(auth, dict):
        return
    atype = auth.get("type")
    if not isinstance(atype, str) or not atype:
        return
    atype_l = atype.lower()
    fields = auth.get(atype)
    pairs = []
    if isinstance(fields, list):
        for f in fields:
            if isinstance(f, dict):
                k, val = f.get("key"), f.get("value")
                if isinstance(k, str) and isinstance(val, (str, int, float)):
                    pairs.append((k, str(val)))
    elif isinstance(fields, dict):
        for k, val in fields.items():
            if isinstance(k, str) and isinstance(val, (str, int, float)):
                pairs.append((k, str(val)))
    allowed = _AUTH_SECRET_KEYS.get(atype_l)
    for k, val in pairs:
        knorm = re.sub(r"[^a-z0-9]", "", k.lower())

        is_secret_field = (knorm in allowed) if allowed is not None else _key_is_secret(k)
        if not is_secret_field:
            continue
        if _is_placeholder(val) or len(val.strip()) < 6:
            continue
        label = _sanitize_label(f"postman[{coll}] {where}.{atype_l}.{k}")
        out_secrets.add(f"secret:{label}:{_clean_secret_value(val)}")

class _AuthSink:
    def __init__(self, lst):
        self._lst = lst

    def add(self, item):
        self._lst.append(item)

def _extract_from_request(item: dict, domain: str, varmap: dict,
                          coll: str, out_urls: set, out_subs: set,
                          req_secrets: list):
    req = item.get("request")
    if isinstance(req, str):
        req = {"url": req}
    if not isinstance(req, dict):
        return
    u = _url_to_str(req.get("url"), varmap)
    host = _host_of_url(u)
    in_scope_host = _host_in_scope(host, domain) if host else None

    if in_scope_host:
        out_subs.add(in_scope_host)

        clean_u = u.strip()
        if len(clean_u) <= 2048:
            out_urls.add(clean_u)

        _extract_auth_secrets(req.get("auth"), "req", _AuthSink(req_secrets), coll)

        hdrs = req.get("header")
        if isinstance(hdrs, list):
            for h in hdrs:
                if not isinstance(h, dict):
                    continue
                hk, hv = h.get("key"), h.get("value")
                if not (isinstance(hk, str) and isinstance(hv, (str, int, float))):
                    continue
                if h.get("disabled") is True:
                    continue
                hv = str(hv)
                if hk.strip().lower() in _SECRET_HEADERS and not _is_placeholder(hv) \
                        and len(hv.strip()) >= 6:
                    label = _sanitize_label(f"postman[{coll}] hdr.{hk}")
                    req_secrets.append(f"secret:{label}:{_clean_secret_value(hv)}")

        urlf = req.get("url")
        if isinstance(urlf, dict) and isinstance(urlf.get("query"), list):
            for q in urlf["query"]:
                if not isinstance(q, dict):
                    continue
                qk, qv = q.get("key"), q.get("value")
                if not (isinstance(qk, str) and isinstance(qv, (str, int, float))):
                    continue
                if q.get("disabled") is True:
                    continue
                qv = _resolve_templates(str(qv), varmap)
                if _key_is_secret(qk) and not _is_placeholder(qv) \
                        and len(qv.strip()) >= 8 and _looks_secretish(qv):
                    label = _sanitize_label(f"postman[{coll}] query.{qk}")
                    req_secrets.append(f"secret:{label}:{_clean_secret_value(qv)}")

        _extract_body_secrets(req.get("body"), varmap, coll, req_secrets)

def _walk_json_secrets(obj, depth, coll, out, where):
    if depth > 6:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, (dict, list)):
                _walk_json_secrets(v, depth + 1, coll, out, where)
            elif isinstance(v, (str, int, float)) and isinstance(k, str):
                sv = str(v)
                if _key_is_secret(k) and not _is_placeholder(sv) and _looks_secretish(sv):
                    label = _sanitize_label(f"postman[{coll}] {where}.{k}")
                    out.append(f"secret:{label}:{_clean_secret_value(sv)}")
    elif isinstance(obj, list):
        for it in obj[:200]:
            if isinstance(it, (dict, list)):
                _walk_json_secrets(it, depth + 1, coll, out, where)

def _extract_body_secrets(body, varmap: dict, coll: str, req_secrets: list):
    if not isinstance(body, dict):
        return
    mode = body.get("mode")
    if mode == "raw":
        raw = body.get("raw")
        if not isinstance(raw, str) or not raw.strip():
            return
        raw = _resolve_templates(raw, varmap)
        try:
            parsed = json.loads(raw)
        except (ValueError, TypeError):
            return
        _walk_json_secrets(parsed, 0, coll, req_secrets, "body")
    elif mode in ("urlencoded", "formdata"):
        arr = body.get(mode)
        if not isinstance(arr, list):
            return
        for f in arr:
            if not isinstance(f, dict) or f.get("disabled") is True:
                continue
            k, val = f.get("key"), f.get("value")
            if not (isinstance(k, str) and isinstance(val, (str, int, float))):
                continue
            sv = _resolve_templates(str(val), varmap)
            if _key_is_secret(k) and not _is_placeholder(sv) and len(sv.strip()) >= 8 \
                    and _looks_secretish(sv):
                label = _sanitize_label(f"postman[{coll}] body.{k}")
                req_secrets.append(f"secret:{label}:{_clean_secret_value(sv)}")

def _walk_items(items, depth, domain, varmap, coll, out_urls, out_subs, req_secrets):
    if depth > _MAX_ITEM_DEPTH or not isinstance(items, list):
        return
    for it in items:
        if not isinstance(it, dict):
            continue
        if isinstance(it.get("item"), list):
            _walk_items(it["item"], depth + 1, domain, varmap, coll,
                        out_urls, out_subs, req_secrets)
        if "request" in it:
            _extract_from_request(it, domain, varmap, coll, out_urls, out_subs, req_secrets)

def _parse_collection(cobj: dict, domain: str, out_urls: set, out_subs: set,
                      out_secrets: set, extra_vars: dict = None):

    coll_schema = None
    if isinstance(cobj.get("collection"), dict):
        coll_schema = cobj["collection"]
    elif isinstance(cobj, dict) and (isinstance(cobj.get("item"), list)
                                     or isinstance(cobj.get("variables"), list)
                                     or isinstance(cobj.get("variable"), list)
                                     or "order" in cobj or "folders_order" in cobj):
        coll_schema = cobj
    if not isinstance(coll_schema, dict):
        return {}

    info = coll_schema.get("info") if isinstance(coll_schema.get("info"), dict) else {}
    coll_name = ""
    for src in (info.get("name"), coll_schema.get("name"), cobj.get("name")):
        if isinstance(src, str) and src.strip():
            coll_name = src.strip()[:60]
            break
    coll_name = _sanitize_label(coll_name or "collection")

    var_sources = (coll_schema.get("variable"), coll_schema.get("variables"),
                   cobj.get("variable"), cobj.get("variables"))
    varmap = _build_varmap(*var_sources)
    if extra_vars:
        merged = dict(extra_vars); merged.update(varmap); varmap = merged

    local_urls, local_subs, req_secrets = set(), set(), []
    _walk_items(coll_schema.get("item"), 0, domain, varmap, coll_name,
                local_urls, local_subs, req_secrets)

    var_in_scope = False
    for vlist in var_sources:
        if not isinstance(vlist, list):
            continue
        for v in vlist:
            if not isinstance(v, dict):
                continue
            val = v.get("value")
            if not isinstance(val, (str, int, float)):
                continue
            rv = _resolve_templates(str(val), varmap)
            vhost = _host_of_url(rv)
            if vhost and _host_in_scope(vhost, domain):
                local_subs.add(_host_in_scope(vhost, domain))
                var_in_scope = True
                if rv.strip().startswith(("http://", "https://")) and len(rv) <= 2048:
                    local_urls.add(rv.strip())

    coll_in_scope = bool(local_urls) or var_in_scope

    out_urls |= local_urls
    out_subs |= local_subs
    for s in req_secrets:
        out_secrets.add(s)

    if coll_in_scope:
        auth_sink = set()
        _extract_auth_secrets(coll_schema.get("auth"), "coll", auth_sink, coll_name)
        out_secrets |= auth_sink

        for vlist in var_sources:
            if not isinstance(vlist, list):
                continue
            for v in vlist:
                if not isinstance(v, dict):
                    continue
                k, val = v.get("key"), v.get("value")
                if not (isinstance(k, str) and isinstance(val, (str, int, float))):
                    continue
                val = str(val)
                if _key_is_secret(k) and _looks_secretish(val):
                    label = _sanitize_label(f"postman[{coll_name}] var.{k}")
                    out_secrets.add(f"secret:{label}:{_clean_secret_value(val)}")
    return varmap

def _doc_id(obj):
    if not isinstance(obj, dict):
        return None
    for key in ("uid", "id"):
        v = obj.get(key)
        if isinstance(v, (str, int)) and str(v).strip():
            return str(v).strip()
    return None

def _collect_ids(hits: list, coll_ids: list, ws_ids: list, seen: set, req_hits: list = None):
    for h in hits:
        if not isinstance(h, dict):
            continue
        doc = h.get("document")
        if not isinstance(doc, dict):
            continue
        dtype = doc.get("documentType") or doc.get("entityType")
        if dtype == "collection":
            cid = _doc_id(doc)
            if cid and cid not in seen:
                seen.add(cid); coll_ids.append(cid)
        elif dtype == "workspace":
            wid = _doc_id(doc)
            if wid and wid not in seen:
                seen.add(wid); ws_ids.append(wid)
        elif dtype == "request":
            cid = _doc_id(doc.get("collection"))
            if cid and cid not in seen:
                seen.add(cid); coll_ids.append(cid)

            if req_hits is not None and len(req_hits) < 2000:
                u = doc.get("url")
                if isinstance(u, str) and u.strip():
                    req_hits.append((u.strip(), cid))

def _expand_workspaces(ws_ids: list, coll_ids: list, seen: set):
    for wid in ws_ids[:_MAX_WS_EXPAND]:
        if len(coll_ids) >= _MAX_COLLECTIONS:
            break
        resp = _pm_request(_PM_WORKSPACE + urllib.parse.quote(wid, safe=""))
        time.sleep(_FETCH_DELAY)
        if not isinstance(resp, dict):
            continue
        data = resp.get("data") if isinstance(resp.get("data"), dict) else resp
        if not isinstance(data, dict):
            continue

        colls = []
        _top = data.get("collections")
        if isinstance(_top, list):
            colls.extend(_top)
        _deps = data.get("dependencies")
        if isinstance(_deps, dict) and isinstance(_deps.get("collections"), list):
            colls.extend(_deps["collections"])
        if not colls:
            continue
        for c in colls:
            cid = None
            if isinstance(c, dict):
                for key in ("uid", "id"):
                    v = c.get(key)
                    if isinstance(v, (str, int)) and str(v).strip():
                        cid = str(v).strip()
                        break
            elif isinstance(c, (str, int)):
                cid = str(c).strip()
            if cid and cid not in seen:
                seen.add(cid)
                coll_ids.append(cid)
                if len(coll_ids) >= _MAX_COLLECTIONS:
                    break

def module_postman(domain: str) -> dict:
    domain = (domain or "").strip().lower().rstrip(".")
    if not domain or "." not in domain:
        return {"status": "empty", "values": []}

    queries = [domain]
    label = domain.split(".")[0]
    _stop = {"api", "app", "www", "mail", "dev", "test", "stage", "staging", "admin",
             "web", "cdn", "static", "portal", "shop", "blog", "my", "go", "get"}
    if len(label) >= 5 and label not in _stop:
        queries.append(label)

    coll_ids, ws_ids, seen, req_urls = [], [], set(), []
    reachable = False
    for q in queries:
        hits = _search(q)
        if hits is None:
            continue
        reachable = True
        _collect_ids(hits, coll_ids, ws_ids, seen, req_urls)
        if len(coll_ids) >= _MAX_COLLECTIONS:
            break
        time.sleep(_FETCH_DELAY)

    if not reachable:
        return {"status": "error", "error": "ulaşılamadı", "values": []}

    if ws_ids and len(coll_ids) < _MAX_COLLECTIONS:
        try:
            _expand_workspaces(ws_ids, coll_ids, seen)
        except Exception:
            pass

    if not coll_ids:
        return {"status": "empty", "values": [], "note": t("public koleksiyon bulunamadı", "no public collection found")}

    out_urls, out_subs, out_secrets = set(), set(), set()
    coll_vms = {}
    global_vm = {}
    fetched = 0
    for cid in coll_ids[:_MAX_COLLECTIONS]:
        resp = _pm_request(_PM_COLLECTION + urllib.parse.quote(cid, safe=""))
        time.sleep(_FETCH_DELAY)
        if not isinstance(resp, dict):
            continue
        fetched += 1
        data = resp.get("data") if isinstance(resp.get("data"), dict) else resp
        if not isinstance(data, dict):
            continue
        try:
            vm = _parse_collection(data, domain, out_urls, out_subs, out_secrets)
            if isinstance(vm, dict):
                coll_vms[cid] = vm
                for k, v in vm.items():
                    global_vm.setdefault(k, v)
        except Exception:

            continue

    for ru, rcid in req_urls:

        if rcid in coll_vms:
            vm = coll_vms[rcid]
        elif rcid:
            vm = {}
        else:
            vm = global_vm
        u = _url_to_str(ru, vm)
        host = _host_of_url(u)
        isc = _host_in_scope(host, domain) if host else None
        if isc:
            out_subs.add(isc)
            cu = u.strip()
            if cu.startswith(("http://", "https://")) and len(cu) <= 2048:
                out_urls.add(cu)

    values = ([f"subdomain:{s}" for s in sorted(out_subs)]
              + [f"url:{u}" for u in sorted(out_urls)]
              + sorted(out_secrets))

    if not values:
        return {"status": "empty", "values": [],
                "note": t(f"{fetched} koleksiyon tarandı, in-scope bulgu yok", f"{fetched} collections scanned, no in-scope findings")}

    note = (f"{fetched} koleksiyon → {len(out_urls)} endpoint, "
            f"{len(out_subs)} host, {len(out_secrets)} secret")
    return {"status": "ok", "values": values, "note": note}
