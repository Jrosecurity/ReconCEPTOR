
import re
from core.url_constructor import FILL_ID, fill_placeholders, options_only
from core.i18n import t
from core.js_eval import JsEval
from core.normalizer import origin_of, source_target
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse as _rawparse

try:
    from core.normalizer import safe_urlparse as _urlparse
except Exception:
    def _urlparse(u):
        try:
            return _rawparse(u)
        except Exception:
            class _E:
                netloc = ""; path = ""; scheme = ""
            return _E()

from core.url_constructor import combine_api_url

_KNOWN_MIME_SUB = frozenset({
    "json", "xml", "html", "plain", "css", "javascript", "x-javascript", "ecmascript",
    "octet-stream", "pdf", "zip", "gzip", "x-www-form-urlencoded", "form-data",
    "png", "jpeg", "jpg", "gif", "webp", "avif", "bmp", "svg+xml", "x-icon", "vnd.microsoft.icon",
    "mpeg", "mp4", "webm", "ogg", "wav", "aac", "x-wav", "quicktime",
    "woff", "woff2", "ttf", "otf", "sfnt", "eot",
    "event-stream", "x-ndjson", "ld+json", "hal+json", "problem+json", "vnd.api+json",
    "markdown", "csv", "yaml", "x-yaml", "calendar", "vcard",
})
_MIME_RECON_RE = re.compile(
    r"^(?:application|text|image|audio|video|multipart|font|model|message)/([a-z0-9][a-z0-9.\-+]{0,40})$",
    re.I)

def _recon_is_mime(p):
    _m = _MIME_RECON_RE.match((p or "").split(";", 1)[0].strip())
    if not _m:
        return False
    _s = _m.group(1).lower()
    return _s in _KNOWN_MIME_SUB or _s.endswith(("+json", "+xml"))

try:
    from modules.active.analyzer import (_probe_sig as _ext_probe_sig, _probe_once as _ext_probe_once, _is_live_ep as _ext_is_live,
                                         _is_junk_endpoint as _ext_junk, _canon_target as _ext_canon_target,
                                         _distinct_from_catchall as _ext_distinct)
    _HAS_PROBE = True
except Exception:
    _HAS_PROBE = False
    def _ext_junk(ep):
        return False

_API_PREFIXES = ["", "/api", "/api/v1", "/api/v2", "/v1", "/v2"]

_API_HOST_KW = ("api", "gateway", "backend", "bff", "svc", "service", "graphql", "rpc", "rest", "gw")
_API_HOST_KW_AFFIX = ("api", "gateway", "backend", "service", "svc", "graphql", "rpc", "bff")

def _is_api_host_label(first):
    for lbl in re.split(r"-", first) + [first]:
        for k in _API_HOST_KW:
            if lbl == k:
                return True
            if k in _API_HOST_KW_AFFIX and (lbl.startswith(k) or lbl.endswith(k)):
                return True
    return False

_PLACEHOLDER = re.compile(r"[\$\{\}\[\]<>`]")

_JUNK_SEG = {
    "px", "em", "rem", "vh", "vw", "width", "height", "top", "left", "right", "bottom",
    "length", "style", "class",
    "undefined", "null", "nan", "true", "false", "0.00", "-0", "prototype", "constructor",
    "__browserlink", "browserlink",
}

# also ordinary resource names: /api/v1/class, /api/orders/top
_WORD_SEG = {"width", "height", "top", "left", "right", "bottom", "length", "style", "class"}

def _host_of(url):
    try:
        u = url[6:] if url.startswith("[dyn] ") else url
        return (_urlparse(u).hostname or "").lower()
    except Exception:
        return ""

def _split_base(base):
    b = (base or "").strip()
    if "://" in b:
        pr = _urlparse(b)
        hp = (pr.scheme or "https") + "://" + pr.netloc
        bp = ("/" + (pr.path or "").strip("/")) if (pr.path or "").strip("/") else ""
        return (hp, bp)
    bp = ("/" + b.strip("/")) if b.strip("/") else ""
    return ("", bp)

def _combine(base, path, host_prefix_override=""):
    p = (path or "").strip()
    if "://" in p:
        return p
    hp, bpath = _split_base(base)
    if host_prefix_override and not hp:
        hp = host_prefix_override
    p = "/" + p.lstrip("/")
    if bpath and (p == bpath or p.startswith(bpath + "/")):
        full_path = p
    else:
        full_path = bpath + p
    return hp + full_path

_SHORT_OK_SEG = frozenset({"me", "id", "ip", "ws", "io", "db", "ui", "qr", "v1", "v2", "v3",
                           "ad", "ads", "sms", "otp", "2fa", "3ds", "kyc", "api", "sso", "mfa"})

def _is_junk_url(url):
    if not url or _PLACEHOLDER.search(url):
        return True
    if "#" in url:
        return True
    low = url.lower()

    if any(x in low for x in ("%3c", "%3e", "%7b", "%7d", "</", "xmlns", "<svg", "svg>")):
        return True
    try:
        path = _urlparse(url).path or ""
    except Exception:
        return True
    segs = [s for s in path.split("/") if s]
    if not segs:
        return True
    if any(s in (".", "..") for s in segs):
        return True
    low_last = segs[-1].lower()

    if re.search(r"\.(css|js|mjs|png|jpe?g|svg|gif|webp|ico|woff2?|ttf|eot|map|mp4|webm|scss|less|avif)(\?|$)", low_last):
        return True
    last_raw = segs[-1]

    if last_raw.startswith(("-", ".")):
        return True
    last = last_raw.lower().lstrip(".")
    if last in _JUNK_SEG and not (last in _WORD_SEG and re.search(r"(?i)/(?:api|rest|v\d+|graphql)/", path)):
        return True

    if not any(len(re.sub(r"[^a-z0-9]", "", s.lower())) >= 3 or s.lower() in _SHORT_OK_SEG
               for s in segs):
        return True
    return False

def _looks_junk_route(path):
    pp = (path or "").split("?")[0].split("#")[0].strip("/")
    segs = [s for s in pp.split("/") if s]
    if not segs:
        return True
    if not any(len(re.sub(r"[^a-zA-Z0-9]", "", s)) >= 3 or s.lower() in _SHORT_OK_SEG
               for s in segs):
        return True
    try:
        if _ext_junk("/" + pp):
            return True
    except Exception:
        pass
    return False

def _literal_re(name):
    esc = re.escape(name)
    return re.compile(r"""(?<![\w$])""" + esc + r"""['"]?\s*[:=]\s*(?:"([^"\n]{1,200})"|'([^'\n]{1,200})'|`([^`$\n]{1,200})`)""")

class _Reconstructor:
    def __init__(self, datastore, domain):
        self.ds = datastore
        self.domain = (domain or "").lower()
        self.apex = self.domain
        self.base_by_src = {}
        self.base_by_host = {}
        self.cands = []
        self.live_urls = set()
        self.api_pool = []

    def _in_scope(self, host):
        if not host:
            return False
        h = host.lower().split(":")[0]

        try:
            return self.ds._host_in_scope(h)
        except Exception:
            return False

    def load(self):
        try:
            vals = self.ds.get_values("meta")
        except Exception:
            vals = []
        for v in vals:
            if v.startswith("js_apibase="):
                body = v[len("js_apibase="):]
                p = body.split("|", 1)
                base = p[0].strip()
                src = p[1].strip() if len(p) > 1 else ""
                if not base:
                    continue
                self.base_by_src.setdefault(src, [])
                if base not in self.base_by_src[src]:
                    self.base_by_src[src].append(base)
                bh = _host_of(src)
                self.base_by_host.setdefault(bh, [])
                if base not in self.base_by_host[bh]:
                    self.base_by_host[bh].append(base)
            elif v.startswith("js_candidate="):
                p = v[len("js_candidate="):].split("|", 4)
                if len(p) == 5:
                    self.cands.append(tuple(x.strip() for x in p))
            elif v.startswith("js_candidate_live="):
                p = v[len("js_candidate_live="):].split("|", 3)
                if len(p) >= 2:
                    self.live_urls.add(p[1].strip().rstrip("/"))

        try:
            subs = [s.lower().strip() for s in self.ds.get_values("subdomain")]
        except Exception:
            subs = []
        pool = []
        for s in subs:
            if not s or not self._in_scope(s):
                continue
            first = s.split(".")[0]
            if _is_api_host_label(first):
                pool.append(s)
        if not pool:
            g = "api." + self.apex
            if self._in_scope(g):
                pool.append(g)

        self.api_pool = sorted(dict.fromkeys(pool), key=lambda h: (h.count("."), len(h)))[:6]

    def _placements(self, path, src_js):
        p_raw = (path or "").strip()

        if p_raw.startswith("//") or re.match(r"^https?://", p_raw, re.I):
            _abs = combine_api_url("", p_raw, "", self.domain, ds=self.ds)
            return [("high", _abs, "absolute")] if _abs else []
        if ":" in p_raw.split("/", 1)[0]:
            return []
        if _recon_is_mime(p_raw):
            return []
        p = "/" + p_raw.lstrip("/")
        src_host = _host_of(src_js)
        out = []
        seen = set()
        found = [False]      # deep_js_verify already confirmed this path: less likely places need no request

        def _add(conf, base, host_override, basis, speculative=False):

            full = combine_api_url(base, p, host_override, self.domain, ds=self.ds, speculative=speculative)
            if not full or "://" not in full:
                return
            h = _host_of(full)
            if not self._in_scope(h) or _is_junk_url(full):
                return
            key = full.rstrip("/")
            if key in self.live_urls:
                found[0] = True
            if found[0] or key in seen:
                return
            seen.add(key)
            out.append((conf, full, basis))

        _src_hp = _origin(source_target(src_js)) if src_host else ""
        for b in self.base_by_src.get(src_js, []):
            _add("high", b, _src_hp, "same-js-baseURL")
        for b in self.base_by_host.get(src_host, []):
            if b not in self.base_by_src.get(src_js, []):
                _add("high", b, _src_hp, "same-host-baseURL")

        for host in self.api_pool:
            if not self._in_scope(host):
                continue
            hp = "https://" + host
            for pref in _API_PREFIXES:
                _add("medium", pref, hp, "api-host:" + host.split(".")[0] + (pref or "/direct"), speculative=True)

        if self._in_scope(src_host) and src_host not in self.api_pool:
            hp = _src_hp
            for pref in _API_PREFIXES:
                _add("low", pref, hp, "src-host" + (pref or "/direct"), speculative=True)
        return out

def _origin(h):
    return h if "://" in h else "https://" + h

def reconstruct_endpoints(datastore, progress, domain, threads=8, resolve_refs=True,
                          cross_verify=True, max_probes=3000, delay=0.0, js_store=None):
    pname = "deep_js_reconstruct"
    if not max_probes or max_probes < 0:      # 0 = unlimited
        max_probes = float("inf")
    try:
        progress.start(pname, t("Endpoint yeniden-kurma + cross-verify (universal)",
                                 "Endpoint reconstruction + cross-verify (universal)"))
    except Exception:
        pass

    R = _Reconstructor(datastore, domain)
    R.load()
    if not R.cands:
        try:
            progress.finish(pname, "skipped", t("deep_js adayı yok (önce --deep-js çalışmalı)", "no deep_js candidates (run --deep-js first)"))
        except Exception:
            pass
        return {"reconstructed": 0, "live": 0, "resolved": 0, "refs": 0}

    logical = []
    absolute = []
    ref_cands = []
    for conf0, pattern, src_js, uop, hint in R.cands:
        if not uop:
            continue
        if "{}" in uop and not uop.startswith("[const") and not uop.startswith("[dotted"):
            _rel = "[relative] " if uop.startswith("[relative] ") else ""
            uop = fill_placeholders(uop[len(_rel):])
            if not uop:
                continue
        if uop.startswith(("http://", "https://")):
            if R._in_scope(_host_of(uop)) and not _is_junk_url(uop):
                absolute.append((uop, src_js, pattern))
            continue
        if uop.startswith(("ws://", "wss://", "[trpc]", "[ember]", "[next-action]")):
            continue
        if uop.startswith(("[const-ref] ", "[dotted-ref] ")):
            name = uop.split("] ", 1)[1].strip() if "] " in uop else ""
            if name:
                ref_cands.append((src_js, name.split(".")[-1], name, pattern))
            continue
        path = uop[len("[relative] "):].strip() if uop.startswith("[relative] ") else uop
        if not _looks_junk_route(path):
            logical.append((path, src_js, pattern))

    resolved_n = 0
    unresolved = []
    if resolve_refs and ref_cands:
        from core.http_client import get_text
        by_src = {}
        for src_js, last, full, pattern in ref_cands:
            by_src.setdefault(src_js, []).append((last, full, pattern))
        srcs = list(by_src.keys())
        try:
            progress.info(t("const-ref çözümü: %d kaynak-JS çekiliyor (%d ref) — son-segment ara",
                            "const-ref resolution: fetching %d source JS (%d refs) — searching last segment")
                          % (len(srcs), len(ref_cands)))
        except Exception:
            pass

        def _resolve(src_js):
            content = None
            if js_store is not None:
                try:
                    content = js_store.get(src_js)
                except Exception:
                    content = None
            if content is None:
                try:
                    content = get_text(src_js, timeout=15, retries=1, max_bytes=16 * 1024 * 1024, use_cache=True)
                except Exception:
                    content = None
            loc = []
            js = JsEval(content) if content else None
            for last, full, pattern in by_src.get(src_js, []):
                lits = []
                # The object the reference really points at, not any "list:" in the file.
                exact = [v for v in (js.path_values(full) if js else ()) if "/" in v and "{}" not in v]
                if exact:
                    for v in exact[:8]:
                        if re.match(r"^https?://", v, re.I):
                            if not _is_junk_url(v):
                                loc.append(("abs", v, src_js, pattern))
                        elif "://" not in v and not _looks_junk_route(v):
                            loc.append(("ok", v, src_js, pattern))
                    continue
                if content:
                    try:
                        for m in _literal_re(last).finditer(content):
                            lv = (m.group(1) or m.group(2) or m.group(3)).strip()
                            if lv and lv not in lits:
                                lits.append(lv)
                    except Exception:
                        pass
                uniq = list(dict.fromkeys(lits))

                if len(uniq) == 1 and re.match(r"^https?://", uniq[0], re.I) and not _is_junk_url(uniq[0]):
                    loc.append(("abs", uniq[0], src_js, pattern))
                elif len(uniq) == 1 and "/" in uniq[0] \
                        and not _looks_junk_route(uniq[0]) and "://" not in uniq[0]:
                    loc.append(("ok", uniq[0], src_js, pattern))
                else:

                    kp = re.sub(r"\.+", "/", full).strip("/")
                    first_seg = kp.split("/")[0] if kp else ""

                    if kp and not _looks_junk_route(kp) and len(first_seg) >= 3:
                        loc.append(("keypath", kp, src_js, pattern))
                    else:
                        loc.append(("no", full, src_js, pattern))
            return loc

        with ThreadPoolExecutor(max_workers=max(2, min(threads, len(srcs)))) as pool:
            for fut in as_completed([pool.submit(_resolve, s) for s in srcs]):
                try:
                    for kind, val, src_js, pattern in fut.result():
                        if kind == "ok":
                            logical.append((val, src_js, "resolved:" + pattern))
                            resolved_n += 1
                        elif kind == "abs":
                            if R._in_scope(_host_of(val)):
                                absolute.append((val, src_js, "resolved:" + pattern))
                                resolved_n += 1
                        elif kind == "keypath":
                            logical.append((val, src_js, "keypath:" + pattern))
                            resolved_n += 1
                        else:
                            unresolved.append((val, src_js, pattern))
                except Exception:
                    pass

    _seen_log = set(); _dl = []
    for path, src_js, pattern in logical:
        k = (path, src_js)
        if k not in _seen_log:
            _seen_log.add(k); _dl.append((path, src_js, pattern))
    logical = _dl

    endpoint_cands = []
    for path, src_js, pattern in logical:
        places = R._placements(path, src_js)
        if places:
            endpoint_cands.append((src_js, pattern, places))

    for url, src_js, pattern in absolute:
        endpoint_cands.append((src_js, pattern, [("high", url, "absolute-literal")]))

    out = {}
    live_n = [0]
    probe_count = [0]
    over_limit = [0]
    opt_base = {}
    baseline = {}
    bl_lock = threading.Lock()
    emit_lock = threading.Lock()

    _root_anchors = {}
    _ra_lock = threading.Lock()

    def _root_anchor(host):
        with _ra_lock:
            if host in _root_anchors:
                return _root_anchors[host]
        a = _ext_probe_sig(_origin(host) + "/", allow_host=datastore._host_in_scope)
        with _ra_lock:
            _root_anchors[host] = a
        return a

    _cb = {"bsl": 0, "tripped": False}
    _CB_TRIP = 40

    def _baseline_live(host, prefix):
        import os
        key = host + "|" + prefix
        with bl_lock:
            cached = key in baseline
            bl = baseline.get(key)
        if not cached:
            bl = None
            if _HAS_PROBE:
                rnd = "/zz9" + os.urandom(5).hex() + "-notfound"
                bl = _ext_probe_sig(_origin(host) + prefix + rnd, allow_host=datastore._host_in_scope)
            with bl_lock:
                baseline[key] = bl
        if bl is None:
            return False
        try:

            st = bl.get("status") or 0
            if st >= 400 and st not in (404, 410):

                rk = key + "|refl"
                with bl_lock:
                    _rc = baseline.get(rk, "NA")
                if _rc == "NA":
                    import os as _os2
                    rnd2 = "/qx7" + _os2.urandom(5).hex() + "-missing-" + _os2.urandom(45).hex()
                    bl2 = _ext_probe_sig(_origin(host) + prefix + rnd2, allow_host=datastore._host_in_scope)
                    _bll = bl.get("length") or 0

                    _rc = ((bl2 is None)
                           or (bl2.get("status") != bl.get("status"))
                           or (abs(_bll - (bl2.get("length") or 0)) > max(80, int(_bll * 0.08))))
                    with bl_lock:
                        baseline[rk] = _rc
                if _rc:
                    return True
            return st < 400 and _ext_is_live(bl, None)
        except Exception:
            return False

    def _emit(conf, url, src, pattern, basis):
        if not basis.startswith("✅"):
            url = url.replace(FILL_ID, "{}")
        key = url.rstrip("/")
        with emit_lock:
            if key in R.live_urls:
                return
            prev = out.get(key)
            if prev is not None:

                prev_ok = prev[4].startswith("✅")
                new_ok = basis.startswith("✅")
                if prev_ok or not new_ok:
                    return
            out[key] = (conf, url, src, pattern, basis)

    def _options_exists(host, prefix, url):
        key = host + "|" + prefix
        with bl_lock:
            ob = opt_base.get(key)
        if ob is None:
            import os
            ob = _ext_probe_once(_origin(host) + prefix + "/zz9" + os.urandom(5).hex() + "-notfnd", method="OPTIONS")
            with bl_lock:
                opt_base[key] = ob or {}
        if not ob or ob.get("blocked") or not (400 <= (ob.get("status") or 0) < 500) or ob.get("status") == 429:
            return None
        s = _ext_probe_once(url, method="OPTIONS")
        return s["status"] if s and not s.get("blocked") and s.get("status") in (200, 201, 202, 204) else None

    def _verify_one(src_js, pattern, places):

        def _evidence_backed(basis):
            return (basis or "").startswith(("same-js-baseURL", "same-host-baseURL", "absolute"))
        if _cb["tripped"]:
            for conf, url, basis in places[:1]:
                if _evidence_backed(basis):
                    _emit(conf, url, src_js, pattern, "throttled·" + basis)
            return
        if not cross_verify or not _HAS_PROBE:
            _ev = [(c, u, b) for c, u, b in places if _evidence_backed(b)]
            if _ev:
                for conf, url, basis in _ev[:8]:
                    _emit(conf, url, src_js, pattern, "unverified·" + basis)
            elif not (pattern or "").startswith("keypath:"):
                _spec = [(c, u, b) for c, u, b in places if (b or "").startswith("src-host")]
                if not _spec:
                    _spec = places[:1]
                for conf, url, basis in _spec[:2]:
                    _emit("low", url, src_js, pattern, "unverified-speculative·" + basis)
            return
        any_blocked = False
        real_block = False
        top_dead = False
        for idx, (conf, url, basis) in enumerate(places):
            with bl_lock:
                _full = probe_count[0] >= max_probes
            if _full:
                over_limit[0] += 1
                _emit("low", places[0][1], src_js, pattern, t("doğrulanmadı(limit)·", "unverified(limit)·") + places[0][2])
                return
            host = _host_of(url)
            pr = _urlparse(url)
            _o = origin_of(url)
            if _o:
                host = _o[8:] if _o.startswith("https://") else _o

            _pth = pr.path or "/"
            prefix = _pth.rsplit("/", 1)[0] if "/" in _pth else ""
            if options_only(url):       # its name says it changes something: OPTIONS only, never GET
                _ost = _options_exists(host, prefix, url)
                with bl_lock:
                    probe_count[0] += 1
                if _ost:
                    _emit("high", url, src_js, pattern, "✅OPTIONS-%s·%s" % (_ost, basis))
                    with emit_lock:
                        live_n[0] += 1
                    return
                if idx == len(places) - 1:
                    _emit("low", places[0][1], src_js, pattern, t("doğrulanamadı(ID)·", "unverified(ID)·") + places[0][2])
                continue
            _catchall = False
            if _baseline_live(host, prefix):
                with bl_lock:
                    _cb0 = baseline.get(host + "|" + prefix) or {}
                _catchall = 200 <= (_cb0.get("status") or 0) < 300 and bool(_cb0.get("is_html"))
                if not _catchall:
                    any_blocked = True
                    continue
            if delay > 0:
                import time as _t; _t.sleep(delay)
            sig = _ext_probe_sig(url, allow_host=datastore._host_in_scope)
            with bl_lock:
                probe_count[0] += 1
                _bl = baseline.get(host + "|" + prefix)
            if sig is None:
                continue

            if sig.get("status") == 429:
                any_blocked = True
                real_block = True
                break
            if sig.get("blocked") or sig.get("status") in (502, 503, 504):
                any_blocked = True
                real_block = True
                continue

            if _bl is None:
                any_blocked = True
                continue
            try:

                _ha = _root_anchor(host) if (sig.get("is_html")
                                             and 200 <= (sig.get("status") or 0) < 300) else None
                live = _ext_distinct(sig, _bl) if _catchall else _ext_is_live(sig, _bl, home_anchor=_ha)
            except Exception:
                live = False
            if live:

                _pr = _urlparse(url)

                try:
                    from core.normalizer import safe_netloc as _safe_netloc
                    _phost = _safe_netloc(url) or (_pr.hostname or "")
                except Exception:
                    _phost = (_pr.hostname or "")
                _ppath = (_pr.path or "/") + (("?" + _pr.query) if _pr.query else "")
                _cst, _chp = _ext_canon_target(sig, _phost, _ppath)
                _fu = sig.get("final_url") or ""
                _sch = "http" if (_fu.startswith("http://") or (not _fu and url.startswith("http://"))) else "https"
                _canon_url = _sch + "://" + _chp
                _emit("high", _canon_url, src_js, pattern, "✅%s·%s" % (_cst, basis))
                with emit_lock:
                    live_n[0] += 1
                    _cb["bsl"] = 0
                return
            if sig.get("status") == 404 and not _catchall and _evidence_backed(basis):
                _ost = _options_exists(host, prefix, url)      # POST-only route: GET says 404
                if _ost:
                    _emit("high", url, src_js, pattern, "✅OPTIONS-%s·%s" % (_ost, basis))
                    with emit_lock:
                        live_n[0] += 1
                    return
            if FILL_ID in url and _evidence_backed(basis) and not _catchall:     # 404 may only mean "no such ID"
                _emit("low", url, src_js, pattern, t("doğrulanamadı(ID)·", "unverified(ID)·") + basis)
            if idx == 0 and not _catchall:
                top_dead = True
            elif _catchall:
                any_blocked = True

        if any_blocked and places and not top_dead:
            conf, url, basis = places[0]
            if _evidence_backed(basis):
                _emit(conf, url, src_js, pattern, t("doğrulanamadı(WAF)·", "unverified(WAF)·") + basis)
            if real_block:
                with emit_lock:
                    _cb["bsl"] += 1
                    if _cb["bsl"] >= _CB_TRIP:
                        _cb["tripped"] = True

    work = endpoint_cands
    if work:
        with ThreadPoolExecutor(max_workers=max(2, min(threads, len(work)))) as pool:
            list(as_completed([pool.submit(_verify_one, s, p, pl) for s, p, pl in work]))

    for full_ref, src_js, pattern in unresolved:
        _emit("low", t("[çözülemedi] ", "[unresolved] ") + full_ref, src_js, pattern, "unresolved-ref(manual grep)")

    if over_limit[0]:
        try:
            progress.warn(t("%d endpoint istek sınırına (%d) takıldı, doğrulanmadı — --deep-js-verify-max ile artır",
                            "%d endpoints hit the probe limit (%d) and were not verified — raise --deep-js-verify-max")
                          % (over_limit[0], max_probes))
        except Exception:
            pass

    order = {"high": 0, "medium": 1, "low": 2}
    def _sortkey(x):
        conf, url, src, pat, basis = x
        return (0 if basis.startswith("✅") else 1, order.get(conf, 3), url)
    emitted = 0
    for conf, url, src_js, pattern, basis in sorted(out.values(), key=_sortkey):
        safe = lambda s, n: (s or "-").replace("|", "%7C")[:n]
        meta_val = "js_reconstructed=%s|%s|%s|%s|%s" % (
            conf, safe(url, 400), safe(src_js, 200), safe(pattern, 40), safe(basis, 60))
        try:
            if datastore.add("meta", meta_val, pname) is not None:
                emitted += 1
        except Exception:
            pass

    try:
        progress.finish(pname, "ok" if emitted else "empty",
                        t("%d endpoint kuruldu (%d CANLI cross-verify, %d ref çözüldü, %d probe)",
                          "%d endpoints reconstructed (%d LIVE cross-verify, %d refs resolved, %d probes)")
                        % (emitted, live_n[0], resolved_n, probe_count[0]))
    except Exception:
        pass
    return {"reconstructed": emitted, "live": live_n[0], "resolved": resolved_n,
            "refs": len(unresolved)}
