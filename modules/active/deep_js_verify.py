
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
import os as _os
from urllib.parse import urlparse as _urlparse
from core.url_constructor import fill_placeholders, hands_off, options_only
from core.i18n import t
from core.logger import log_exception
from core.runner import skip_requested, reset_skip

from modules.active import analyzer
from modules.active.analyzer import _canon_target
from modules.active.live_judge import Judge, hosts_of
from core.url_constructor import is_cdn_or_static_host
from core.normalizer import origin_of, page_origins, safe_host, source_file, source_target

def _host_of(url):
    return safe_host(url) if "//" in (url or "") else ""

def _bare(h):
    return (_urlparse(_origin(h)).hostname or "").lower()

def _origin(h):
    return h if "://" in h else "https://" + h

def _norm_prefix(base):
    b = base.strip()
    if not b.startswith("/"):
        b = "/" + b
    return b.rstrip("/")

def _join_path(*parts):
    segs = []
    for p in parts:
        if not p:
            continue
        segs.append(p.strip("/"))
    return "/" + "/".join(s for s in segs if s)

_PROBEABLE_PATTERNS = {"http_call", "concat_path", "var_concat", "template_literal"}

def _norm_path_dedup(p):
    p = (p or "").split("#", 1)[0].strip()
    if p.startswith("[dyn] "):
        p = p[6:].strip()
    return (p.rstrip("/") or "/")

def verify_deep_js_candidates(datastore, progress, domain, threads=8,
                              max_probes=2000, delay=0.0):
    pname = "deep_js_verify"
    if not max_probes or max_probes < 0:      # 0 = unlimited
        max_probes = float("inf")
    try:
        progress.start(pname, t("Deep JS canlı-doğrulama (baseURL-aware)",
                                 "Deep JS live-verify (baseURL-aware)"))
    except Exception:
        pass

    routes = []
    rel_prefixes = []
    rel_of_host = {}        # host of the JS -> its own base URLs, asked first
    abs_targets = []
    base_vars = {}
    seen_route = set()
    seen_abs = set()

    known_ep_norms = set()
    later = set()               # already in the list of js_endpoint_verify: asked there, not twice
    try:
        for v in datastore.get_values("meta"):
            if v.startswith("js_endpoint="):
                _pp = v.split("=", 1)[1].split("|", 2)
                if len(_pp) == 3:
                    known_ep_norms.add(_norm_path_dedup(_pp[2]))
    except Exception:
        pass
    try:
        for v in datastore.get_values("meta"):
            if v.startswith("js_apibase="):
                b = v.split("=", 1)[1].split("|", 1)[0]
                if b.startswith(("http://", "https://")):

                    try:
                        pr = _urlparse(b)
                        bhost = (pr.hostname or "").lower()
                        borigin = origin_of(b)
                        bprefix = (pr.path or "").rstrip("/")
                    except Exception:
                        continue
                    if not bhost:
                        continue
                    try:
                        in_scope = datastore._host_in_scope(bhost)
                    except Exception:
                        in_scope = False
                    if borigin.startswith("https://"):
                        borigin = borigin[8:]
                    if in_scope and borigin and (borigin, bprefix) not in seen_abs:
                        seen_abs.add((borigin, bprefix))
                        abs_targets.append((borigin, bprefix))
                else:
                    nb = _norm_prefix(b)
                    if nb:
                        rel_of_host.setdefault(safe_host(v.partition("|")[2]), {})[nb] = 1
                    if nb and nb not in rel_prefixes:
                        rel_prefixes.append(nb)
                continue
            if not v.startswith("js_candidate="):
                continue
            p = v.split("=", 1)[1].split("|", 4)
            if len(p) < 5:
                continue
            conf, pattern, src_js, url_or_path, _hint = p

            if url_or_path.startswith(("ws://", "wss://")):
                continue

            if url_or_path.startswith(("[const-ref]", "[dotted-ref]", "[trpc]", "[ember]",
                                       "[supabase]", "[supabase-rpc]", "[supabase-storage]",
                                       "[supabase-fn]", "[firestore]", "[firebase-callable]",
                                       "[next-action]")):
                continue

            if hands_off(url_or_path):          # left to the OPTIONS-only stage as well
                continue
            _tpl_path = url_or_path
            if "{}" in url_or_path:
                _rel = "[relative] " if url_or_path.startswith("[relative] ") else ""
                _f = fill_placeholders(url_or_path[len(_rel):])
                if not _f or options_only(_f):      # state-changing names are left to the OPTIONS-only stage
                    continue
                url_or_path = _rel + _f
            if url_or_path.startswith("[relative] "):
                rp = url_or_path[len("[relative] "):].strip()

                if "/" in rp:
                    _bv = rp.split("/", 1)[0] + "/"
                    base_vars[_bv] = base_vars.get(_bv, 0) + 1
                key = ("rel", rp, safe_host(src_js))
                if rp and key not in seen_route:
                    seen_route.add(key)
                    routes.append(("relative_base", rp, src_js))
            elif url_or_path.startswith(("http://", "https://")):

                if pattern not in _PROBEABLE_PATTERNS:
                    continue
                try:
                    _pr = _urlparse(url_or_path); _ah = (_pr.hostname or "").lower()
                except Exception:
                    continue
                if not _ah:
                    continue
                try:
                    if not datastore._host_in_scope(_ah):
                        continue
                except Exception:
                    continue
                if _norm_path_dedup(_pr.path) in known_ep_norms or _tpl_path in known_ep_norms:
                    later.add(_tpl_path)
                    continue
                key = ("absu", url_or_path)
                if key not in seen_route:
                    seen_route.add(key)
                    routes.append(("abs_url", url_or_path, src_js))
            elif url_or_path.startswith("/"):

                if pattern not in _PROBEABLE_PATTERNS:
                    continue
                if url_or_path.startswith("//"):
                    continue
                _np = url_or_path.split("#", 1)[0]
                if _norm_path_dedup(_np) in known_ep_norms or _norm_path_dedup(_tpl_path) in known_ep_norms:
                    later.add(_tpl_path)
                    continue
                key = ("absp", _np, safe_host(src_js))
                if key not in seen_route:
                    seen_route.add(key)
                    routes.append(("abs_path", _np, src_js))
            elif "/" in url_or_path:

                key = ("pas", url_or_path, safe_host(src_js))
                if key not in seen_route:
                    seen_route.add(key)
                    routes.append(("pascal_route", url_or_path, src_js))
    except Exception:
        pass

    _direct_routes = [r for r in routes if r[0] in ("abs_path", "abs_url")]
    if not routes or (not _direct_routes and not rel_prefixes and not abs_targets):

        if not routes and (rel_prefixes or abs_targets):
            _m_tr = ("%d baseURL var; bu aşamaya özel yol yok (sorun değil: yollar sonraki "
                     "reconstruct + js_endpoint_verify aşamalarında doğrulanır)" % (len(rel_prefixes) + len(abs_targets)))
            _m_en = ("%d baseURL; no path is left for this stage (not a problem: paths are verified by the next "
                     "stages, reconstruct + js_endpoint_verify)" % (len(rel_prefixes) + len(abs_targets)))
        elif routes and not (rel_prefixes or abs_targets):
            _m_tr = ("%d route var ama scope-içi baseURL yok "
                     "(deep_js baseURL'leri scope-dışı → js_external'a gitti, verify edilmez)" % len(routes))
            _m_en = ("%d routes but no in-scope baseURL (deep_js baseURLs were out-of-scope → js_external)"
                     % len(routes))
        else:
            _m_tr = ("bu aşamaya özel yol yok (sorun değil: yollar sonraki reconstruct + "
                     "js_endpoint_verify aşamalarında doğrulanır)")
            _m_en = ("no path is left for this stage (not a problem: paths are verified by the next "
                     "stages, reconstruct + js_endpoint_verify)")
        try:
            progress.finish(pname, "skipped", t(_m_tr, _m_en))
        except Exception:
            pass
        return {"live": 0, "checked": 0, "probes": 0}

    apex = domain.lower()
    www = "www." + apex

    base_var_opts = [""] + [bv for bv, c in sorted(base_vars.items(),
                                                   key=lambda kv: (-kv[1], kv[0]))][:4]

    probe_count = [0]
    pc_lock = threading.Lock()

    def _counted(fn):
        def call(u, **k):
            with pc_lock:
                probe_count[0] += 1
            return fn(u, **k)
        return call
    judge = Judge(_counted(lambda u, **k: analyzer._probe_sig(u, allow_host=datastore._host_in_scope, **k)),
                  _counted(lambda u, **k: analyzer._probe_once(u, **k)), hosts_of(datastore))

    _cb = {"bsl": 0, "tripped": False}
    _CB_TRIP = 40

    live = []
    live_lock = threading.Lock()

    _pages = page_origins(datastore.get_values("meta"))

    def _host_pool(src_js):
        pool = []
        for h in (*(source_target(o) for o in _pages.get(source_file(src_js), ())), source_target(src_js), apex, www):
            if h and h not in pool:

                try:
                    if datastore._host_in_scope(_bare(h)):
                        pool.append(h)
                except Exception:
                    pass

        return pool

    def _try_combo(host, prefix, pattern, route_path, src_js):

        bvopts = [""] if pattern in ("relative_base", "abs_path", "abs_url") else base_var_opts
        for bv in bvopts:
            with pc_lock:
                if probe_count[0] >= max_probes:
                    return True
                if _cb["tripped"]:
                    return True
            full_prefix = prefix + (("/" + bv.strip("/")) if bv else "")
            _rp0 = route_path.strip("/"); _fp0 = full_prefix.strip("/")

            if pattern in ("abs_path", "abs_url"):
                full_path = _join_path(full_prefix, route_path)
            elif _fp0 and (_rp0 == _fp0 or _rp0.startswith(_fp0 + "/")):
                full_path = "/" + _rp0
            elif _fp0 and _rp0:

                _fs = _fp0.split("/"); _rs = _rp0.split("/")
                _ov = 0
                for _k in range(min(len(_fs), len(_rs)), 0, -1):
                    if _fs[-_k:] == _rs[:_k]:
                        _ov = _k
                        break
                full_path = "/" + "/".join(_fs + _rs[_ov:])
            else:
                full_path = _join_path(full_prefix, route_path)

            if "/../" in full_path or "/./" in full_path or full_path.startswith(("/..", "/.")):
                import posixpath as _pp
                _p, _sep, _q = full_path.partition("?")
                _norm = _pp.normpath(_p)
                if not _norm.startswith("/"):
                    _norm = "/" + _norm.lstrip("/")
                full_path = _norm + (("?" + _q) if _sep else "")
            if delay > 0:
                import time as _time
                _time.sleep(delay)
            base = _origin(host)
            sig = judge.ask(base, full_path, patient=pattern in ("abs_path", "abs_url")
                            or prefix in rel_of_host.get(safe_host(src_js), {}))
            kind = judge.verdict(base, full_path, sig)
            with pc_lock:
                if kind in ("busy", "blocked"):
                    _cb["bsl"] += 1
                    if _cb["bsl"] >= _CB_TRIP:
                        _cb["tripped"] = True
                elif kind in ("live", "dead", "same"):
                    _cb["bsl"] = 0
            _opt = judge.options(base, full_path) if kind in ("dead", "same") and pattern in ("abs_path", "abs_url") else None
            if kind != "live" and not _opt:
                continue
            _cst, _canon = (_opt, host.split("://", 1)[-1] + full_path) if _opt else \
                _canon_target(sig, host.split("://", 1)[-1], full_path)
            if ((sig.get("final_url") if not _opt else "") or base).startswith("http://"):
                _canon = "http://" + _canon
            with live_lock:
                live.append((_cst, _canon, src_js, pattern))
            return True
        return False

    def _verify_route(pattern, route_path, src_js):
        if skip_requested():
            return
        if _cb["tripped"]:
            return

        if pattern == "abs_path":
            sh = source_target(src_js)
            _ap_hosts = []
            if sh:
                _ap_hosts.append(sh)

                if is_cdn_or_static_host(_bare(sh)):
                    for _c in (apex, www):
                        if _c and _c not in _ap_hosts:
                            _ap_hosts.append(_c)
            _rp_clean = route_path.split("#", 1)[0]
            _rp_path, _, _rp_q = _rp_clean.partition("?")
            _rp_q = ("?" + _rp_q) if _rp_q else ""
            _parent, _, _lp = _rp_path.rstrip("/").rpartition("/")
            _last = (_lp or _rp_path) + _rp_q
            for _h in _ap_hosts:
                if skip_requested():
                    return
                try:
                    if datastore._host_in_scope(_bare(_h)):
                        if _try_combo(_h, _parent, pattern, _last, src_js):
                            return
                except Exception:
                    pass
            return
        if pattern == "abs_url":
            try:
                _pr = _urlparse(route_path)
                _ah = (_pr.hostname or "").lower()
                _ap = (_pr.path or "/")
                _q = ("?" + _pr.query) if _pr.query else ""
            except Exception:
                return

            try:
                _port = _pr.port
            except Exception:
                _port = None
            _ahb = ("[" + _ah + "]") if (":" in _ah) else _ah
            _is_http = (_pr.scheme or "").lower() == "http"
            _authority = ("http://" if _is_http else "") + _ahb + (
                (":" + str(_port)) if (_port and _port != (80 if _is_http else 443)) else "")
            if _ah:
                try:
                    if datastore._host_in_scope(_ah):
                        _parent, _, _last = _ap.rstrip("/").rpartition("/")
                        _try_combo(_authority, _parent, pattern, (_last or _ap) + _q, src_js)
                except Exception:
                    pass
            return

        for host in _host_pool(src_js):
            if skip_requested():
                return
            _own = rel_of_host.get(safe_host(src_js), {})
            for prefix in list(_own) + [x for x in rel_prefixes if x not in _own][:8]:
                if _try_combo(host, prefix, pattern, route_path, src_js):
                    return

        for bhost, bprefix in abs_targets:
            if _try_combo(bhost, bprefix, pattern, route_path, src_js):
                return

    workers = max(2, min(threads, len(routes)))
    reset_skip()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for _f in as_completed([pool.submit(_verify_route, p, r, s) for p, r, s in routes]):
            try:
                _f.result()
            except Exception:
                log_exception("deep_js_verify: a route could not be checked")

    emitted = 0
    seen_live = set()
    for status, full_url, src_js, pattern in sorted(live):
        if full_url in seen_live:
            continue
        seen_live.add(full_url)
        safe_url = _origin(full_url).replace("|", "%7C")
        safe_src = (src_js or "-").replace("|", "%7C")
        meta_val = "js_candidate_live=%d|%s|%s|%s" % (status, safe_url, safe_src, pattern)
        try:
            if datastore.add("meta", meta_val, pname) is not None:
                emitted += 1
        except Exception:
            pass

    try:
        progress.finish(pname, "ok" if emitted else "empty",
                        t("%d canlı: yalnızca bu adıma kalan %d adres soruldu (%d probe) · %d adres js_endpoint_verify adımında doğrulanacak" % (
                            emitted, len(routes), probe_count[0], len(later)),
                          "%d live: only the %d addresses left for this step were asked (%d probes) · %d addresses are verified by js_endpoint_verify" % (
                            emitted, len(routes), probe_count[0], len(later))))
    except Exception:
        pass

    return {"live": emitted, "checked": len(routes), "probes": probe_count[0]}
