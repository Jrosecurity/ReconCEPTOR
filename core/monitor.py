
import os
import json
import time

_BASELINE_VERSION = "2026-12-29-v5-live-hosts-answer-http"

CATEGORIES = [
    ("subdomains",   "Yeni Subdomain",         "New Subdomain"),
    ("live_hosts",   "Yeni Canli Host",        "New Live Host"),
    ("takeovers",    "Yeni TAKEOVER Adayi",    "New TAKEOVER Candidate"),
    ("secrets",      "Yeni Secret",            "New Secret"),
    ("js_live",      "Yeni Canli JS Endpoint", "New Live JS Endpoint"),
    ("js_endpoints", "Yeni JS Endpoint",       "New JS Endpoint"),
    ("sourcemaps",   "Yeni Source Map",        "New Source Map"),
    ("urls",         "Yeni URL",               "New URL"),
    ("parameters",   "Yeni Parametre",         "New Parameter"),
    ("technologies", "Yeni Teknoloji",         "New Technology"),

    ("js_secrets",       "Yeni JS Secret",             "New JS Secret"),
    ("exposures",        "Yeni Hassas Dosya",          "New Exposed File"),
    ("cors",             "Yeni CORS Misconfig",        "New CORS Misconfig"),
    ("bypasses",         "Yeni 403 Bypass",            "New 403 Bypass"),
    ("oob_ssrf",         "Yeni OOB/SSRF",              "New OOB/SSRF"),
    ("cloud_buckets",    "Yeni Cloud Bucket",          "New Cloud Bucket"),
    ("graphql",          "Yeni GraphQL Introspection", "New GraphQL Introspection"),
    ("js_verified",      "Yeni Doğrulanmış JS Endpoint","New Verified JS Endpoint"),
    ("nuclei",           "Yeni Nuclei Bulgusu",        "New Nuclei Finding"),
    ("supplychain",      "Yeni Supply-Chain Bulgusu",  "New Supply-Chain Finding"),
]

def load_baseline(path):
    if not path or not os.path.exists(path):
        return None
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            return None

        stored_ver = data.get("_baseline_version")
        if stored_ver != _BASELINE_VERSION:
            from core.i18n import t as _t
            print("[INFO] " + _t(f"Baseline sürümü eski ({stored_ver or 'unknown'} vs {_BASELINE_VERSION})",
                                  f"Baseline version is outdated ({stored_ver or 'unknown'} vs {_BASELINE_VERSION})"))
            print("       " + _t("Fix'ler daha çok endpoint yakalıyor → yanıltıcı 'yeni bulgu' spam'ini önlemek için",
                                  "Fixes catch more endpoints → to avoid misleading 'new finding' spam"))
            print("       " + _t("baseline invalidate edildi. Bu tarama ilk-tarama gibi başlıyor, temiz baseline kaydedilecek.",
                                  "the baseline was invalidated. This scan starts like a first scan; a clean baseline will be saved."))
            return None
        return data
    except Exception:
        return None

def _meta_key(kind, value):
    try:
        body = value.split("=", 1)[1]
    except Exception:
        return value
    p = body.split("|")
    if kind == "js_endpoint":
        return p[2] if len(p) > 2 else body
    if kind == "js_live":
        return f"{p[0]}|{p[2]}" if len(p) > 2 else body
    if kind == "takeover":
        return p[1] if len(p) > 1 else body
    if kind == "js_sourcemap":
        return p[1] if len(p) > 1 else body
    if kind == "js_candidate_live":
        return p[1] if len(p) > 1 else body
    if kind == "supplychain":
        return f"{p[0]}|{p[1]}|{p[2]}" if len(p) > 2 else body
    if kind == "js_secret":
        return f"{p[1]}|{p[2]}" if len(p) > 2 else body
    if kind == "cors":
        return f"{p[0]}|{p[1]}" if len(p) > 1 else body
    return body

def snapshot(analysis, datastore):
    metas = analysis.get("meta_findings", [])

    def mk(kind):
        return sorted({_meta_key(kind, m["value"]) for m in metas if m.get("kind") == kind})

    js_hashes = {}
    try:
        for v in datastore.get_values("meta"):
            if v.startswith("js_hash="):
                body = v.split("=", 1)[1]
                if "|" in body:
                    u, h = body.rsplit("|", 1)
                    if u and h:
                        js_hashes[u] = h
    except Exception:
        pass

    live_subs = sorted({s.get("subdomain") for s in analysis.get("subdomains", [])
                        if s.get("alive") and s.get("subdomain")})
    try:
        subs = sorted(set(datastore.get_values("subdomain")))
        urls = sorted(set(datastore.get_values("url")))
        techs = sorted(set(datastore.get_values("technology")))
        secrets = sorted(set(datastore.get_values("secret")))
        params = sorted(set(datastore.get_values("parameter")))
    except Exception:
        subs = urls = techs = secrets = params = []

    return {
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "subdomains": subs,
        "live_hosts": live_subs,
        "urls": urls,
        "technologies": techs,
        "secrets": secrets,
        "parameters": params,
        "js_endpoints": mk("js_endpoint"),
        "js_live": mk("js_live"),
        "takeovers": mk("takeover"),
        "sourcemaps": mk("js_sourcemap"),

        "js_secrets": mk("js_secret"),
        "exposures": mk("exposure"),
        "cors": mk("cors"),
        "bypasses": mk("bypass"),
        "oob_ssrf": mk("oob_ssrf"),
        "cloud_buckets": mk("cloud"),
        "graphql": mk("graphql"),
        "js_verified": mk("js_candidate_live"),
        "nuclei": mk("nuclei"),
        "supplychain": mk("supplychain"),
        "js_hashes": js_hashes,
    }

def find_previous_report(base_dir, safe_domain, exclude_dir=None):
    import os as _os
    import re as _re
    if not base_dir or not _os.path.isdir(base_dir) or not safe_domain:
        return None
    pat = _re.compile(r"^" + _re.escape(safe_domain) + r"_(\d{8})_\d{6}")
    exclude = _os.path.abspath(exclude_dir) if exclude_dir else None

    _CUTOFF_YYYYMMDD = "20261120"
    best = None
    try:
        for name in _os.listdir(base_dir):
            m = pat.match(name)
            if not m:
                continue

            if m.group(1) < _CUTOFF_YYYYMMDD:
                continue
            d = _os.path.join(base_dir, name)
            if not _os.path.isdir(d):
                continue
            if exclude and _os.path.abspath(d) == exclude:
                continue
            rp = _os.path.join(d, "report.json")
            if _os.path.exists(rp) and (best is None or name > best[0]):
                best = (name, rp)
    except Exception:
        return None
    return best[1] if best else None

def import_from_report(report_path):
    import json as _json
    try:
        with open(report_path, encoding="utf-8") as fh:
            a = _json.load(fh)
        if not isinstance(a, dict):
            return None
    except Exception:
        return None

    metas = a.get("meta_findings", []) or []

    def mk(kind):
        out = set()
        for m in metas:
            if isinstance(m, dict) and m.get("kind") == kind and m.get("value"):
                out.add(_meta_key(kind, m["value"]))
        return sorted(out)

    # report.json holds neither the fingerprints of the JS files nor all addresses; the folder beside it does.
    def raw(name):
        try:
            with open(os.path.join(os.path.dirname(os.path.abspath(report_path)), "raw", name), encoding="utf-8") as fh:
                return [x for x in fh.read().splitlines() if x.strip()]
        except OSError:
            return None
    js_hashes = {}
    for line in raw("meta_js_hash.txt") or []:
        u, sep, h = line.split("js_hash=", 1)[-1].strip().rpartition("|")
        if sep and u and h:
            js_hashes[u] = h
    all_urls = raw("urls_all.txt")

    subs_list = a.get("subdomains", []) or []
    subs = sorted({s.get("subdomain") for s in subs_list if isinstance(s, dict) and s.get("subdomain")})
    live = sorted({s.get("subdomain") for s in subs_list
                   if isinstance(s, dict) and s.get("alive") and s.get("subdomain")})
    urls = sorted(set(u.strip() for u in all_urls or [] if u.strip().startswith("http")))
    techs = sorted({t.get("technology") for t in a.get("technologies", []) if isinstance(t, dict) and t.get("technology")})
    secrets = sorted({s.get("value") for s in a.get("secrets", []) if isinstance(s, dict) and s.get("value")})
    params_block = a.get("parameters", {}) or {}
    params = sorted({p.get("param") for p in params_block.get("all", []) if isinstance(p, dict) and p.get("param")})

    return {
        "timestamp": a.get("baseline_time") or "imported",
        "subdomains": subs, "live_hosts": live, "urls": urls,
        "technologies": techs, "secrets": secrets, "parameters": params,
        "js_endpoints": mk("js_endpoint"), "js_live": mk("js_live"),
        "takeovers": mk("takeover"), "sourcemaps": mk("js_sourcemap"),

        "js_secrets": mk("js_secret"), "exposures": mk("exposure"), "cors": mk("cors"),
        "bypasses": mk("bypass"), "oob_ssrf": mk("oob_ssrf"), "cloud_buckets": mk("cloud"),
        "graphql": mk("graphql"), "js_verified": mk("js_candidate_live"),
        "nuclei": mk("nuclei"), "supplychain": mk("supplychain"),
        "js_hashes": js_hashes,
        "_unknown": [] if all_urls is not None else ["urls"],       # without the folder every address would look new
    }

def _normalize_url_for_diff(url):
    if not url or not isinstance(url, str):
        return url or ""
    try:
        from urllib.parse import urlparse
        import re

        _ASSET_FILE = re.compile(r"\.(?:m?js|css|map|json|wasm|woff2?|ttf|otf|eot|png|jpe?g|gif|svg|webp|avif|ico|mp4|webm|html?)$", re.I)
        _ASSET_HASH = re.compile(r"[.\-](?=[0-9a-z]*[0-9])(?=[0-9a-z]*[a-z])[0-9a-z]{8,}(?=[.\-]|$)", re.I)
        p = urlparse(url.strip())
        scheme = (p.scheme or "http").lower()
        netloc = (p.netloc or "").lower()
        path = p.path or "/"

        parts = path.split("/")
        out = []
        for seg in parts:
            if not seg:
                out.append(seg); continue

            if seg.isdigit() and len(seg) >= 3:
                out.append("{ID}")

            elif re.match(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", seg, re.I):
                out.append("{ID}")

            elif ("." in seg or "-" in seg) and _ASSET_FILE.search(seg) and _ASSET_HASH.search(seg):
                out.append(_ASSET_HASH.sub(".{H}", seg.lower()))

            elif len(seg) >= 12 and "-" not in seg and "_" not in seg and "." not in seg \
                    and any(c.isdigit() for c in seg) and any(c.isalpha() for c in seg):
                out.append("{ID}")
            else:
                out.append(seg.lower())
        norm_path = "/".join(out).rstrip("/") or "/"

        while "//" in norm_path:
            norm_path = norm_path.replace("//", "/")

        return f"{scheme}://{netloc}{norm_path}"
    except Exception:
        return url.lower()

def compute_diff(current, baseline):
    diff = {}

    _URL_LIKE = {"urls", "js_endpoints", "js_live", "sourcemaps"}
    for key, _tr, _en in CATEGORIES:
        cur_raw = current.get(key, []) or []
        old_raw = baseline.get(key, []) or []
        if key in (baseline.get("_unknown") or ()):
            continue
        if key in _URL_LIKE:

            cur_map = {}
            for u in cur_raw:
                k = _normalize_url_for_diff(u)

                cur_map.setdefault(k, u)
            old_keys = {_normalize_url_for_diff(u) for u in old_raw}
            new_keys = set(cur_map) - old_keys
            new = sorted(cur_map[k] for k in new_keys)
        else:
            cur = set(cur_raw); old = set(old_raw)
            new = sorted(cur - old)
        if new:
            diff[key] = new

    cur_h_raw = current.get("js_hashes", {}) or {}
    old_h_raw = baseline.get("js_hashes", {}) or {}
    cur_h = {_normalize_url_for_diff(u): h for u, h in cur_h_raw.items()}
    old_h = {_normalize_url_for_diff(u): h for u, h in old_h_raw.items()}
    changed = sorted(u for u in cur_h if u in old_h and cur_h[u] != old_h[u])
    if changed:
        diff["changed_js"] = changed
    return diff

def save_baseline(path, snap):
    if not path:
        return
    try:

        snap_with_ver = dict(snap)
        snap_with_ver["_baseline_version"] = _BASELINE_VERSION
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(snap_with_ver, f, ensure_ascii=False)
            try:
                f.flush(); os.fsync(f.fileno())
            except Exception:
                pass
        os.replace(tmp, path)
        try:
            os.chmod(path, 0o600)
        except Exception:
            pass
    except Exception:
        pass
