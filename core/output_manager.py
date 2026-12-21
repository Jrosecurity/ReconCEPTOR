
import os
import time
import uuid

def create_output_dir(domain: str, base_dir: str = None) -> dict:
    if not base_dir:
        base_dir = os.path.join(os.getcwd(), "outputs")

    ts      = time.strftime("%Y%m%d_%H%M%S")
    uid     = uuid.uuid4().hex[:6]

    safe_domain = domain.replace(".", "_").replace("/", "_")
    folder_name = f"{safe_domain}_{ts}_{uid}"

    root = os.path.join(base_dir, folder_name)
    raw  = os.path.join(root, "raw")

    os.makedirs(raw, exist_ok=True)

    try:
        os.chmod(root, 0o700)
    except Exception:
        pass

    return {
        "root":      root,
        "raw":       raw,
        "json":      os.path.join(root, "report.json"),
        "markdown":  os.path.join(root, "report.md"),
        "findings":  os.path.join(root, "findings.jsonl"),
        "dirty_log": os.path.join(root, "dirty.log"),
        "log":       os.path.join(root, "terminal.log"),

        "baseline":  os.path.join(base_dir, f".baseline_{safe_domain}.json"),
    }

def reuse_output_dir(root: str, domain: str) -> dict:
    raw = os.path.join(root, "raw")
    os.makedirs(raw, exist_ok=True)
    try:
        os.chmod(root, 0o700)
    except Exception:
        pass
    base_dir = os.path.dirname(os.path.abspath(root))
    safe_domain = domain.replace(".", "_").replace("/", "_")
    return {
        "root":      root,
        "raw":       raw,
        "json":      os.path.join(root, "report.json"),
        "markdown":  os.path.join(root, "report.md"),
        "findings":  os.path.join(root, "findings.jsonl"),
        "dirty_log": os.path.join(root, "dirty.log"),
        "log":       os.path.join(root, "terminal.log"),
        "baseline":  os.path.join(base_dir, f".baseline_{safe_domain}.json"),
    }

def dump_all_findings(datastore, raw_dir):
    import os
    written = {}

    def _w(fname, lines):
        lines = [x for x in lines if x]
        if not lines:
            return
        try:
            with open(os.path.join(raw_dir, fname), "w", encoding="utf-8") as f:
                f.write("\n".join(sorted(set(lines))) + "\n")
            written[fname] = len(set(lines))
        except Exception:
            pass

    _w("subdomains.txt",   datastore.get_values("subdomain"))
    _w("ips.txt",          datastore.get_values("ip"))
    _w("ports.txt",        datastore.get_values("port"))
    _w("emails.txt",       datastore.get_values("email"))
    _w("parameters.txt",   datastore.get_values("parameter"))
    _w("secrets.txt",      datastore.get_values("secret"))
    _w("technologies.txt", datastore.get_values("technology"))
    _w("urls_all.txt",     datastore.get_values("url"))

    hist, other = [], []
    for row in datastore.get_all("url"):
        val = row.get("value")
        srcs = row.get("sources") or []
        if any("historical" in str(s).lower() or "wayback" in str(s).lower() for s in srcs):
            hist.append(val)
        else:
            other.append(val)
    _w("urls_historical.txt", hist)
    _w("urls_current.txt",    other)

    buckets = {}
    for m in datastore.get_values("meta"):
        if "=" not in m:
            continue
        prefix = m.split("=", 1)[0]
        buckets.setdefault(prefix, []).append(m.split("=", 1)[1])

    meta_names = {
        "js_live": "js_live_endpoints.txt", "js_endpoint": "js_endpoints_all.txt",
        "js_param_endpoint": "js_param_endpoints.txt", "js_secret": "js_secrets.txt",
        "js_sourcemap": "js_sourcemaps.txt", "js_library": "js_libraries.txt",
        "takeover": "takeover.txt", "dnsintel": "dnsintel.txt", "exposure": "exposure.txt",
        "cors": "cors.txt", "graphql": "graphql.txt", "cloud_bucket": "cloud_buckets.txt",
        "oob_ssrf": "oob_ssrf.txt", "supplychain": "supplychain.txt",
        "cachedeception": "cache_deception.txt", "cachepoisoning": "cache_poisoning.txt",
        "bypass": "bypass.txt", "discovery": "discovery.txt", "origin_cdn": "origin_cdn.txt",
        "secret_verified": "secrets_verified.txt", "server": "servers.txt",
        "param_url": "param_urls.txt", "param_hint": "param_hints.txt",
    }
    for prefix, vals in buckets.items():
        _w(meta_names.get(prefix, f"meta_{prefix}.txt"), vals)

    _dyn_eps = []
    for prefix in ("js_endpoint", "js_param_endpoint"):
        for v in buckets.get(prefix, []):
            if "[dyn]" in v:
                _dyn_eps.append(f"{prefix}={v}")
    _w("js_endpoints_dynamic.txt", _dyn_eps)

    return written
