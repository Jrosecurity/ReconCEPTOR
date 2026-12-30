
import re
from core.i18n import t
import threading
import http.client
import ssl
from core.ssl_context import make_ssl_context
from concurrent.futures import ThreadPoolExecutor, as_completed

from core.runner import skip_requested, reset_skip

_SUFFIXES = [
    "", "-prod", "-production", "-dev", "-development", "-staging", "-stage",
    "-test", "-testing", "-qa", "-uat", "-assets", "-static", "-media",
    "-uploads", "-upload", "-files", "-file", "-data", "-backup", "-backups",
    "-bak", "-logs", "-log", "-public", "-private", "-internal", "-archive",
    "-cdn", "-images", "-img", "-storage", "-store", "-app", "-web", "-api",
    "-config", "-secret", "-secrets", "-db", "-database", "-dump", "-temp", "-tmp",
]
_PREFIXES = [
    "", "prod-", "dev-", "staging-", "test-", "assets-", "static-", "backup-",
    "media-", "cdn-", "app-", "web-", "internal-", "data-",
]

_LISTING_PUBLIC = re.compile(r"<ListBucketResult|<EnumerationResults", re.I)
_ACCESS_DENIED = re.compile(r"AccessDenied|<Code>\s*AccessDenied|InvalidAccessKeyId"
                            r"|AuthenticationFailed|ResourceNotFound", re.I)
_NOSUCH = re.compile(r"NoSuchBucket|InvalidBucketName|The specified bucket does not exist"
                     r"|BucketNotFound", re.I)

_VALID_BUCKET = re.compile(r"^[a-z0-9][a-z0-9.\-]{1,61}[a-z0-9]$")

def _valid_bucket(name: str) -> bool:
    if not (3 <= len(name) <= 63):
        return False
    if not _VALID_BUCKET.match(name):
        return False
    if ".." in name or ".-" in name or "-." in name:
        return False
    if re.match(r"^\d+\.\d+\.\d+\.\d+$", name):
        return False
    return True

def _probe(host: str, path: str, timeout: float = 8.0, _region=None):
    conn = None
    try:

        ctx = make_ssl_context()
        conn = http.client.HTTPSConnection(host, timeout=timeout, context=ctx)
        conn.request("GET", path, headers={
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                          "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
            "Accept": "*/*",
        })
        resp = conn.getresponse()
        status = resp.status
        body = resp.read(8192)
        region = resp.getheader("x-amz-bucket-region") or ""
        if status in (301, 307) and _region is None and re.fullmatch(r"[a-z0-9-]{5,25}", region):
            # The bucket is in another region: this answer only says where, not whether it is public.
            return _probe(re.sub(r"(^|\.)s3\.amazonaws\.com$", rf"\1s3.{region}.amazonaws.com", host), path, timeout, region)
        try:
            body = body.decode("utf-8", "replace")
        except Exception:
            body = ""
        return status, body
    except Exception:
        return None, ""
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

def _classify(status, body):
    if status is None:
        return None

    if status == 200 and _LISTING_PUBLIC.search(body):
        return "public"

    if _NOSUCH.search(body):
        return None

    if status == 403 and _ACCESS_DENIED.search(body):
        return "private"

    return None

def _endpoints(bucket: str):
    if "/" in bucket:           # Azure account/container as named in the JS
        account, _, container = bucket.partition("/")
        return [("azure", f"{account}.blob.core.windows.net", f"/{container}?restype=container&comp=list")]
    return [
        # The certificate *.s3.amazonaws.com does not cover names with dots.
        ("s3", "s3.amazonaws.com", f"/{bucket}/") if "." in bucket else ("s3", f"{bucket}.s3.amazonaws.com", "/"),
        ("gcs",   "storage.googleapis.com",                   f"/{bucket}/"),

        ("azure", f"{bucket}.blob.core.windows.net",          f"/{bucket}?restype=container&comp=list"),
    ]

def _org(domain):
    """acme for app.eu.acme.com: "app-backup" belongs to anybody"""
    from modules.active.takeover import _registrable_apex
    return (_registrable_apex(domain) or domain).split(".")[0].lower()

def _gen_candidates(domain: str, subdomains, max_results: int = 400):
    """Names that carry the name of the target. A plain word from a subdomain ("billing") would be the bucket of
    somebody else."""
    org = _org(domain)
    hosts = list(dict.fromkeys(s.lower().strip(".") for s in (subdomains or []) if s.lower().endswith("." + domain)))
    labels = list(dict.fromkeys(p for h in hosts for p in h[:-len(domain) - 1].split(".") if p != "www" and 2 <= len(p) <= 40))
    known = [f"{pre}{base}{suf}" for base in dict.fromkeys((org, org.replace("-", "")))
             for pre in _PREFIXES for suf in _SUFFIXES]
    from_subs = [n for h in hosts for n in (h,)] + [n for w in labels for n in (f"{org}-{w}", f"{w}-{org}", f"{org}{w}")]
    # A bucket that serves a site has the name of the host. The common names come first, then both kinds in turn.
    ordered = [domain, f"www.{domain}"] + known[:len(_SUFFIXES)]
    rest = known[len(_SUFFIXES):]
    third = max(1, max_results // 3)
    ordered += [n for n in hosts[:third]] + from_subs[len(hosts):][:third] + rest + from_subs
    return [n for n in dict.fromkeys(ordered) if _valid_bucket(n)][:max_results]

_RX_S3_VHOST = re.compile(r"([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])\.s3(?:[.\-][a-z0-9]+)*\.amazonaws\.com", re.I)
_RX_S3_PATH = re.compile(r"(?<![a-z0-9.\-])s3(?:[.\-][a-z0-9]+)*\.amazonaws\.com/([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])", re.I)
_RX_GCS = re.compile(r"storage\.googleapis\.com/([a-z0-9][a-z0-9._\-]{1,61}[a-z0-9])", re.I)
_RX_GCS_V = re.compile(r"([a-z0-9][a-z0-9._\-]{1,61}[a-z0-9])\.storage\.googleapis\.com", re.I)
_RX_AZURE = re.compile(r"([a-z0-9]{3,24})\.blob\.core\.windows\.net(?:/([a-z0-9$][a-z0-9\-]{2,62})(?=[/?\"'|\s]|$))?", re.I)

def _extract_buckets(text: str):
    out = set()
    if not text:
        return out
    for m in _RX_S3_VHOST.finditer(text):
        out.add(("s3", m.group(1).lower()))
    for m in _RX_S3_PATH.finditer(text):
        out.add(("s3", m.group(1).lower()))
    for m in _RX_GCS.finditer(text):
        out.add(("gcs", m.group(1).lower()))
    for m in _RX_GCS_V.finditer(text):
        out.add(("gcs", m.group(1).lower()))
    for m in _RX_AZURE.finditer(text):
        out.add(("azure", m.group(1).lower() + ("/" + m.group(2).lower() if m.group(2) else "")))
    return {(prov, name) for prov, name in out
            if (_valid_bucket(name) or prov == "azure") and not _is_third_party(name)}

def _buckets_from_recon(datastore):
    real = set()

    _META_PREFIXES = ("js_finding=", "js_external=", "js_endpoint=", "js_infra=", "js_secret=")
    try:
        for v in datastore.get_values("meta"):
            if v.startswith(_META_PREFIXES) and (
                "amazonaws" in v or "googleapis" in v or "blob.core.windows.net" in v
            ):
                real |= _extract_buckets(v)
    except Exception:
        pass

    try:
        for u in datastore.get_values("url"):
            if "amazonaws.com" in u or "googleapis.com" in u or "blob.core.windows.net" in u:
                real |= _extract_buckets(u)
    except Exception:
        pass
    return real

_RX_FB_RTDB     = re.compile(r"\b([a-z0-9][a-z0-9\-]{2,62})\.firebaseio\.com\b", re.I)
_RX_FB_RTDB_REG = re.compile(r"\b([a-z0-9][a-z0-9\-]{2,62})\.((?:[a-z0-9\-]{1,30})\.firebasedatabase\.app)\b", re.I)
_RX_FB_STORAGE  = re.compile(r"\b([a-z0-9][a-z0-9\-]{2,62})\.appspot\.com\b", re.I)

_RX_S3_COMPAT   = re.compile(
    r"\b([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])\."
    r"((?:[a-z0-9\-]{1,20}\.)?digitaloceanspaces\.com"
    r"|s3\.[a-z0-9\-]{1,30}\.wasabisys\.com"
    r"|[a-z0-9\-]{1,30}\.linodeobjects\.com"
    r"|oss-[a-z0-9\-]{1,30}\.aliyuncs\.com"
    r"|[a-z0-9]{20,40}\.r2\.cloudflarestorage\.com)\b",
    re.I)

_FB_LIB_DENY = {"fir", "firebase", "demo", "test", "example", "sample", "quickstart",
                "fir-demo", "your-app", "your-project", "my-app", "myapp", "project-id"}

def _classify_fb_rtdb(status, body):
    if status is None:
        return None
    if status == 200:
        b = (body or "").strip()

        if b.startswith('{"error"') or ('"error"' in b[:80].lower() and "denied" in b.lower()):
            return "private"
        return "public"
    if status in (401, 403):
        return "private"
    return None

def _classify_fb_storage(status, body):
    if status is None:
        return None
    bl = (body or "").lower()
    if status == 200 and '"error"' not in bl[:80]:
        return "public"
    if status in (401, 403):
        return "private"
    return None

def _fb_compat_targets(datastore):
    out, seen = [], set()

    def _add(provider, name, host, path, kind):
        k = (provider, host, path)
        if k not in seen:
            seen.add(k)
            out.append((provider, name, host, path, kind))

    texts = []
    _MP = ("js_finding=", "js_external=", "js_endpoint=", "js_infra=", "js_secret=")

    try:
        for v in (datastore.get_values("meta") or []):
            if isinstance(v, str) and v.startswith(_MP):
                texts.append(v)
    except Exception:
        pass
    try:
        for u in (datastore.get_values("url") or []):
            if isinstance(u, str):
                texts.append(u)
    except Exception:
        pass

    for tx in texts:
        for m in _RX_FB_RTDB.finditer(tx):
            inst = m.group(1).lower()
            if inst in _FB_LIB_DENY:
                continue
            _add("firebase-rtdb", inst, f"{inst}.firebaseio.com", "/.json", "fb_rtdb")
        for m in _RX_FB_RTDB_REG.finditer(tx):
            inst = m.group(1).lower()
            if inst in _FB_LIB_DENY:
                continue
            _add("firebase-rtdb", inst, f"{inst}.{m.group(2).lower()}", "/.json", "fb_rtdb")
        for m in _RX_FB_STORAGE.finditer(tx):
            b = m.group(1).lower()
            if b in _FB_LIB_DENY:
                continue
            _add("firebase-storage", b, "firebasestorage.googleapis.com",
                 f"/v0/b/{b}.appspot.com/o", "fb_storage")
        for m in _RX_S3_COMPAT.finditer(tx):
            bucket = m.group(1).lower()
            endpoint = m.group(2).lower()
            if _is_third_party(bucket) or not (3 <= len(bucket) <= 63):
                continue
            _add("s3-compat", bucket, f"{bucket}.{endpoint}", "/", "xml")
    return out

_THIRD_PARTY_BUCKETS = {
    "workbox-cdn", "workbox-sw", "workbox", "workboxsw",
    "gstatic", "www-gstatic", "chrome", "commondatastorage",
    "chromium-browser-snapshots", "chromium-browser-continuous",
    "polyfill", "polyfill-io", "cdnjs", "jsdelivr", "unpkg",
    "bootstrapcdn", "maxcdn", "code-prettify", "google-code-prettify",
    "cloudflare-ipfs", "gravatar", "googleapis", "google", "googleusercontent",
    "firebasestorage", "firebase", "firebaseio", "youtube", "ytimg", "ggpht",
    "fontawesome", "fonts", "typekit", "use-fontawesome",
    "sentry", "sentry-cdn", "browser-sentry", "segment", "cdn-segment",
    "google-analytics", "googletagmanager", "googleads", "doubleclick",
    "recaptcha", "hcaptcha", "stripe", "js-stripe", "paypalobjects",
    "cloudfront", "akamaihd", "fastly", "amazonaws",
}

def _is_third_party(name: str) -> bool:
    n = name.lower()
    if n in _THIRD_PARTY_BUCKETS:
        return True

    for pref in ("workbox", "polyfill", "sentry", "fontawesome", "gstatic",
                 "firebase", "google-", "googleapis"):
        if n.startswith(pref):
            return True
    return False

def check_cloud_buckets(datastore, domain, progress, threads=20, max_candidates=400):
    reset_skip()
    try:
        subs = datastore.get_values("subdomain")
    except Exception:
        subs = []

    real_buckets = _buckets_from_recon(datastore)

    special_targets = _fb_compat_targets(datastore)

    guessed = _gen_candidates(domain, subs, max_results=max_candidates)

    jobs = []
    seen_pairs = set()
    for prov, name in real_buckets:
        key = (prov, name)
        if key not in seen_pairs:
            seen_pairs.add(key)
            jobs.append((prov, name, "js"))
    for name in guessed:
        for prov, _h, _p in _endpoints(name):
            key = (prov, name)
            if key not in seen_pairs:
                seen_pairs.add(key)
                jobs.append((prov, name, "guess"))

    if not jobs and not special_targets:
        try:
            progress.finish("cloud", "ok", t("aday üretilemedi", "no candidates generated"))
        except Exception:
            pass
        return {"found": 0}

    try:
        _sp = (t(f" + {len(special_targets)} Firebase/S3-uyumlu", f" + {len(special_targets)} Firebase/S3-compatible") if special_targets else "")
        progress.info(t(f"Cloud bucket: {len(real_buckets)+len(special_targets)} gerçek (JS/crawl){_sp} + "
                      f"{len(guessed)} tahmin adayı taranıyor",
                      f"Cloud bucket: scanning {len(real_buckets)+len(special_targets)} real (JS/crawl){_sp} + "
                      f"{len(guessed)} guessed candidates"))
    except Exception:
        pass

    found = []
    lock = threading.Lock()

    def _host_path(provider, bucket):
        for prov, host, path in _endpoints(bucket):
            if prov == provider:
                return host, path
        return None, None

    def _scan(job):
        provider, bucket, origin = job
        if skip_requested():
            return
        host, path = _host_path(provider, bucket)
        if not host:
            return
        status, body = _probe(host, path)
        access = _classify(status, body)
        if not access:
            return

        if origin == "guess" and access != "public":
            return
        url = f"https://{host}{path}"

        access_final = access
        if origin == "guess" and access == "public" and body:
            body_l = body.lower()[:20000]
            apex_kw = _org(domain)
            dom_l = domain.lower()

            def _has_bounded(needle, hay):
                pos = 0
                nlen = len(needle)
                while True:
                    i = hay.find(needle, pos)
                    if i < 0:
                        return False
                    left_ok = (i == 0 or not hay[i-1].isalnum())
                    j = i + nlen
                    right_ok = (j >= len(hay) or not hay[j].isalnum())
                    if left_ok and right_ok:
                        return True
                    pos = i + 1
            has_target_trace = (
                _has_bounded(dom_l, body_l) or
                f"@{apex_kw}." in body_l or
                f"//{apex_kw}." in body_l or
                _has_bounded(f".{apex_kw}.", body_l)
            )
            if not has_target_trace:
                access_final = "public_maybe_foreign"
        with lock:
            found.append((provider, bucket, access_final, url, origin))

    if jobs:
        with ThreadPoolExecutor(max_workers=max(2, threads)) as pool:
            futs = [pool.submit(_scan, j) for j in jobs]
            for fut in as_completed(futs):
                if skip_requested():
                    for f in futs:
                        f.cancel()
                    break

    def _scan_special(tgt):
        if skip_requested():
            return
        provider, name, host, path, kind = tgt
        status, body = _probe(host, path)
        if kind == "fb_rtdb":
            access = _classify_fb_rtdb(status, body)
        elif kind == "fb_storage":
            access = _classify_fb_storage(status, body)
        else:
            access = _classify(status, body)
        if not access:
            return
        url = f"https://{host}{path}"
        with lock:
            found.append((provider, name, access, url, "js"))

    if special_targets:
        with ThreadPoolExecutor(max_workers=max(2, min(threads, len(special_targets)))) as pool2:
            fs2 = [pool2.submit(_scan_special, t) for t in special_targets]
            for fut in as_completed(fs2):
                if skip_requested():
                    for f in fs2:
                        f.cancel()
                    break

    for provider, bucket, access, url, origin in found:
        datastore.add("meta", f"cloud_bucket={provider}|{bucket}|{access}|{url}|{origin}", "cloud")

    pub = sum(1 for f in found if f[2] == "public")
    real_found = sum(1 for f in found if f[4] == "js")
    try:
        if found:
            progress.finish("cloud", "ok",
                            t(f"{len(found)} bucket ({pub} PUBLIC, {real_found} JS/crawl-kaynaklı)",
                              f"{len(found)} buckets ({pub} PUBLIC, {real_found} JS/crawl-sourced)"))
        else:
            progress.finish("cloud", "ok", t("açık bucket yok", "no open buckets"))
    except Exception:
        pass
    return {"found": len(found), "public": pub, "from_recon": real_found}
