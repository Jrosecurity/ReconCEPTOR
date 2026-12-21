
import os
import re
import threading
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from utils.dns_utils import dns_resolve_all
from core.runner import skip_requested, reset_skip
from core.i18n import t

PREFIXES = [

    "dev", "staging", "stage", "stg", "test", "uat", "qa", "prod", "prd",
    "production", "preprod", "preview", "demo", "sandbox", "beta", "alpha",
    "old", "new", "legacy", "v1", "v2", "v3",

    "admin", "administrator", "admin2", "manage", "manager", "manager2", "control",
    "panel", "dashboard", "console", "portal", "backend", "internal", "corp",
    "intranet", "secure", "private",

    "api", "api2", "apis", "api-v1", "api-v2", "rest", "graphql", "gql", "ws",
    "websocket", "webhook", "callback", "service", "services", "svc", "gateway",

    "app", "apps", "web", "www", "www2", "m", "mobile", "site", "sites",
    "blog", "docs", "help", "support", "faq", "kb", "wiki", "feedback",
    "status", "health",

    "auth", "auth0", "sso", "oauth", "okta", "jwt", "login", "signin", "signup",
    "register", "account", "accounts", "profile", "user", "users", "settings",

    "pay", "payment", "payments", "checkout", "cart", "shop", "store", "market",
    "billing", "invoice", "orders", "order", "product", "products",

    "chat", "msg", "message", "messages", "notify", "notification",
    "stream", "live", "video", "voice",

    "s3", "bucket", "storage", "blob", "files", "file", "upload", "uploads",
    "download", "downloads", "static", "assets", "cdn", "cdn2", "media",
    "img", "images",

    "git", "gitlab", "github", "bitbucket", "jenkins", "ci", "cd", "argo", "argocd",
    "k8s", "kubernetes", "registry", "harbor", "docker", "artifact", "artifacts",

    "grafana", "prometheus", "kibana", "elk", "logs", "log", "logging",
    "metrics", "stats", "monitor", "monitoring",

    "db", "database", "redis", "cache", "queue", "kafka", "rabbit", "mq",
    "mongo", "elastic", "postgres", "mysql",

    "mail", "mail2", "smtp", "imap", "pop", "webmail", "email",

    "vpn", "ftp", "sftp", "ssh", "proxy", "lb", "ns1", "ns2", "dns", "dns1", "dns2",

    "debug", "dev2", "test2", "testing", "sandbox2",
]

SEPARATORS = ["-", ".", "_"]

LEVEL3_PREFIXES = ["dev", "staging", "stage", "stg", "test", "uat", "qa",
                   "prod", "prd", "preprod", "beta", "sandbox", "demo",
                   "old", "new", "v1", "v2"]

WORD_MUTATIONS = {
    "api": ["api-v1", "api-v2", "api-dev", "api-old", "api-test", "api-internal"],
    "dev": ["dev2", "dev-api", "dev-portal"],
    "admin": ["admin2", "admin-panel", "administrator"],
    "app": ["app2", "app-api", "webapp"],
    "test": ["test2", "testing", "testapi"],
    "staging": ["staging2", "stage", "stg"],
    "mail": ["mail2", "webmail", "smtp"],
    "www": ["www2", "web", "portal"],
}

def _adaptive_cap(n_subs):
    if n_subs < 20:      return 500
    if n_subs < 100:     return 1000
    if n_subs < 300:     return 2000
    return 3000

def _roundrobin_bases(per_base, bases):
    out, i, active = [], 0, True
    while active:
        active = False
        for b in bases:
            lst = per_base.get(b)
            if lst and i < len(lst):
                out.append(lst[i]); active = True
        i += 1
    return out

_NUM_LABEL_RE = re.compile(r'^([a-z][a-z.\-]*?)(\d{1,3})([a-z.\-]*)$', re.I)

_HIVALUE_TOKENS = ("api", "admin", "auth", "sso", "login", "oauth", "token", "secure", "pay", "payment",
                   "billing", "checkout", "merchant", "partner", "portal", "internal", "intranet",
                   "gateway", "graphql", "grpc", "rpc", "app", "backend", "bff", "console", "dashboard",
                   "manage", "mgmt", "dev", "stg", "staging", "test", "uat", "qa", "prod", "preprod",
                   "k8s", "kube", "git", "gitlab", "jenkins", "vault", "vpn", "panel", "account",
                   "user", "users", "webhook", "callback", "upload", "file", "download")

_BASE_JUNK_RE = re.compile(r'^(?:[0-9a-f]{8,}|[0-9]+|[0-9a-f]{4,}-[0-9a-f-]{8,})$', re.I)

def _has_hivalue(lb):
    segs = set(re.split(r'[.\-_]+', lb))
    for tok in _HIVALUE_TOKENS:
        if len(tok) <= 4:
            if tok in segs:
                return True
        elif tok in lb:
            return True
    return False

def _rank_bases(all_bases, cap, live_bases=None):
    live = live_bases or set()
    clean = []
    for b in all_bases:
        if not b:
            continue
        lb = b.lower()
        if lb.startswith("_") or len(lb) > 40:
            continue
        head = lb.split(".")[0]
        if _BASE_JUNK_RE.match(head):
            continue

        clean.append(b)
    def _score(b):
        lb = b.lower()
        return (0 if (live and lb in live) else 1,
                0 if _has_hivalue(lb) else 1,
                lb.count("."),
                len(lb), lb)
    clean.sort(key=_score)
    return clean[:cap]

def _number_mutations(bases, domain, cap, exclude=None):
    exclude = exclude or set()
    out, seen = [], set()
    def _add(label):
        label = label.strip("-._")
        c = f"{label}.{domain}"

        if label and len(label) >= 2 and c not in seen and c not in exclude and len(out) < cap:
            seen.add(c); out.append(c)
    def _skip_base(base):
        lb = base.lower()
        return ("." in base or lb.startswith("_") or len(lb) > 40
                or _BASE_JUNK_RE.match(lb.split(".")[0]))

    for base in bases:
        if _skip_base(base):
            continue
        m = _NUM_LABEL_RE.match(base)
        if not m:
            continue
        pre, num, post = m.group(1), m.group(2), m.group(3)
        w, n = len(num), int(num)
        if not post:
            _add(pre)

        for k in list(range(max(1, n - 1), n + 3)) + [1, 2, 3]:
            if k == n:
                continue
            _add(f"{pre}{str(k).zfill(w)}{post}")
            if w > 1:
                _add(f"{pre}{k}{post}")

    for base in bases:
        if _skip_base(base) or len(base) > 14 or any(ch.isdigit() for ch in base):
            continue
        for suf in ("1", "2", "3", "01", "02"):
            _add(f"{base}{suf}")
        _add(f"{base}-1"); _add(f"{base}-2")
    return out

def generate_permutations(subdomains, domain, max_results=None, live_bases=None):

    if max_results is None or max_results <= 0:
        max_results = _adaptive_cap(len(subdomains))

    domain = (domain or "").lower()
    subdomains = [s.lower() for s in subdomains if s]
    input_set = set(subdomains)
    suffix = "." + domain

    found_prefixes = set()
    for sub in subdomains:
        if not sub.endswith(suffix):
            continue
        base = sub[:-len(suffix)]
        for part in base.replace(".", "-").split("-"):

            if part and len(part) > 1 and not part.startswith("_") and not _BASE_JUNK_RE.match(part):
                found_prefixes.add(part.lower())
    static_prefixes = list(PREFIXES)
    extra_prefixes = sorted(found_prefixes - set(PREFIXES))[:60]
    all_prefixes = static_prefixes + extra_prefixes

    _all_bases = sorted({s[:-len(suffix)] for s in subdomains if s.endswith(suffix)})
    sub_bases = _rank_bases(_all_bases, min(max(50, len(_all_bases)), 120), live_bases=live_bases)

    out, seen = [], set()
    def _push(c):
        if c and c not in seen and c not in input_set and c != domain and len(out) < max_results:
            seen.add(c); out.append(c)

    for prefix in PREFIXES:
        _push(f"{prefix}.{domain}")
        for m in WORD_MUTATIONS.get(prefix, []):
            _push(f"{m}.{domain}")

    for _c in _number_mutations(sub_bases, domain, max(30, int(max_results * 0.2)), exclude=input_set):
        _push(_c)

    for prefix in extra_prefixes:
        if len(out) >= max_results:
            break
        _push(f"{prefix}.{domain}")

    lvl_pb, combo_pb, us_pb = {}, {}, {}
    for base in sub_bases:
        lvl_pb[base] = ([f"{e}.{base}.{domain}" for e in LEVEL3_PREFIXES if e != base]
                        if (base and "." not in base) else [])
        cc, uu = [], []
        if base:
            for prefix in all_prefixes:
                if prefix == base:
                    continue
                cc.append(f"{prefix}-{base}.{domain}"); cc.append(f"{base}-{prefix}.{domain}")
                cc.append(f"{prefix}.{base}.{domain}"); cc.append(f"{base}.{prefix}.{domain}")
                uu.append(f"{prefix}_{base}.{domain}"); uu.append(f"{base}_{prefix}.{domain}")
        combo_pb[base], us_pb[base] = cc, uu

    lvl_ord   = _roundrobin_bases(lvl_pb,   sub_bases)
    combo_ord = _roundrobin_bases(combo_pb, sub_bases)
    us_ord    = _roundrobin_bases(us_pb,    sub_bases)

    from itertools import zip_longest
    for a, b in zip_longest(lvl_ord, combo_ord):
        if len(out) >= max_results:
            break
        if a is not None:
            _push(a)
        if b is not None:
            _push(b)

    for c in us_ord:
        if len(out) >= max_results:
            break
        _push(c)

    return out[:max_results]

def resolve_permutations(candidates, domain, progress,
                         max_workers=30, timeout=3.0, wildcard_ips=None):
    found, lock = [], threading.Lock()
    wset = set(wildcard_ips or [])

    def _check(cand):
        if skip_requested():
            return
        ips = dns_resolve_all(cand, timeout=timeout)
        if not ips:
            return
        if wset and set(ips).issubset(wset):
            return
        with lock:
            found.append({"value": cand, "ip": ips[0], "_ips": list(ips),
                          "sources": ["permutation"], "source_count": 1})

    progress.info(t(f"Permutation: {len(candidates)} aday DNS ile kontrol ediliyor...", f"Permutation: checking {len(candidates)} candidates via DNS..."))
    reset_skip()
    with ThreadPoolExecutor(max_workers=max(2, max_workers)) as pool:
        list(as_completed([pool.submit(_check, c) for c in candidates]))

    _dl = (domain or "").lower()
    by_parent = defaultdict(list)
    for fnd in found:
        parts = fnd["value"].split(".", 1)
        if len(parts) == 2 and parts[1].lower() != _dl:
            by_parent[parts[1]].append(fnd)
    drop = set()
    for parent, items in by_parent.items():
        if len(items) < 4:
            continue
        r1 = dns_resolve_all(f"zz9{os.urandom(5).hex()}.{parent}", timeout=timeout)
        r2 = dns_resolve_all(f"qz8{os.urandom(5).hex()}.{parent}", timeout=timeout)
        if not (r1 and r2):
            continue
        child_wips = set(r1) | set(r2)
        r3 = dns_resolve_all(f"zj7{os.urandom(5).hex()}.{parent}", timeout=timeout)
        if r3:
            child_wips |= set(r3)

        matched = [it for it in items if it.get("_ips") and set(it["_ips"]).issubset(child_wips)]

        _rotating = (set(r1) != set(r2))
        victims = items if (len(items) >= 8 and _rotating) else matched
        for it in victims:
            drop.add(it["value"])
        if victims:
            progress.warn(t(f"Child-zone wildcard: *.{parent} → {len(victims)} sahte permütasyon-sub elendi (flood koruması).",
                            f"Child-zone wildcard: *.{parent} → {len(victims)} fake permutation subs dropped (flood guard)."))
    if drop:
        found = [fnd for fnd in found if fnd["value"] not in drop]
    for fnd in found:
        fnd.pop("_ips", None)

    progress.info(t(f"Permutation: {len(found)} yeni subdomain bulundu", f"Permutation: {len(found)} new subdomains found"))
    return found
