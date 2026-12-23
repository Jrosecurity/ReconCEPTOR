
import os
import re
import threading
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from itertools import chain, islice, zip_longest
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

# The words of PREFIXES that most often stand before or after a hyphen, most frequent first (counted in the public
# lists trickest, n0kovo and shubs). The candidate limit cuts each name's list early: the usual words must come first.
_COMMON = """dev api test www prod gateway staging web demo stage qa mail app uat vpn admin stg new support portal beta mobile prd
    shop service live store help auth login old cdn services alpha secure media corp v2 download db status preprod internal assets""".split()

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
    if n_subs < 20:      return 1500
    if n_subs < 100:     return 2500
    if n_subs < 300:     return 4000
    return 5000

# Words that stand in for each other: admin-eu -> admin-us, web-prod-01 -> web-stg-01, grafana.infra -> kibana.infra
_SWAPS = [
    ("dev", "stg", "staging", "test", "qa", "uat", "prod", "stage", "preprod", "prd", "sandbox", "demo", "beta", "int", "live"),
    ("eu", "us", "uk", "ap", "de", "fr", "asia", "apac", "emea", "na", "ca", "au", "in", "sg", "tr", "br"),
    ("east", "west", "north", "south", "central"),
    ("grafana", "kibana", "prometheus", "jenkins", "gitlab", "argocd", "vault", "sonar", "sonarqube", "nexus", "harbor",
     "jira", "confluence", "wiki", "registry", "alertmanager", "consul", "airflow", "rabbitmq", "kafka", "minio",
     "elastic", "jaeger", "loki", "rancher", "sentry", "git", "ci", "artifactory", "bitbucket"),
    ("api", "app", "web", "admin", "portal", "gateway", "auth", "mobile", "backend", "static", "cdn"),
    ("internal", "external", "public", "private", "corp"),
]
_SWAP_OF = {w: g for g in _SWAPS for w in g}

def _swap_words(base):
    """Every name that differs from `base` in one or two words of the same kind, single changes first."""
    parts = re.split(r"([.\-_])", base)
    def once(ps):
        for i in range(0, len(ps), 2):
            m = re.match(r"^([a-z]+)(\d*)$", ps[i])
            for alt in _SWAP_OF.get(m.group(1), ()) if m else ():
                if alt != m.group(1):
                    yield i, ps[:i] + [alt + m.group(2)] + ps[i + 1:]
    one = list(once(parts))
    # gw-us-east -> gw-eu-west: a region and its direction change together
    two = [q for i, p in one if parts[i] in _SWAPS[1] for j, q in once(p) if j == i + 2 and parts[j] in _SWAPS[2]]
    return ["".join(p) for _, p in one] + ["".join(p) for p in two]

def _roundrobin(lists):
    """The first of every list, then the second of every list, ... Lazy: whoever has enough stops asking."""
    return (x for row in zip_longest(*lists) for x in row if x is not None)

_NUM_RE = re.compile(r"(?<!\d)\d{1,3}(?!\d)")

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

def _other_numbers(base):
    """web01.prod -> web02.prod, s3-prod-1 -> s3-prod-2: each number of the name in turn, the likeliest first."""
    spots = list(_NUM_RE.finditer(base))
    if not spots or len(spots) > 3:                         # ip-10-0-0-12: an address, not a counter
        return []
    # A number that ends its part (node-03, web01) counts something more often than the one inside k8s or i18n.
    spots.sort(key=lambda m: (base[m.end():m.end() + 1].isalpha(), -m.start()))
    lists = []
    for m in spots:
        pre, num, post = base[:m.start()], m.group(0), base[m.end():]
        w, n, out = len(num), int(num), []
        for k in dict.fromkeys([n + 1, max(1, n - 1), n + 2, 1, 2, 3]):
            if k != n:
                out.append(f"{pre}{str(k).zfill(w)}{post}")
                if w > 1:
                    out.append(f"{pre}{k}{post}")
        if not post or post[0] == ".":
            out.append(pre.rstrip("-._") + post)            # web01 -> web
        lists.append(out)
    return list(_roundrobin(lists))

def _number_mutations(bases, domain, cap, exclude=None):
    exclude = exclude or set()
    out, seen = [], set()
    ok = [b for b in bases if not b.startswith("_") and len(b) <= 40 and not _BASE_JUNK_RE.match(b.split(".")[0])]
    counted = [_other_numbers(b) for b in ok]
    plain = [[b + x for x in ("1", "2", "3", "01", "02", "-1", "-2")] for b in ok
             if "." not in b and len(b) <= 14 and not any(ch.isdigit() for ch in b)]
    for label in chain(_roundrobin(counted), _roundrobin(plain)):
        label = label.strip("-._")
        c = f"{label}.{domain}"
        if len(label) >= 2 and c not in seen and c not in exclude:
            seen.add(c); out.append(c)
            if len(out) >= cap:
                break
    return out

def _own_affixes(bases):
    """(before, after) pairs that the target itself puts around its names at least twice, most used first:
    api.staging, docs.staging -> ("", ".staging"). Its own habits say more than any general word list."""
    seen = defaultdict(int)
    for b in bases:
        for m in re.finditer(r"[.\-_]", b):
            if 0 < m.start() < len(b) - 1:
                seen[("", b[m.start():])] += 1
                seen[(b[:m.end()], "")] += 1
    return sorted((a for a, n in seen.items() if n > 1), key=lambda a: (-seen[a], a))

def generate_permutations(subdomains, domain, max_results=None, live_bases=None):

    if max_results is None or max_results <= 0:
        max_results = _adaptive_cap(len(subdomains))

    domain = (domain or "").lower()
    subdomains = [s.lower() for s in subdomains if s]
    input_set = set(subdomains)
    suffix = "." + domain

    found_prefixes = defaultdict(int)
    for sub in subdomains:
        if not sub.endswith(suffix):
            continue
        base = sub[:-len(suffix)]
        for part in base.replace(".", "-").split("-"):

            if part and len(part) > 1 and not part.startswith("_") and not _BASE_JUNK_RE.match(part):
                found_prefixes[part] += 1
    # The target's own words, those it uses most first.
    extra_prefixes = sorted(set(found_prefixes) - set(PREFIXES), key=lambda x: (-found_prefixes[x], x))[:max(60, max_results // 40)]
    all_prefixes = list(dict.fromkeys(_COMMON + PREFIXES + extra_prefixes))

    _all_bases = sorted({s[:-len(suffix)] for s in subdomains if s.endswith(suffix)})
    all_bases = _rank_bases(_all_bases, len(_all_bases), live_bases=live_bases)
    sub_bases = all_bases[:max(120, max_results // 40)]         # each of these gets the whole word list

    out, seen = [], set()
    def _push(c):
        if c and c not in seen and c not in input_set and c != domain and len(out) < max_results:
            seen.add(c); out.append(c)

    for prefix in PREFIXES:
        _push(f"{prefix}.{domain}")
        for m in WORD_MUTATIONS.get(prefix, []):
            _push(f"{m}.{domain}")

    for _c in _number_mutations(all_bases, domain, max(30, int(max_results * 0.2)), exclude=input_set):
        _push(_c)

    for x in islice(_roundrobin([_swap_words(b) for b in all_bases]), int(max_results * 0.3)):
        _push(f"{x}.{domain}")

    for prefix in extra_prefixes:
        if len(out) >= max_results:
            break
        _push(f"{prefix}.{domain}")

    def _forms(b, *shapes):         # a function: each generator must keep its own name
        return (f.format(p=p, b=b) for p in all_prefixes if p != b for f in shapes)

    # A zone that is known only through its children (grafana.infra -> infra) gets the usual names too.
    zones = [z for z in dict.fromkeys(b.split(".", 1)[1] for b in sub_bases if "." in b) if z not in sub_bases]
    for x in islice(_roundrobin([_forms(z, "{p}.{b}") for z in zones]), int(max_results * 0.15)):
        _push(f"{x}.{domain}")

    own = _own_affixes(all_bases)

    def _like_own(b):
        return (f"{pre}{b}{post}" for pre, post in own if not (pre and b.startswith(pre) or post and b.endswith(post)))

    level3 = _roundrobin([[f"{e}.{b}" for e in LEVEL3_PREFIXES if e != b] for b in sub_bases if "." not in b])
    combos = _roundrobin([_roundrobin([_like_own(b), _forms(b, "{p}-{b}", "{b}-{p}", "{p}.{b}", "{b}.{p}")]) for b in sub_bases])
    under = _roundrobin([_forms(b, "{p}_{b}", "{b}_{p}") for b in sub_bases])
    for x in chain(_roundrobin([level3, combos]), under):
        if len(out) >= max_results:
            break
        _push(f"{x}.{domain}")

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

    # Is the name real, or would any name below the same parent resolve? Ask for random ones. Also for a parent with a
    # single find: under *.staging, mail.eu.staging resolves too and is the only one below eu.staging.
    def _random_ips(parent):
        return [set(dns_resolve_all(f"{tag}{os.urandom(5).hex()}.{parent}", timeout=timeout)) for tag in ("zz9", "qz8", "zj7")]

    drop, zones = set(), []
    with ThreadPoolExecutor(max_workers=max(2, max_workers)) as pool:
        answers = dict(zip(by_parent, pool.map(_random_ips, by_parent)))
    for parent, items in by_parent.items():
        r1, r2, r3 = answers[parent]
        if not (r1 and r2):
            continue
        child_wips = r1 | r2 | r3
        victims = items if (len(items) >= 8 and r1 != r2) else [it for it in items if set(it["_ips"]) <= child_wips]
        if victims:
            drop.update(it["value"] for it in victims)
            zones.append((len(victims), parent))
    if zones:
        zones.sort(key=lambda z: (-z[0], z[1]))
        _list = ", ".join(f"*.{z} ({n})" for n, z in zones[:5]) + (" ..." if len(zones) > 5 else "")
        progress.warn(t(f"Child-zone wildcard: {len(zones)} bölgede {len(drop)} sahte permütasyon-sub elendi: {_list}",
                        f"Child-zone wildcard: {len(drop)} fake permutation subs dropped in {len(zones)} zones: {_list}"))
    if drop:
        found = [fnd for fnd in found if fnd["value"] not in drop]
    for fnd in found:
        fnd.pop("_ips", None)

    progress.info(t(f"Permutation: {len(found)} yeni subdomain bulundu", f"Permutation: {len(found)} new subdomains found"))
    return found
