
import re

from core.i18n import t

_NODE_BUILTINS = {
    "assert", "buffer", "child_process", "cluster", "console", "constants", "crypto",
    "dgram", "dns", "domain", "events", "fs", "http", "http2", "https", "inspector",
    "module", "net", "os", "path", "perf_hooks", "process", "punycode", "querystring",
    "readline", "repl", "stream", "string_decoder", "sys", "timers", "tls", "trace_events",
    "tty", "url", "util", "v8", "vm", "wasi", "worker_threads", "zlib", "async_hooks",
    "diagnostics_channel", "fs/promises", "stream/promises", "dns/promises", "timers/promises",
}

_IMPORT_RE = re.compile(
    r"""(?:import|export)\s+(?:[^'"]*?\bfrom\s+)?['"]([^'"]+)['"]"""
    r"""|import\s*\(\s*['"]([^'"]+)['"]\s*\)""")

_REQUIRE_RE = re.compile(r"""require\s*\(\s*['"]([^'"]+)['"]\s*\)""")

_WEBPACK_NM_RE = re.compile(r"""node_modules/((?:@[^/]+/)?[^/'")\s]+)""")

_SCRIPT_TAG_RE = re.compile(r"<script\b[^>]*>", re.I)
_LINK_TAG_RE = re.compile(r"<link\b[^>]*>", re.I)
_SRC_ATTR_RE = re.compile(r"""\bsrc\s*=\s*['"]([^'"]+)['"]""", re.I)
_HREF_ATTR_RE = re.compile(r"""\bhref\s*=\s*['"]([^'"]+)['"]""", re.I)
_REL_ATTR_RE = re.compile(r"""\brel\s*=\s*['"]([^'"]+)['"]""", re.I)

_SRI_REL = {"stylesheet", "preload", "modulepreload"}
_INTEGRITY_RE = re.compile(r"""\bintegrity\s*=\s*['"][^'"]+['"]""", re.I)

_CDN_HOSTS = re.compile(
    r"(?:cdnjs\.cloudflare\.com|cdn\.jsdelivr\.net|unpkg\.com|ajax\.googleapis\.com|"
    r"code\.jquery\.com|stackpath\.bootstrapcdn\.com|maxcdn\.bootstrapcdn\.com|"
    r"cdn\.skypack\.dev|esm\.sh|jspm\.dev|cdn\.polyfill\.io|polyfill\.io|"
    r"use\.fontawesome\.com|kit\.fontawesome\.com|cdn\.tailwindcss\.com)", re.I)

_BUILD_ALIAS_SCOPES = frozenset({
    "@app", "@src", "@shared", "@core", "@components", "@component", "@env", "@environment",
    "@environments", "@assets", "@asset", "@services", "@service", "@utils", "@util", "@pages",
    "@page", "@layouts", "@layout", "@views", "@view", "@store", "@stores", "@styles", "@style",
    "@common", "@hooks", "@hook", "@config", "@configs", "@helpers", "@helper", "@constants",
    "@constant", "@features", "@feature", "@widgets", "@widget", "@theme", "@themes", "@router",
    "@routes", "@route", "@models", "@model", "@context", "@contexts", "@images", "@img", "@fonts",
    "@public", "@static", "@data", "@mocks", "@mock",
})

def _pkg_name(spec, allow_alias_scopes=False):
    if not spec:
        return None
    s = spec.strip()

    if s.startswith((".", "/", "\\")):
        return None

    if "://" in s or s.startswith(("data:", "blob:", "//")):
        return None

    if s.startswith("@"):
        parts = s.split("/")
        if len(parts) >= 2:
            name = f"{parts[0]}/{parts[1]}"

            if not allow_alias_scopes and parts[0].strip().lower() in _BUILD_ALIAS_SCOPES:
                return None
        else:
            return None
    else:
        name = s.split("/")[0]
    name = name.strip().lower()

    if name in _NODE_BUILTINS or s in _NODE_BUILTINS:
        return None

    if not re.fullmatch(r"(?:@[a-z0-9._-]+/)?[a-z0-9._-]+", name):
        return None

    bare = name.split("/")[-1]
    if not name.startswith("@") and len(bare) < 2:
        return None
    return name

def extract_dependencies(content, source, is_html=False):
    out = {"packages": set(), "scripts": [], "cdn_refs": set()}
    if not content:
        return out

    _src_host = _cdn_url_host(source)

    def _is_cross(u):
        if not u.startswith(("http://", "https://", "//")):
            return False
        h = _cdn_url_host(u)
        if not h:
            return False
        if not _src_host:
            return True
        from modules.active.takeover import _registrable_apex
        return h != _src_host and _registrable_apex(h) != _registrable_apex(_src_host)

    if is_html:

        for m in re.finditer(r"""<script[^>]*type\s*=\s*['"]importmap['"][^>]*>(.*?)</script>""",
                             content, re.I | re.S):
            try:
                import json as _json
                imap = _json.loads(m.group(1).strip())
                for spec, target in (imap.get("imports", {}) or {}).items():
                    pkg = _pkg_name(spec)
                    if pkg:
                        out["packages"].add(pkg)

                    if isinstance(target, str) and _cdn_host_match(target, _CDN_HOSTS):
                        out["cdn_refs"].add(target)
            except Exception:
                pass

        for tag in _SCRIPT_TAG_RE.findall(content):
            msrc = _SRC_ATTR_RE.search(tag)
            if not msrc:
                continue
            url = msrc.group(1).strip()
            if not url or url.startswith(("data:", "blob:", "#")):
                continue
            has_sri = bool(_INTEGRITY_RE.search(tag))

            cross = _is_cross(url)
            out["scripts"].append({"url": url, "sri": has_sri, "cross_origin": cross, "page_http": source.startswith("http://")})
            if _cdn_host_match(url, _CDN_HOSTS):
                out["cdn_refs"].add(url)

        for tag in _LINK_TAG_RE.findall(content):
            mhref = _HREF_ATTR_RE.search(tag)
            if not mhref:
                continue

            mrel = _REL_ATTR_RE.search(tag)
            rels = {r.lower() for r in (mrel.group(1).split() if mrel else [])}
            if not (rels & _SRI_REL):
                continue
            url = mhref.group(1).strip()
            if _cdn_host_match(url, _CDN_HOSTS):
                out["cdn_refs"].add(url)
                has_sri = bool(_INTEGRITY_RE.search(tag))
                cross = _is_cross(url)
                out["scripts"].append({"url": url, "sri": has_sri, "cross_origin": cross})

    for m in _IMPORT_RE.finditer(content):
        spec = m.group(1) or m.group(2)
        pkg = _pkg_name(spec)
        if pkg:
            out["packages"].add(pkg)
    for m in _REQUIRE_RE.finditer(content):
        pkg = _pkg_name(m.group(1))
        if pkg:
            out["packages"].add(pkg)
    for m in _WEBPACK_NM_RE.finditer(content):
        pkg = _pkg_name(m.group(1))
        if pkg:
            out["packages"].add(pkg)

    for m in re.finditer(r"""https?://[^\s'"<>()]+""", content[:500000]):
        u = m.group(0)
        if re.match(r"^https?://[^/]+/?$", u):
            continue
        if _cdn_host_match(u, _CDN_HOSTS):
            out["cdn_refs"].add(u)

    return out

from core.http_client import get_text as _get_text, last_fetch_url
from core.normalizer import safe_host
from core.http_client import get_status as _get_status

_KNOWN_SAFE = {
    "react", "react-dom", "vue", "angular", "@angular/core", "lodash", "jquery", "axios",
    "express", "moment", "chart.js", "chartjs", "d3", "three", "bootstrap", "rxjs",
    "@sentry/browser", "next", "nuxt", "svelte", "webpack", "babel", "typescript",
    "core-js", "regenerator-runtime", "tslib", "classnames", "prop-types", "redux",
    "react-redux", "styled-components", "@babel/runtime", "whatwg-fetch", "zone.js",
}

def _npm_exists(pkg, timeout=8):
    """exists / unclaimed (anybody can publish it) / private (404, but its scope has an owner) / unknown"""
    if pkg in _KNOWN_SAFE:
        return "exists"
    try:
        code = _get_status(f"https://registry.npmjs.org/{pkg.replace('/', '%2F')}", timeout=timeout, retries=2)
        if code == 404 and pkg.startswith("@"):
            # A private package of the company looks the same. Only a scope without an owner can be taken.
            owner = _get_status(f"https://registry.npmjs.org/-/org/{pkg[1:].split('/')[0]}/package", timeout=timeout, retries=2)
            return "unclaimed" if owner == 404 else "private" if owner == 200 else "unknown"
        if code == 404:
            return "unclaimed"
        return "exists" if code is not None and 200 <= code < 400 else "unknown"
    except Exception:
        return "unknown"

_COMPROMISED_CDN = re.compile(
    r"(?:polyfill\.io|bootcss\.com|bootcss\.net|bootcdn\.net|staticfile\.org|"
    r"51\.la)", re.I)

def _cdn_url_host(u):
    if not u:
        return ""
    try:
        from core.normalizer import safe_host as _sh
        return _sh(u)
    except Exception:
        return ""

def _cdn_host_match(u, rx):
    host = _cdn_url_host(u)
    if not host:
        return False
    m = rx.search(host)
    if not m:
        return False
    md = m.group(0).lower()
    return host == md or host.endswith("." + md)

_NOT_FROM_REGISTRY = re.compile(r"^\s*(?:file|link|portal|workspace|git(?:\+\w+)?|github|gitlab|bitbucket|https?|patch):|^[\w.-]+/[\w.-]+(?:#|$)", re.I)

def _extract_from_manifest(content, filename=""):
    """Names that npm would download from the registry; local and git dependencies cannot be replaced there."""
    pkgs = set()
    content = (content or "").lstrip("\ufeff\r\n\t ")
    if not content:
        return pkgs

    def add(name):
        p = _pkg_name(name, allow_alias_scopes=True)
        if p:
            pkgs.add(p)

    if content.startswith("{"):
        import json as _json
        try:
            data = _json.loads(content)
        except ValueError:
            return pkgs
        for key in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
            for name, spec in (data.get(key) if isinstance(data.get(key), dict) else {}).items():
                if isinstance(spec, dict):                      # package-lock.json, version 1
                    spec = spec.get("version") or ""
                alias = re.match(r"npm:((?:@[^/@]+/)?[^@]+)", str(spec))
                if alias:
                    add(alias.group(1))
                elif not _NOT_FROM_REGISTRY.search(str(spec)):
                    add(name)
        for path, info in (data.get("packages") if isinstance(data.get("packages"), dict) else {}).items():
            # package-lock.json, versions 2 and 3: other keys are folders of the project itself
            info = info if isinstance(info, dict) else {}
            origin = str(info.get("resolved") or "")            # ".../-/name-1.0.0.tgz" is the form of every registry
            if "node_modules/" in path and not info.get("link") and ("/-/" in origin or not _NOT_FROM_REGISTRY.search(origin)):
                add(info.get("name") or path.split("node_modules/")[-1])
    elif "# yarn lockfile" in content[:400] or "__metadata:" in content[:600]:
        for m in re.finditer(r'^"?((?:@[^@/\s"]+/)?[^@/\s"]+)@(?:npm:)?([^\s",]*)', content, re.M):
            if not _NOT_FROM_REGISTRY.search(m.group(2)):
                add(m.group(1))
    return pkgs

def check_dependency_confusion(packages, timeout=8, threads=8):
    from concurrent.futures import ThreadPoolExecutor, as_completed
    result = {}
    if not packages:
        return result
    pkgs = list(packages)

    def _one(pkg):
        return pkg, _npm_exists(pkg, timeout=timeout)

    with ThreadPoolExecutor(max_workers=max(2, min(threads, len(pkgs)))) as pool:
        for fut in as_completed([pool.submit(_one, p) for p in pkgs]):
            try:
                pkg, status = fut.result()
                result[pkg] = status
            except Exception:
                pass
    return result

def check_sri(scripts):
    out = []
    for s in scripts:
        if s.get("cross_origin") and not s.get("sri") and not _is_non_sc_host(_cdn_url_host(s["url"])):
            out.append({"url": s["url"], "reason": t("harici script, integrity (SRI) hash'i yok", "external script, no integrity (SRI) hash")})
    return out

_NPM_CDN_PKG_RE = re.compile(
    r"(?:unpkg\.com|cdn\.jsdelivr\.net/npm|cdn\.skypack\.dev|esm\.sh)/"
    r"((?:@[^/@]+/)?[^/@]+)(?:@[^/]+)?", re.I)

def _absolute(url):
    return url if url.startswith("http") else "https:" + url if url.startswith("//") else "https://" + url

def _cdn_state(url, timeout=8):
    """alive / unknown / missing (404, nobody can take the place) / free:<what an attacker would register>"""
    from core.http_client import get_response
    from modules.active.takeover import _cname_is_nxdomain, _registrable_apex
    full = _absolute(url)
    host = safe_host(full)
    code = _get_status(full, timeout=timeout, retries=1)
    if code is None:
        apex = _registrable_apex(host)
        if not host or not _cname_is_nxdomain(host):
            return "unknown"
        if _cname_is_nxdomain(apex) and _get_status(f"https://rdap.org/domain/{apex}", timeout=timeout, retries=1) == 404:
            return f"free:{apex}"
        return "missing"
    if code not in (404, 410):
        return "alive" if 200 <= code < 400 else "unknown"
    pkg = cdn_pkg_name(url)
    if pkg:
        return f"free:npm {pkg}" if _npm_exists(pkg, timeout) == "unclaimed" else "missing"
    if re.search(r"(?:amazonaws\.com|storage\.googleapis\.com)$", host):
        body = (get_response(full, timeout=timeout, follow_redirects=True) or {}).get("body") or ""
        if "NoSuchBucket" in body:
            m = re.match(r"(?:s3[.-][a-z0-9.-]*amazonaws\.com|storage\.googleapis\.com)/([^/]+)", full.split("//", 1)[1])
            return f"free:bucket {m.group(1) if m else re.sub(r'[.]s3[.-].*|[.]storage[.]googleapis.*', '', host)}"
    user = re.match(r"https?://raw\.githubusercontent\.com/([\w-]+)/", full) or re.match(r"https?://([\w-]+)\.github\.io(?:/|$)", full)
    if user and _get_status(f"https://github.com/{user.group(1)}", timeout=timeout, retries=1) == 404:
        return f"free:github {user.group(1)}"
    return "missing"

def check_dangling_cdn(cdn_refs, timeout=8, threads=6):
    from concurrent.futures import ThreadPoolExecutor
    refs = [u for u in cdn_refs if u]
    if not refs:
        return {}

    def _one(url):
        try:
            return url, _cdn_state(url, timeout)
        except Exception:
            return url, "unknown"
    with ThreadPoolExecutor(max_workers=max(2, min(threads, len(refs)))) as pool:
        return dict(pool.map(_one, refs))

def cdn_pkg_name(url):
    m = _NPM_CDN_PKG_RE.search(url or "")
    if not m:
        return None
    raw = m.group(1)

    if raw.startswith("@"):

        parts = raw.split("/", 1)
        if len(parts) == 2:
            name = parts[1].split("@")[0]
            raw = parts[0] + "/" + name
    else:
        raw = raw.split("@")[0]
    return _pkg_name(raw)

_POPULAR_TARGETS = {
    "react", "react-dom", "lodash", "jquery", "axios", "express", "moment", "vue",
    "angular", "webpack", "babel", "chalk", "debug", "commander", "request", "async",
    "bluebird", "underscore", "colors", "dotenv", "yargs", "typescript", "eslint",
    "next", "d3", "three", "socket.io", "mongoose", "redux", "rxjs", "bootstrap",
}

_KNOWN_LEGIT = {
    "preact", "vuex", "vue-router", "react-dom", "react-router", "react-router-dom",
    "lodash-es", "lodash.merge", "lodash.get", "color", "colors", "colorette", "chalk",
    "d3-array", "d3-scale", "d3-selection", "requests", "request-promise", "node-fetch",
    "cross-fetch", "isomorphic-fetch", "async", "await", "bluebird", "underscore",
    "moment-timezone", "dayjs", "date-fns", "luxon", "commander", "yargs", "minimist",
    "expressjs", "koa", "fastify", "hapi", "next", "nuxt", "gatsby", "svelte", "solid-js",
    "preact-router", "reactstrap", "react-bootstrap", "antd", "material-ui", "@mui/material",
    "styled-components", "emotion", "@emotion/react", "classnames", "clsx", "prop-types",
    "redux", "react-redux", "redux-thunk", "redux-saga", "mobx", "zustand", "recoil",
    "rxjs", "immer", "immutable", "ramda", "socket.io", "socket.io-client", "ws",
    "axios", "superagent", "got", "undici", "graphql", "apollo-client", "@apollo/client",
    "typescript", "ts-node", "esbuild", "vite", "rollup", "parcel", "webpack", "babel-core",
    "@babel/core", "eslint", "prettier", "jest", "vitest", "mocha", "chai", "cypress",
    "playwright", "puppeteer", "three", "pixi.js", "phaser", "matter-js", "gsap",
    "chart.js", "chartjs", "echarts", "plotly.js", "highcharts", "leaflet", "mapbox-gl",
    "bootstrap", "tailwindcss", "bulma", "foundation-sites", "semantic-ui",
}

def _levenshtein(a, b, maxd=2):
    if abs(len(a) - len(b)) > maxd:
        return maxd + 1
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        mn = i
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            v = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            cur.append(v)
            mn = min(mn, v)
        if mn > maxd:
            return maxd + 1
        prev = cur
    return prev[-1]

def check_typosquat(packages):
    out = []
    for pkg in packages:
        base = pkg.split("/")[-1].lower()
        if base in _POPULAR_TARGETS:
            continue
        if pkg in _KNOWN_LEGIT or base in _KNOWN_LEGIT:
            continue
        for target in _POPULAR_TARGETS:
            if abs(len(base) - len(target)) > 2:
                continue
            d = _levenshtein(base, target, maxd=2)

            if 1 <= d <= 2 and base != target and len(base) >= 4 and len(target) >= 4:
                out.append({"pkg": pkg, "target": target, "dist": d})
                break
    return out

_NON_SC_DOMAINS = [
    "google-analytics.com", "googletagmanager.com", "googletagservices.com", "doubleclick.net",
    "googlesyndication.com", "hotjar.com", "clarity.ms", "segment.com", "segment.io",
    "mixpanel.com", "amplitude.com", "optimizely.com", "intercom.io", "snowplowanalytics.com",
    "pendo.io", "fullstory.com", "mouseflow.com", "logrocket.com", "logrocket.io",
    "googleapis.com", "gstatic.com", "typekit.net", "fontawesome.com",
    "facebook.com", "facebook.net", "twitter.com", "x.com", "linkedin.com",
    "instagram.com", "youtube.com", "ytimg.com", "vimeo.com",
    "recaptcha.net", "hcaptcha.com", "sentry.io", "bugsnag.com", "rollbar.com",
    "newrelic.com", "datadoghq.com", "nr-data.net",
]

def _is_non_sc_host(host):
    if not host:
        return False
    host = host.lower().split(":")[0]
    for d in _NON_SC_DOMAINS:
        if host == d or host.endswith("." + d):
            return True
    return False

_RAW_CODE_HOST = re.compile(
    r"(?:raw\.githubusercontent\.com|gist\.githubusercontent\.com|"
    r"raw\.githack\.com|combinatronics\.io|statically\.io)", re.I)

def _supply_chain_ref(url):
    if not url:
        return None
    u = url.strip()
    path = u.split("?")[0].split("#")[0].lower()

    if re.search(r"\.(?:png|jpe?g|gif|svg|webp|ico|bmp|css|scss|woff2?|ttf|eot|otf|"
                 r"mp4|webm|mp3|wav|pdf|json|map|txt|xml|wasm)$", path):
        return None

    host = safe_host(u)
    if _is_non_sc_host(host):
        return None

    if _cdn_host_match(u, _CDN_HOSTS):
        return "cdn"

    if _cdn_host_match(u, _RAW_CODE_HOST) and path.endswith((".js", ".mjs")):
        return "script"

    if path.endswith((".js", ".mjs")) and u.startswith(("http://", "https://", "//")):
        return "script"

    return None

from core.normalizer import safe_host
from core.runner import skip_requested, reset_skip

_MAX_JS = 300
_MAX_PKGS = 500
_MAX_CDN = 100

def _free_reason(state):
    what = state[len("free:"):]
    return t(f"script'in yeri SAHİPSİZ ({what}) → saldırgan kaydedip kod enjekte edebilir (sahipsizliği doğrulandı)",
             f"the place of this script is UNCLAIMED ({what}) → an attacker can register it and inject code (checked: it is free)")

def analyze_supply_chain(domain, datastore, progress, scope_check=None,
                         do_network=True, timeout=8, threads=8):
    reset_skip()
    result = {"packages": {}, "scripts": [], "cdn_refs": {}, "red": 0, "yellow": 0, "green": 0,
              "total_deps": 0}

    def _info(m):
        try: progress.info(m)
        except Exception: pass

    js_urls, html_urls = [], []
    _js_seen = [v[len("js_file="):] for v in datastore.get_values("meta") if v.startswith("js_file=http")]
    for u in dict.fromkeys(list(datastore.get_values("url")) + _js_seen):    # chunks the JS stage found, too
        low = u.lower().split("?")[0]
        host = safe_host(u)

        if scope_check and not (host and scope_check(host)):
            continue
        if low.endswith((".js", ".mjs", ".cjs")):
            js_urls.append(u)
        elif low.endswith((".html", "/")) or "." not in low.rsplit("/", 1)[-1]:
            html_urls.append(u)

    for base in (f"https://{domain}/", f"https://www.{domain}/"):
        if base not in html_urls:
            host = base.split("//", 1)[1].split("/", 1)[0]
            if (not scope_check) or scope_check(host):
                html_urls.append(base)
    js_urls = js_urls[:_MAX_JS]
    html_urls = html_urls[:30]

    all_pkgs, all_scripts, all_cdn = set(), [], set()
    manifest_pkgs = set()

    def _fetch_extract(url, is_html):
        if skip_requested():
            return None
        try:

            body = _get_text(url, timeout=timeout, retries=1, use_cache=(not is_html))
            if not body:
                return None
            at = safe_host(last_fetch_url() or "") if is_html else ""
            if at and at != safe_host(url) and scope_check and not scope_check(at):
                return None             # the page leads to the site of somebody else: not what the target loads
            return extract_dependencies(body, url, is_html=is_html)
        except Exception:
            return None

    from concurrent.futures import ThreadPoolExecutor, as_completed
    targets = [(u, True) for u in html_urls] + [(u, False) for u in js_urls]
    if do_network and targets:
        with ThreadPoolExecutor(max_workers=max(2, min(threads, len(targets)))) as pool:
            futs = [pool.submit(_fetch_extract, u, h) for u, h in targets]
            for fut in as_completed(futs):
                if skip_requested():
                    break
                d = fut.result()
                if not d:
                    continue
                all_pkgs |= d["packages"]
                all_scripts.extend(d["scripts"])
                all_cdn |= d["cdn_refs"]

    for u in all_cdn:
        p = cdn_pkg_name(u)
        if p:
            all_pkgs.add(p)

    for v in datastore.get_values("meta"):
        if v.startswith("js_library="):

            parts = v[len("js_library="):].split("|")
            if parts and parts[0]:
                pk = _pkg_name(parts[0].strip().lower())
                if pk:
                    all_pkgs.add(pk)
        elif v.startswith(("js_external=", "js_endpoint=")):

            parts = v.split("|", 2)
            if len(parts) == 3:
                ext_url = parts[2].strip()
                ref = _supply_chain_ref(ext_url)
                if ref == "cdn":
                    all_cdn.add(ext_url)
                    p = cdn_pkg_name(ext_url)
                    if p:
                        all_pkgs.add(p)
                elif ref == "script":
                    all_cdn.add(ext_url)
                    if ext_url.startswith("http://"):
                        all_scripts.append({"url": ext_url, "sri": False, "cross_origin": True})

    if do_network:
        manifest_urls = set()

        for base in (f"https://{domain}", f"https://www.{domain}"):
            host = base.split("//", 1)[1]
            if scope_check and not scope_check(host):
                continue
            for mf in ("/package.json", "/package-lock.json", "/yarn.lock",
                       "/.npmrc", "/bower.json"):
                manifest_urls.add(base + mf)

        for u in datastore.get_values("url"):
            lu = u.lower().split("?")[0]
            if lu.endswith(("/package.json", "/package-lock.json", "/yarn.lock",
                            "/bower.json", "/.npmrc")):
                host = safe_host(u)
                if not scope_check or (host and scope_check(host)):
                    manifest_urls.add(u)
        found_manifest = 0
        for mu in list(manifest_urls)[:12]:
            if skip_requested():
                break
            try:
                body = _get_text(mu, timeout=timeout, retries=1)
            except Exception:
                body = None
            if body:
                mp = _extract_from_manifest(body, mu)
                if mp:
                    found_manifest += len(mp)
                    all_pkgs |= mp
                    manifest_pkgs |= mp
        if found_manifest:
            _info(t(f"supply chain: dependency manifest bulundu → {found_manifest} paket (en güvenilir kaynak)", f"supply chain: dependency manifest found → {found_manifest} packages (most reliable source)"))
    if len(all_pkgs) > _MAX_PKGS:
        _info(t(f"supply chain: {len(all_pkgs)} paketten {_MAX_PKGS} tanesi kontrol edilecek (önce manifest'tekiler)",
                f"supply chain: {_MAX_PKGS} of {len(all_pkgs)} packages are checked (those of a manifest first)"))
        all_pkgs = set(sorted(all_pkgs, key=lambda x: (x not in manifest_pkgs, x))[:_MAX_PKGS])

    _info(t(f"supply chain: {len(all_pkgs)} paket, {len(all_scripts)} harici script, {len(all_cdn)} CDN ref bulundu", f"supply chain: {len(all_pkgs)} packages, {len(all_scripts)} external scripts, {len(all_cdn)} CDN refs found"))

    dep_conf = check_dependency_confusion(all_pkgs, timeout=timeout, threads=threads) if do_network else {}
    sri_missing = check_sri(all_scripts)
    _dangle_targets = list(dict.fromkeys(list(all_cdn) + [s["url"] for s in all_scripts if s.get("cross_origin")]))[:_MAX_CDN]
    cdn_status = check_dangling_cdn(_dangle_targets, timeout=timeout, threads=threads) if do_network else {}
    typos = check_typosquat(all_pkgs)
    typo_map = {t["pkg"]: t for t in typos}

    sri_urls = {s["url"] for s in sri_missing}

    for pkg in sorted(all_pkgs):
        status = dep_conf.get(pkg, "unknown")
        if status == "unclaimed":
            if pkg in manifest_pkgs:
                risk, reason = "red", t("npm'de SAHİPSİZ (404) → dependency confusion / RCE riski", "UNCLAIMED on npm (404) → dependency confusion / RCE risk")
            else:
                risk, reason = "yellow", t("npm'de YOK (404), manifest'te değil, bundle'dan çıkarıldı → build-alias ya da gerçek internal paket olabilir (DOĞRULA)",
                                           "not on npm (404), not in a manifest, scraped from bundle → may be a build-alias or a real internal package (VERIFY)")
        elif status == "private":
            risk, reason = "green", t("npm'de görünmüyor ama scope'un sahibi var → başkası bu adı alamaz (özel paket)",
                                      "not visible on npm, but its scope has an owner → nobody else can take the name (private package)")
        elif pkg in typo_map:
            _tp = typo_map[pkg]
            risk, reason = "yellow", t(f"'{_tp['target']}' paketine çok benzer (typosquat? doğru paketi kullandığından emin ol)", f"very similar to package '{_tp['target']}' (typosquat? make sure you use the right package)")
        elif status == "exists":

            _KNOWN_PUBLIC_SCOPES = ("@babel/", "@angular/", "@vue/", "@types/", "@aws-sdk/", "@nestjs/",
                                    "@testing-library/", "@emotion/", "@mui/", "@material-ui/", "@react",
                                    "@storybook/", "@nrwl/", "@nx/", "@eslint/", "@typescript-eslint/",
                                    "@fortawesome/", "@sentry/", "@octokit/", "@apollo/", "@graphql-", "@tanstack/")
            if (pkg in manifest_pkgs and pkg.startswith("@")
                    and not any(pkg.startswith(s) for s in _KNOWN_PUBLIC_SCOPES)):
                risk, reason = "yellow", t("scoped internal paket public npm'de VAR → scope sahipliğini DOĞRULA "
                                          "(sizin değilse squat/version-hijack yüzeyi: public'e yüksek versiyon = update hijack)",
                                          "scoped internal package EXISTS on public npm → VERIFY scope ownership "
                                          "(if not yours, squat/version-hijack surface: higher version on public = update hijack)")
            else:
                risk, reason = "green", t("npm'de mevcut (bilinen paket)", "present on npm (known package)")
        else:
            risk, reason = "yellow", t("npm'de durumu belirsiz (kontrol edilemedi)", "status on npm uncertain (could not check)")
        result["packages"][pkg] = {"risk": risk, "reason": reason, "status": status}

    seen_scripts = set()
    for s in all_scripts:
        url = s["url"]
        if url in seen_scripts:
            continue
        seen_scripts.add(url)
        cdn_st = cdn_status.get(url, "unknown")
        _full = url if url.startswith("http") else ("https:" + url if url.startswith("//") else url)
        if _cdn_host_match(_full, _COMPROMISED_CDN):
            risk, reason = "red", t("BİLİNEN ele geçirilmiş/riskli CDN (geçmiş supply-chain olayı) → derhal kaldır", "KNOWN compromised/risky CDN (past supply-chain incident) → remove immediately")
        elif cdn_st.startswith("free:"):
            risk, reason = "red", _free_reason(cdn_st)
        elif _full.startswith("http://") and s.get("page_http"):
            risk, reason = "red", t("script HTTP (şifresiz) yükleniyor → MITM ile kod enjeksiyonu riski", "script loaded over HTTP (unencrypted) → code-injection risk via MITM")
        elif _full.startswith("http://"):
            risk, reason = "yellow", t("HTTP (şifresiz) script adresi; HTTPS sayfada tarayıcı engeller → HTTP sayfada kullanılıyor mu DOĞRULA",
                                       "script address over HTTP; browsers block it on HTTPS pages → VERIFY whether an HTTP page uses it")
        elif cdn_st == "missing":
            risk, reason = "yellow", t("harici script artık yok (404 / host yok), ama yeri başkası tarafından alınamıyor", "external script is gone (404 / no such host), but nobody else can take its place")
        elif url in sri_urls:
            risk, reason = "yellow", t("harici script, SRI (integrity) hash'i yok → CDN ele geçirilirse risk", "external script, no SRI (integrity) hash → risk if the CDN is compromised")
        elif s.get("cross_origin"):
            risk, reason = "green", t("harici script (SRI'li veya güvenli)", "external script (with SRI or safe)")
        else:
            risk, reason = "green", t("same-origin script", "same-origin script")
        result["scripts"].append({"url": url, "risk": risk, "reason": reason,
                                  "sri": s.get("sri"), "cross_origin": s.get("cross_origin")})

    for url, st in cdn_status.items():
        result["cdn_refs"][url] = st

    for url, st in cdn_status.items():
        if st.startswith("free:") and url not in seen_scripts:
            seen_scripts.add(url)
            result["scripts"].append({"url": url, "risk": "red", "reason": _free_reason(st), "sri": None, "cross_origin": True})

    for url in all_cdn:
        if url in seen_scripts:
            continue
        _full = url if url.startswith("http") else ("https:" + url if url.startswith("//") else "https://" + url)
        if _cdn_host_match(_full, _COMPROMISED_CDN):
            seen_scripts.add(url)
            result["scripts"].append({
                "url": url, "risk": "red",
                "reason": t("BİLİNEN ele geçirilmiş/riskli CDN (geçmiş supply-chain olayı) → derhal kaldır",
                            "KNOWN compromised/risky CDN (past supply-chain incident) → remove immediately"),
                "sri": None, "cross_origin": True})

    for p, info in result["packages"].items():
        result[info["risk"]] += 1
    for s in result["scripts"]:
        if s["risk"] in ("red", "yellow"):
            result[s["risk"]] += 1
    result["total_deps"] = len(result["packages"]) + len(result["scripts"])

    for pkg, info in result["packages"].items():
        datastore.add("meta", f"supplychain={info['risk']}|package|{pkg}|{info['reason']}", "supplychain")
    for s in result["scripts"]:
        if s["risk"] in ("red", "yellow"):
            datastore.add("meta", f"supplychain={s['risk']}|script|{s['url']}|{s['reason']}", "supplychain")

    _info(t(f"supply chain: 🔴 {result['red']} kırmızı, 🟡 {result['yellow']} sarı, 🟢 {result['green']} yeşil", f"supply chain: 🔴 {result['red']} red, 🟡 {result['yellow']} yellow, 🟢 {result['green']} green"))
    return result
