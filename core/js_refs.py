"""Finds the JavaScript files a page or a script refers to (no network access here).

Shared by the HTML and the JS stage, so both understand the same things: escaped slashes, <base>,
preload links, RequireJS, module federation, file names built from variables, and build manifests.
"""
import base64
import html as _html
import json
import re
from urllib.parse import unquote, urljoin, urlsplit

from core.url_constructor import is_junk_ref, resolve_js_ref

_CH = r"[A-Za-z0-9_\-./@%\[\]~+,()!]"
_REF = re.compile(r"""(?<=['"`])(?![,+()!~]|\[\w+\]/)(""" + _CH + r"""+?\.[mc]?js(?:\?[A-Za-z0-9=._\-&%+]*)?)(?=['"`])""")
_REF_ABS = re.compile(r"""(?<=['"`])(?:[\w$\-]{1,60}@)?(https?://[A-Za-z0-9_\-.@]+(?::\d+)?/""" + _CH
                      + r"""*?\.[mc]?js(?:\?[A-Za-z0-9=._\-&%+]*)?)(?=['"`])""")
_REMOTE_NAME = re.compile(r"^[\w$\-]{1,60}@(?=/)")          # module federation: "shop@/shop/remoteEntry.js"
_NAMED_MANIFEST = re.compile(r"""["'`]((?:https?://)?[\w\-./:]*(?:manifest|remoteEntry|import-?map)(?:[.\-][\w\-]{1,40})?\.json)["'`]""")
_ENCODED_JSON = re.compile(r"""\bcontent\s*=\s*["'](%7B[^"'\s]{10,200000})["']""", re.I)       # Ember engines: <meta content="%7B...">
_FRAME = re.compile(r"<(i?frame|object|embed)\b([^>]{0,4000})>", re.I)
FIREWALL_PATH = re.compile(r"/cdn-cgi/|/_Incapsula_Resource|/_sec/|/akam/")      # added by the firewall, not by the application
CHALLENGE_JS = re.compile(r"^https?://[^/]+/cdn-cgi/challenge-platform/", re.I)     # Cloudflare's own check, a new address (?ray=) on every page
_DATA_SCRIPT = re.compile(r"""\bsrc\s*=\s*["']?data:(?:text|application)/(?:javascript|ecmascript|x-javascript)([^,"'\s]{0,60}),([^"'\s>]+)""", re.I)
_UI5_ROOTS = re.compile(r"""\bdata-sap-ui-resource-?roots\s*=\s*(?:'([^']{2,4000})'|"([^"]{2,4000})")""", re.I)
_UI5_MODULE = re.compile(r"""\bdata-sap-ui-on-?init\s*=\s*["']module:([\w\-./]+)["']""", re.I)
# Magento names its files Vendor_Module/js/x, below the theme directory. Magento_* is its own public code.
_MAGE_NAME = re.compile(r"""["']((?!Magento_)[A-Z][A-Za-z0-9]{1,40}_[A-Z][A-Za-z0-9]{1,60}/js/[\w\-./]{1,120})["']""")
_MAGE_ROOT = re.compile(r"^(.*?/)(?:requirejs-config[\w.\-]*\.js|[A-Z][A-Za-z0-9]+_[A-Z][A-Za-z0-9]+/.+\.js)$")
_GWT_NAME = re.compile(r"""["']([0-9A-F]{32})["']""")
_META = re.compile(r"<meta\b([^>]{0,2000})>", re.I)
_REFRESH = re.compile(r"""^\s*[\d.]+\s*[;,]\s*(?:url\s*=\s*)?["']?([^"'\s]+)""", re.I)
_JS_REDIRECT = re.compile(r"""(?<![\w$])location(?:\.href)?(?:\s*=\s*|\.(?:replace|assign)\(\s*)(["'`])((?:https?://|\.{0,2}/)[^"'`\s${}]*|"""
                          r"""[\w\-]+(?:/[\w\-.]*)+(?:\?[^"'`\s${}]*)?)\1\s*(?:[;,)}\n]|$|</)""")
_LINK_ITEM = re.compile(r"<([^<>]*)>((?:\s*;\s*[\w*]+(?:\s*=\s*(?:\"[^\"]*\"|[^\s;,]+))?)*)")
_TOOL_CFG = re.compile(r"(?:^|/)(?:next|webpack|vite|babel|postcss|tailwind|jest|rollup)\.config\.[cm]?js$")   # build machine only
_LAZY_KEY = re.compile(r"""['"]\s*:\s*(?:\(\s*\)\s*=>|async\b|function\b)""")
# {"./af.js": 2786, "lib/x.js": [12, 3], "./y.js": "./src/y.js"}: module names of webpack with their numbers, not files.
_MAP_ENTRY = re.compile(r"""['"]\s*:\s*(?:\[?\s*["']?\d+["']?\s*[,}\]]|["'])""")
_MODULE_ID = re.compile(r"""['"]\s*:\s*\[?\s*["']?\d+["']?\s*[,}\]]""")
# Colours of an editor (TextMate): "constant.numeric.hex.js" is a kind of word in JavaScript.
_TEXTMATE = re.compile(r"^(?:comment\.(?:line|block)|constant\.(?:numeric|language|character|other|regexp)|entity\.(?:name|other)|"
                       r"invalid\.(?:illegal|deprecated)|keyword\.(?:control|operator|other|generator)|storage\.(?:type|modifier)|"
                       r"string\.(?:quoted|regexp|template|unquoted|interpolated)|variable\.(?:other|parameter|language)|"
                       r"support\.(?:type|class|function|constant|variable|module|other)|punctuation\.(?:definition|separator|terminator|accessor|"
                       r"section|decorator|support)|meta\.[\w\-]+|markup\.[\w\-]+)(?:\.[\w\-]+)*\.js$")
_JS_END = re.compile(r"\.[mc]?js(?:\?[^#]*)?$", re.I)
_ESC_SLASH = re.compile(r"\\{1,8}(?:u002[fF]|x2[fF]|/)")
_ESC_QUOTE = re.compile(r"""\\{1,8}(["'])""")
_TAG = re.compile(r"<(script|link|base)\b([^>]{0,4000})>", re.I)
_ATTR = re.compile(r"""([\w:\-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>`]+))""")
_BAD_URL = re.compile(r"""[\s\x00-\x20"'`<>{}\\]|^[+#]|^$""")
_NEXT_ROOT = re.compile(r"""["'(=]((?:https?://[^"'\s/]+)?(?:/[\w\-.~]+)*/_next/)static/""")

_RJS_CONFIG = re.compile(r"\b(?:require(?:js)?\s*\.\s*config\s*\(|(?:var|window\.)\s*require(?:js)?\s*=\s*\{)")
_RJS_BASE = re.compile(r"""\bbaseUrl["']?\s*:\s*["']([^"']{0,200})["']""")
_RJS_PATHS = re.compile(r"""\bpaths["']?\s*:\s*\{([^{}]{1,20000})\}""")
_RJS_ITEM = re.compile(r"""(?:["'][^"']{1,80}["']|[\w$]+)\s*:\s*\[?\s*["']([^"']{1,200})["']""")
_AMD_DEPS = re.compile(r"\b(?:define|require(?:js)?)\s*\(\s*\[([^\]]{1,4000})\]")
_STR = re.compile(r"""["']([^"'\s]{1,200})["']""")


def decode(text):
    """Text with \\/ \\u002F \\x2F and escaped quotes resolved; only for searching file names."""
    if "\\" not in text:
        return text
    return _ESC_QUOTE.sub(r"\1", _ESC_SLASH.sub("/", text).replace("\\u0026", "&"))


def _attrs(raw):
    return {m.group(1).lower(): _html.unescape(next((g for g in m.groups()[1:] if g is not None), "")).strip()
            for m in _ATTR.finditer(raw)}


def _join(base, ref):
    try:
        u = urljoin(base, ref)
        return u if u.startswith(("http://", "https://")) and urlsplit(u).hostname else ""
    except ValueError:
        return ""


def _with_ext(ref):
    return ref if _JS_END.search(ref) else ref + ".js"


def _tag_refs(text, base, raw=None):
    """(base, urls) from script/link/base tags. The URL needs no .js ending: the tag says it is a script."""
    out, base_seen = set(), False
    for m in _TAG.finditer(text):
        tag, a = m.group(1).lower(), _attrs(m.group(2))
        if tag == "base":
            if not _BAD_URL.search(a.get("href", "")) and not base_seen:
                base, base_seen = _join(base, a["href"]) or base, True
            continue
        if tag == "link":
            rel = a.get("rel", "").lower().split()
            ref = a.get("href", "") if "modulepreload" in rel or a.get("as", "").lower() == "script" else ""
            refs = [ref]
        else:
            main = a.get("data-main", "")
            refs = [a.get("src", ""), _with_ext(main) if main else ""]
        for ref in refs:
            if not _BAD_URL.search(ref) and not re.match(r"(?!https?:)[a-z][\w+.\-]*:", ref, re.I):
                out.add(_join(base, ref))
                if raw is not None:
                    raw.add(ref)
    out.discard("")
    return base, out


_SCRIPT_TAG = re.compile(r"<script\b([^>]{0,4000})>", re.I)
_SENDS_REQUEST = re.compile(r"\bfetch\(|XMLHttpRequest|\baxios\b|\$\.(?:ajax|get|post|getJSON)\(|sendBeacon\(")
_CHANGES = re.compile(r"[0-9a-fA-F]{8,}|[A-Za-z0-9+/_=\-]{24,}|\d+")


def scripts_of_page(text, page):
    """(addresses of the scripts, marks of the code in the page that sends requests, blind to numbers and tokens)"""
    if "<script" not in text and "<SCRIPT" not in text:
        return frozenset(), frozenset()
    _base, tags = _tag_refs(decode(text), page)
    code, low, done = set(), text.lower(), 0
    for m in _SCRIPT_TAG.finditer(text):
        if m.start() >= done and not re.search(r"\ssrc\s*=", m.group(1), re.I):
            done = low.find("</script", m.end())
            if done < 0:            # cut off: the whole page has another mark
                break
            if _SENDS_REQUEST.search(text, m.end(), done):
                code.add(hash(_CHANGES.sub("#", text[m.end():done])))
    return frozenset(u for u in tags if not FIREWALL_PATH.search(u) and not CHALLENGE_JS.match(u)), frozenset(code)


def refs_in_html(text, page, domain, ds=None):
    """(base URL, Next.js root or "", script URLs from tags, .js URLs named anywhere else in the page)."""
    text = decode(text)
    if "srcdoc" in text:
        text += _html.unescape(text)
    if "%22" in text:
        text += "\n".join([""] + [unquote(m.group(1)) for m in _ENCODED_JSON.finditer(text)])
    in_tags = set()
    base, tags = _tag_refs(text, page, in_tags)
    m = _NEXT_ROOT.search(text)
    root = _join(page, m.group(1) if m else "/_next/") if m or "__next_f" in text or "__NEXT_DATA__" in text else ""
    if "data-sap-ui" in text:
        tags |= _ui5_refs(text, base) - {""}
    if "mage" in text and _RJS_CONFIG.search(text) and _RJS_BASE.search(text):
        mage = _join(base, _RJS_BASE.search(text).group(1).rstrip("/") + "/")
        tags |= _mage_refs(_html.unescape(text), mage, "requirejs-min-resolver" in text) - {""}
    named = {_place(ref, base, root, domain, "", ds) for ref in _named(text) - in_tags} - {""}
    return base, root, tags, named


_NAMED_VALUE = re.compile(r"""(?<=[\s"'])([@:\w.\-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))""")
# Without "<" outside of quotes: "a<b" in a text would be searched for its end through the whole page.
_ANY_TAG = re.compile(r"""<([a-zA-Z][\w\-]*)((?:"[^"]*"|'[^']*'|[^"'<>])*)>""")
_SENDS = re.compile(r"(?:data-)?hx-(get|post|put|patch|delete)$|(?:ic|up)-(get|post|put|patch|delete)(?:-(?:to|from))?$")
_HOLDS = re.compile(r"data-(?:[\w-]+-)?(?:url|uri|href|action|endpoint|api|path|route|remote|ajax|source|src|fetch|load|link)(?:-value)?$|"
                    r"(?:data-)?(?:sse-connect|ws-connect)$|formaction$|ng-include$|up-href$|ic-src$")
_RUNS = re.compile(r"on[a-z]+$|[@:][\w.:\-]+$|x-[\w.:\-]+$|v-on:|ng-(?:click|init|submit|change)$|wire:")
_API_LINK = re.compile(r"/(?:api|rest|rpc|graphql|ajax|v\d{1,2})(?:/|$|\?)", re.I)

def code_in_attributes(html):
    """JavaScript with the requests that a page makes from its attributes: <form action>, hx-get, data-url, onclick="fetch('/x')"."""
    out = []

    def ask(address, method="GET"):
        address = _html.unescape(address).strip()
        if re.match(r"(?:https?:)?//[\w.\-]+|/(?!/)|[\w\-]+(?:/[\w.\-]+)+(?:[?#]|$)|[\w\-]+\.(?:php|aspx?|jsp|do|cgi|json)\b", address) and "{{" not in address:
            line = f"fetch({json.dumps(address.split('#')[0])},{{method:{json.dumps(method.upper())}}});"
            if line not in out:
                out.append(line)
    for tag in _ANY_TAG.finditer(html):
        name, attrs = tag.group(1).lower(), {}
        if "=" not in tag.group(2) or name in ("script", "img", "source", "video", "svg", "path"):
            continue
        for m in _NAMED_VALUE.finditer(tag.group(2)):
            attrs.setdefault(m.group(1).lower(), next((g for g in m.groups()[1:] if g is not None), ""))
        if name == "form" and attrs.get("action"):
            ask(attrs["action"], attrs.get("method") if (attrs.get("method") or "").lower() in ("get", "post") else "GET")
        for k, v in attrs.items():
            sends = _SENDS.match(k)
            if sends:
                ask(v, sends.group(1) or sends.group(2))
            elif _HOLDS.match(k):
                ask(v, "POST" if k == "formaction" else "GET")
            elif k == "href" and _API_LINK.search(v):
                ask(v)
            elif _RUNS.match(k) and "/" in v and len(v) < 20_000:
                out.append("(" + _html.unescape(v).strip().rstrip(";") + ");" if v.lstrip()[:1] in "{[" else "{" + _html.unescape(v) + "\n}")
        if len(out) > 2000:
            break
    return "\n".join(out)

def data_scripts(text):
    """Code of `<script src="data:text/javascript;base64,...">`: what cache plug-ins make of inline scripts."""
    out = []
    for m in _DATA_SCRIPT.finditer(text) if "data:" in text else ():
        try:
            raw = unquote(_html.unescape(m.group(2)))
            out.append(base64.b64decode(raw + "=" * (-len(raw) % 4)).decode("utf-8", "replace") if "base64" in m.group(1).lower() else raw)
        except ValueError:
            continue
    return out


def _ui5_refs(text, base):
    """SAPUI5 names its files by namespace: {"my.app": "./"} makes my/app/Component a file next to the page."""
    out = set()
    for m in _UI5_ROOTS.finditer(text):
        try:
            roots = json.loads(_html.unescape(m.group(1) or m.group(2)))
        except ValueError:
            continue
        start = _UI5_MODULE.search(text)
        for name, where in roots.items() if isinstance(roots, dict) else ():
            if not isinstance(where, str) or name.startswith("sap."):
                continue
            here, own = _join(base, where.rstrip("/") + "/"), name.replace(".", "/") + "/"
            out.add(_join(here, "Component-preload.js"))
            if start and start.group(1).startswith(own):
                out.add(_join(here, start.group(1)[len(own):] + ".js"))
    return out


def _mage_refs(text, root, minified):
    ext = ".min.js" if minified else ".js"
    root = root.replace("/_requirejs/", "/")
    return {_join(root, n if n.endswith(".js") else n + ext) for n in _MAGE_NAME.findall(text)}


def refs_in_link_header(value, page):
    """Scripts of `Link: </app.js>; rel=preload; as=script, </m.js>; rel=modulepreload`."""
    out = set()
    for m in _LINK_ITEM.finditer(value or ""):
        a = _attrs(m.group(2).replace(";", " "))
        if "modulepreload" in a.get("rel", "").lower().split() or a.get("as", "").lower() == "script":
            out.add(_join(page, m.group(1)) if not _BAD_URL.search(m.group(1)) else "")
    return out - {""}


def next_pages(text, page):
    """Pages a browser would load by itself: frames, <meta http-equiv=refresh>, and `location = "/app/"` of a page
    that has no script file of its own."""
    if "srcdoc" in text:
        text += _html.unescape(text)
    base = _tag_refs(text, page)[0]
    refs = []
    for m in _FRAME.finditer(text):
        a = _attrs(m.group(2))
        ref = a.get("src") or a.get("data-src") or a.get("data", "")
        if m.group(1).lower() in ("frame", "iframe") or a.get("type", "").lower() == "text/html" or re.search(r"\.html?(?:$|[?#])", ref):
            refs.append(ref)
    for m in _META.finditer(text):
        a = _attrs(m.group(1))
        r = _REFRESH.match(a.get("content", "")) if a.get("http-equiv", "").lower() == "refresh" else None
        refs.append(r.group(1) if r else "")
    if not re.search(r"<script\b[^>]*\bsrc\s*=", text, re.I):
        refs += [m.group(2) for m in _JS_REDIRECT.finditer(text)]
    urls = (_join(base, r).split("#")[0] for r in refs if not _BAD_URL.search(r))
    return {u for u in urls if u and u != page.split("#")[0] and not FIREWALL_PATH.search(u)}


def _place(ref, src, next_root, domain, public_path, ds):
    # Next.js names chunks relative to its own directory, not to the page.
    if next_root and ref.startswith("static/"):
        return _join(next_root, ref)
    return resolve_js_ref(ref, src, domain, public_path=public_path, ds=ds) or ""


def _only_a_name(text, m):
    """A string that ends in ".js" without being a file on the server."""
    ref, i = m.group(1), m.start() - 2
    while i >= 0 and text[i] in " \t\r\n":
        i -= 1
    before = text[i] if i >= 0 else ""
    if before in "{,":
        # {"./page.js": () => import(...)}: the key is the name in the source tree.
        if _MODULE_ID.match(text, m.end()) or ref[0] == "." and (_LAZY_KEY.match(text, m.end()) or _MAP_ENTRY.match(text, m.end())):
            return True
    if ref == "gtm.js" and before == ":" and re.search(r"event['\"]?\s*$", text[max(0, i - 20):i]):       # the name of an event
        return True
    return "/" not in ref and bool(_TEXTMATE.match(ref)) and (ref[0] != "m" or "punctuation.definition" in text)


def _named(text):
    # ".min.js" or "/x/.js" is the end of a name whose start is unknown.
    out = {r for r in (m.group(1).rstrip("?") for m in _REF.finditer(text) if not _only_a_name(text, m))
           if not r.split("?", 1)[0].rsplit("/", 1)[-1].startswith(".") and not _TOOL_CFG.search(r)}
    out.update(m.group(1).rstrip("?") for m in _REF_ABS.finditer(text))
    return {_REMOTE_NAME.sub("", r) for r in out}


def refs_in_js(content, src, domain, public_path="", ds=None, built=(), next_root=""):
    """Script URLs named in a JS file. `built`: strings the evaluator could put together."""
    text = decode(content)
    refs = _named(text)
    whole = {s for s in built if _JS_END.search(s) and not _BAD_URL.search(s) and not is_junk_ref(s) and not _TOOL_CFG.search(s)
             and not s.rsplit("/", 1)[-1].startswith(".")}
    # base + "/pay.js": with the full path known, the tail alone would be a request to a wrong address.
    for s in whole:
        for i in range(1, len(s)):
            tail = s[i:]
            if tail in refs and tail not in whole and _only_appended(text, tail):
                refs.discard(tail)
    refs |= whole
    out = {_place(r, src, next_root, domain, public_path, ds) for r in refs}
    if "<script" in text:
        out |= _tag_refs(text, src)[1]
    out |= _amd_refs(text, src)
    mage = _MAGE_ROOT.match(src.split("?", 1)[0]) if "_" in src or "requirejs-config" in src else None
    if mage:
        out |= _mage_refs(text, mage.group(1), src.split("?", 1)[0].endswith(".min.js"))
    if src.split("?", 1)[0].endswith(".nocache.js"):        # GWT: one file per browser, all with the same code
        out.update(_join(src, n + ".cache.js") for n in sorted(set(_GWT_NAME.findall(text)))[:3])
    out.discard("")
    return out


def _only_appended(text, tail):
    i, seen = text.find(tail), 0
    while i > 0 and seen < 20:
        j = i - 2
        while j >= 0 and text[j] in " \t\r\n":
            j -= 1
        concat = j >= 0 and text[j] in ",(" and ".concat(" in text[max(0, j - 80):j + 1].rsplit(";", 1)[-1]
        if text[i - 1] != "}" and (j < 0 or text[j] != "+") and not concat:
            return False
        i, seen = text.find(tail, i + 1), seen + 1
    return True


def _amd_refs(text, src):
    out = set()
    if "define" not in text and "require" not in text:
        return out
    for m in _AMD_DEPS.finditer(text):
        for d in _STR.findall(m.group(1)):
            if d.startswith(("./", "../")) and "!" not in d and not _BAD_URL.search(d):
                out.add(_join(src, _with_ext(d)))
    if _RJS_CONFIG.search(text):
        b = _RJS_BASE.search(text)
        base = _join(_join(src, "/"), b.group(1).rstrip("/") + "/") if b else _join(src, "./")
        for p in list(_RJS_PATHS.finditer(text))[:10]:
            for v in _RJS_ITEM.findall(p.group(1))[:300]:
                if not v.startswith("empty:") and "!" not in v and not _BAD_URL.search(v):
                    out.add(_join(base, _with_ext(v)))
    return out


# ---------------------------------------------------------------- build manifests
_CRA = re.compile(r"^(.*/)static/js/[^/]+\.js$")
_VITE = re.compile(r"^(.*/)assets/[^/]+-[\w\-]{8}\.js$")
_NG = re.compile(r"^(.*/)(?:main|runtime|polyfills)[.\-][0-9A-Za-z]{8,20}\.js$")
_BUILD = re.compile(r"^(.*/build/)(?:[^/]+/)*[^/]+\.js$")


def manifest_urls(js_urls):
    """Manifests that belong to the build tool these file names come from (nothing without evidence)."""
    out = []
    for u in sorted(js_urls):
        u = u.split("?", 1)[0]
        for rx, names in ((_CRA, ("asset-manifest.json",)), (_VITE, (".vite/manifest.json", "manifest.json")),
                          (_NG, ("ngsw.json",)), (_BUILD, ("manifest.json",))):
            m = rx.match(u)
            if m and "/_next/" not in u:
                out.extend(m.group(1) + n for n in names)
    return list(dict.fromkeys(out))


def named_manifests(text, src):
    """Asset manifests that a script loads itself (micro frontends)."""
    return {_join(src, m.group(1)) for m in _NAMED_MANIFEST.finditer(decode(text))} - {""}


def refs_in_manifest(text, url):
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return set()
    if not isinstance(data, dict):
        return set()
    base = url.replace("/.vite/manifest.json", "/manifest.json")
    meta, entry = data.get("metaData"), None
    if isinstance(meta, dict):                                  # module federation: mf-manifest.json
        pub, entry = meta.get("publicPath"), meta.get("remoteEntry")
        if isinstance(pub, str) and pub != "auto":
            base = _join(base, pub) or base
    if isinstance(entry, dict) and isinstance(entry.get("name"), str) and entry.get("path"):
        entry["name"] = str(entry["path"]).rstrip("/") + "/" + entry["name"]
    vite = [v["file"] for v in data.values() if isinstance(v, dict) and isinstance(v.get("file"), str)]
    found = vite
    if not vite:
        found, todo = [], [data]
        while todo and len(found) < 5000:
            x = todo.pop()
            if isinstance(x, str):
                found.append(x)
            elif isinstance(x, dict):
                todo.extend(x.values())
                if x is data.get("hashTable"):
                    found.extend(x)
            elif isinstance(x, list):
                todo.extend(x)
    return {u for u in (_join(base, f) for f in found if _JS_END.search(f) and not _BAD_URL.search(f)) if u}
