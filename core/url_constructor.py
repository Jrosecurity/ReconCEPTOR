
import posixpath
import re

from core.normalizer import safe_urljoin, safe_urlparse

_MIME_TYPE_PREFIX = re.compile(
    r"^(?:application|text|image|audio|video|multipart|font|model|message)/([a-z0-9.\-+]{1,60})$",
    re.I,
)
_KNOWN_MIME_SUB = frozenset({
    "json", "xml", "html", "xhtml+xml", "plain", "javascript", "ecmascript", "css",
    "csv", "tab-separated-values", "pdf", "zip", "gzip", "x-gzip", "octet-stream",
    "x-www-form-urlencoded", "form-data", "event-stream", "ld+json", "hal+json",
    "problem+json", "vnd.api+json", "graphql-response+json", "x-ndjson", "ndjson",
    "png", "jpeg", "jpg", "gif", "bmp", "webp", "avif", "svg+xml", "x-icon",
    "vnd.microsoft.icon", "tiff", "heic", "mp4", "webm", "ogg", "mpeg", "mp3", "wav",
    "aac", "x-wav", "quicktime", "woff", "woff2", "ttf", "otf", "eot", "x-font-woff",
    "sfnt", "wasm", "x-protobuf", "protobuf", "x-msgpack", "msgpack", "markdown",
    "yaml", "x-yaml", "richtext", "calendar", "rtf", "x-tar", "x-rar-compressed",
    "x-7z-compressed", "x-bzip2", "octet", "binary",
})

_DATE_FMT_RE = re.compile(
    r"^(?:(?:YYYY|YY|yyyy|yy|MM|M|DD|D|dd|d|HH|H|hh|h|mm|ss|SSS)[/\-:.]){1,4}"
    r"(?:YYYY|YY|yyyy|yy|MM|M|DD|D|dd|d|HH|H|hh|h|mm|ss|SSS)$"
)
_STATIC_EXT_RE = re.compile(
    r"\.(?:css|scss|less|png|jpe?g|gif|svg|webp|avif|bmp|ico|tiff?|"
    r"woff2?|ttf|eot|otf|map|mp4|webm|wav|mp3|aac|ogg|pdf|zip|gz|tar|rar|wasm)(?:[?#]|$)",
    re.I,
)
_JS_EXT_RE = re.compile(r"\.(?:m|c)?js(?:[?#]|$)", re.I)

_NPM_SPEC_RE = re.compile(
    r"^(?:@[a-z0-9_\-]+/[a-z0-9._\-]+/|(?:node_modules|core-js|webpack|@babel|babel|regenerator-runtime)/)",
    re.I,
)
_NON_HTTP_SCHEME_RE = re.compile(
    r"^(?:data|javascript|mailto|tel|sms|blob|file|webpack|about|chrome|chrome-extension|vbscript):",
    re.I,
)
_BUILD_DIRS = frozenset(
    {"static", "chunks", "assets", "_next", "_nuxt", "js", "dist", "build", "bundles", "immutable"}
)
_API_ROOT_SEGS = frozenset({"api", "apis", "rest", "graphql", "rpc", "bff", "_next", "oauth", "oauth2"})
_VER_SEG_RE = re.compile(r"^v\d+$", re.I)
_NON_API_HOST_PREFIX = (
    "cdn.", "static.", "assets.", "asset.", "img.", "images.", "image.", "media.",
    "files.", "file.", "docs.", "doc.", "blog.", "support.", "status.", "fonts.", "font.",
)

_NON_API_KEY_RE = re.compile(
    r"(?:CDN|ASSET|IMG|IMAGE|MEDIA|STATIC|FONT|ICON|AVATAR|UPLOAD|DOCS|BLOG|SUPPORT|SITE|WEB|HOME|PUBLIC_URL|APP_URL|WS_URL)",
    re.I,
)
_API_KEY_HINT_RE = re.compile(r"(?:API|BACKEND|GATEWAY|BFF|GRAPHQL|RPC|SERVER|SERVICE)", re.I)

_NON_API_PATH_RE = re.compile(
    r"^/(?:img|images|assets|static|_next/static|media|fonts|icons|uploads)(?:/|$)|^/[a-z]{2}(?:-[A-Z]{2})?/?$"
)
_CHUNK_DIR_RE = re.compile(r"/(?:_next/static(?:/chunks)?|static/chunks|static/js|_nuxt)/", re.I)

_HASHED_BASENAME_RE = re.compile(r"^(?:[a-f0-9]{8,}|[a-z0-9_.\-]+[.\-][a-f0-9]{8,})$", re.I)

_PUBLIC_PATH_RE = re.compile(
    r"""(?:\b[a-zA-Z_$][\w$]*|__webpack_require__)\.p\s*=\s*(['"])((?:https?://[^'"\s]{3,150}|/[^'"\s]{0,100}))\1"""
)

def in_scope_url(url: str, domain: str, ds=None) -> bool:
    if not url or not domain:
        return False
    pr = safe_urlparse(url)
    if (pr.scheme or "").lower() not in ("http", "https"):
        return False
    try:
        host = (pr.hostname or "").lower().rstrip(".")
    except ValueError:
        return False
    if not host:
        return False
    if ds is not None and hasattr(ds, "_host_in_scope"):
        try:
            return bool(ds._host_in_scope(host))
        except Exception:
            return False
    dom = domain.lower().lstrip("*").lstrip(".").rstrip(".")
    return bool(dom) and (host == dom or host.endswith("." + dom))

def is_junk_ref(raw: str) -> bool:
    if not raw or not isinstance(raw, str):
        return True
    s = raw.strip()
    if not s:
        return True
    if any(c in s for c in "${}<>`\r\n\t\x00"):
        return True

    if " " in s.split("?", 1)[0]:
        return True
    if _NON_HTTP_SCHEME_RE.match(s):
        return True
    p = s.split("?", 1)[0].split("#", 1)[0].lstrip("/")

    if not s.startswith("/"):
        _mt = _MIME_TYPE_PREFIX.match(p)
        if _mt and _mt.group(1).split(";", 1)[0].lower() in _KNOWN_MIME_SUB:
            return True
    if len(p) >= 5 and _DATE_FMT_RE.match(p):
        return True
    return False

def is_chunk_dir_junk(url: str) -> bool:
    pr = safe_urlparse(url)
    path = pr.path or ""
    if not _CHUNK_DIR_RE.search(path) or _JS_EXT_RE.search(path):
        return False
    parent, _, fname = path.rstrip("/").rpartition("/")
    if (
        fname
        and "." not in fname
        and parent.lower().endswith("static/js")
        and _HASHED_BASENAME_RE.match(fname)
    ):
        return False
    return True

def is_static_asset_url(url: str) -> bool:
    return bool(_STATIC_EXT_RE.search(safe_urlparse(url).path or ""))

def is_cdn_or_static_host(host: str) -> bool:
    return (host or "").lower().startswith(_NON_API_HOST_PREFIX)

_WEBPACK_CTX_RE = re.compile(

    r"__webpack_require__|\.miniCssF\s*=|\.u\s*=\s*(?:function|\(?[\w,\s]*\)?\s*=>)"
    r"|\.e\s*=\s*(?:function|\(?[\w,\s]*\)?\s*=>)|\.oe\s*=|webpackJsonp|webpackChunk"
)

def extract_public_path(js_content: str) -> str:
    if not js_content:
        return ""
    head = js_content[:200000]
    if ".p=" not in head.replace(" ", ""):
        return ""
    if not _WEBPACK_CTX_RE.search(head):
        return ""
    m = _PUBLIC_PATH_RE.search(head)
    return m.group(2) if m else ""

def classify_base_role(key_name: str, base_url: str) -> str:
    b = (base_url or "").strip()
    if b.lower().startswith(("ws://", "wss://")):
        return "ws"
    k = key_name or ""

    _path = ""
    if b.lower().startswith(("http://", "https://")):
        try:
            _path = safe_urlparse(b).path or ""
        except Exception:
            _path = ""
    elif b.startswith("/"):
        _path = b
    if _API_KEY_HINT_RE.search(k) or re.match(r"^/(?:api|v\d+|graphql|rest|rpc|oauth2?)(?:/|$)", _path, re.I):
        return "api"
    if b.lower().startswith(("http://", "https://")):
        try:
            host = safe_urlparse(b).hostname or ""
        except ValueError:
            host = ""
        if is_cdn_or_static_host(host) or _NON_API_PATH_RE.match(_path or "/"):
            return "cdn_asset"
    elif b.startswith("/"):
        if not b.rstrip("/") or _NON_API_PATH_RE.match(b):
            return "site_router"
    if _NON_API_KEY_RE.search(k):
        return "cdn_asset" if re.search(r"CDN|ASSET|IMG|MEDIA|STATIC|FONT", k, re.I) else "site_router"
    return "api"

def _origin_of(url: str):
    pr = safe_urlparse(url)
    if not pr.scheme or not pr.netloc:
        return "", None
    try:
        host = (pr.hostname or "").lower()
        port = pr.port
    except ValueError:
        return "", None
    if not host:
        return "", None
    host_disp = f"[{host}]" if ":" in host else host
    port_s = f":{port}" if port else ""
    return f"{pr.scheme.lower()}://{host_disp}{port_s}", pr

def resolve_js_ref(ref: str, source_url: str, domain: str, public_path: str = "", ds=None) -> str:
    if not ref or is_junk_ref(ref):
        return ""
    ref = ref.strip()
    if not _JS_EXT_RE.search(ref) or _NPM_SPEC_RE.match(ref):
        return ""

    if ref.startswith("//"):
        cand = "https:" + ref
        return cand if in_scope_url(cand, domain, ds) else ""
    if re.match(r"^https?://", ref, re.I):
        return ref if in_scope_url(ref, domain, ds) else ""
    origin, pr = _origin_of(source_url)
    if not origin:
        return ""

    if ref.startswith("/"):
        cand = safe_urljoin(origin + "/", ref)
        return cand if in_scope_url(cand, domain, ds) else ""

    if ref.startswith(("./", "../")):
        cand = safe_urljoin(source_url, ref)
        return cand if in_scope_url(cand, domain, ds) else ""

    if public_path:
        if re.match(r"^https?://", public_path, re.I):
            pbase = public_path
        else:
            pbase = safe_urljoin(origin + "/", public_path)
        if pbase:
            cand = safe_urljoin(pbase.rstrip("/") + "/", ref.lstrip("/"))
            if cand and in_scope_url(cand, domain, ds):
                return cand

    src_dir = (pr.path or "/").rsplit("/", 1)[0]
    S = [s for s in src_dir.split("/") if s]
    ref_path, sep, ref_q = ref.partition("?")
    R = [s for s in ref_path.split("/") if s]
    q = ("?" + ref_q) if sep else ""
    if len(R) >= 2:

        for k in range(min(len(S), len(R) - 1), 0, -1):
            if [x.lower() for x in S[-k:]] == [x.lower() for x in R[:k]]:
                cand = origin + "/" + "/".join(S[:-k] + R) + q
                return cand if in_scope_url(cand, domain, ds) else ""
        if R[0].lower() in _BUILD_DIRS:
            for idx in range(len(S) - 1, -1, -1):
                if S[idx].lower() == R[0].lower():
                    cand = origin + "/" + "/".join(S[:idx] + R) + q
                    return cand if in_scope_url(cand, domain, ds) else ""
            if not _JS_EXT_RE.search(pr.path or ""):
                cand = safe_urljoin(origin + "/", ref)
                return cand if in_scope_url(cand, domain, ds) else ""

    cand = safe_urljoin(source_url, ref)
    return cand if in_scope_url(cand, domain, ds) else ""

def combine_api_url(
    base: str,
    path: str,
    fallback_origin: str,
    domain: str,
    ds=None,
    speculative: bool = False,
    dedup_overlap: bool = True,
) -> str:
    if is_junk_ref(path):
        return ""
    p = (path or "").strip()
    p = p.split("#", 1)[0]
    if not p:
        return ""
    if _STATIC_EXT_RE.search(p.split("?", 1)[0]):
        return ""

    if p.startswith("//"):
        cand = "https:" + p
        return cand if in_scope_url(cand, domain, ds) else ""
    if re.match(r"^https?://", p, re.I):
        return p if in_scope_url(p, domain, ds) else ""

    b = (base or "").strip()
    if re.match(r"^https?://", b, re.I):
        origin, pr = _origin_of(b)
        if not origin:
            return ""
        bpath = (pr.path or "").rstrip("/")
    else:
        origin = (fallback_origin or "").rstrip("/")
        bpath = ("/" + b.strip("/")) if b.strip("/") else ""
    if not origin:
        return ""

    if p.startswith("?"):
        cand = origin + (bpath or "/") + p
        return cand if in_scope_url(cand, domain, ds) else ""
    p_path, sep, p_q = p.partition("?")
    B = [s for s in bpath.split("/") if s]
    P = [s for s in p_path.strip("/").split("/") if s]
    if not P:
        return ""

    if speculative and B and (P[0].lower() in _API_ROOT_SEGS or _VER_SEG_RE.match(P[0])):
        if [x.lower() for x in B] != [x.lower() for x in P[: len(B)]]:
            return ""
    overlap = 0
    if dedup_overlap and B:
        for k in range(min(len(B), len(P)), 0, -1):
            if [x.lower() for x in B[-k:]] == [x.lower() for x in P[:k]]:
                overlap = k
                break
    norm = posixpath.normpath("/" + "/".join(B + P[overlap:]))
    if not norm.startswith("/"):
        norm = "/" + norm.lstrip("/")
    cand = origin + norm + (("?" + p_q) if sep else "")
    return cand if in_scope_url(cand, domain, ds) else ""


# ------------------------------------------------ unknown parts ("{}") of an endpoint
FILL_ID = "999999999"       # very unlikely to be a real object, and valid as a number and as a name
_PAGING = frozenset(("page", "p", "limit", "size", "per_page", "perpage", "pagesize", "page_size", "count", "offset"))
_NAMED_PART = re.compile(r"(?<=/)(?::[A-Za-z_]\w*\??|\{[A-Za-z_][\w:]*\}|\[[A-Za-z_]\w*\]|<[\w:]+>)(?=/|$|\?)")
_WORD = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])")
_CHANGES_STATE = frozenset("""delete remove destroy erase purge wipe clear drop cancel ban unban block unblock disable
    deactivate enable activate suspend revoke reset restart shutdown stop kill terminate close archive approve reject
    accept decline refund charge pay transfer withdraw send resend invite impersonate logout unsubscribe subscribe
    confirm verify publish unpublish lock unlock promote demote grant assign unassign merge restore rollback execute
    run trigger start sync import update edit create add set save submit""".split())


def fill_placeholders(ep):
    """Endpoint with every unknown part replaced by a value that should not exist; "" if the host or the
    first path part is unknown, because then any request would be a guess."""
    if "{}" not in ep and not _NAMED_PART.search(ep):
        return ep
    head, path = "", ep
    m = re.match(r"(https?://[^/?#]*)(.*)$", ep, re.I | re.S)
    if m:
        head, path = m.groups()
    path = re.sub(r"(?<=/)(:[A-Za-z_]\w*)\?(?=/)", r"\1", path)       # /users/:id?/posts: "?" means optional here
    path, _, query = path.partition("?")
    path = _NAMED_PART.sub("{}", path)
    parts = [x for x in path.split("/") if x]
    if "{}" in head or not parts or "{}" in parts[0] or path.count("{}") > 6:
        return ""
    out = head + path.replace("{}", FILL_ID)
    if query:
        pairs = []
        for kv in query.split("&"):
            k, eq, v = kv.partition("=")
            if "{}" in k:
                continue
            pairs.append(k + eq + v.replace("{}", "1" if k.lower() in _PAGING else FILL_ID))
        out += "?" + "&".join(pairs) if pairs else ""
    return out


def changes_state(ep):
    """True if a word of the path says that the endpoint changes something: /session/logout, /users/7/delete."""
    path = re.sub(r"^https?://[^/]*", "", ep)
    return any(w.lower() in _CHANGES_STATE for w in _WORD.findall(path))


_ENDS_SESSION = re.compile(r"(?i)(?:log|sign)[-_]?(?:out|off)(?![a-z])")
_DESTROYS = frozenset("""delete remove destroy erase purge wipe clear drop cancel deactivate disable suspend revoke terminate reset
    shutdown restart refund charge withdraw transfer unsubscribe""".split())
_ACTION_KEY = re.compile(r"(?i)^(?:do|act|action|op|operation|cmd|command|task|method|func|function|event|mode|submit|btn|button)$")


def destructive(url):
    """True if a GET could end the login or delete something: /auth/logout, /users/7/delete, ?action=delete&id=5.
    Only the name of the endpoint counts, so /cancel/policy and /deleted-items are ordinary pages."""
    path, _, query = re.sub(r"^\w+://[^/?#]*", "", url or "").partition("#")[0].partition("?")
    names = [x for x in path.split("/") if x and not re.fullmatch(r"\{\}|[\d-]+|[0-9a-fA-F-]{16,}", x)]
    last = re.sub(r"\.\w{2,5}$", "", names[-1]) if names else ""
    words = {w.lower() for w in _WORD.findall(last)}
    if _ENDS_SESSION.search(last) or words & _DESTROYS and not {"reset", "password"} <= words:      # that one is a form
        return True
    for pair in re.split(r"[&;]", query):
        k, eq, v = pair.partition("=")
        if _ENDS_SESSION.fullmatch(k) or k.lower() in _DESTROYS and v.lower() not in ("0", "false", "no"):
            return True
        if _ACTION_KEY.match(k) and (_ENDS_SESSION.search(v) or any(w.lower() in _DESTROYS for w in _WORD.findall(v))):
            return True
    return False


def crawler_stop():
    """destructive() for the addresses of a crawler, as a regular expression that Go understands too.
    No comma in it: katana would split the option there, and then it crawls nothing."""
    words = "|".join(sorted(_DESTROYS - {"reset"}))
    session = r"(?:log|sign)[-_]?(?:out|off)"
    return (rf"(?i)[/=_.?&-]{session}(?:[^a-z]|$)|/(?:[a-z0-9]+[-_])*(?:{words})(?:[-_][a-z0-9_-]*)?(?:\.[a-z]+)?/?(?:[?#]|$)"
            rf"|[?&](?:{words})(?:=|&|$)|[?&](?:do|act|action|op|operation|cmd|command|task|method|mode|event)=(?:{words})")


def hands_off(url):
    """With the login of the user such an address is never requested: it would end the session (everything after it
    looks like 401) or delete their data. Without a login the server refuses it anyway."""
    from core.http_client import auth_active
    return auth_active() and destructive(url)


def options_only(ep):
    """True for a filled-in endpoint whose name says it changes something: never send GET there."""
    return FILL_ID in ep and changes_state(ep)
