
import re
import base64
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urljoin, urlparse

from core.http_client import get_text, _JS_MAX_BYTES, last_fetch_status
from core.runner import skip_requested, reset_skip
from core.i18n import t
from core.normalizer import safe_urlparse, safe_urljoin, safe_host
from core.url_constructor import (resolve_js_ref, extract_public_path,
                                  is_chunk_dir_junk)

MAX_HTML_PAGES = 100
MAX_JS_FILES = 250
MAX_DEPTH = 3

MAX_TOTAL_BYTES = 350_000_000
SNIPPET = 100
PER_FILE_CAP = {"logic": 6, "comment": 10, "hidden": 4, "sink": 12, "infra": 8, "dev": 4}

HIGH_SECRETS = [
    ("AWS Access Key",      re.compile(r"\b((?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA)[0-9A-Z]{16})\b")),
    ("Google API Key",      re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b")),
    ("Google OAuth ID",     re.compile(r"\b([0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com)")),
    ("GitHub Token",        re.compile(r"\b(gh[pousr]_[0-9A-Za-z]{36,255})\b")),
    ("GitLab Token",        re.compile(r"\b(glpat-[0-9A-Za-z_\-]{20,})\b")),
    ("Slack Token",         re.compile(r"\b(xox[baprs]-[0-9A-Za-z\-]{10,})\b")),
    ("Slack Webhook",       re.compile(r"(https://hooks\.slack\.com/services/[A-Za-z0-9/_+]+)")),
    ("Stripe Live Key",     re.compile(r"\b((?:sk|rk)_live_[0-9A-Za-z]{20,})\b")),
    ("Stripe Pub Key",      re.compile(r"\b(pk_live_[0-9A-Za-z]{20,})\b")),

    ("Twilio SID",          re.compile(r"\b(AC[0-9a-f]{32})\b")),
    ("SendGrid Key",        re.compile(r"\b(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})\b")),

    ("Mailgun Key",         re.compile(r"\b(key-[0-9a-f]{32})\b")),
    ("Square Token",        re.compile(r"\b(sq0atp-[0-9A-Za-z_\-]{22})\b")),
    ("Firebase FCM",        re.compile(r"\b(AAAA[A-Za-z0-9_\-]{7}:[A-Za-z0-9_\-]{140})\b")),

    ("JWT",                 re.compile(r"(?<!pk\.)(?<!sk\.)\b(eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]*)(?![A-Za-z0-9_\-])")),
    ("Private Key",         re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)")),

    ("OpenAI Key",          re.compile(r"\b(sk-(?!ant-)(?:(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{30,}|[A-Za-z0-9]{40,}))\b")),

    ("Anthropic Key",       re.compile(r"\b(sk-ant-[a-z]+[0-9]{2}-[A-Za-z0-9_\-]{20,})\b")),
    ("npm Token",           re.compile(r"\b(npm_[A-Za-z0-9]{36})\b")),
    ("GitHub Fine PAT",     re.compile(r"\b(github_pat_[0-9A-Za-z_]{22,})\b")),
    ("Slack App Token",     re.compile(r"\b(xapp-[0-9]-[A-Za-z0-9\-]{10,})\b")),
    ("DigitalOcean Token",  re.compile(r"\b(dop_v1_[a-f0-9]{64})\b")),
    ("GCP Service Account", re.compile(r'("type"\s*:\s*"service_account"|"private_key_id"\s*:\s*"[0-9a-f]{16,}")')),
    ("Azure Storage Key",   re.compile(r"(AccountKey=[A-Za-z0-9+/=]{40,})")),

    ("Cloudflare Origin CA", re.compile(r"\b(v1\.0-[0-9a-f]{24,}-[A-Za-z0-9_\-]{80,})\b")),

    ("Mapbox Secret Token", re.compile(r"\b(sk\.eyJ[0-9A-Za-z_\-]{20,}\.[0-9A-Za-z_\-]{20,})\b")),

    ("Mapbox Public Token", re.compile(r"\b(pk\.eyJ[0-9A-Za-z_\-]{20,}\.[0-9A-Za-z_\-]{20,})\b")),
    ("Shopify Token",       re.compile(r"\b(shp(?:at|ss|pa|ca)_[0-9a-fA-F]{32})\b")),
    ("Telegram Bot Token",  re.compile(r"\b([0-9]{8,10}:[A-Za-z0-9_\-]{35})\b")),
    ("Postman API Key",     re.compile(r"\b(PMAK-[0-9a-f]{24}-[0-9a-f]{34})\b")),
    ("New Relic User Key",  re.compile(r"\b(NRAK-[A-Z0-9]{27})\b")),
    ("New Relic Browser",   re.compile(r"\b(NRJS-[0-9a-f]{19})\b")),
    ("HubSpot Token",       re.compile(r"\b(pat-(?:na|eu)1-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b")),
    ("Doppler Token",       re.compile(r"\b(dp\.(?:pt|st|ct|sa|scim|audit)\.[A-Za-z0-9]{40,44})\b")),
    ("Linear API Key",      re.compile(r"\b(lin_api_[A-Za-z0-9]{40,})\b")),
    ("GitLab Token (var)",  re.compile(r"\b(gl(?:rt|dt|cbt|ft|soat|oat|ptt)-[0-9A-Za-z_\-]{20,})\b")),
    ("Stripe Test Key",     re.compile(r"\b((?:sk|rk)_test_[0-9A-Za-z]{20,})\b")),

    ("HuggingFace Token",   re.compile(r"\b(hf_[A-Za-z0-9]{30,})\b")),

    ("Groq API Key",        re.compile(r"\b(gsk_[A-Za-z0-9]{40,})\b")),
    ("Perplexity Key",      re.compile(r"\b(pplx-[A-Za-z0-9]{32,})\b")),

    ("Replicate Token",     re.compile(r"\b(r8_[A-Za-z0-9]{36,})\b")),

    ("PlanetScale Token",   re.compile(r"\b(pscale_(?:pw|tkn|oauth)_[A-Za-z0-9_\-\.]{32,})\b")),

    ("Airtable PAT",        re.compile(r"\b(pat[A-Za-z0-9]{14}\.[A-Za-z0-9]{64})\b")),

    ("Figma Token",         re.compile(r"\b(fig(?:d|u|r)_[A-Za-z0-9_\-]{30,})\b")),

    ("Databricks Token",    re.compile(r"\b(dapi[0-9a-f]{32}(?:-[0-9]+)?)\b")),

    ("Notion Token",        re.compile(r"\b(ntn_[0-9A-Za-z]{40,})\b")),

    ("Sentry Secret DSN",   re.compile(r"\b(https://[0-9a-f]{32}:[0-9a-f]{32}@(?:[A-Za-z0-9.\-]+\.)?sentry\.io/[0-9]+)\b")),
    ("Sentry DSN",          re.compile(r"\b(https://[0-9a-f]{32}@(?:[A-Za-z0-9.\-]+\.)?sentry\.io/[0-9]+)\b")),
]
GENERIC_SECRET = re.compile(

    r"""(?i)\b(api[_-]?key|apikey|access[_-]?key|secret[_-]?key|client[_-]?secret|
        auth[_-]?token|access[_-]?token|x-api-key|app[_-]?secret|private[_-]?key|
        password|passwd|aws_secret_access_key)\b['"]?\s*[:=]\s*['"]([^'"\s]{12,160})['"]""",
    re.VERBOSE)

_CONN_STRING = re.compile(
    r"\b((?:"

    r"postgres(?:ql)?|mysql|mariadb|sqlserver|mssql|cockroach(?:db)?|"
    r"clickhouse|cassandra|oracle|db2|"

    r"mongodb(?:\+srv)?|couchbase|couchdb|neo4j|bolt|influx(?:db)?|"

    r"redis|rediss|memcached?|elasticsearch|snowflake|"

    r"amqps?|kafka|nats|mqtts?|stomp|"

    r"smtps?|imaps?|pop3s?|ldaps?|smb|cifs|"

    r"jdbc:[a-z0-9]+|ftp|ssh|sftp"
    r")://[^:/\s'\"`]*:[^@/\s'\"`]{1,}@[a-z0-9.\-]+[^\s'\"`,;})\]<>]*)",
    re.I)

_BASICAUTH_URL = re.compile(r"\b(https?://[^:/\s'\"`]+:[^@/\s'\"`]{3,}@[a-z0-9.\-]+[^\s'\"`,;})\]<>]*)", re.I)
_PLACEHOLDER = re.compile(
    r"(?i)^(your|my|the|some|example|sample|test|demo|xxx+|placeholder|changeme|"
    r"none|null|undefined|true|false|enter|insert|todo|fixme|<.*>|\{\{.*\}\}|\$\{)")

_PLACEHOLDER_ANY = re.compile(r"(?i)(example|sample|placeholder|dummy|changeme|faketoken|yourkey|testkey|xxxxxx)")

_KNOWN_EXAMPLE_SECRETS = {
    "akiaiosfodnn7example",
    "wjalrxutnfemi/k7mdeng/bpxrficyexamplekey",
    "aizasyexamplekeyexamplekeyexamplekey123",
}

_PUBLIC_CLIENT_SECRETS = {"Google OAuth ID", "Stripe Pub Key", "New Relic Browser", "Mapbox Public Token",
                          "Sentry DSN"}

_PUBLIC_KEY_VALUE_RE = re.compile(
    r"(?:pk_live_|pk_test_|pk\.eyJ|rzp_live_|rzp_test_|NRJS-|UA-\d|GTM-|G-[A-Z0-9]{6,})", re.I)

def _is_example_secret(val: str) -> bool:
    if not val:
        return True
    if val.lower() in _KNOWN_EXAMPLE_SECRETS:
        return True
    if _PLACEHOLDER_ANY.search(val):
        return True
    return False

def _looks_secret(val: str) -> bool:
    if not val:
        return False
    if _PLACEHOLDER.search(val):
        return False
    if _PLACEHOLDER_ANY.search(val):
        return False
    if val.lower() in _KNOWN_EXAMPLE_SECRETS:
        return False
    if _PUBLIC_KEY_VALUE_RE.match(val):
        return False
    if len(set(val)) < 5:
        return False

    _b64ish = (len(val) >= 32 and re.fullmatch(r"[A-Za-z0-9+/]{32,}={0,2}", val)
               and any(c.isupper() for c in val) and any(c.islower() for c in val)
               and any(c.isdigit() for c in val))
    if not _b64ish and (val.count("/") >= 2 or val.startswith(("http", "/", "./", "../"))):
        return False
    if re.fullmatch(r"[\d.,\-]+", val):
        return False
    if re.fullmatch(r"[A-Za-z]+(?:\.[A-Za-z]+){1,}", val):
        return False
    has_alpha = any(c.isalpha() for c in val)
    has_digit = any(c.isdigit() for c in val)
    return (has_alpha and has_digit) or len(val) >= 24

ENDPOINT_PATTERNS = [
    re.compile(r"""(?:fetch|axios|\.(?:get|post|put|delete|patch|request|ajax))\s*\(\s*['"`]([^'"`]{2,200})['"`]""", re.I),

    re.compile(r"""\.open\s*\(\s*['"`](?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)['"`]\s*,\s*['"`]([^'"`]{2,200})['"`]""", re.I),

    re.compile(r"""\b(?:url|uri|endpoint|baseURL|path|action|href)\s*[:=]\s*['"`]([^'"`]{2,200})['"`]""", re.I),

    re.compile(r"""['"`]((?:https?|wss?)://[^'"`\s]{4,200})['"`]"""),

    re.compile(r"""['"`](//[a-z0-9][a-z0-9.\-]{2,63}\.[a-z]{2,10}/[^'"`\s]{0,200})['"`]""", re.I),

    re.compile(r"""['"`]((?:\\?/)[\w\-./%~@$+,\\]{2,150}(?:\?[^'"`]{0,100})?)['"`]"""),

    re.compile(r"""['"`](/[A-Za-z0-9_\-./%~]*(?::[A-Za-z_]\w*|\[[.\w\-]{1,40}\]|\{[.\w\-]{1,40}\})[A-Za-z0-9_\-./%~:\[\]{}]{0,100})['"`]"""),
]
_ENDPOINT_JUNK = re.compile(
    r"(?i)(\.(css|scss|less|png|jpe?g|gif|svg|webp|avif|bmp|ico|tiff?|"
    r"woff2?|ttf|eot|otf|map|mjs|cjs|js|"
    r"mp4|webm|wav|mp3|m4a|aac|ogg|oga|flac|mov|avi|mkv|opus|3gp|wmv|flv|"
    r"pdf|zip|gz|tar|rar)(\?|#|$)|"

    r"(?:^|/)(?:manifest|asset-manifest|ngsw|browserconfig|tsconfig|package(?:-lock)?|composer|bower|"
    r"webmanifest)\.json(\?|#|$)|"
    r"/(?:locales?|i18n|lang|langs|translations?|messages)/[^/]*\.json(\?|#|$)|"
    r"^/+$|;\s*charset=|^\d+$|node_modules|\$\{)")

_KNOWN_MIME_SUB = frozenset({
    "json", "xml", "html", "plain", "css", "javascript", "x-javascript", "ecmascript",
    "octet-stream", "pdf", "zip", "gzip", "x-www-form-urlencoded", "form-data",
    "png", "jpeg", "jpg", "gif", "webp", "avif", "bmp", "svg+xml", "x-icon", "vnd.microsoft.icon",
    "mpeg", "mp4", "webm", "ogg", "wav", "aac", "x-wav", "quicktime",
    "woff", "woff2", "ttf", "otf", "sfnt", "eot",
    "event-stream", "x-ndjson", "ld+json", "hal+json", "problem+json", "vnd.api+json",
    "markdown", "csv", "yaml", "x-yaml", "calendar", "vcard",
})

_MIME_FULL_RE = re.compile(
    r"^(?:application|text|image|audio|video|multipart|font|model|message)/([a-z0-9][a-z0-9.\-+]{0,40})$",
    re.I)

_TZ_RE = re.compile(
    r"^(?:Africa|America|Antarctica|Arctic|Asia|Atlantic|Australia|Europe|Indian|Pacific|Etc)/"
    r"[A-Z][A-Za-z_\-]+(?:/[A-Z][A-Za-z_\-]+)?$")

_PDF_OP_FP = re.compile(
    r"^/(?:Coords|Rect|Matrix|CropBox|MediaBox|ArtBox|BleedBox|TrimBox|"
    r"OpenAction|DescendantFonts|FontDescriptor|FontFile[0-9]?|FontBBox|"
    r"BaseFont|MissingWidth|ItalicAngle|CapHeight|StemV|FirstChar|LastChar|"
    r"AcroForm|Annots|SMask|ExtGState|ProcSet|OutputIntents|MarkInfo|"
    r"StructTreeRoot|PageMode|PageLayout|ViewerPreferences|NeedsRendering|"
    r"StructParents|UserUnit|XObject|ColorSpace)(?:\s|\[|<<|$)"
)

_JS_CHAIN_IN_QUERY = re.compile(
    r"[?&][A-Za-z_][\w]*=(?:"
    r"i18next|i18n|console|window|document|location|history|navigator|screen|"
    r"self|globalThis|process|require|module|exports|"
    r"Object|Array|String|Number|Boolean|JSON|Math|Date|Promise|Reflect|Symbol|"
    r"React|ReactDOM|Vue|Angular|jQuery|axios|moment|dayjs|lodash|_"
    r")\."
)

_DOC_INTERNAL_FP = re.compile(
    r"(?:^|/)(?:"
    r"xl/(?:worksheets|workbook|styles|sharedStrings|_rels|theme|charts|drawings|media|pivotTables|tables|calcChain|metadata)"
    r"|word/(?:document|styles|settings|fontTable|numbering|header|footer|endnotes|footnotes|_rels|media|theme|webSettings|comments)"
    r"|ppt/(?:slides|slideLayouts|slideMasters|notesSlides|notesMasters|theme|media|_rels|presentation|tableStyles|viewProps|presProps)"
    r"|docProps/|customXml/|_rels/|META-INF/|"
    r"\[Content_Types\]\.xml|persons/person\.xml|theme/theme\d*\.xml)"

    r"|^/?(?:content|styles|meta|workbook|sharedStrings|calcChain|"
    r"objectdata|comments\d*|drawing\d*|sheet\d+)\.xml$|\.rels$"
    r"|^https?://(?:www\.)?w3\.org/"
    r"|^https?://xmlns\."
    r"|^https?://(?:schemas\.(?:microsoft|xmlsoap|openxmlformats|google)\.(?:com|org)|"
    r"[a-z0-9]+\.openxmlformats\.org|purl\.(?:org|oclc\.org)|"
    r"[a-z0-9.\-]*\.oasis-open\.org)/",
    re.I
)

_WAF_INFRA_REDACT_FP = re.compile(
    r"(?:^|/)(?i:_incapsula_resource)\b"
    r"|\[(?:Filtered|FILTERED|Redacted|REDACTED)\]"
)

def _looks_like_pdf_or_js_junk(ep):
    if not ep:
        return True

    _core = ep.split("?", 1)[0].split("#", 1)[0]
    if _core and not re.search(r"[A-Za-z0-9]", _core):
        return True

    if re.match(r"^/(?:9j/|iVBORw0|R0lGOD|PHN2Zy|data:)", ep):
        return True

    _mm = _MIME_FULL_RE.match(ep.split(";", 1)[0].strip())
    if _mm:
        _sub = _mm.group(1).lower()
        if _sub in _KNOWN_MIME_SUB or _sub.endswith(("+json", "+xml")):
            return True
    if _TZ_RE.match(ep):
        return True

    if _WAF_INFRA_REDACT_FP.search(ep):
        return True
    if _PDF_OP_FP.match(ep):
        return True

    if _JS_CHAIN_IN_QUERY.search(ep):
        return True

    if _DOC_INTERNAL_FP.search(ep):
        return True
    return False
_INTERESTING_EP = re.compile(
    r"(?i)(/api/|/v[0-9]+/|/graphql|/admin|/internal|/private|/debug|/actuator|"
    r"/upload|/download|/token|/auth|/login|/oauth|/user|/account|/password|"
    r"/key|/secret|/config|/setup|/dev|/staging|/backup|/export|/import|/webhook)")

_RELATIVE_EP = re.compile(r"^(?=.*[a-zA-Z])[a-zA-Z0-9][\w\-]{0,40}(?:/[\w\-.~]+)+/?(?:\?[^\s'\"]{0,120})?$")

_SLASHED_SCHEME = re.compile(r"^/+((?:https?|wss?|ftp)://)", re.I)
def _unslash_scheme(ep):
    return _SLASHED_SCHEME.sub(r"\1", ep) if ep else ep

_ROUTE_PATTERN = re.compile(
    r"/:[A-Za-z_]"
    r"|\([^)]*\|[^)]*\)"
    r"|:[A-Za-z_]\w*\(\)"
    r"|/\*(?:/|$)"
    r"|\[[^\]]*\]"
    r"|<[^>]+>"
    r"|\{[^}]+\}"
    r"|\(\\[dwsDWS]")

_AXIOS_CREATE_BIND = re.compile(
    r"""(?:var|let|const)\s+([A-Za-z_$][\w$]*)\s*=\s*axios\.create\s*\(\s*\{"""
    r"""(?:[^{}]|\{[^{}]*\}){0,600}?"""
    r"""baseURL\s*:\s*['"`]((?:https?|wss?)://[^'"`\s]{4,200})['"`]""",
    re.DOTALL
)

_AXIOS_METHOD_TPL = (r"""(?<![A-Za-z0-9_$]){name}\.(?:get|post|put|delete|patch|head|options|request|ajax)"""
                     r"""\s*\(\s*['"`]([^'"`]{{1,200}})['"`]""")

_LITERAL_VAR = re.compile(r"""(?:var|let|const)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:(['"])((?:(?!\2).){1,120})\2|`([^`${}\n]{1,120})`)""")

_LITERAL_VAR_CONT = re.compile(r""",\s*([A-Za-z_$][\w$]*)\s*=\s*(?:(['"])((?:(?!\2).){1,120})\2|`([^`${}\n]{1,120})`)""")
_ATOM = r"""(?:'[^']{0,300}'|"[^"]{0,300}"|`[^`]{0,300}`|[A-Za-z_$][\w$]{0,60}(?:\s*\.\s*[A-Za-z_$][\w$]{0,60}|\s*\([^()]{0,120}\)|\s*\[[^\[\]]{0,60}\])*)"""
_CONCAT_CHAIN = re.compile(_ATOM + r"(?:\s*\+\s*" + _ATOM + r")+")
_STR_ATOM = re.compile(r"""^(['"])((?:(?!\1).)*)\1$|^`((?:[^`\\]|\\.)*)`$""", re.S)

def _collect_literal_vars(blob):
    t = {}
    _ambiguous = set()

    def _put(name, val):

        if name in _ambiguous:
            return
        if name in t:
            if t[name] != val:
                _ambiguous.add(name)
                del t[name]
            return
        t[name] = val

    for m in _LITERAL_VAR.finditer(blob):

        val = m.group(3) if m.group(3) is not None else m.group(4)
        if val and len(val) <= 80 and "\n" not in val:
            _put(m.group(1), val)

        tail_start = m.end()
        tail_end = tail_start
        n = len(blob)
        while tail_end < n and blob[tail_end] not in ";\n":
            tail_end += 1
            if tail_end - tail_start > 500:
                break
        tail = blob[tail_start:tail_end]
        for cm in _LITERAL_VAR_CONT.finditer(tail):
            cval = cm.group(3) if cm.group(3) is not None else cm.group(4)
            if cval and len(cval) <= 80 and "\n" not in cval:
                _put(cm.group(1), cval)
    return t

def _split_concat_atoms(chain):
    atoms, buf, i, n = [], [], 0, len(chain)
    depth = 0
    quote = None
    while i < n:
        c = chain[i]
        if quote:
            buf.append(c)
            if c == "\\" and i + 1 < n:
                buf.append(chain[i + 1]); i += 2; continue
            if c == quote:
                quote = None
            i += 1; continue
        if c in "'\"`":
            quote = c; buf.append(c); i += 1; continue
        if c in "([":
            depth += 1; buf.append(c); i += 1; continue
        if c in ")]":
            depth = max(0, depth - 1); buf.append(c); i += 1; continue
        if c == "+" and depth == 0:
            atoms.append("".join(buf).strip()); buf = []; i += 1; continue
        buf.append(c); i += 1
    if buf:
        atoms.append("".join(buf).strip())
    return [a for a in atoms if a]

def _resolve_atom(atom, vars):
    sm = _STR_ATOM.match(atom)
    if sm:
        val = sm.group(2) if sm.group(2) is not None else (sm.group(3) or "")
        val = re.sub(r"\$\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}", "{}", val)
        return val, True
    base = re.match(r"^([A-Za-z_$][\w$]*)$", atom)
    if base and base.group(1) in vars:
        return vars[base.group(1)], True
    return "{}", False

def _axios_reconstruct(blob):
    bindings = {}
    for m in _AXIOS_CREATE_BIND.finditer(blob):
        name, base_url = m.group(1), m.group(2)

        if any(c in base_url for c in "{}$[]"):
            continue
        bindings[name] = base_url.rstrip("/")

    out = []
    seen = set()
    for name, base in bindings.items():

        if len(name) <= 1:
            continue
        pat = re.compile(_AXIOS_METHOD_TPL.format(name=re.escape(name)))
        for m in pat.finditer(blob):
            path = m.group(1).strip()
            if not path:
                continue

            if "${" in path:
                path = re.sub(r"\$\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}", "{}", path)

            if path.startswith(("http://", "https://", "ws://", "wss://", "//")):
                continue

            if not path.startswith("/"):
                path = "/" + path
            combined = base + path

            _bp = safe_urlparse(base)
            if _bp.scheme and _bp.netloc:
                _bs = [s for s in (_bp.path or "").split("/") if s]
                _ps = [s for s in path.split("/") if s]
                _ov = 0
                for _k in range(min(len(_bs), len(_ps)), 0, -1):
                    if [x.lower() for x in _bs[-_k:]] == [x.lower() for x in _ps[:_k]]:
                        _ov = _k
                        break
                if _ov:
                    combined = _bp.scheme + "://" + _bp.netloc + "/" + "/".join(_bs + _ps[_ov:])
            if len(combined) > 300:
                continue
            if combined in seen:
                continue
            seen.add(combined)
            out.append(combined)
    return out

def _reconstruct_dynamic(blob, vars):
    out, seen = [], set()

    for _tm in re.finditer(r"`([^`]{1,500})`", blob):
        _tmpl = _tm.group(1)
        if "${" not in _tmpl:
            continue
        for _pc in re.split(r"\$\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}", _tmpl):
            _mm = re.match(r"/[A-Za-z][A-Za-z0-9_./\-]{2,120}", _pc)
            if not _mm:
                continue
            _cand = _mm.group(0).rstrip("/.")
            if _cand.count("/") < 2:
                continue
            if _cand not in seen:
                seen.add(_cand)
                out.append(_cand)
        if len(out) >= 200:
            break

    def _concat_to_plus(mm):
        base = mm.group(1)
        args = re.findall(r"\.concat\(\s*([^()]{0,120}?)\s*\)", mm.group(0))
        return base + "".join("+" + a for a in args if a.strip())
    blob = re.sub(r"""(['"][^'"]{0,200}['"])((?:\s*\.\s*concat\([^()]{0,120}\)){1,8})""",
                  _concat_to_plus, blob)

    def _template_to_plus(mm):
        tmpl = mm.group(1)
        parts = re.split(r"\$\{([^{}]*(?:\{[^{}]*\}[^{}]*)*)\}", tmpl)

        pieces = []
        for i, p in enumerate(parts):
            if i % 2 == 0:
                if p:
                    pieces.append('"' + p.replace('"', '\\"') + '"')
            else:
                p_stripped = p.strip()
                if p_stripped:
                    pieces.append(p_stripped)
        if len(pieces) < 2:
            return mm.group(0)
        return "+".join(pieces)
    blob = re.sub(r"`([^`]{1,500}?)`", _template_to_plus, blob)
    for m in _CONCAT_CHAIN.finditer(blob):
        chain = m.group(0)
        if len(chain) > 600:
            continue
        atoms = _split_concat_atoms(chain)
        if len(atoms) < 2:
            continue
        parts, has_str_slash, had_literal = [], False, False
        for a in atoms:
            txt, is_lit = _resolve_atom(a, vars)
            parts.append(txt)
            if is_lit:
                had_literal = True
                if "/" in txt:
                    has_str_slash = True
        if not (had_literal and has_str_slash):
            continue
        ep = "".join(parts)
        ep = re.sub(r"(?:\{\})+", "{}", ep)
        if ep.startswith("{}"):
            ep = ep[2:]
        elif "{}/" in ep and not (_is_abs_scheme(ep) or ep.startswith("/")):

            _mm = re.search(r"\{\}(/[A-Za-z][A-Za-z0-9_./\-]*/[A-Za-z0-9_.\-]+)", ep)
            if not _mm:
                continue
            ep = _mm.group(1)
        ep = ep.split("#")[0].strip()

        if " " in ep.split("?")[0]:
            continue

        if ep.startswith("^") or ep.endswith("$") or re.search(r"\\[dwsDWSbB]|\(\?|\.\*|\.\+|\[\^", ep):
            continue

        if not (_is_abs_scheme(ep) or ep.startswith("/")):
            continue
        core = ep.split("?")[0]
        if "/" not in core:
            continue
        if not re.search(r"[A-Za-z0-9]", core.replace("{}", "")):
            continue
        if len(ep) < 4 or len(ep) > 200:
            continue
        if ep in seen:
            continue
        seen.add(ep)
        out.append(ep)
        if len(out) >= 200:
            break
    return out

def _is_route_pattern(ep):
    p = ep
    if "://" in p:
        rest = p.split("://", 1)[1]
        p = "/" + rest.split("/", 1)[1] if "/" in rest else "/"
    path = p.split("?", 1)[0].split("#", 1)[0]
    return bool(_ROUTE_PATTERN.search(path))

TAINT_SOURCES = re.compile(
    r"(?i)(location\s*\.\s*(?:hash|search|href|pathname)|(?<![\w.])location(?![\w])|"
    r"document\s*\.\s*(?:URL|documentURI|baseURI|referrer)|window\s*\.\s*name|"
    r"history\s*\.\s*state|URLSearchParams|\.searchParams|getParameter|"
    r"decodeURIComponent|(?<![\w.])unescape\s*\(|(?<![\w.])(?:event|evt|msg|e)\s*\.\s*data\b)")

DOM_XSS_SINKS = [
    ("innerHTML/outerHTML =",   re.compile(r"\.(?:inner|outer)HTML\s*\+?=(?!=)")),
    ("insertAdjacentHTML(",     re.compile(r"\.insertAdjacentHTML\s*\(")),
    ("document.write(",         re.compile(r"document\.write(?:ln)?\s*\(")),
    ("jQuery .html(değişken)",  re.compile(r"\)\s*\.html\s*\(\s*[A-Za-z_$]")),
    ("dangerouslySetInnerHTML", re.compile(r"dangerouslySetInnerHTML")),
    ("location = (redirect)",   re.compile(r"(?:location\s*\.\s*(?:href|replace|assign)|window\.location)\s*=\s*[A-Za-z_$]")),
    ("location.replace/assign(", re.compile(r"(?<![\w.])(?:(?:window|document|self|top|globalThis)\s*\.\s*)?location\s*\.\s*(?:replace|assign)\s*\(\s*[A-Za-z_$]")),
]

CODE_EXEC_SINKS = [
    ("eval(değişken)",          re.compile(r"\beval\s*\(\s*[A-Za-z_$]")),
    ("new Function(değişken)",  re.compile(r"new\s+Function\s*\(\s*[A-Za-z_$]")),
    ("setTimeout(string)",      re.compile(r"set(?:Timeout|Interval)\s*\(\s*['\"]")),
]

POSTMESSAGE = re.compile(r"addEventListener\s*\(\s*['\"]message['\"]")

_CONFIG_MARKER = re.compile(r"(?i)__NEXT_DATA__|__NUXT__|__INITIAL_STATE__|__APOLLO_STATE__|__PRELOADED_STATE__|"

                            r"window\.__(?-i:[A-Z])|globalThis\.__(?-i:[A-Z])|self\.__next|__ENV__|__CONFIG__|__RUNTIME_CONFIG__|"
                            r"NEXT_PUBLIC_|VITE_|REACT_APP_|VUE_APP_")
def _m(x):
    return str(x if x is not None else "").replace("|", "%7C").replace("\n", "").replace("\r", "").replace("\x00", "")

ANALYTICS_INLINE = re.compile(
    r"(?i)(googletagmanager|gtag\s*\(|dataLayer|fbq\s*\(|_gaq|google-analytics|"
    r"GoogleAnalyticsObject|ga\s*\(\s*['\"]send|ga\s*\(\s*['\"]create|"
    r"analytics\.js|hotjar|clarity\.ms|segment\.(?:com|io)|mixpanel|amplitude|"
    r"optimizely|intercom|_linkedin|snowplow|pendo\.io)")

INFRA_PATTERNS = [
    ("İç IP",          re.compile(r"\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b")),
    ("localhost",      re.compile(r"\b(?:localhost|127\.0\.0\.1)(?::\d+)?\b")),
    ("İç/test host",   re.compile(r"\bhttps?://[a-z0-9\-]+\.(?:internal|local|corp|intranet)\b"
                                  r"|\bhttps?://[a-z0-9\-]+\.(?:dev|test|staging|qa|uat|preprod)(?:\.[a-z0-9\-]+)+\b", re.I)),
    ("S3 bucket",      re.compile(r"\b[a-z0-9.\-]{3,63}\.s3[a-z0-9.\-]*\.amazonaws\.com\b", re.I)),
    ("S3 path-style",  re.compile(r"(?<![a-z0-9.\-])s3[a-z0-9.\-]*\.amazonaws\.com/[a-z0-9][a-z0-9._\-]{1,62}", re.I)),
    ("S3 URI",         re.compile(r"\bs3://[a-z0-9.\-/]{3,}\b", re.I)),
    ("GCS bucket",     re.compile(r"\bstorage\.googleapis\.com/[a-z0-9._\-/]+", re.I)),
    ("Hardcoded Authorization", re.compile(r"(?i)authorization['\"]?\s*[:=]\s*['\"](?:Bearer|Basic)\s+[A-Za-z0-9._\-=/+]{8,}")),

    ("Supabase URL",   re.compile(r"\bhttps?://[a-z0-9]{20}\.supabase\.co\b", re.I)),
    ("Supabase URL (config)", re.compile(r"['\"][a-z0-9]{20}\.supabase\.(?:co|in)['\"]", re.I)),

    ("Firebase RTDB",  re.compile(r"\bhttps?://[a-z0-9\-]+(?:-default-rtdb)?\.firebaseio\.com\b", re.I)),
    ("Firebase RTDB (region)", re.compile(r"\bhttps?://[a-z0-9\-]+(?:-default-rtdb)?\.(?:asia-southeast1|europe-west1)\.firebasedatabase\.app\b", re.I)),

    ("Firebase Storage bucket", re.compile(r"\b(?:gs://)?[a-z0-9\-]+\.appspot\.com\b", re.I)),

    ("Firebase Auth Hosting",   re.compile(r"\b[a-z0-9\-]+\.firebaseapp\.com\b", re.I)),

    ("Firebase Hosting web",    re.compile(r"\b[a-z0-9\-]+\.web\.app\b", re.I)),

    ("Sentry DSN",     re.compile(r"\bhttps?://[a-f0-9]{32}@o?\d+\.ingest\.(?:us\.|eu\.|de\.)?sentry\.io/\d+", re.I)),
    ("Sentry legacy",  re.compile(r"\bhttps?://[a-f0-9]{32}@sentry\.io/\d+", re.I)),

    ("Algolia app",    re.compile(r"\b[A-Z0-9]{10}[-]?dsn\.algolia\.net\b", re.I)),
    ("Algolia app URL",re.compile(r"\bhttps?://[a-z0-9]{10}(?:-dsn)?\.algolia(?:net)?\.(?:net|com)\b", re.I)),

    ("Contentful",     re.compile(r"\b(?:cdn|preview|api)\.contentful\.com\b", re.I)),
    ("Contentful space",re.compile(r"\bcontentful\.com/spaces/([a-z0-9]{10,})", re.I)),

    ("Auth0 tenant",   re.compile(r"\b[a-z0-9\-]+\.(?:auth0|us\.auth0|eu\.auth0|au\.auth0|jp\.auth0)\.com\b", re.I)),

    ("AWS API Gateway",re.compile(r"\b[a-z0-9]+\.execute-api\.[a-z0-9\-]+\.amazonaws\.com\b", re.I)),
    ("AWS Lambda URL", re.compile(r"\b[a-z0-9]+\.lambda-url\.[a-z0-9\-]+\.on\.aws\b", re.I)),
    ("AWS Amplify",    re.compile(r"\b[a-z0-9\-]+\.amplifyapp\.com\b", re.I)),
    ("AWS CloudFront", re.compile(r"\b[a-z0-9]+\.cloudfront\.net\b", re.I)),

    ("Vercel deployment",     re.compile(r"\b[a-z0-9\-]+\.vercel\.app\b", re.I)),
    ("Netlify",               re.compile(r"\b[a-z0-9\-]+\.netlify\.(?:app|com)\b", re.I)),
    ("Cloudflare Workers",    re.compile(r"\b[a-z0-9\-]+\.[a-z0-9\-]+\.workers\.dev\b", re.I)),
    ("Cloudflare Pages",      re.compile(r"\b[a-z0-9\-]+\.pages\.dev\b", re.I)),
    ("Google Cloud Functions",re.compile(r"\b[a-z0-9\-]+-[a-z0-9]+\.cloudfunctions\.net\b", re.I)),
    ("Google Cloud Run",      re.compile(r"\b[a-z0-9\-]+-[a-z0-9]+-[a-z0-9]+\.run\.app\b", re.I)),

    ("Airtable",       re.compile(r"\bapi\.airtable\.com/v0/([a-zA-Z0-9]{17})", re.I)),
    ("Notion API",     re.compile(r"\bapi\.notion\.com/v\d+\b", re.I)),
    ("Hasura",         re.compile(r"\b[a-z0-9\-]+\.hasura\.app\b", re.I)),
    ("PlanetScale",    re.compile(r"\b[a-z0-9\-]+\.psdb\.cloud\b", re.I)),
    ("Fauna",          re.compile(r"\bdb\.(?:us|eu|classic)\.fauna\.com\b", re.I)),
    ("Xano",           re.compile(r"\b[a-z0-9\-]+\.xano\.io\b", re.I)),
    ("Appwrite",       re.compile(r"\b[a-z0-9\-]+\.appwrite\.io\b", re.I)),

    ("Clerk",          re.compile(r"\b[a-z0-9\-]+\.clerk\.accounts\.dev\b", re.I)),
    ("Firebase Auth (JWT)", re.compile(r"\bsecuretoken\.googleapis\.com\b", re.I)),
    ("Okta tenant",    re.compile(r"\b[a-z0-9\-]+\.okta\.com\b", re.I)),

    ("Stripe API",     re.compile(r"\b(?:api|files)\.stripe\.com\b", re.I)),

    ("Segment write key",re.compile(r"\bcdn\.segment\.com/analytics\.js/v\d+/([A-Za-z0-9]{22,})", re.I)),
    ("PostHog",        re.compile(r"\b[a-z0-9]+(?:\.i)?\.posthog\.com\b", re.I)),
    ("LaunchDarkly",   re.compile(r"\bclientstream\.launchdarkly\.com\b", re.I)),
    ("Amplitude",      re.compile(r"\bapi\d*\.amplitude\.com\b", re.I)),
    ("Mixpanel",       re.compile(r"\bapi(?:-eu)?\.mixpanel\.com\b", re.I)),

    ("SendGrid API",   re.compile(r"\bapi\.sendgrid\.com\b", re.I)),
    ("Mailgun API",    re.compile(r"\bapi\.mailgun\.(?:net|com)\b", re.I)),
    ("Twilio API",     re.compile(r"\bapi\.twilio\.com\b", re.I)),

    ("GitHub Raw",     re.compile(r"\braw\.githubusercontent\.com/([a-zA-Z0-9\-_]+)/([a-zA-Z0-9\-_.]+)", re.I)),
    ("GitHub Gist",    re.compile(r"\bgist\.githubusercontent\.com/([a-zA-Z0-9\-_]+)/", re.I)),
]

PRIV = r"(?:admin|administrator|superuser|super_?admin|moderator|premium|enterprise|elevated|privileged|impersonate|sudo)"
LOGIC_PATTERNS = [
    ("Yetki: rol karşılaştırma", re.compile(rf"""[=!]==?\s*['"]{PRIV}['"]""", re.I)),
    ("Yetki: rol karşılaştırma", re.compile(rf"""['"]{PRIV}['"]\s*[=!]==?""", re.I)),
    ("Yetki: auth fonksiyonu",   re.compile(r"\b(?:isAdmin|hasRole|hasPermission|canAccess|isAuthenticated|checkAuth|requireAuth|isAuthorized|verifyToken|isSuperuser|checkPrivilege|bypassAuth|elevatePrivilege)\s*\(")),
    ("Yetki: rol/izin alanı",    re.compile(r"""['"](?:isAdmin|is_admin|permission|permissions|accessLevel|access_level|privilege|scope|user_?type)['"]\s*:""", re.I)),
    ("Yetki: rol alanı",         re.compile(r"""['"]roles?['"]\s*:\s*(?!['"](?:button|link|dialog|alertdialog|menu|menuitem|menubar|tab|tablist|tabpanel|tooltip|alert|banner|navigation|main|region|list|listitem|listbox|row|rowgroup|cell|gridcell|grid|columnheader|rowheader|presentation|none|heading|img|image|checkbox|radio|radiogroup|switch|textbox|searchbox|combobox|option|progressbar|status|search|form|article|complementary|contentinfo|document|group|separator|toolbar|tree|treeitem|slider|spinbutton|table|caption|figure|note|definition|term|feed|log|timer|marquee|dialog)['"])""", re.I)),
    ("Flag: debug/test toggle",  re.compile(r"""\b(?:debug|isDebug|devMode|isDev|testMode|enableDebug|adminMode|maintenanceMode|godMode|featureFlag|betaFeature|isInternal)\b\s*[:=]\s*(?:true|!0|1)\b""", re.I)),
]

DEV_PATTERNS = [
    ("Dev izi: debugger",   re.compile(r"\bdebugger\b")),
    ("Dev izi: backdoor/bypass", re.compile(r"(?i)\b(?:backdoor|bypass[_-]?auth|test[_-]?account|hardcoded|skip[_-]?auth|disable[_-]?auth)\b")),
]

LINE_COMMENT = re.compile(r"(?<![:/])//[ \t]?([^\n\r]{8,200})")
BLOCK_COMMENT = re.compile(r"/\*([\s\S]{8,400}?)\*/")
COMMENT_INTERESTING = re.compile(
    r"(?i)\b(hack|temporary|temp\b|remove|delete|secret|password|passwd|token|api[\s_-]?key|"
    r"internal|do not|don't|dont|todo|fixme|bug\b|workaround|deprecated|old\b|disable|"
    r"bypass|hardcode|dangerous|security|vulnerab|broken|hidden|backdoor|warning|"
    r"important|careful|prod\b|production|staging|test only|debug|admin|credential|"
    r"unsafe|insecure|exploit|fix\b|note:|hack:|wip\b)")
COMMENT_SKIP = re.compile(
    r"(?i)(copyright|@license|licensed under|all rights reserved|permission is hereby|"
    r"the mit license|apache license|eslint|jshint|prettier|tslint|sourcemappingurl|"
    r"webpack|@flow|@babel|use strict|@param|@returns|@type)")

B64 = re.compile(r"['\"]([A-Za-z0-9+/]{40,}={0,2}|[A-Za-z0-9\-_]{40,}={0,2})['\"]")

JS_REF = re.compile(r"""['"`]([A-Za-z0-9_\-./@%\[\]]+?\.(?:m|c)?js(?:\?[A-Za-z0-9=._\-&%+]*)?)['"`]""")

JS_REF_ABS = re.compile(
    r"""['"`](https?://[A-Za-z0-9_\-.@]+(?::\d+)?/[A-Za-z0-9_\-./@%\[\]]+?\.(?:m|c)?js(?:\?[A-Za-z0-9=._\-&%+]*)?)['"`]""")
NEXT_BUILD = re.compile(r"/_next/static/([A-Za-z0-9_\-]{6,})/_(?:ssg|build)Manifest\.js")
SCRIPT_SRC = re.compile(

    r"""<script[^>]+(?<![\w-])src\s*=\s*(?:['"]([^'"]+)['"]|([^\s>'"`]+))""", re.I)

_WP_U = re.compile(r"\.u\s*=\s*(?:function\s*\([a-zA-Z_$][\w$]*\)\s*\{\s*return|"
                   r"\([a-zA-Z_$][\w$]*\)\s*=>|[a-zA-Z_$][\w$]*\s*=>)")

_WP_MAP = re.compile(r"\{(\s*\d+\s*:\s*[\"'][A-Za-z0-9_\-]+[\"']\s*(?:,\s*\d+\s*:\s*[\"'][A-Za-z0-9_\-]+[\"']\s*)*,?)\}")
_WP_MAP_ENTRY = re.compile(r"(\d+)\s*:\s*[\"']([A-Za-z0-9_\-]+)[\"']")

_VITE_MAPDEPS = re.compile(r"__vite__mapDeps[^\[]{0,300}\[([^\]]{1,40000})\]")
_JS_PATH_STR = re.compile(r"""['"]([A-Za-z0-9_./\-%\[\]]+?\.(?:m|c)?js)['"]""")
_WP_STR = re.compile(r"[\"']([A-Za-z0-9_\-./]*)[\"']")

def _webpack_chunks(content, base_url, domain=None, datastore=None):
    out = set()
    if not content or (".u" not in content and "__vite__mapDeps" not in content):
        return out
    _pp = extract_public_path(content)
    try:
        for um in _WP_U.finditer(content):

            seg = content[um.end():um.end() + 60000]
            _cut = seg.find('.js"')
            if _cut == -1:
                _cut = seg.find(".js'")
            if _cut != -1:
                seg = seg[:_cut + 4]

            maps = _WP_MAP.findall(seg)
            if not maps:
                continue
            strs = _WP_STR.findall(seg)

            prefix = next((s for s in strs if ("/" in s or s.endswith("js")) and len(s) >= 2 and not s.startswith(".")), "")

            suffix = next((s for s in reversed(strs) if s.endswith("js") and s != prefix), ".js")
            if not suffix.startswith("."):
                suffix = "." + suffix if suffix else ".js"
            _sep = next((s for s in strs if s in (".", "-", "_")), ".")
            parsed = []
            for mp in maps:
                entries = {int(k): v for k, v in _WP_MAP_ENTRY.findall(mp)}
                if entries:
                    parsed.append(entries)
            if not parsed:
                continue

            if len(parsed) >= 2:
                name_map, hash_map = parsed[0], parsed[1]
            else:
                name_map, hash_map = None, parsed[0]
            for cid, h in hash_map.items():
                name = str(name_map.get(cid, cid)) if name_map else str(cid)
                path = f"{prefix}{name}{_sep}{h}{suffix}" if prefix else f"{name}{_sep}{h}{suffix}"
                url = resolve_js_ref(path, base_url, domain, public_path=_pp, ds=datastore)
                if url and (url.endswith(".js") or ".js?" in url):
                    out.add(url)
            if len(out) > 800:
                break
    except Exception:
        pass

    try:
        if "__vite__mapDeps" in content:
            for vm in _VITE_MAPDEPS.finditer(content):
                for sm in _JS_PATH_STR.finditer(vm.group(1)):
                    _p = sm.group(1)

                    u = resolve_js_ref(_p, base_url, domain, ds=datastore)
                    if u and (u.endswith((".js", ".mjs", ".cjs"))
                              or ".js?" in u or ".mjs?" in u or ".cjs?" in u):
                        out.add(u)
                if len(out) > 800:
                    break
    except Exception:
        pass
    return out

EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+\-]{1,64}@[a-zA-Z0-9.\-]{1,255}\.[a-zA-Z]{2,24}")

def _harvest_emails(text, domain, datastore, lock):
    if not text or not domain:
        return
    apex = domain.lower().lstrip("*.").split("/")[0]
    try:

        chunk = text[:500000]
        chunk = re.sub(r"\\u[0-9a-fA-F]{4}", " ", chunk)
        chunk = re.sub(r"\\[nrtfvb0]", " ", chunk)
        chunk = re.sub(r"&(?:gt|lt|amp|quot|apos|#x?[0-9a-fA-F]+);", " ", chunk)

        chunk = chunk.replace("%40", "@").replace("%2E", ".").replace("%2e", ".")
        chunk = re.sub(r"%[0-9a-fA-F]{2}", " ", chunk)
        for m in (EMAIL_RE.finditer(chunk) if "@" in chunk else ()):
            email = m.group(0).lower().rstrip(".")
            ehost = email.split("@")[-1]
            local = email.split("@")[0]

            if re.match(r"^u00[0-9a-f]{2}", local):
                continue

            if m.start() > 0 and chunk[m.start() - 1] == ":" \
                    and re.search(r"://[^/\s:@'\"]+:$", chunk[:m.start()]):
                continue

            _email_ok = (ehost == apex or ehost.endswith("." + apex))
            if not _email_ok:
                try:
                    if isinstance(getattr(datastore, "_scope_spec", None), list):
                        _email_ok = bool(datastore._host_in_scope(ehost))
                except Exception:
                    _email_ok = False
            if _email_ok:
                with lock:
                    datastore.add("email", email, "jsanalyzer")
    except Exception:
        pass
INLINE_SCRIPT = re.compile(r"<script(?![^>]*(?<![\w-])src\s*=)([^>]*)>(.*?)</script>", re.I | re.S)
_JSON_BLOCK_TYPE = re.compile(r'type\s*=\s*["\']application/json["\']', re.I)

def _is_abs_scheme(s: str) -> bool:
    return s.lower().startswith(("http://", "https://", "ws://", "wss://"))

def _is_js(url: str) -> bool:
    p = safe_urlparse(url).path.lower()

    if p.endswith((".js", ".mjs", ".cjs")):
        return True

    parent, _, fname = p.rstrip("/").rpartition("/")
    if fname and "." not in fname and parent.endswith(
            ("_next/static/chunks", "static/chunks", "static/js")):
        return True
    return False

VENDOR_FILE = re.compile(
    r"(?i)(vendor|react[-_.]?(?:dom|vendor)|polyfill|runtime|chunk-vendors|webpack|"
    r"node_modules|jquery|lodash|underscore|moment|bootstrap|angular|vue\.|three\.|d3\.|chart\.js|chartjs|"
    r"swiper|slick|select2|gsap|popper|tinymce|ckeditor|dompurify|datatables|fullcalendar|"
    r"leaflet|handlebars|mustache|backbone|knockout|mootools|tippy|flatpickr|sweetalert|"
    r"zxcvbn|videojs|highlight\.js|core-js|regenerator|zone\.js|rxjs)")

_LIB_NAMES = (r"jquery-ui|jquery\.validate|jquery|angularjs|angular|react-dom|react|"
              r"vue|bootstrap-select|bootstrap|lodash|underscore|moment|axios|handlebars|"
              r"mustache|ember|backbone|knockout|dojo|mootools|swiper|slick|select2|"
              r"chart\.js|chartjs|three|gsap|popper|tinymce|ckeditor|dompurify|marked|"
              r"highlight\.js|datatables|fullcalendar|leaflet|d3")
_LIB_URL = re.compile(r"(?i)/(?P<name>" + _LIB_NAMES + r")[-.@/]v?(?P<ver>\d+\.\d+(?:\.\d+)?)")

_SOURCEMAP = re.compile(r"//[#@]\s*sourceMappingURL=([^\s'\"]+)")

def _is_sourcemap(text):
    if not text or len(text) < 30:
        return False
    text = text.lstrip("\ufeff")
    if '"mappings"' not in text or '"sources"' not in text or '"version"' not in text:
        return False
    try:
        import json as _json
        d = _json.loads(text)
        return isinstance(d, dict) and "mappings" in d and "sources" in d
    except Exception:
        return False

_MAP_LIB = re.compile(r"/(@[a-z0-9._-]+/[a-z0-9._-]+|[a-z0-9][a-z0-9._-]{1,40})@(\d+\.\d+(?:\.\d+)?)", re.I)

_MAP_LIB_NAME = re.compile(r"node_modules/(?:\.pnpm/)?(@[a-z0-9._-]+/[a-z0-9._-]+|[a-z0-9][a-z0-9._-]{1,40})(?:[/@])", re.I)

_MAP_FW = [
    ("react", re.compile(r"ReactVersion\s*=\s*['\"](\d+\.\d+\.\d+)"), "react"),
    ("angular", re.compile(r"new Version\(['\"](\d+\.\d+\.\d+)"), "angular"),
    ("vue", re.compile(r"\bversion\s*[:=]\s*['\"](\d+\.\d+\.\d+)['\"]"), "vue"),
]

def _libs_from_sourcemap(map_text):
    out = {}
    try:
        import json as _json
        d = _json.loads((map_text or "").lstrip("﻿"))
        srcs = d.get("sources") or []
        contents = d.get("sourcesContent") or []
        if not isinstance(srcs, list):
            return []

        names = set()
        for s in srcs[:5000]:
            if isinstance(s, str) and "node_modules" in s:
                for m in _MAP_LIB.finditer(s):
                    out.setdefault(m.group(1).lower(), m.group(2))
                for m in _MAP_LIB_NAME.finditer(s):
                    names.add(m.group(1).lower())

        if isinstance(contents, list):
            for i, s in enumerate(srcs):
                if len(out) >= 80:
                    break
                if not isinstance(s, str) or i >= len(contents):
                    continue
                c = contents[i]
                if not isinstance(c, str):
                    continue
                sl = s.lower()
                for hint, rx, name in _MAP_FW:
                    if hint in sl and name not in out:
                        mm = rx.search(c[:200000])
                        if mm:
                            out[name] = mm.group(1)

        for n in sorted(names):
            if n not in out and len(out) < 80:
                out[n] = ""
    except Exception:
        pass
    return list(out.items())

_LIB_BANNER = [
    (re.compile(r"(?i)jQuery\s+JavaScript\s+Library\s+v(\d+\.\d+(?:\.\d+)?)"), "jquery"),
    (re.compile(r"(?i)/\*!\s*jQuery\s+v(\d+\.\d+(?:\.\d+)?)"), "jquery"),
    (re.compile(r'(?i)\.fn\.jquery\s*=\s*["\'](\d+\.\d+\.\d+)'), "jquery"),
    (re.compile(r"(?i)/\*!?\s*Bootstrap\s+v(\d+\.\d+(?:\.\d+)?)"), "bootstrap"),
    (re.compile(r'(?i)\bfull\b\s*[:=]\s*["\'](\d+\.\d+\.\d+)["\'][^\n]{0,40}angular'), "angular"),
    (re.compile(r"(?i)/\*!?\s*Vue(?:\.js)?\s+v(\d+\.\d+(?:\.\d+)?)"), "vue"),
    (re.compile(r"(?i)/\*\*?!?\s*@license\s+DOMPurify\s+(\d+\.\d+\.\d+)"), "dompurify"),
    (re.compile(r"(?i)/\*!?\s*Swiper\s+(\d+\.\d+\.\d+)"), "swiper"),
    (re.compile(r"(?i)Moment\.js[^\n]{0,30}?(\d+\.\d+\.\d+)"), "moment"),
]

def _detect_libraries(content, source):
    found = {}
    for m in _LIB_URL.finditer(source or ""):
        name = m.group("name").lower().replace("angularjs", "angular").replace("chart.js", "chartjs")
        found.setdefault(name, m.group("ver"))
    head = content[:8000] if content else ""
    for pat, name in _LIB_BANNER:
        if name not in found:
            mm = pat.search(head)
            if mm:
                found[name] = mm.group(1)
    return list(found.items())

def _app_sources_blob(map_text, cap=2_000_000):
    try:
        import json as _json
        d = _json.loads((map_text or "").lstrip("﻿"))
        srcs = d.get("sources") or []
        contents = d.get("sourcesContent") or []
        if not isinstance(contents, list):
            return ""
        parts, total = [], 0
        for i, c in enumerate(contents):
            if not isinstance(c, str) or not c:
                continue
            s = srcs[i] if (i < len(srcs) and isinstance(srcs[i], str)) else ""
            if "node_modules" in s:
                continue
            remaining = cap - total
            if remaining <= 0:
                break
            parts.append(c[:remaining])
            total += min(len(c), remaining)
        return "\n".join(parts)
    except Exception:
        return ""

def _host_of(url):
    try:
        if url and url.startswith("[dyn] "):
            url = url[6:]
        return (urlparse(url).hostname or "").lower().rstrip(".") or "?"

    except Exception:
        return "?"

_CACHE_BUSTER_PARAMS = {"ver", "v", "version", "_", "t", "ts", "time", "timestamp", "cache",
                        "rev", "r", "hash", "h", "cb", "nocache", "d", "rand", "random", "buildid"}

_JS_HASH_RE = re.compile(r"[.\-][0-9a-f]{8,}(?:\.[0-9a-f]{6,})?\.(?:m?js)(?:$|[?#])", re.I)

def _js_content_key(path):
    try:
        base = path.rsplit("/", 1)[-1]
    except Exception:
        return None
    if base and _JS_HASH_RE.search(base):
        return "\x00xhost\x00" + base
    return None

def _url_path_dup_penalty(u):
    try:
        from urllib.parse import urlsplit
        segs = [s for s in urlsplit(u).path.split("/") if s]
    except Exception:
        return 0
    return sum(1 for i in range(1, len(segs)) if segs[i] == segs[i - 1])

def _collapse_dup_path_segments(u):
    try:
        from urllib.parse import urlsplit, urlunsplit
        sp = urlsplit(u)
        out = []
        for s in sp.path.split("/"):
            if s and out and out[-1] == s:
                continue
            out.append(s)
        newpath = "/".join(out)
        if newpath == sp.path:
            return u
        return urlunsplit((sp.scheme, sp.netloc, newpath, sp.query, sp.fragment))
    except Exception:
        return u

def _bare_root_hashed_penalty(u):
    try:
        from urllib.parse import urlsplit
        return 1 if urlsplit(u).path.count("/") <= 1 else 0
    except Exception:
        return 0

def _dedup_js_urls(urls):
    from urllib.parse import urlsplit, parse_qsl, urlencode, urlunsplit
    groups = {}
    for u in urls:
        try:
            sp = urlsplit(u)
            qs = parse_qsl(sp.query, keep_blank_values=True)
            real = [(k, v) for k, v in qs if k.lower() not in _CACHE_BUSTER_PARAMS]
            ver = 0
            for k, v in qs:
                if k.lower() in _CACHE_BUSTER_PARAMS:
                    try:
                        ver = max(ver, int(v))
                    except Exception:
                        pass

            canonical = _js_content_key(sp.path) or \
                urlunsplit((sp.scheme, sp.netloc, sp.path, urlencode(sorted(real)), ""))
            groups.setdefault(canonical, []).append((ver, u))
        except Exception:
            groups.setdefault(u, []).append((0, u))
    out = set()
    for _canon, items in groups.items():

        items.sort(key=lambda x: (_url_path_dup_penalty(x[1]), _bare_root_hashed_penalty(x[1]),
                                  -x[0], len(x[1]), x[1]))
        out.add(items[0][1])
    return out, (len(urls) - len(out))

def _canon_js_url(u):
    from urllib.parse import urlsplit, parse_qsl, urlencode, urlunsplit
    try:
        sp = urlsplit(u)
        real = [(k, v) for k, v in parse_qsl(sp.query, keep_blank_values=True)
                if k.lower() not in _CACHE_BUSTER_PARAMS]

        return _js_content_key(sp.path) or \
            urlunsplit((sp.scheme, sp.netloc, sp.path, urlencode(sorted(real)), ""))
    except Exception:
        return u

def run_js_analysis(domain, datastore, progress, threads=20, scope="apex",
                    raw_dir=None, js_max=500, map_guess=True, html_max=None,
                    js_max_mb=None, js_store=None, fetch_throttle=0.0,
                    har_fetch=False, max_depth=None):

    if html_max is None:
        html_cap = MAX_HTML_PAGES
    elif html_max <= 0:
        html_cap = 10_000_000
    else:
        html_cap = html_max

    js_cap = js_max if (js_max and js_max > 0) else 10_000_000
    progress.section(t(f"JS Analizi (scope={scope})", f"JS Analysis (scope={scope})"))

    js_urls, html_pages = set(), set()
    for u in datastore.get_values("url"):
        if not u.startswith("http"):
            continue

        if not _same_scope(u, domain, scope, datastore):
            continue

        _stored_js = (js_store is not None and js_store.has(u))

        if is_chunk_dir_junk(u) and not _stored_js:
            continue

        (js_urls if (_is_js(u) or _stored_js) else html_pages).add(u)

    if datastore._host_in_scope(domain):
        html_pages.add(f"https://{domain}")
    if scope == "all":
        for s in datastore.get_values("subdomain")[:html_cap]:
            html_pages.add(f"https://{s}")

    _apex_home = f"https://{domain}"
    def _hp_rank(u):
        if u == _apex_home:
            return (0, u)
        return (1, u) if _host_of(u) == domain else (2, u)
    html_pages = set(sorted(html_pages, key=_hp_rank)[:html_cap])

    _ja_offline = False
    try:
        from core.http_client import cache_only_active as _coa_ja
        _ja_offline = bool(_coa_ja())
    except Exception:
        _ja_offline = False
    if har_fetch or _ja_offline:
        if js_store is not None:
            try:
                from core.js_store import _canon as _hcanon
            except Exception:
                def _hcanon(x):
                    return x
            _seen_hp = {}
            for _hu in list(html_pages) + list(getattr(js_store, "_html_urls", [])):
                if not js_store.get_html(_hu):
                    continue
                if not _same_scope(_hu, domain, scope, datastore):
                    continue
                _k = _hcanon(_hu)
                if _k not in _seen_hp:
                    _seen_hp[_k] = _hu
            html_pages = set(_seen_hp.values())
        else:
            html_pages = set()

    progress.info(t(f"{len(html_pages)} sayfa, {len(js_urls)} bilinen JS taranacak", f"{len(html_pages)} pages, {len(js_urls)} known JS to scan"))

    lock = threading.Lock()
    F = {"secret": [], "endpoint": [], "param_endpoint": [], "sink": [], "infra": [],
         "logic": [], "comment": [], "hidden": [], "dev": [], "library": [],
         "sourcemap": [], "files": set(), "hashes": {},
         "ext_infra": set()}

    def _scan_html(page):
        html = None
        if js_store is not None:
            html = js_store.get_html(page)
        if not html and _ja_offline:
            return
        if not html:
            if _throttle_max > 0:
                import time as _tt, random as _rnd
                _ph = _host_of(page)
                with _thr_lock:
                    _d = _host_delay.get(_ph, 0.0)
                if _d > 0:
                    _tt.sleep(_d + _rnd.uniform(0, _d * 0.25))
            html = get_text(page, timeout=15, retries=2, expect_json=False)
        if _throttle_max > 0:
            _ph = _host_of(page)
            with _thr_lock:
                if html:
                    _host_delay[_ph] = max(0.0, _host_delay.get(_ph, 0.0) - 0.05)
                else:
                    _host_delay[_ph] = min(_throttle_max, _host_delay.get(_ph, 0.0) * 2 + 0.1)
        if not html:
            return
        _harvest_emails(html, domain, datastore, lock)
        local = set()

        local_script_src = set()
        for m in SCRIPT_SRC.finditer(html):

            src_val = m.group(1) or m.group(2)
            if src_val:
                import html as _htmlmod
                src_val = _htmlmod.unescape(src_val)
                local_script_src.add(safe_urljoin(page, src_val))
        for m in JS_REF.finditer(html):
            _r = resolve_js_ref(m.group(1), page, domain, ds=datastore)
            if _r:
                local.add(_r)
        for m in JS_REF_ABS.finditer(html):
            local.add(m.group(1))

        stripped = html.lstrip()[:1]
        if page.split("?")[0].endswith(".json") or stripped in ("{", "["):
            _analyze(html, page + " (json)", F, lock)
        bm = NEXT_BUILD.search(html)
        if bm:
            host = f"{safe_urlparse(page).scheme}://{safe_urlparse(page).netloc}"
            for man in (f"/_next/static/{bm.group(1)}/_buildManifest.js",
                        f"/_next/static/{bm.group(1)}/_ssgManifest.js"):
                local.add(safe_urljoin(host, man))
        for m in INLINE_SCRIPT.finditer(html):
            attrs = m.group(1) or ""
            code = m.group(2)
            if len(code) < 40:
                continue

            _cfg_block = bool(_CONFIG_MARKER.search(attrs)) or bool(_JSON_BLOCK_TYPE.search(attrs))

            if ANALYTICS_INLINE.search(code) and not _cfg_block:
                out_parts = []
                for line in code.split("\n"):
                    if len(line) > 150 and ANALYTICS_INLINE.search(line):

                        segs = re.split(r"(?<=;)", line)

                        kept = "".join(s for s in segs
                                       if not ANALYTICS_INLINE.search(s) or _CONFIG_MARKER.search(s))
                        if kept.strip():
                            out_parts.append(kept)
                    elif not ANALYTICS_INLINE.search(line) or _CONFIG_MARKER.search(line):
                        out_parts.append(line)
                filtered = "\n".join(out_parts)
                if not filtered.strip() or len(filtered) < 40:
                    continue
                code = filtered
            _analyze(code, page + " (inline)", F, lock)
        with lock:

            for j in local_script_src:
                if _same_scope(j, domain, scope, datastore):
                    js_urls.add(j)

            for j in local:
                if _is_js(j) and _same_scope(j, domain, scope, datastore):
                    js_urls.add(j)

    _host_delay = {}
    _thr_lock = threading.Lock()
    _throttle_max = float(fetch_throttle) if (fetch_throttle and fetch_throttle > 0) else 0.0
    with ThreadPoolExecutor(max_workers=max(2, threads)) as pool:
        list(as_completed([pool.submit(_scan_html, p) for p in html_pages]))

    js_urls, _cb_removed = _dedup_js_urls(js_urls)
    if _cb_removed > 0:
        try:
            progress.info(t(f"{_cb_removed} cache-buster tekrarı elendi → {len(js_urls)} unique JS "
                          f"(aynı dosyanın ?ver= kopyaları tek'e indi, rate-limit önlendi)",
                          f"{_cb_removed} cache-buster duplicates removed → {len(js_urls)} unique JS "
                          f"(?ver= copies of the same file collapsed to one, rate-limit avoided)"))
        except Exception:
            pass

    analyzed, queue = set(), set(js_urls)
    _seen_canon = {_canon_js_url(u) for u in js_urls}
    _xdedup_total = 0
    inflight = [0]
    budget_hit = [False]

    fetch_stat = {"attempt": 0, "ok": 0, "failed": set(), "ok_hosts": set(), "store_hit": 0,
                  "fail_status": {}}

    fstat_lock = threading.Lock()
    reset_skip()

    _max_depth = max_depth if (max_depth and max_depth > 0) else MAX_DEPTH
    for depth in range(_max_depth):
        batch = [u for u in queue if u not in analyzed][:js_cap - len(analyzed)]
        if not batch or budget_hit[0] or skip_requested():
            break
        progress.info(t(f"JS taranıyor (derinlik {depth+1}): {len(batch)} dosya", f"Scanning JS (depth {depth+1}): {len(batch)} files"))
        new, nlock = set(), threading.Lock()

        js_byte_cap = (js_max_mb * 1024 * 1024) if js_max_mb and js_max_mb > 0 else _JS_MAX_BYTES

        def _scan_js(jsurl):
            if budget_hit[0] or skip_requested():
                return
            with fstat_lock:
                fetch_stat["attempt"] += 1

            content = None
            if js_store is not None:
                content = js_store.get(jsurl)
                if content:
                    with fstat_lock:
                        fetch_stat["store_hit"] += 1
            if not content:

                if _throttle_max > 0:
                    import time as _tt, random as _rnd
                    _jh = _host_of(jsurl)
                    with _thr_lock:
                        _d = _host_delay.get(_jh, 0.0)
                    if _d > 0:
                        _tt.sleep(_d + _rnd.uniform(0, _d * 0.25))
                content = get_text(jsurl, timeout=(8 if har_fetch else 15),
                                   retries=(1 if har_fetch else 2), expect_json=False,
                                   max_bytes=js_byte_cap, use_cache=True)

                if _throttle_max > 0:
                    _jh = _host_of(jsurl)
                    with _thr_lock:
                        if content:
                            _host_delay[_jh] = max(0.0, _host_delay.get(_jh, 0.0) - 0.05)
                        else:
                            _host_delay[_jh] = min(_throttle_max, _host_delay.get(_jh, 0.0) * 2 + 0.1)
            if not content:

                _norm = _collapse_dup_path_segments(jsurl)
                if _norm != jsurl:
                    _alt = js_store.get(_norm) if js_store is not None else None
                    if not _alt:
                        _alt = get_text(_norm, timeout=(8 if har_fetch else 15), retries=1,
                                        expect_json=False, max_bytes=js_byte_cap,
                                        use_cache=True)

                    if _alt:
                        content = _alt
                        jsurl = _norm

            _forced_fst = None
            if content:
                try:
                    from core.js_store import _is_html_challenge as _ishtml, _CHALLENGE_RE as _chre
                    if _ishtml(content):

                        _forced_fst = "html_waf" if _chre.search(content[:2048]) else "html_spa"
                        content = None

                        try:
                            from core.http_client import _js_cache_path as _jcp
                            import os as _os
                            _cp = _jcp(jsurl)
                            if _cp and _os.path.exists(_cp):
                                _os.remove(_cp)
                        except Exception:
                            pass
                except Exception:
                    pass
            if not content:
                _fst = _forced_fst or last_fetch_status()
                with fstat_lock:
                    fetch_stat["failed"].add(jsurl)
                    fetch_stat["fail_status"][jsurl] = _fst
                return
            with fstat_lock:
                fetch_stat["ok"] += 1
                fetch_stat["ok_hosts"].add(safe_host(jsurl))

            _content_bytes = len(content.encode("utf-8", "replace"))
            if _content_bytes >= js_byte_cap - 1024:
                datastore.add("meta",
                    f"js_finding=warning|truncated|{_m(jsurl)}|"
                    f"JS dosyasi {js_byte_cap//1024//1024}MB sinirinda kesildi; "
                    f"son endpoint'ler kayip olabilir (--js-max-mb ile artir)",
                    "jsanalyzer")
            _harvest_emails(content, domain, datastore, lock)
            clen = len(content)
            with nlock:
                inflight[0] += clen
                if inflight[0] > MAX_TOTAL_BYTES:
                    budget_hit[0] = True
            try:
                if _is_sourcemap(content):
                    _mblob = _app_sources_blob(content)
                    for _nm, _ver in _libs_from_sourcemap(content):
                        with lock:
                            F["library"].append((_nm, _ver, jsurl))
                    with lock:
                        if not any(mu == jsurl for mu, _, _ in F["sourcemap"]):
                            F["sourcemap"].append((jsurl, jsurl, bool(_mblob)))
                    _analyze(_mblob if _mblob else content,
                             jsurl + (" (source)" if _mblob else ""), F, lock)
                    return
                with lock:
                    F["files"].add(jsurl)
                    try:
                        import hashlib as _hl
                        F["hashes"][jsurl] = _hl.sha256(content.encode("utf-8", "replace")).hexdigest()[:16]
                    except Exception:
                        pass
                _analyze(content, jsurl, F, lock)

                sm = _SOURCEMAP.search(content[-3000:])
                declared_map = None
                if sm:
                    ref = sm.group(1).strip()
                    if not ref.startswith("data:"):
                        declared_map = safe_urljoin(jsurl, ref)

                map_candidates = []
                if declared_map:
                    map_candidates.append(declared_map)
                guessed = jsurl.split("?")[0].split("#")[0] + ".map"
                if map_guess and guessed != declared_map:
                    map_candidates.append(guessed)
                for map_url in map_candidates:
                    if not _same_scope(map_url, domain, scope, datastore):
                        continue
                    _is_guessed = (map_url == guessed and map_url != declared_map)
                    with lock:
                        already = any(mu == map_url for mu, _, _ in F["sourcemap"])
                    if already:
                        continue
                    mc = None
                    if js_store is not None:
                        mc = js_store.get(map_url)
                    _will_fetch = (not mc) and not (_is_guessed and (har_fetch or _ja_offline))
                    if _will_fetch and _throttle_max > 0:
                        import time as _tt, random as _rnd
                        _mh = _host_of(map_url)
                        with _thr_lock:
                            _md = _host_delay.get(_mh, 0.0)
                        if _md > 0:
                            _tt.sleep(_md + _rnd.uniform(0, _md * 0.25))
                    if _will_fetch:
                        mc = get_text(map_url, timeout=12, retries=1, expect_json=False,
                                      max_bytes=js_byte_cap, use_cache=True)
                    if mc and _is_sourcemap(mc):

                        blob = _app_sources_blob(mc)
                        has_src = bool(blob)
                        map_libs = _libs_from_sourcemap(mc)
                        with lock:
                            if not any(mu == map_url for mu, _, _ in F["sourcemap"]):
                                F["sourcemap"].append((map_url, jsurl, has_src))
                            for nm, ver in map_libs:
                                F["library"].append((nm, ver, map_url))
                        if blob:
                            _analyze(blob, map_url + " (source)", F, lock)
                refs = set()
                _pp_js = extract_public_path(content)
                for m in JS_REF.finditer(content):

                    ref = resolve_js_ref(m.group(1), jsurl, domain, public_path=_pp_js, ds=datastore)
                    if ref and _is_js(ref) and _same_scope(ref, domain, scope, datastore):
                        refs.add(ref)
                for m in JS_REF_ABS.finditer(content):
                    ref = m.group(1)
                    if _is_js(ref) and _same_scope(ref, domain, scope, datastore):
                        refs.add(ref)

                for churl in _webpack_chunks(content, jsurl, domain, datastore):
                    if _is_js(churl) and _same_scope(churl, domain, scope, datastore):
                        refs.add(churl)
                with nlock:
                    new.update(refs)
            finally:
                with nlock:
                    inflight[0] -= clen

        with ThreadPoolExecutor(max_workers=max(2, threads)) as pool:
            list(as_completed([pool.submit(_scan_js, u) for u in batch]))
        analyzed.update(batch)

        _new_dd, _xcb = _dedup_js_urls(new - analyzed)
        _xdedup_total += _xcb
        _depth_xskip = 0
        queue = set()
        for _u in _new_dd:
            _c = _canon_js_url(_u)
            if _c not in _seen_canon:
                _seen_canon.add(_c)
                queue.add(_u)
            else:
                _depth_xskip += 1
        _xdedup_total += _depth_xskip
        _depth_elim = _xcb + _depth_xskip
        if _depth_elim > 0:
            try:
                progress.info(t(f"derinlik {depth+1}: {_depth_elim} tekrar JS elendi "
                              f"(derinlikler-arası + ?ver= kopyaları → tekrar çekilmedi)",
                              f"depth {depth+1}: {_depth_elim} duplicate JS removed "
                              f"(cross-depth + ?ver= copies → not re-fetched)"))
            except Exception:
                pass
        if skip_requested():
            progress.warn(t("JS analizi atlandı (Ctrl+K) — indirilen JS'ler işlendi, korundu", "JS analysis skipped (Ctrl+K) — downloaded JS were processed and kept"))
            break
        if budget_hit[0]:
            progress.warn(t(f"JS anlık bellek tepesi ({MAX_TOTAL_BYTES//1_000_000}MB) aşıldı — "
                          f"kalan JS atlandı (OOM koruması; --threads düşür veya --js-max ayarla)",
                          f"JS peak memory ({MAX_TOTAL_BYTES//1_000_000}MB) exceeded — "
                          f"remaining JS skipped (OOM guard; lower --threads or adjust --js-max)"))
            break
        if js_max and js_max > 0 and len(analyzed) >= js_cap:
            progress.warn(t(f"JS dosya limiti ({js_max}) doldu — kalanlar atlandı "
                          f"(--js-max ile artır, --js-max 0 = sınırsız)",
                          f"JS file limit ({js_max}) reached — remainder skipped "
                          f"(raise with --js-max, --js-max 0 = unlimited)"))
            break

    if _xdedup_total > 0:
        try:
            progress.info(t(f"{_xdedup_total} tekrar JS derinlikler-arası elendi "
                          f"(aynı dosya farklı derinlik/?ver= → tekrar çekilmedi; rate-limit/WAF-yanılgısı önlendi)",
                          f"{_xdedup_total} duplicate JS removed across depths "
                          f"(same file at different depth/?ver= → not re-fetched; rate-limit/WAF-mirage avoided)"))
        except Exception:
            pass

    if fetch_stat.get("store_hit", 0) > 0:
        try:
            progress.info(t(f"🌐 {fetch_stat['store_hit']} JS içeriği browser-indirmesinden (katana -srd) "
                          f"okundu (curl_cffi challenge/rate-limit'e takılsa da challenge-geçkin analiz edildi)",
                          f"🌐 {fetch_stat['store_hit']} JS bodies read from browser-download (katana -srd) "
                          f"(analyzed challenge-passed even when curl_cffi hit challenge/rate-limit)"))
        except Exception:
            pass

    _store(F, datastore, domain)

    _att = fetch_stat["attempt"]; _ok = fetch_stat["ok"]; _failed = max(0, _att - _ok)
    _failed_urls = fetch_stat.get("failed") or set()
    _ok_hosts = fetch_stat.get("ok_hosts") or set()
    _fail_by_host = {}
    for _u in _failed_urls:
        _fail_by_host.setdefault(safe_host(_u), []).append(_u)
    _blocked_hosts = [h for h in _fail_by_host if h not in _ok_hosts]
    _blk_url_cnt = sum(len(_fail_by_host[h]) for h in _blocked_hosts)
    _empty_url_cnt = len(_failed_urls) - _blk_url_cnt

    _fs = fetch_stat.get("fail_status") or {}

    def _fail_cls(_c):
        if _c == "html_waf":
            return "waf"
        if _c == "html_spa":
            return "dead"
        if _c in (404, 410):
            return "dead"
        if _c in (401, 403):
            return "waf"
        return "throttle"
    _n_dead = sum(1 for _u in _failed_urls if _fail_cls(_fs.get(_u)) == "dead")
    _n_waf = sum(1 for _u in _failed_urls if _fail_cls(_fs.get(_u)) == "waf")
    _n_empty = max(0, len(_failed_urls) - _n_dead - _n_waf)

    _cf_challenge = any("cdn-cgi/challenge" in f for f in F["files"])
    _all_cdncgi = bool(F["files"]) and all("/cdn-cgi/" in f for f in F["files"])
    _mostly_blocked = (_att >= 10 and _ok <= max(3, int(_att * 0.15))
                       and (_n_waf + _n_empty) >= _n_dead)
    _waf = (_cf_challenge or _all_cdncgi or _mostly_blocked) and _failed > 0 and not _ja_offline

    if not _ja_offline:
        for _h, _urls in _fail_by_host.items():
            _tag = ("WAF-BLOKLU" if _waf else "ÇEKİLEMEDİ") if _h in _blocked_hosts else "KISMİ"
            datastore.add("meta", f"js_blocked_host={_m(_tag)}|{_m(_h)}|{len(_urls)}", "jsanalyzer")

    if raw_dir:
        import os
        try:
            with open(os.path.join(raw_dir, "_js_files.txt"), "w", encoding="utf-8") as f:
                f.write("\n".join(sorted(F["files"])) + "\n")
            eps_lines = sorted({f"{t('[İLGİNÇ] ', '[INTERESTING] ') if i else ''}{ep}  <= {src}"
                                for ep, i, src in F["endpoint"]})
            with open(os.path.join(raw_dir, "_js_endpoints.txt"), "w", encoding="utf-8") as f:
                f.write("\n".join(eps_lines) + "\n")

            if _failed_urls and _ja_offline:
                _nih = [t("# HAR'DA OLMAYAN nested JS — JS'te referanslı ama tarayıcı oturumunda yakalanmamış.", "# nested JS NOT IN HAR — referenced in JS but not captured in the browser session."),
                        t("# Bunlar WAF-blok DEĞİL; HAR eksik. Yakalamak için tarayıcıda lazy-chunk'ları tetikle", "# These are NOT WAF-blocked; the HAR is incomplete. To capture, trigger lazy-chunks in the browser"),
                        t("# (sayfada gezin) → 'Save all as HAR with content' tekrar al → --js-har ile besle.", "# (navigate the page) → re-save 'Save all as HAR with content' → feed with --js-har."), ""]
                for _fu in sorted(_failed_urls):
                    _nih.append(_fu)
                with open(os.path.join(raw_dir, "_js_not_in_har.txt"), "w", encoding="utf-8") as f:
                    f.write("\n".join(_nih) + "\n")
            if _failed_urls and not _ja_offline:
                _bl = [t("# ÇEKİLEMEYEN JS DOSYALARI — host bazlı gruplandı; her URL'de per-URL sebep etiketi.", "# UNFETCHED JS FILES — grouped by host; per-URL reason tag on each URL."),
                       t("# HOST etiketi: [WAF-BLOKLU]=TÜM JS başarısız+WAF/CF kanıtı · [ÇEKİLEMEDİ]=TÜM JS başarısız,", "# HOST tag: [WAF-BLOKLU]=ALL JS failed+WAF/CF evidence · [ÇEKİLEMEDİ]=ALL JS failed,"),
                       t("#   WAF kanıtı yok (çoğu 404/ölü) · [KISMİ]=bazı JS geldi.", "#   no WAF evidence (mostly 404/dead) · [KISMİ]=some JS fetched."),
                       t("# URL etiketi (gerçek HTTP status): [404/ölü]=stale-hash/silinmiş (KAÇINILMAZ, aksiyon yok) ·", "# URL tag (actual HTTP status): [404/ölü]=stale-hash/deleted (UNAVOIDABLE, no action) ·"),
                       t("#   [WAF/401|403]=forbidden/challenge (browser-dl / tarayıcı-HAR → `--js-urls` / auth dene) ·", "#   [WAF/401|403]=forbidden/challenge (browser-dl / browser-HAR → `--js-urls` / try auth) ·"),
                       t("#   [throttle/429|5xx] veya [boş/throttle]=rate-limit/geçici/boş (daha yavaş / taze-IP / retry).", "#   [throttle/429|5xx] or [boş/throttle]=rate-limit/transient/empty (slower / fresh-IP / retry)."), ""]
                for _h in sorted(_fail_by_host):
                    if _h in _blocked_hosts:
                        _tag = "WAF-BLOKLU" if _waf else "ÇEKİLEMEDİ"
                    else:
                        _tag = "KISMİ"
                    _tagr = t(_tag, {"WAF-BLOKLU": "WAF-BLOCKED", "ÇEKİLEMEDİ": "UNFETCHED", "KISMİ": "PARTIAL"}.get(_tag, _tag))
                    _bl.append(f"## [{_tagr}] {_h}  ({len(_fail_by_host[_h])} JS)")
                    for _fu in sorted(_fail_by_host[_h]):
                        _fc = _fs.get(_fu)
                        _cl = _fail_cls(_fc)
                        if _fc == "html_spa":
                            _rsn = t("SPA-HTML/200 (JS yok)", "SPA-HTML/200 (no JS)")
                        elif _fc == "html_waf":
                            _rsn = t("WAF-HTML/200 (challenge)", "WAF-HTML/200 (challenge)")
                        elif _cl == "dead":
                            _rsn = t("404/ölü", "404/dead")
                        elif _cl == "waf":
                            _rsn = f"WAF/{_fc}"
                        else:
                            _rsn = (f"throttle/{_fc}" if _fc else t("boş/throttle", "empty/throttle"))
                        _bl.append(f"  [{_rsn}] {_fu}")
                    _bl.append("")
                with open(os.path.join(raw_dir, "_js_files_blocked.txt"), "w", encoding="utf-8") as f:
                    f.write("\n".join(_bl) + "\n")
        except Exception:
            pass

    _nothing_useful = (not F["files"] and not F.get("sourcemap")
                       and not F.get("endpoint") and not F.get("secret"))
    F["waf_suspected"] = bool(_waf or (_nothing_useful and _att >= 5 and not _ja_offline))
    F["fetch_attempt"] = _att
    F["fetch_ok"] = _ok

    _challenge_evident = bool(_cf_challenge or _all_cdncgi or any(v == "html_waf" for v in _fs.values()))
    if _challenge_evident:
        _waf_hint = (
            t(f"⚠ WAF/Cloudflare bot-challenge tespit edildi: {_failed}/{_att} JS bloklandı",
              f"⚠ WAF/Cloudflare bot-challenge detected: {_failed}/{_att} JS blocked")
            + (t(" (yalnız cdn-cgi statikleri geçti)", " (only cdn-cgi statics passed)") if _all_cdncgi else "")
            + t(". ÇÖZÜM: JS'leri challenge'ı geçmiş tarayıcı oturumundan topla — DevTools Network → "
                "'Save all as HAR with content' veya Console ile JS URL'lerini kopyala → sonra "
                "`--js-urls <dosya>` ile besle (WAF'a takılmadan içerikten analiz edilir).",
                ". FIX: collect the JS from a browser session that passed the challenge — DevTools Network → "
                "'Save all as HAR with content', or copy the JS URLs via Console → then feed with "
                "`--js-urls <file>` (analyzed from content without hitting the WAF).")
        )
    else:

        _waf_hint = (
            t(f"⚠ Yüksek blok oranı: {_failed}/{_att} JS 403/forbidden döndü (captcha/bot-challenge DEĞİL — "
              "muhtemelen aşırı istek → CF/WAF rate-limit, veya auth-gerekli/forbidden). ",
              f"⚠ High block rate: {_failed}/{_att} JS returned 403/forbidden (NOT a captcha/bot-challenge — "
              "likely too many requests → CF/WAF rate-limit, or auth-required/forbidden). ")
            + t("ÇÖZÜM: daha yavaş tara (`--js-fetch-throttle` artır) veya taze IP; gerekirse JS'leri "
                "tarayıcı oturumundan topla → `--js-urls <dosya>` ile besle.",
                "FIX: scan slower (raise `--js-fetch-throttle`) or use a fresh IP; if needed collect the JS "
                "from a browser session → feed with `--js-urls <file>`.")
        )

    if _nothing_useful and (js_urls or html_pages):

        _emptymsg = t(f"{len(js_urls)+len(html_pages)} aday vardı ama 0 JS çekilebildi", f"{len(js_urls)+len(html_pages)} candidates but 0 JS could be fetched")
        if _ja_offline:
            _emptymsg += t(" → offline (--js-har): HAR'da geçerli JS gövdesi yok (br/deflate çözülemedi "
                           "veya hepsi HTML/non-JS). 'Save all as HAR with content' ile tekrar al.",
                           " → offline (--js-har): no valid JS body in HAR (br/deflate undecodable or all "
                           "HTML/non-JS). Re-record with 'Save all as HAR with content'.")
        elif _cf_challenge or _all_cdncgi or (_n_waf > max(_n_dead, _n_empty) and _n_waf > 0):
            _emptymsg += " → " + _waf_hint
        elif _n_dead >= max(_n_waf, _n_empty) and _n_dead > 0:
            _emptymsg += t(" → çoğu 404/stale-hash (passive'den eski build hash'i veya silinmiş; KAÇINILMAZ, "
                          "WAF DEĞİL). Fresh crawl için `--xtool all` (katana güncel chunk'ları bulur)",
                          " → mostly 404/stale-hash (old build hash from passive or deleted; UNAVOIDABLE, "
                          "NOT WAF). For a fresh crawl use `--xtool all` (katana finds current chunks)")
        elif _att >= 5:
            _emptymsg += t(" → çoğu boş/throttle (rate-limit) — `--js-fetch-throttle` artır veya taze-IP dene", " → mostly empty/throttle (rate-limit) — raise `--js-fetch-throttle` or try a fresh IP")
        else:
            _emptymsg += t(" (muhtemelen rate-limit/CDN engeli). --js-scope all ile diğer subdomain'leri dene", " (likely rate-limit/CDN block). Try other subdomains with --js-scope all")
        progress.finish("js:analysis", "empty", _emptymsg)
        return F

    _failtxt = ""
    if _failed > 0 and _ja_offline:
        _failtxt = t(f" · {_failed} nested-JS HAR'da yok (WAF değil)", f" · {_failed} nested-JS not in HAR (not WAF)")
        if raw_dir:
            _failtxt += " → raw/_js_not_in_har.txt"
    elif _failed > 0:
        _failtxt = t(f" · {_failed}/{_att} çekilemedi", f" · {_failed}/{_att} unfetched")

        _parts = []
        if _n_dead:
            _parts.append(t(f"{_n_dead} ölü/404-stale", f"{_n_dead} dead/404-stale"))
        if _n_waf:
            _parts.append(t(f"{_n_waf} WAF-blok", f"{_n_waf} WAF-blocked"))
        if _n_empty:
            _parts.append(t(f"{_n_empty} boş/throttle", f"{_n_empty} empty/throttle"))
        if _parts:
            _failtxt += " [" + " · ".join(_parts) + "]"
        if raw_dir:
            _failtxt += " → raw/_js_files_blocked.txt"
    progress.finish("js:analysis", "ok",
                    t(f"{len(F['files'])} JS{_failtxt} | {len(set((l, v) for l, s, v in F['secret']))} secret | "
                      f"{len({(_host_of(s), e) for e, i, s in F['endpoint']})} endpoint | "
                      f"{len(F['sink'])+len(F['logic'])} kritik kod | {len(F['comment'])} yorum",
                      f"{len(F['files'])} JS{_failtxt} | {len(set((l, v) for l, s, v in F['secret']))} secret | "
                      f"{len({(_host_of(s), e) for e, i, s in F['endpoint']})} endpoint | "
                      f"{len(F['sink'])+len(F['logic'])} critical code | {len(F['comment'])} comments"))
    if _waf:
        try: progress.warn(_waf_hint)
        except Exception: pass
    return F

def _same_scope(url, domain, scope="apex", datastore=None):
    try:
        host = (safe_urlparse(url).hostname or "").lower().rstrip(".")
    except Exception:
        return False
    if host == "":
        return False

    if datastore is not None:
        try:

            if not datastore._host_in_scope(host):
                return False
            if scope == "all":
                return True
            if host in (domain, "www." + domain):
                return True

            _spec = getattr(datastore, "_scope_spec", None)
            if isinstance(_spec, list) and not (host == domain or host.endswith("." + domain)):
                return True
            return False
        except Exception:
            return False

    return host == domain or host == "www." + domain or (scope == "all" and host.endswith("." + domain))

def _ctx(text, idx, val=""):
    start = max(0, idx - 25)
    snip = text[start:idx + max(len(val), 50)]
    return re.sub(r"\s+", " ", snip).strip()[:SNIPPET]

def _nearest(positions, target, window, exclude_span=None):
    best_i, best_d = None, window + 1
    for i, p in enumerate(positions):
        if exclude_span is not None and exclude_span[0] <= p < exclude_span[1]:
            continue
        d = abs(p - target)
        if d <= window and d < best_d:
            best_i, best_d = i, d
    return best_i

def _decode_b64(s):
    try:
        _s = s.replace("-", "+").replace("_", "/")
        raw = base64.b64decode(_s + "=" * (-len(_s) % 4), validate=False)
        txt = raw.decode("utf-8", "strict")
    except Exception:
        return None
    printable = sum(1 for c in txt if 32 <= ord(c) < 127 or c in "\n\t")
    if len(txt) < 12 or printable / max(1, len(txt)) < 0.85:
        return None

    if (" " in txt or any(c in txt for c in "{:@,") ) and any(c.isalpha() for c in txt):
        return txt[:120]
    return None

def _analyze(content, source, F, lock):
    if not content:
        return
    blob = content
    sec, eps, sinks, infra, logic, comments, hidden, dev = [], [], [], [], [], [], [], []
    route_eps = []
    libs = _detect_libraries(content, source)
    is_vendor = bool(VENDOR_FILE.search(safe_urlparse(source).path or source))

    for label, pat in HIGH_SECRETS:
        for m in pat.finditer(blob):
            v = m.group(1)
            if _is_example_secret(v):
                continue
            sec.append((label, source, v))
    for m in GENERIC_SECRET.finditer(blob):
        if _looks_secret(m.group(2)):
            sec.append((m.group(1), source, m.group(2)))

    def _placeholder_creds(creds: str) -> bool:

        if "<" in creds or ">" in creds:
            return True
        return _is_example_secret(creds)
    for m in _CONN_STRING.finditer(blob):
        uri = m.group(1)
        _creds = uri.split("://", 1)[-1].split("@", 1)[0]
        if not _placeholder_creds(_creds):
            sec.append(("DB Connection String (kimlikli)", source, uri))
    for m in _BASICAUTH_URL.finditer(blob):
        uri = m.group(1)
        _bhost = (safe_urlparse(uri).hostname or "").lower()
        if _bhost == "sentry.io" or _bhost.endswith(".sentry.io"):
            continue
        _creds = uri.split("://", 1)[-1].split("@", 1)[0]
        if not _placeholder_creds(_creds):
            sec.append((t("URL'de Basic-Auth kimliği", "Basic-Auth credential in URL"), source, uri))

    for pat in ENDPOINT_PATTERNS:
        for m in pat.finditer(blob):
            ep = m.group(1).strip()

            if "${" in ep:
                ep = re.sub(r"\$\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}", "{}", ep)

            if "\\" in ep:
                ep = ep.replace("\\/", "/")
                if "\\" in ep or '"' in ep or "'" in ep:
                    continue
            ep = _unslash_scheme(ep)
            if len(ep) < 3 or _ENDPOINT_JUNK.search(ep) or _looks_like_pdf_or_js_junk(ep):
                continue
            if _is_route_pattern(ep):

                rep = ep if (_is_abs_scheme(ep) or ep.startswith("/")) else ("/" + ep if "/" in ep else None)
                if rep:
                    route_eps.append((rep, bool(_INTERESTING_EP.search(rep))))
                continue

            if "{}" in ep and not re.search(r"[A-Za-z0-9]", ep.replace("{}", "")):
                continue
            if (_is_abs_scheme(ep) or ep.startswith("/")):
                eps.append((ep, bool(_INTERESTING_EP.search(ep))))
            elif _RELATIVE_EP.match(ep):
                ep = "/" + ep
                eps.append((ep, bool(_INTERESTING_EP.search(ep))))

    _static_eps_seen = {e for e, _ in eps}

    _dyn_reconstructed = set()
    _dyn_vars = _collect_literal_vars(blob)
    for ep in _reconstruct_dynamic(blob, _dyn_vars):
        if "${" in ep:
            ep = re.sub(r"\$\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}", "{}", ep)
        ep = _unslash_scheme(ep)
        if len(ep) < 3 or _ENDPOINT_JUNK.search(ep) or _looks_like_pdf_or_js_junk(ep):
            continue
        if _is_route_pattern(ep):
            rep = ep if (_is_abs_scheme(ep) or ep.startswith("/")) else ("/" + ep if "/" in ep else None)
            if rep and rep not in _static_eps_seen:
                route_eps.append((rep, bool(_INTERESTING_EP.search(rep))))
                _dyn_reconstructed.add(rep)
            elif rep:

                route_eps.append((rep, bool(_INTERESTING_EP.search(rep))))
            continue
        if "{}" in ep and not re.search(r"[A-Za-z0-9]", ep.replace("{}", "")):
            continue
        if (_is_abs_scheme(ep) or ep.startswith("/")):
            if ep not in _static_eps_seen:
                eps.append((ep, bool(_INTERESTING_EP.search(ep))))
                _dyn_reconstructed.add(ep)

        elif _RELATIVE_EP.match(ep):
            _norm = "/" + ep
            if _norm not in _static_eps_seen:
                eps.append((_norm, bool(_INTERESTING_EP.search(_norm))))
                _dyn_reconstructed.add(_norm)

    for ep in _axios_reconstruct(blob):
        if len(ep) < 3 or _ENDPOINT_JUNK.search(ep) or _looks_like_pdf_or_js_junk(ep):
            continue
        if ep not in _static_eps_seen:
            eps.append((ep, bool(_INTERESTING_EP.search(ep))))
            _dyn_reconstructed.add(ep)

    for label, pat in INFRA_PATTERNS:
        _seen_mt = set()
        for m in pat.finditer(blob):
            _mt = m.group(0)
            if _mt in _seen_mt:
                continue
            _seen_mt.add(_mt)
            infra.append((label, source, _ctx(blob, m.start(), m.group(0))))

            if any(s in _mt for s in ("://", ".googleapis.com", ".amazonaws.com",
                                       ".supabase.", ".firebaseio.com", ".firebasedatabase.app",
                                       ".appspot.com", "firebasestorage", ".blob.core.windows.net",
                                       ".digitaloceanspaces.com", ".r2.cloudflarestorage.com")):
                _u = _mt.strip().strip("'\"")
                if not _u.startswith(("http://", "https://", "//", "s3://", "gs://")):
                    _u = "https://" + _u
                F["ext_infra"].add((_u, source))
            if len(_seen_mt) >= PER_FILE_CAP["infra"]:
                break

    if not is_vendor:

        src_hits = [(m.start(), m.group(0)) for m in TAINT_SOURCES.finditer(blob)]
        if src_hits:
            src_pos = [s[0] for s in src_hits]
            for label, pat in DOM_XSS_SINKS:
                cnt = 0
                for m in pat.finditer(blob):
                    near_i = _nearest(src_pos, m.start(), window=600,
                                      exclude_span=(m.start(), m.start() + 1))
                    if near_i is None:
                        continue
                    src_txt = re.sub(r"\s+", "", src_hits[near_i][1])[:32]
                    sinks.append((f"DOM XSS: {label}  ← " + t("kaynak:", "source:") + f" {src_txt}",
                                  source, _ctx(blob, m.start())))
                    cnt += 1
                    if cnt >= PER_FILE_CAP["sink"]:
                        break

        for label, pat in CODE_EXEC_SINKS:
            for m in list(pat.finditer(blob))[:PER_FILE_CAP["sink"]]:
                sinks.append((f"Kod exec: {label}", source, _ctx(blob, m.start())))

        pm = POSTMESSAGE.search(blob)
        if pm:
            sinks.append((t("postMessage handler — origin kontrolü doğrula", "postMessage handler — verify origin check"),
                          source, _ctx(blob, pm.start())))
        for label, pat in LOGIC_PATTERNS:
            for m in list(pat.finditer(blob))[:PER_FILE_CAP["logic"]]:
                logic.append((label, source, _ctx(blob, m.start(), m.group(0))))
        for label, pat in DEV_PATTERNS:
            m = pat.search(blob)
            if m:
                dev.append((label, source, _ctx(blob, m.start())))

    seen_c = set()
    for rx in (LINE_COMMENT, BLOCK_COMMENT):
        for m in rx.finditer(blob):
            c = re.sub(r"\s+", " ", m.group(1)).strip()
            if len(c) < 8 or COMMENT_SKIP.search(c) or not COMMENT_INTERESTING.search(c):
                continue
            key = c[:60].lower()
            if key in seen_c:
                continue
            seen_c.add(key)
            comments.append((t("Geliştirici yorumu", "Developer comment"), source, c[:SNIPPET]))
            if len(comments) >= PER_FILE_CAP["comment"]:
                break

    _b64_valid = 0
    for m in list(B64.finditer(blob))[:400]:
        if _b64_valid >= 40:
            break
        raw_b64 = m.group(1)

        dec_struct = _decode_b64(raw_b64)
        if dec_struct:

            if len(hidden) < PER_FILE_CAP["hidden"]:
                hidden.append((t("Base64 gömülü veri", "Base64 embedded data"), source, dec_struct))

        try:
            _b64n = raw_b64.replace("-", "+").replace("_", "/")
            dec_raw = base64.b64decode(
                _b64n + "=" * (-len(_b64n) % 4), validate=False
            ).decode("utf-8", "strict")
        except Exception:
            continue
        _printable = sum(1 for c in dec_raw if 32 <= ord(c) < 127 or c in "\n\t")
        if len(dec_raw) < 4 or _printable / max(1, len(dec_raw)) < 0.85:
            continue
        _b64_valid += 1

        b64_src = source + " (b64)"
        for label, spat in HIGH_SECRETS:
            for em in spat.finditer(dec_raw):
                v = em.group(1)
                if not _is_example_secret(v):
                    sec.append((label, b64_src, v))

        if len(dec_raw) >= 6 and ("/" in dec_raw or "http" in dec_raw.lower() or "sk-" in dec_raw.lower()):

            _stripped = dec_raw.strip()
            if _stripped.startswith(("http://", "https://", "wss://", "ws://", "/")):
                if len(_stripped) >= 3 and not _ENDPOINT_JUNK.search(_stripped) and not _looks_like_pdf_or_js_junk(_stripped):
                    _ep_clean = _stripped.split("\n")[0][:200]
                    eps.append((_ep_clean, bool(_INTERESTING_EP.search(_ep_clean))))

            for pat in ENDPOINT_PATTERNS:
                for em in pat.finditer(dec_raw):
                    ep = em.group(1).strip()
                    if "${" in ep:
                        ep = re.sub(r"\$\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}", "{}", ep)
                    if len(ep) >= 3 and not _ENDPOINT_JUNK.search(ep) and not _looks_like_pdf_or_js_junk(ep):
                        if (_is_abs_scheme(ep) or ep.startswith("/")):
                            eps.append((ep, bool(_INTERESTING_EP.search(ep))))

    with lock:
        F["secret"].extend(sec)
        for ep, interesting in eps:

            _src = f"[dyn] {source}" if ep in _dyn_reconstructed else source
            F["endpoint"].append((ep, interesting, _src))
        for ep, interesting in route_eps:
            _src = f"[dyn] {source}" if ep in _dyn_reconstructed else source
            F["param_endpoint"].append((ep, interesting, _src))
        F["sink"].extend(sinks)
        F["infra"].extend(infra)
        F["logic"].extend(logic)
        F["comment"].extend(comments)
        F["hidden"].extend(hidden)
        F["dev"].extend(dev)
        F["library"].extend((name, ver, source) for name, ver in libs)

def _jwt_analyze(token):
    try:
        import base64, json, time as _time
        parts = token.split(".")
        if len(parts) < 3:
            return ("info", t("JWT format kırık (parça <3)", "JWT format broken (parts <3)"))
        def _b64d(s):
            pad = "=" * (-len(s) % 4)
            return base64.urlsafe_b64decode(s + pad)
        try:
            hdr = json.loads(_b64d(parts[0]))
        except Exception:
            return ("info", "JWT header decode edilemedi")
        try:
            pl = json.loads(_b64d(parts[1]))
        except Exception:
            return ("info", t("JWT payload decode edilemedi (imzalanmış olabilir ama okunmaz)", "JWT payload could not be decoded (may be signed but unreadable)"))
        alg = str(hdr.get("alg", "?")).upper()
        exp = pl.get("exp")
        if exp is None:
            exp = pl.get("expires")
        iat = pl.get("iat")
        now = int(_time.time())
        notes = [f"alg={alg}"]

        if alg in ("NONE", "NULL", ""):
            return ("kritik", t("⚠ JWT alg=none (imzasız) — herkes token üretebilir → auth bypass", "⚠ JWT alg=none (unsigned) — anyone can forge tokens → auth bypass") + " · " + " · ".join(notes))

        if len(parts) >= 3 and parts[2] == "":
            return ("info", t("imzasız JWT (boş imza) — şablon/placeholder, forge testi gerekli",
                              "unsigned JWT (empty signature) — template/placeholder, verify forge-ability") + " · " + " · ".join(notes))

        _role = str(pl.get("role", "")).lower()
        _iss = str(pl.get("iss", "")).lower()
        _is_supabase = ("supabase" in _iss) or ("ref" in pl and "role" in pl)
        if _role == "service_role":

            return ("kritik", t("⚠ Supabase SERVICE_ROLE JWT — RLS bypass, TÜM veriye tam erişim (frontend'de OLMAMALI)", "⚠ Supabase SERVICE_ROLE JWT — RLS bypass, full access to ALL data (must NOT be in frontend)") + " · "
                    + " · ".join(notes + ["role=service_role"]))
        if _role == "anon" and _is_supabase:

            return ("info", t("Supabase ANON key — public client-side, RLS ile korunur (service_role DEĞİL; frontend'de normal)", "Supabase ANON key — public client-side, protected by RLS (not service_role; normal in frontend)") + " · "
                    + " · ".join(notes + ["role=anon"]))
        risk = "düşük"
        if exp is not None and not isinstance(exp, bool):
            try:
                exp_int = int(float(exp))
                if exp_int > 10**11:
                    exp_int //= 1000
                days_left = (exp_int - now) // 86400
                if days_left < 0:
                    notes.append(t(f"exp EXPIRED ({-days_left} gün önce)", f"exp EXPIRED ({-days_left} days ago)"))
                    risk = "info"
                else:
                    notes.append(t(f"exp={days_left} gün geçerli", f"exp={days_left} days valid"))

                    if days_left > 365 * 5:
                        risk = "kritik"
                        notes.append(t("⚠ 5+ YIL geçerli hardcoded token — auth bypass adayı, backend'de doğrula", "⚠ hardcoded token valid 5+ YEARS — auth bypass candidate, verify on backend"))
                    elif days_left > 365:
                        risk = "yüksek"
                        notes.append(t("1+ yıl geçerli hardcoded token — uzun ömürlü, riskli", "hardcoded token valid 1+ year — long-lived, risky"))
                    elif days_left > 30:
                        risk = "orta"
                    else:
                        risk = "düşük"
            except (ValueError, TypeError, OverflowError):
                notes.append(t("exp parse edilemedi", "exp could not be parsed"))
        else:
            notes.append(t("exp yok — sonsuz geçerli olabilir", "no exp — may be valid forever"))
            risk = "yüksek"

        if alg == "HS256" and risk in ("yüksek", "kritik"):
            notes.append(t("HS256 (symmetric) — secret sızarsa TÜM token'lar forge edilebilir", "HS256 (symmetric) — if secret leaks, ALL tokens can be forged"))

        interesting_claims = [k for k in ("user_id", "userId", "sub", "email", "role", "admin", "scope", "aud", "iss")
                              if k in pl]
        if interesting_claims:
            notes.append("claims: " + ",".join(interesting_claims[:5]))
        return (risk, " · ".join(notes))
    except Exception as e:
        return ("info", t(f"JWT analiz hatası: {str(e)[:60]}", f"JWT analysis error: {str(e)[:60]}"))

def _store(F, ds, domain=None):

    seen_s = set()
    for label, source, val in F["secret"]:
        key = f"{label}|{val}"
        if key in seen_s:
            continue
        seen_s.add(key)

        if label == "JWT":
            risk, note = _jwt_analyze(val)

            enriched_label = f"JWT[{risk}] {note}"
            ds.add("meta", f"js_secret={_m(enriched_label)}|{_m(source)}|{_m(val)}", "jsanalyzer")
        elif label in _PUBLIC_CLIENT_SECRETS:

            enriched_label = f"PUBLIC[info] {label} (public client-side — frontend'de normal, exploit edilemez)"
            ds.add("meta", f"js_secret={_m(enriched_label)}|{_m(source)}|{_m(val)}", "jsanalyzer")
        else:
            ds.add("meta", f"js_secret={_m(label)}|{_m(source)}|{_m(val)}", "jsanalyzer")

    seen_ep = set()
    apex = (domain or "").lower().strip()
    try:
        from modules.active.analyzer import _is_junk_endpoint as _is_junk_ep
    except Exception:
        _is_junk_ep = lambda e: False
    for ep, interesting, source in F["endpoint"]:

        if _is_junk_ep(ep):
            continue
        if ep.startswith("//"):
            ep = "https:" + ep
        key = f"{_host_of(source)}|{ep}"
        if key in seen_ep:
            continue
        seen_ep.add(key)
        kind = "js_endpoint"

        if apex and _is_abs_scheme(ep):
            eh = _host_of(ep)
            _is_placeholder_host = any(c in eh for c in "{}$[]")
            if eh and eh != "?" and not _is_placeholder_host:

                _ehin = ds._host_in_scope(eh) if hasattr(ds, "_host_in_scope") else (eh == apex or eh.endswith("." + apex))
                if _ehin:
                    ds.add("subdomain", eh, "jsanalyzer")
                else:
                    kind = "js_external"
        ds.add("meta", f"{kind}={'1' if interesting else '0'}|{_m(source)}|{_m(ep)}", "jsanalyzer")

    for _u, _src in F.get("ext_infra", set()):
        if f"{_host_of(_src)}|{_u}" in seen_ep:
            continue
        seen_ep.add(f"{_host_of(_src)}|{_u}")
        ds.add("meta", f"js_external=1|{_m(_src)}|{_m(_u)}", "jsanalyzer")

    seen_pe = set()
    for ep, interesting, source in F.get("param_endpoint", []):
        key = f"{_host_of(source)}|{ep}"
        if key in seen_pe:
            continue
        seen_pe.add(key)
        ds.add("meta", f"js_param_endpoint={'1' if interesting else '0'}|{_m(source)}|{_m(ep)}", "jsanalyzer")

    seen_f = set()
    for cat in ("sink", "logic", "hidden", "infra", "comment", "dev"):
        for label, source, snip in F[cat]:
            key = f"{cat}|{label}|{source}|{snip[:50]}"
            if key in seen_f:
                continue
            seen_f.add(key)
            ds.add("meta", f"js_finding={cat}|{_m(label)}|{_m(source)}|{_m(snip)}", "jsanalyzer")

    by_name = {}
    for name, ver, source in F.get("library", []):
        cur = by_name.get(name)
        if cur is None or (not cur[0] and ver):
            by_name[name] = (ver, source)
    for name, (ver, source) in by_name.items():
        ds.add("meta", f"js_library={_m(name)}|{_m(ver)}|{_m(source)}", "jsanalyzer")

    seen_sm = set()
    for map_url, src_js, has_src in F.get("sourcemap", []):
        if map_url in seen_sm:
            continue
        seen_sm.add(map_url)
        ds.add("meta", f"js_sourcemap={'1' if has_src else '0'}|{_m(map_url)}|{_m(src_js)}", "jsanalyzer")

    for f in sorted(F["files"]):
        ds.add("meta", f"js_file={_m(f)}", "jsanalyzer")

    for jsurl, h in (F.get("hashes") or {}).items():
        ds.add("meta", f"js_hash={_m(jsurl)}|{_m(h)}", "jsanalyzer")
