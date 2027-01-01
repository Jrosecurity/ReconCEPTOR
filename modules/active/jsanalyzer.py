
import json
import re
import base64
import threading
import time as _time
import os as _os
import zlib
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import unquote, urljoin, urlparse

from core.http_client import auth_active, get_text, _JS_MAX_BYTES, last_fetch_link, last_fetch_status, last_fetch_url
from core.js_eval import JsEval
from core.js_flow import Flow
from core.js_parse import is_constant_rhs, plain_escapes, unescape, loaded_chunk_ids, webpack_chunk_files
from core.js_readable import readable, unreadable
from core import js_link
from core.runner import skip_requested, reset_skip
from core.i18n import t
from core.logger import log_exception
from core.normalizer import safe_urlparse, safe_urljoin, safe_host, origin_of, source_file
from core.js_refs import (CHALLENGE_JS, FIREWALL_PATH, code_in_attributes, data_scripts, manifest_urls, named_manifests, next_pages, refs_in_html, refs_in_js, refs_in_link_header,
                          refs_in_manifest, scripts_of_page)
from core.js_store import _CHALLENGE_PAGE_RE
from modules.active.live_judge import directory
from core.url_constructor import changes_state, hands_off
from core.url_constructor import (resolve_js_ref, extract_public_path,
                                  is_chunk_dir_junk, is_static_asset_url, classify_base_role)
from modules.active.deep_js import _collect_base_urls

MAX_HTML_PAGES = 100
MAX_NEXT_PAGES = 60         # frames and redirect targets of the scanned pages; one for each page if there are more pages
MAX_JS_FILES = 250
MAX_DEPTH = 10
RETRY_PAUSE = 4.0
MAX_MANIFESTS = 40          # of one host

MAX_TOTAL_BYTES = 350_000_000
SNIPPET = 100
PER_FILE_CAP = {"logic": 6, "comment": 10, "hidden": 4, "sink": 12, "infra": 8, "dev": 4}

_PEM_GAP = r"(?:\\[nr]?|[\s\"'`+,\[\]();])*"       # what may stand between two lines of a key: \n, quotes, +, commas
HIGH_SECRETS = [
    ("AWS Access Key",      re.compile(r"\b((?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA)[0-9A-Z]{16})\b")),
    ("Google API Key",      re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})(?![A-Za-z0-9_\-])")),
    ("Google OAuth ID",     re.compile(r"\b([0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com)")),
    ("Google OAuth Secret", re.compile(r"(?<![A-Za-z0-9_\-])(GOCSPX-[A-Za-z0-9_\-]{28})(?![A-Za-z0-9_\-])")),
    ("GitHub Token",        re.compile(r"\b(gh[pousr]_[0-9A-Za-z]{36,255})\b")),
    ("GitLab Token",        re.compile(r"\b(glpat-[0-9A-Za-z_\-]{20,})(?![A-Za-z0-9_\-])")),
    ("Slack Token",         re.compile(r"\b(xox[baprs]-[0-9A-Za-z\-]{10,})(?![A-Za-z0-9_\-])")),
    ("Slack Webhook",       re.compile(r"(https://hooks\.slack\.com/services/[A-Za-z0-9/_+]+)")),
    ("Stripe Live Key",     re.compile(r"\b((?:sk|rk)_live_[0-9A-Za-z]{20,})\b")),
    ("Stripe Pub Key",      re.compile(r"\b(pk_live_[0-9A-Za-z]{20,})\b")),

    ("Twilio SID",          re.compile(r"\b(AC[0-9a-f]{32})\b")),
    ("SendGrid Key",        re.compile(r"\b(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})(?![A-Za-z0-9_\-])")),

    ("Mailgun Key",         re.compile(r"\b(key-[0-9a-f]{32})\b")),
    ("Square Token",        re.compile(r"\b(sq0atp-[0-9A-Za-z_\-]{22})(?![A-Za-z0-9_\-])")),
    ("Firebase FCM",        re.compile(r"\b(AAAA[A-Za-z0-9_\-]{7}:[A-Za-z0-9_\-]{140})(?![A-Za-z0-9_\-])")),

    ("JWT",                 re.compile(r"(?<!pk\.)(?<!sk\.)\b(eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]*)(?![A-Za-z0-9_\-])")),
    # With key material behind it: libraries (jsencrypt, forge, jose) carry the bare header line.
    ("Private Key",         re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----" + _PEM_GAP +
                                       r"(?:[A-Z][\w\-]{3,20}:[^\n\\\"'`]{1,101}(?=[\n\\\"'`])" + _PEM_GAP + r"){0,8}[A-Za-z0-9+/=]{40,64})")),
    ("Private Key (base64)", re.compile(r"(?<![A-Za-z0-9+/])(MII[A-Za-z0-9+/]{3}IBA(?:A[JK]|DANBgkqhkiG9w0BAQEFAASC)[A-Za-z0-9+/]{60,120}"
                                        r"|MI[GHI][A-Za-z0-9+/]{1,2}AgEAMB[AM]GByqGSM49AgEG[A-Za-z0-9+/]{40,120})")),

    ("OpenAI Key",          re.compile(r"\b(sk-(?!ant-)(?:(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{30,}|[A-Za-z0-9]{40,}))(?![A-Za-z0-9_\-])")),

    ("Anthropic Key",       re.compile(r"\b(sk-ant-[a-z]+[0-9]{2}-[A-Za-z0-9_\-]{20,})(?![A-Za-z0-9_\-])")),
    ("npm Token",           re.compile(r"\b(npm_[A-Za-z0-9]{36})\b")),
    ("GitHub Fine PAT",     re.compile(r"\b(github_pat_[0-9A-Za-z_]{22,})\b")),
    ("Slack App Token",     re.compile(r"\b(xapp-[0-9]-[A-Za-z0-9\-]{10,})(?![A-Za-z0-9_\-])")),
    ("DigitalOcean Token",  re.compile(r"\b(dop_v1_[a-f0-9]{64})\b")),
    ("GCP Service Account", re.compile(r'("type"\s*:\s*"service_account"|"private_key_id"\s*:\s*"[0-9a-f]{16,}")')),
    ("Azure Storage Key",   re.compile(r"(AccountKey=[A-Za-z0-9+/=]{40,})")),

    ("Cloudflare Origin CA", re.compile(r"\b(v1\.0-[0-9a-f]{24,}-[A-Za-z0-9_\-]{80,})(?![A-Za-z0-9_\-])")),

    ("Mapbox Secret Token", re.compile(r"\b(sk\.eyJ[0-9A-Za-z_\-]{20,}\.[0-9A-Za-z_\-]{20,})(?![A-Za-z0-9_\-])")),

    ("Mapbox Public Token", re.compile(r"\b(pk\.eyJ[0-9A-Za-z_\-]{20,}\.[0-9A-Za-z_\-]{20,})(?![A-Za-z0-9_\-])")),
    ("Shopify Token",       re.compile(r"\b(shp(?:at|ss|pa|ca)_[0-9a-fA-F]{32})\b")),
    ("Telegram Bot Token",  re.compile(r"(?:\b|(?<=/bot))([0-9]{8,10}:[A-Za-z0-9_\-]{35})(?![A-Za-z0-9_\-])")),
    ("Postman API Key",     re.compile(r"\b(PMAK-[0-9a-f]{24}-[0-9a-f]{34})\b")),
    ("New Relic User Key",  re.compile(r"\b(NRAK-[A-Z0-9]{27})\b")),
    ("New Relic Browser",   re.compile(r"\b(NRJS-[0-9a-f]{19})\b")),
    ("HubSpot Token",       re.compile(r"\b(pat-(?:na|eu)1-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b")),
    ("Doppler Token",       re.compile(r"\b(dp\.(?:pt|st|ct|sa|scim|audit)\.[A-Za-z0-9]{40,44})\b")),
    ("Linear API Key",      re.compile(r"\b(lin_api_[A-Za-z0-9]{40,})\b")),
    ("GitLab Token (var)",  re.compile(r"\b(gl(?:rt|dt|cbt|ft|soat|oat|ptt)-[0-9A-Za-z_\-]{20,})(?![A-Za-z0-9_\-])")),
    ("Stripe Test Key",     re.compile(r"\b((?:sk|rk)_test_[0-9A-Za-z]{20,})\b")),

    ("HuggingFace Token",   re.compile(r"\b(hf_[A-Za-z0-9]{30,})\b")),

    ("Groq API Key",        re.compile(r"\b(gsk_[A-Za-z0-9]{40,})\b")),
    ("Perplexity Key",      re.compile(r"\b(pplx-[A-Za-z0-9]{32,})\b")),

    ("Replicate Token",     re.compile(r"\b(r8_[A-Za-z0-9]{36,})\b")),

    ("PlanetScale Token",   re.compile(r"\b(pscale_(?:pw|tkn|oauth)_[A-Za-z0-9_\-\.]{32,})\b")),

    ("Airtable PAT",        re.compile(r"\b(pat[A-Za-z0-9]{14}\.[A-Za-z0-9]{64})\b")),

    ("Figma Token",         re.compile(r"\b(fig(?:d|u|r)_[A-Za-z0-9_\-]{30,})(?![A-Za-z0-9_\-])")),

    ("Databricks Token",    re.compile(r"\b(dapi[0-9a-f]{32}(?:-[0-9]+)?)\b")),

    ("Notion Token",        re.compile(r"\b(ntn_[0-9A-Za-z]{40,})\b")),

    ("Sentry Secret DSN",   re.compile(r"\b(https://[0-9a-f]{32}:[0-9a-f]{32}@(?:[A-Za-z0-9.\-]+\.)?sentry\.io/[0-9]+)\b")),
    ("Sentry DSN",          re.compile(r"\b(https://[0-9a-f]{32}@(?:[A-Za-z0-9.\-]+\.)?sentry\.io/[0-9]+)\b")),
]
GENERIC_SECRET = re.compile(
    r"""(?i)(?<![\w$\-])([\w$\-]{0,40}?(?:api[_-]?key|access[_-]?key(?:[_-]?id)?|secret[_-]?key|private[_-]?key|
        encryption[_-]?key|signing[_-]?key|client[_-]?secret|app[_-]?secret|auth[_-]?token|access[_-]?token|
        password|passwd|secret|token))
        ['"]?\s*[:=]\s*(?:"([^"\s]{12,160})"|'([^'\s]{12,160})'|`([^`\s$]{12,160})`)""",
    re.VERBOSE)
# Names the original pattern already trusted; everything else must also look random.
_STRONG_SECRET_NAME = re.compile(
    r"(?i)^(?:x-)?(?:api[_-]?key|access[_-]?key|secret[_-]?key|client[_-]?secret|auth[_-]?token|access[_-]?token|"
    r"app[_-]?secret|private[_-]?key|password|passwd|aws_secret_access_key)$")
_NOT_SECRET_NAME = re.compile(r"(?i)(?:csrf|xsrf|next|page|sync|cancel|continuation|design|syntax|css|theme)[_-]?token$")
_PASSWORD_NAME = re.compile(r"(?i)[_-](?:password|passwd)$|[a-z]Password$")
_UI_PASSWORD_NAME = re.compile(
    r"(?i)(?:has|show|hide|toggle|reset|forgot|forgotten|lost|confirm|repeat|new|old|current|change|changed|update|set|is|no|"
    r"invalid|wrong|weak|verify|enter|your|missing|required|expired|with|login|input|field|label)[_-]?(?:password|passwd)$")
_CSS_MODULE_VALUE = re.compile(r"^[A-Za-z_][\w-]*__[A-Za-z0-9+_-]{5,10}$")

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

_HARD_PLACEHOLDER = re.compile(r"(?i)^(xxx+|<.*>|\{\{.*\}\}|\$\{)")

def _is_placeholder_value(val):
    if _HARD_PLACEHOLDER.search(val):
        return True
    # "your_api_key", "my-secret-token", "test1234": words, digits only at the end.
    # "myS3cr3tPassw0rd", "testAdm1n#24xx": digits inside a word -> a real value.
    return bool(_PLACEHOLDER.search(val)) and not re.search(r"[A-Za-z]\d+[A-Za-z]", val)

def _is_words(val):
    if re.search(r"(?i)[bcdfghjklmnpqrstvwxz]{6}", val):      # no human word looks like that
        return False
    parts = re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])", val)
    return not parts or len(parts) * 4 <= len(val)

def _entropy(val):
    from math import log2
    return -sum(c / len(val) * log2(c / len(val)) for c in (val.count(x) for x in set(val)))

def _looks_secret(val: str, name: str = "") -> bool:
    if not val:
        return False
    if _is_placeholder_value(val):
        return False
    if _PLACEHOLDER_ANY.search(val):
        return False
    if val.lower() in _KNOWN_EXAMPLE_SECRETS:
        return False
    if _PUBLIC_KEY_VALUE_RE.match(val) or _CSS_MODULE_VALUE.match(val):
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
    if name and not _STRONG_SECRET_NAME.match(name) and not (
            _PASSWORD_NAME.search(name) and not _UI_PASSWORD_NAME.search(name)):
        if _NOT_SECRET_NAME.search(name) or re.search(r"\\u[0-9a-fA-F]{4}", val):
            return False
        if _is_words(re.sub(r"\d+$", "", val)):
            return False
        return (has_alpha and has_digit and _entropy(val) >= 3.0) or (len(val) >= 24 and _entropy(val) >= 4.0)
    # "confirmNewPassword1", "access_token_cookie1": a field name, not a value
    if re.fullmatch(r"(?i)[a-z_\-]*(?:password|passwd|token|secret|cookie)[a-z_\-]*\d{1,2}", val):
        return False
    if has_alpha and has_digit:
        return True
    return len(val) >= 24 and not _is_words(val)

ENDPOINT_PATTERNS = [
    re.compile(r"""(?:fetch|axios|\.(?:get|post|put|delete|patch|request|ajax))\s*\(\s*['"`]([^'"`]{2,400})['"`]""", re.I),

    re.compile(r"""\.open\s*\(\s*['"`](?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)['"`]\s*,\s*['"`]([^'"`]{2,400})['"`]""", re.I),

    re.compile(r"""\b(?:url|uri|endpoint|baseURL|path|action|href)\s*[:=]\s*['"`]([^'"`]{2,400})['"`]""", re.I),

    re.compile(r"""['"`]((?:https?|wss?):(?:\\?/){2}[^'"`\s]{4,200})['"`]"""),

    re.compile(r"""['"`]((?:\\?/){2}[a-z0-9][a-z0-9.\-]{2,63}\.[a-z]{2,10}/[^'"`\s]{0,200})['"`]""", re.I),

    re.compile(r"""['"`]((?:\\?/)[\w\-./%~@$+,;=\\]{2,400}(?:\?[^'"`]{0,100})?)['"`]"""),

    re.compile(r"""['"`](/[A-Za-z0-9_\-./%~]*(?::[A-Za-z_]\w*|\[[.\w\-]{1,40}\]|\{[.\w\-]{1,40}\})[A-Za-z0-9_\-./%~:\[\]{}]{0,100})['"`]"""),
]
_ENDPOINT_JUNK = re.compile(
    r"(?i)(\.(css|scss|less|png|jpe?g|gif|svg|webp|avif|bmp|ico|tiff?|"
    r"woff2?|ttf|eot|otf|map|mjs|cjs|js|"
    r"mp4|webm|wav|mp3|m4a|aac|ogg|oga|flac|mov|avi|mkv|opus|3gp|wmv|flv)(\?|#|$)|"

    r"(?:^|/)(?:manifest|asset-manifest|ngsw|browserconfig|tsconfig|package(?:-lock)?|composer|bower|"
    r"webmanifest)\.json(\?|#|$)|"
    r"^(?!.*/api/).*/(?:locales?|i18n|lang|langs|translations?|messages)/[^/]*\.json(\?|#|$)|"
    r"^/+$|;\s*charset=|^\d+$|node_modules|\$\{)")

# A brochure is no endpoint; a PDF that the code asks for is one, and an archive always is.
_PDF_JUNK = re.compile(r"(?i)^(?!.*(?:/api/|/rest/|/v\d+/|/exports?/|/reports?/|/downloads?/|/backups?/)).*\.pdf(?:\?|#|$)")

def _is_no_address(ep, asked=False):
    return bool(_ENDPOINT_JUNK.search(ep) or re.match(r"//(?:https?|wss?):", ep) or not asked and _PDF_JUNK.search(ep) or _looks_like_pdf_or_js_junk(ep))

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

_LOOKUP_RECV = re.compile(
    r"(?i)(?:^|[^\w$])(?:[\w$]*(?:map|cache|headers?|params|query|i18n|intl|locales?|translations?|storage|"
    r"cookies?|formdata|dict|lookup)|_|lodash)(?:\([^()]{0,40}\))?\s*$")
_LOCALE_KEY = re.compile(r"^[a-z]{2}/[A-Z]{2}$")
_ANY_MIME = re.compile(r"^(?:application|text|image|audio|video|multipart|font|model|message)/[\w.+\-]+(?:;.*)?$", re.I)
_REGEX_TAIL = re.compile(r"^/[dgimsuvy]{1,7}(?:[,;)\].].*)?$")
_NO_HOST = re.compile(r"^(?:https?|wss?)://(?:\{\}|\$\{[^{}]*\})/?$")

def _is_lookup_call(blob, pos, arg):
    """map.get("a/b"), headers.get("text/x"): a dictionary lookup, not a request."""
    if _LOCALE_KEY.match(arg) or _ANY_MIME.match(arg):
        return True
    if re.match(r"(?i)(?:api|rest|v\d+|graphql|internal|admin|auth|oauth2?)/", arg):
        return False
    return blob[pos:pos + 1] == "." and bool(_LOOKUP_RECV.search(blob[max(0, pos - 80):pos]))

def _is_continuation(blob, q):
    """Is the literal whose opening quote is at q glued to something on its left?"""
    left = blob[max(0, q - 160):q].rstrip()
    return left.endswith(("+", "+=")) or bool(re.search(r"\.concat\((?:[^()]*,)?$", left))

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

def _js_model(blob):
    try:
        return JsEval(blob)
    except Exception:
        log_exception("js_eval: file could not be modelled, regex analysis continues")
        return JsEval("")

_FULL_BASE = re.compile(r"https?://[A-Za-z0-9][\w.\-]*\.[A-Za-z]{2,}(?::\d{2,5})?((?:/[\w\-.~]+){0,5})/?")

def _written_bases(js):
    """{address: rank} of the complete addresses written in the code: new Client("https://api.x.com/v2"), {host: "https://..."}.
    Tried for paths whose base URL could not be worked out; never assumed."""
    out = {}
    for i in range(1, js.n):
        m = js.K[i] == "s" and js.V[i][:4] == "http" and _FULL_BASE.fullmatch(js.V[i])
        if not m or re.search(r"\.[A-Za-z]\w{1,4}$", m.group(1)) or classify_base_role("", js.V[i]) != "api":
            continue
        given = js.V[i - 1] in ("(", ",", ":", "=", "||", "??", "?", "[")
        out[js.V[i].rstrip("/")] = min(0 if given else 2, out.get(js.V[i].rstrip("/"), 9))
    return out

def _general_forms(js):
    """[(offset, "/api/users/{}", False)] for "/api/users/me" where "me" is only the default in the code."""
    out, longer = {}, set()
    for pos, x, _r in js.found:
        for i in range(len(x)) if js.general else ():
            g = (x[i] == "/" or not i) and js.general.get(x[i:])
            if g:
                out.setdefault(x[:i] + g, (pos, x[i:] if not i else ""))
                if i:
                    longer.add(x[i:])
    have = {x for _pos, x, _r in js.found}
    return [(pos, g, False) for g, (pos, alone) in out.items() if g not in have and alone not in longer]     # the full address is known

def _built_strings(js):
    """An error in the evaluator must not cost the whole file: the regex results are still reported."""
    if js.found is None:
        js.found = []
        try:
            js.found = js.strings()
        except Exception:
            log_exception("js_eval: strings() failed, regex analysis continues")
        flow, asked = None, []
        try:
            flow = Flow(js)
            asked = flow.requests()
        except Exception:
            log_exception("js_flow: request addresses could not be followed to the end, the ones found so far stay")
            asked = flow.out if flow else []
        js.short = bool(flow and flow.short)
        old = {x for _pos, x, is_request in js.found if is_request}
        js.found = js.found + [(pos, x, True) for pos, x in asked if x not in old]
        try:
            _ends = {x.split("?")[0].rsplit("/", 1)[-1] for _pos, x, _r in js.found if _r}      # "/svc/users" is this request with its base
            js.found += [(pos, "/" + x, True) for pos, x in flow.words() if x.split("?")[0] not in _ends or x in flow.both] if flow else []
        except Exception:
            log_exception("js_flow: requests for single words could not be read")
        js.found += _general_forms(js)
        js.asks_by_name = bool(flow and flow.asks_by_name)
    return js.found

def _wait_all(futures):
    for f in as_completed(futures):
        try:
            f.result()
        except Exception:
            log_exception("jsanalyzer: a file could not be analysed")

_WRAPPED_BASE = re.compile(r"((?:https?://[\w.\-]+(?::\d+)?)?(?:/[\w.\-~]+){0,4})\{\}$")

def _wrapper_bases(js, request=True):
    """Base URLs of request wrappers: get(p) { return fetch("/svc/v2" + p) } evaluates to "/svc/v2{}"."""
    out = []
    for _pos, ep, is_request in _built_strings(js):
        m = _WRAPPED_BASE.match(ep) if is_request or not request else None
        b = m.group(1) if m else ""
        if b[:len(b) // 2] == b[len(b) // 2:]:          # c.url = "/svc" + c.url reads itself
            b = b[:len(b) // 2]
        if len(b) > 2 and b not in out:
            out.append(b)
    return out[:5]

_ERROR_TEXT = re.compile(r"^([^\s(]*\{\}): \S.*$", re.S)         # Error(`${url}: HTTP ${status}`)

def _reconstruct_dynamic(blob, js=None, asked=None):
    """URLs built from variables, templates, concat/join, object tables and wrapper calls. asked: gets those a request uses."""
    out, seen = [], set()
    for _pos, ep, is_request in _built_strings(js or _js_model(blob)):
        # unknown host: keep the path. localhost: what a library takes instead of location.hostname where there is no page
        ep = re.sub(r"^(?:https?|wss?)://(?:\{\}|localhost)(?=/[^/{])", "", ep)
        if is_request:
            ep = re.sub(r"^\{\}(?=[A-Za-z][\w\-]*/)", "/", ep)            # base + "orders/list": the base ends with a slash
        if is_request and not ep.startswith("{}/") and _RELATIVE_EP.match(ep.replace("{}", "0")):       # fetch("users/list") through a wrapper
            ep = "/" + ep
        ep = re.sub(r"(?:\{\})+", "{}", ep)
        if ep.startswith("{}"):
            ep = ep[2:]
        elif "{}/" in ep and not (_is_abs_scheme(ep) or ep.startswith("/")):

            _mm = re.search(r"\{\}(/[A-Za-z][A-Za-z0-9_./\-]*/[A-Za-z0-9_.\-]+)", ep)
            if not _mm:
                continue
            ep = _mm.group(1)
        ep = ep.split("#")[0].strip()
        ep = _ERROR_TEXT.sub(r"\1", ep)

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
        if len(ep) < (3 if is_request else 4) or len(ep) > 400:         # axios.get("me")
            continue
        # npm registry keys, port-only hosts, glued schemes, "/{}-Regular": not addresses
        if re.match(r"[a-z]+://(?:[^/]*\{\}|\[)[^/]*/?$|[a-z]+://[a-z]+://|/{1,2}\{\}[^/]*$", ep) or ep.endswith(":") or "\\" in ep:
            continue
        if is_request and asked is not None:
            asked.add(ep)
        if ep in seen:
            continue
        seen.add(ep)
        out.append(ep)
        if len(out) >= MAX_DYNAMIC_EPS:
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

MAX_DYNAMIC_EPS = 5000
_VALUE_SINKS = {"innerHTML/outerHTML =", "document.write("}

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

_VERSION_LEFT = re.compile(r"(?i)(?:version|build|release|chrome/|safari/|(?<![a-z])(?:ver|rev|v))['\"]?\s*[:=/]?\s*['\"]?$")

def _is_real_ip(blob, a, b):
    if any(int(o) > 255 for o in blob[a:b].split(".")):
        return False
    if blob[a - 1:a] == "." or re.match(r"\.\d", blob[b:b + 2]):
        return False
    return not _VERSION_LEFT.search(blob[max(0, a - 24):a])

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
_NEXT_BUILD_ID = re.compile(r'"buildId"\s*:\s*"([A-Za-z0-9_\-]{6,60})"')
NEXT_BUILD = re.compile(r"/_next/static/([A-Za-z0-9_\-]{6,})/_(?:ssg|build)Manifest\.js")
SCRIPT_SRC = re.compile(

    r"""<script[^>]+(?<![\w-])src\s*=\s*(?:['"]([^'"]+)['"]|([^\s>'"`]+))""", re.I)



_VITE_MAPDEPS = re.compile(r"__vite__mapDeps[^\[]{0,300}\[([^\]]{1,40000})\]")
_JS_PATH_STR = re.compile(r"""['"]([A-Za-z0-9_./\-%\[\]]+?\.(?:m|c)?js)['"]""")

def _webpack_chunks(content, base_url, domain=None, datastore=None, extra_ids=()):
    out = set()
    if not content or (".u" not in content and ".p" not in content and "__vite__mapDeps" not in content):
        return out
    _pp = extract_public_path(content)
    files, _understood = webpack_chunk_files(content, extra_ids)
    for path in files:
        url = resolve_js_ref(path, base_url, domain, public_path=_pp, ds=datastore)
        if url:
            out.add(url)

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

        chunk = text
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
                    and re.search(r"://[^/\s:@'\"]+:$", chunk[max(0, m.start() - 200):m.start()]):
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

def _needed_text(pattern):
    """The longest text (lower case) without which the pattern cannot match, "" if there is none."""
    try:
        from re import _constants as C, _parser as P
    except ImportError:             # Python < 3.11
        import sre_constants as C, sre_parse as P
    best = [""]

    def walk(items):
        run = ""
        for op, arg in items:
            if op is C.LITERAL:
                run += chr(arg).lower()
                best[0] = max(best[0], run, key=len)
                continue
            run = ""
            if op is C.SUBPATTERN:
                walk(arg[3])
            elif op in (C.MAX_REPEAT, C.MIN_REPEAT) and arg[0] > 0:
                walk(arg[2])
    try:
        walk(P.parse(pattern.pattern, pattern.flags & ~C.SRE_FLAG_UNICODE | C.SRE_FLAG_UNICODE))
    except Exception:
        return ""
    return best[0]

_NEEDED = {}

def _possible(patterns, low):
    """The (label, pattern) pairs that can match a text: 130 patterns are searched in every file, most need a word that is not in it.
    low: the text in lower case."""
    for label, pat in patterns:
        need = _NEEDED.get(pat)
        if need is None:
            need = _NEEDED[pat] = _needed_text(pat)
        if need in low:
            yield label, pat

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

# A whole file name (library + build/version suffixes), or a vendor directory. Never a substring:
# "bootstrap-app.js" and "/runtime/admin.js" are first-party code.
VENDOR_FILE = re.compile(
    r"(?i:node_modules|/(?:vendors?|third[_-]?party|bower_components)/)|"
    r"(?:^|/)(?:(?i:(?:chunk-)?vendors?(?:[~.\-][^/]*)?|"
    r"jquery\.(?!(?:app|main|custom|site|init|script)s?\.)[\w.\-]+|"
    r"react(?:-dom|-vendor)?|polyfills?|runtime(?:[~\-]main)?|webpack(?:-runtime)?|jquery(?:-ui|-migrate)?|lodash|underscore|"
    r"moment(?:-with-locales|-timezone(?:-with-data)?)?|bootstrap(?:-select|-datepicker)?|"
    r"angular(?:-(?:animate|aria|cookies|loader|material|messages|mocks|resource|route|sanitize|touch|translate|ui-router))?|"
    r"vue(?:-router|x)?|three|d3|chart|chartjs|"
    r"swiper|slick|select2|gsap|popper|tinymce|ckeditor|dompurify|purify|datatables|fullcalendar|leaflet|handlebars|"
    r"mustache|backbone|knockout|mootools|tippy|flatpickr|sweetalert2?|zxcvbn|video(?:js)?|highlight|core-js|"
    r"regenerator(?:-runtime)?|zone|rxjs))"
    # version / build flavour / content hash, each behind its own separator (no backtracking blow-up)
    r"(?:[.\-_@~](?:(?i:v?\d[\d.]*|min|slim|bundle|esm|umd|cjs|iife|global|browser|esm-browser|development|production|prod|"
    r"runtime|full|core|all|pkgd|pack|js)|(?=[a-f]*\d)[0-9a-f]{8,64}|(?=[A-Za-z_]*\d)(?=[a-z0-9_]*[A-Z])[A-Za-z0-9_]{8,10}))*"
    r"\.(?:m|c)?js(?:$|[?#])")

_LIB_NAMES = (r"jquery-ui|jquery\.validate|jquery|angularjs|angular|react-dom|react|"
              r"vue|bootstrap-select|bootstrap|lodash|underscore|moment|axios|handlebars|"
              r"mustache|ember|backbone|knockout|dojo|mootools|swiper|slick|select2|"
              r"chart\.js|chartjs|three|gsap|popper|tinymce|ckeditor|dompurify|marked|"
              r"highlight\.js|datatables|fullcalendar|leaflet|d3")
_LIB_URL = re.compile(r"(?i)/(?P<name>" + _LIB_NAMES + r")[-.@/]v?(?P<ver>\d+\.\d+(?:\.\d+)?)")

_SOURCEMAP = re.compile(r"//[#@]\s*sourceMappingURL=([^\s'\"]+)")

def _decode_inline_map(ref):
    """Text of a `data:` source map ('' if it is not one)."""
    m = re.match(r"data:([^,]{0,200}),([^\s'\"]+)", ref)
    if not m:
        return ""
    try:
        if ";base64" in m.group(1).lower():
            txt = base64.b64decode(m.group(2) + "=" * (-len(m.group(2)) % 4)).decode("utf-8", "replace")
        else:
            txt = unquote(m.group(2))
    except Exception:
        return ""
    return txt if _is_sourcemap(txt) else ""

def _map_text(text):
    """Without the BOM and the )]}' line that some servers put in front of JSON (the source map standard allows it)."""
    text = (text or "").lstrip("\ufeff").lstrip()
    return text.partition("\n")[2] if text.startswith(")]}") else text

def _is_sourcemap(text):
    if not text or len(text) < 30:
        return False
    text = _map_text(text)
    if '"mappings"' not in text or '"sources"' not in text or '"version"' not in text:
        return False
    try:
        import json as _json
        d = _json.loads(text)
        return isinstance(d, dict) and ("mappings" in d and "sources" in d or isinstance(d.get("sections"), list))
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
        d = _json.loads(_map_text(map_text))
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

def _app_sources(map_text, part=2_000_000, cap=40_000_000):
    """The application's own sources of a source map, in pieces of about `part` characters."""
    out, buf, size, total = [], [], 0, 0
    try:
        import json as _json
        d = _json.loads(_map_text(map_text))
        maps = [d] + [s.get("map") for s in d.get("sections") or () if isinstance(s, dict)]
        for d in maps:
            if not isinstance(d, dict) or not isinstance(d.get("sourcesContent"), list):
                continue
            srcs = d.get("sources") or []
            for i, c in enumerate(d["sourcesContent"]):
                s = srcs[i] if i < len(srcs) and isinstance(srcs[i], str) else ""
                if not isinstance(c, str) or not c or "node_modules" in s:
                    continue
                if size and size + len(c) > part:
                    out.append("\n".join(buf))
                    buf, size = [], 0
                buf.append(c)
                size += len(c)
                total += len(c)
                if total >= cap:
                    break
    except Exception:
        pass
    return out + (["\n".join(buf)] if buf else [])


def _host_of(url):
    return (safe_host(url) if "//" in (url or "") else "") or "?"

from core.js_store import is_cache_buster as _is_buster

# With a letter: app.20240101.js is a date, and two directories may hold different files of that name.
_JS_HASH_RE = re.compile(r"[.\-](?=[0-9]*[a-f])[0-9a-f]{8,}(?:\.[0-9a-f]{6,})?\.(?:m?js)(?:$|[?#])", re.I)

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

def _some_of_each_host(urls, most, before=()):
    """The first `most` addresses of every host: many hosts must not share one limit."""
    out, count = [], {}
    for u in before:
        count[_host_of(u)] = count.get(_host_of(u), 0) + 1
    for u in urls:
        h = _host_of(u)
        if count.get(h, 0) < most:
            count[h] = count.get(h, 0) + 1
            out.append(u)
    return out

def _order_pages(pages, domain):
    """Pages in the order in which a page limit should spend itself: home pages and one page of each kind first,
    the main domain and the other hosts in turn."""
    by_kind, known = {}, {_host_of(u) for u in pages if safe_urlparse(u).path.strip("/")}
    for u in sorted(pages, key=lambda x: (len(x), x)):
        path = safe_urlparse(u).path.strip("/")
        kind = re.sub(r"[^/]*\d[^/]*", "0", path.rpartition("/")[0]) if "/" in path else ("" if not path else "/")
        by_kind.setdefault((_host_of(u), kind), []).append(u)
    own, other = [], []
    for (host, kind), us in by_kind.items():
        for i, u in enumerate(us):
            (own if host in (domain, "www." + domain) else other).append(
                (bool(kind), i, host not in known, len(u), u))
    own, other = ([x[-1] for x in sorted(l)] for l in (own, other))
    out = []
    for i in range(max(len(own), len(other))):
        out += own[i:i + 1] + other[i:i + 1]
    return out


_CONFIG_FILE = re.compile(r"(?i)(?:^|[/._\-])(?:config(?:uration)?|settings|appsettings|env(?:ironment)?|runtime|constants|endpoints)[\w.\-]*\.json$|/config/[\w.\-/]+\.json$")
MAX_PAGE_ORIGINS = 5        # sites whose servers are asked for the paths of one shared file

def _dedup_js_urls(urls, copies=None):
    from urllib.parse import urlsplit, parse_qsl, urlencode, urlunsplit
    groups = {}
    for u in urls:
        try:
            sp = urlsplit(u)
            qs = parse_qsl(sp.query, keep_blank_values=True)
            real = [(k, v) for k, v in qs if not _is_buster(k, v)]
            ver = 0
            for k, v in qs:
                if _is_buster(k, v):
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
        if copies is not None:
            for _v, u in items[1:]:
                _known = copies.setdefault(_canon, [])
                if u not in _known and len(_known) < 3:
                    _known.append(u)
    return out, (len(urls) - len(out))

def _canon_js_url(u):
    from urllib.parse import urlsplit, parse_qsl, urlencode, urlunsplit
    try:
        sp = urlsplit(u)
        real = [(k, v) for k, v in parse_qsl(sp.query, keep_blank_values=True)
                if not _is_buster(k, v)]

        return _js_content_key(sp.path) or \
            urlunsplit((sp.scheme, sp.netloc, sp.path, urlencode(sorted(real)), ""))
    except Exception:
        return u

# Third parties whose scripts are never the application itself: not worth a line in the out-of-scope list.
_THIRD_PARTY = re.compile(
    r"(?:^|\.)(?:google(?:-analytics|tagmanager|tagservices|syndication|apis|adservices)?\.com|gstatic\.com|doubleclick\.net|"
    r"recaptcha\.net|hcaptcha\.com|facebook\.(?:com|net)|twitter\.com|x\.com|linkedin\.com|licdn\.com|pinterest\.com|pinimg\.com|"
    r"tiktok\.com|bing\.com|clarity\.ms|hotjar\.com|segment\.(?:com|io)|mixpanel\.com|amplitude\.com|optimizely\.com|"
    r"intercom(?:cdn)?\.(?:io|com)|fullstory\.com|newrelic\.com|nr-data\.net|datadoghq(?:-browser-agent)?\.com|sentry(?:-cdn)?\.(?:io|com)|"
    r"captcha-delivery\.com|px-(?:cdn|cloud)\.net|perimeterx\.net|awswaf\.com|bugsnag\.com|cloudflareinsights\.com|challenges\.cloudflare\.com|cookielaw\.org|onetrust\.com|cookiebot\.com|usercentrics\.eu|"
    r"jsdelivr\.net|unpkg\.com|cdnjs\.cloudflare\.com|bootstrapcdn\.com|jquery\.com|esm\.sh|skypack\.dev|polyfill\.io|"
    r"fontawesome\.com|typekit\.net|youtube\.com|ytimg\.com|vimeo\.com|stripe\.com|paypal(?:objects)?\.com|zdassets\.com|"
    r"hs-scripts\.com|hsforms\.net|hubspot\.com|mc\.yandex\.ru|criteo\.(?:com|net)|taboola\.com|outbrain\.com|adsrvr\.org)$")


LATE_LOADS = 300            # pages with a new script, of one scan: a script can have another address on every page
LATE_PAGES = 100            # the same for pages with code of their own but no new file, or too long to be seen whole

def unread_pages(datastore, domain, scope="apex", progress=None):
    """Pages that were met while addresses were checked and that run code nobody has read. They were in no crawl: the JS
    of one page named the next one. One page for each new set of scripts."""
    known, asked = datastore.__dict__, getattr(datastore, "js_asked", None)
    if asked is None:           # --resume: the earlier run has left the files only
        asked = datastore.js_asked = {_canon_js_url(v[len("js_file="):].replace("%7C", "|")) for v in datastore.get_values("meta") if v.startswith("js_file=")}
    read, code_read = known.setdefault("js_pages_read", set()), known.setdefault("js_code_read", set())
    dirs, loads, others, count = {directory(u) for u in read}, {}, [], {}
    for host in list(known.get("_judge_hosts", {}).values()):
        for (scripts, code, cut, where), urls in sorted(host.pages.items(), key=lambda x: min(x[1])):
            urls = [u for u in urls if u.split("#")[0] not in read and _same_scope(u, domain, scope, datastore) and not hands_off(u)]
            new = frozenset(_canon_js_url(s) for s in scripts if datastore._host_in_scope(_host_of(s))) - asked
            if not urls:
                continue
            if new:
                loads[new] = min([*urls, *([loads[new]] if new in loads else [])], key=lambda u: (len(u), u))
            elif (code - code_read or cut and where not in dirs) and count.get(where, 0) < 3:
                count[where] = count.get(where, 0) + 1
                code_read |= code
                others.append(min(urls, key=lambda u: (len(u), u)))
    others = [u for u in others if u not in loads.values()][:LATE_PAGES - known.get("js_late", 0)]
    datastore.js_late = known.get("js_late", 0) + len(others)
    room = LATE_LOADS - known.get("js_late_loads", 0)
    pages = _order_pages(set(loads.values()), domain)
    if len(pages) > room > 0 and progress:
        progress.warn(t(f"Doğrulamada yeni JS yükleyen {len(pages)} sayfa çıktı, {room} tanesi okunacak",
                        f"The verification has met {len(pages)} pages that load new JS, {room} of them are read"))
    pages = pages[:max(0, room)]
    datastore.js_late_loads = known.get("js_late_loads", 0) + len(pages)
    return pages + others


def run_js_analysis(domain, datastore, progress, threads=20, scope="apex",
                    raw_dir=None, js_max=500, map_guess=True, html_max=None,
                    js_max_mb=None, js_store=None, fetch_throttle=0.0,
                    har_fetch=False, max_depth=None, only_pages=None):
    """only_pages: a later run for these pages and the JS that is new in them; what it finds is added."""

    if html_max is None:
        html_cap = MAX_HTML_PAGES
    elif html_max <= 0:
        html_cap = 10_000_000
    else:
        html_cap = html_max

    js_cap = js_max if (js_max and js_max > 0) else 10_000_000
    if only_pages is None:
        progress.section(t(f"JS Analizi (scope={scope})", f"JS Analysis (scope={scope})"))

    js_urls, html_pages, known_challenge = set(), set(only_pages or ()), set()
    for u in datastore.get_values("url") if only_pages is None else ():
        if not u.startswith("http"):
            continue

        if not _same_scope(u, domain, scope, datastore):
            continue

        _stored_js = (js_store is not None and js_store.has(u))

        if is_chunk_dir_junk(u) and not _stored_js:
            continue
        if CHALLENGE_JS.match(u):
            known_challenge.add(u)
            continue
        if ("*" in safe_urlparse(u).path or u.endswith("$")) and not _stored_js:        # a pattern of robots.txt is no page
            continue

        if _is_js(u) or _stored_js or safe_urlparse(u).path.lower().endswith(".js.map"):
            js_urls.add(u)
        elif not is_static_asset_url(u):      # an image or a stylesheet must not use up the page limit
            html_pages.add(u)

    if datastore._host_in_scope(domain) and only_pages is None:
        html_pages.add(f"https://{domain}")
    if scope == "all" and only_pages is None:
        for s in datastore.get_values("subdomain"):
            html_pages.add(f"https://{s}")

    html_pages -= {u for u in html_pages if u.count("/") == 2 and u + "/" in html_pages}     # one page, two spellings
    html_pages = {u for u in html_pages if not hands_off(u)}        # /logout would end the login of the user

    if len(html_pages) > html_cap:
        progress.warn(t(f"HTML sayfa sınırı: {len(html_pages)} sayfadan {html_cap} tanesi taranacak",
                        f"HTML page limit: scanning {html_cap} of {len(html_pages)} pages"))
    html_pages = set(_order_pages(html_pages, domain)[:html_cap])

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

    if only_pages is None:
        progress.info(t(f"{len(html_pages)} sayfa, {len(js_urls)} bilinen JS taranacak", f"{len(html_pages)} pages, {len(js_urls)} known JS to scan"))
    else:
        progress.info(t(f"Doğrulamada ortaya çıkan {len(html_pages)} sayfa okunuyor", f"Reading {len(html_pages)} pages that the verification has met"))

    _script_hosts = set()      # in-scope hosts from which a scanned page loads its own scripts
    _elsewhere = {}            # host out of scope -> pages of the target that lead there
    _outside = {}              # host out of scope -> scripts that scanned pages load from there (named, never fetched)
    _follow = set()            # frames and redirect targets

    _challenge_js = known_challenge      # seen, never fetched: nothing of the application is in it

    def _js_scope(u):
        if CHALLENGE_JS.match(u):
            _challenge_js.add(u)
            return False
        return _same_scope(u, domain, scope, datastore) or _host_of(u) in _script_hosts

    lock = threading.Lock()
    F = {"bases": set(), "base_hints": {}, "open_paths": {}, "base_refs": set(), "base_names": {}, "secret": [], "endpoint": [], "param_endpoint": [], "sink": [], "infra": [],
         "logic": [], "comment": [], "hidden": [], "dev": [], "library": [],
         "sourcemap": [], "files": set(), "hashes": {}, "pages": {}, "moved": set(), "unreadable": {}, "given": {}, "needs": {}, "link_size": 0, "echoes": {},
         "ext_infra": set()}

    def _scan_html(page):
        html, _landed, _status, _links = None, page, None, ""      # _landed: after redirects; relative addresses start there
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
            html = get_text(page, timeout=15, retries=2, expect_json=False, error_page=True)
            _pp = safe_urlparse(page)
            if last_fetch_status() == 404 and page in html_pages and "<script" not in (html or "").lower() and not _pp.query \
                    and re.fullmatch(r"(?:/[^/.]+){1,3}", _pp.path or ""):     # URLs are stored without their last slash
                html = get_text(page + "/", timeout=15, retries=1, expect_json=False, error_page=True)
            elif not html and last_fetch_status() is None and page.startswith("https://") and _pp.path in ("", "/") \
                    and "http" + page[5:].rstrip("/") not in _plain_http:     # a host without https: asked without the login
                html = get_text("http" + page[5:], timeout=5, retries=1, expect_json=False, error_page=True, auth=False)
                page = "http" + page[5:] if html else page
            _landed, _status, _links = last_fetch_url() or page, last_fetch_status(), last_fetch_link()
        _there = _host_of(_landed)
        if html and _there and _there != _host_of(page) and not datastore._host_in_scope(_there):
            with lock:          # "log in with Facebook": the page of somebody else, its addresses are not on this host
                _elsewhere.setdefault(_there, set()).add(page)
            return
        _pp = safe_urlparse(page)
        if not _pp.path:        # the name of the page is the source of its inline scripts: "https://h/ (inline)"
            page = page.replace(_pp.netloc, _pp.netloc + "/", 1)
        if html and _status in (401, 403, 404) and ("<script" not in html.lower() or _CHALLENGE_PAGE_RE.search(html[:20000])):
            html = None             # nothing of the application in it
        if _throttle_max > 0:
            _ph = _host_of(page)
            with _thr_lock:
                if html and _status in (401, 403, 404):
                    pass
                elif html:
                    _host_delay[_ph] = max(0.0, _host_delay.get(_ph, 0.0) - 0.05)
                else:
                    _host_delay[_ph] = min(_throttle_max, _host_delay.get(_ph, 0.0) * 2 + 0.1)
        if not html:
            return
        _harvest_emails(html, domain, datastore, lock)
        with lock:
            datastore.__dict__.setdefault("js_code_read", set()).update(scripts_of_page(html, _landed)[1])
        base, next_root, local_script_src, local = refs_in_html(html, _landed, domain, ds=datastore)
        local_script_src |= refs_in_link_header(_links, _landed)
        local_script_src = {u for u in local_script_src if "/_Incapsula_Resource" not in u}
        if _status in (401, 403, 404):          # what the firewall adds to its own page
            local_script_src, local = ({u for u in x if not FIREWALL_PATH.search(u)} for x in (local_script_src, local))
        _more_pages = set() if (har_fetch or _ja_offline) else next_pages(html, _landed)

        stripped = html.lstrip()[:1]
        if page.split("?")[0].endswith(".json") or stripped in ("{", "["):
            _analyze(html, page + " (json)", F, lock)
        bm = NEXT_BUILD.search(html) or ("__NEXT_DATA__" in html and _NEXT_BUILD_ID.search(html))
        if bm:
            for man in ("_buildManifest.js", "_ssgManifest.js"):
                local.add(safe_urljoin(next_root or safe_urljoin(page, "/_next/"), f"static/{bm.group(1)}/{man}"))
        for attrs, code in [(m.group(1) or "", m.group(2)) for m in INLINE_SCRIPT.finditer(html)] + [("", c) for c in data_scripts(html)]:
            if len(code) < 40 and "/" not in code:       # var API="/svc/v2" is short too
                continue

            _cfg_block = bool(_CONFIG_MARKER.search(attrs)) or bool(_JSON_BLOCK_TYPE.search(attrs))

            _tracking = not _cfg_block and bool(ANALYTICS_INLINE.search(code))
            if _tracking and not _has_own_address(code):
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
            _bases = _collect_base_urls(code)       # window.__ENV = {API_URL: "/svc/v9"}: used by the JS files
            with lock:
                F["bases"].update((b, page) for b in _bases if classify_base_role("", b) == "api")
            _js = _analyze(code, page + " (inline)", F, lock, tracking=_tracking)
            if _js:
                local |= refs_in_js(code, base, domain, ds=datastore, next_root=next_root,
                                    built=[x[1] for x in _built_strings(_js)])
        _attrs = code_in_attributes(html)
        if _attrs:
            _analyze(_attrs, page + " (inline)", F, lock)
        with lock:
            if _status in (404, 410):
                F["echoes"][page] = _no_lang(safe_urlparse(_landed).path)
            if origin_of(_landed) != origin_of(page):
                F["pages"].setdefault(_canon_js_url(page), set()).add(origin_of(_landed))
                F["moved"].add(page)

            _follow.update(u for u in _more_pages if datastore._host_in_scope(_host_of(u)) and not is_static_asset_url(u)
                           and not changes_state(safe_urlparse(u).path))
            for j in local_script_src | local:
                if _is_js(j):
                    F["pages"].setdefault(_canon_js_url(j), set()).add(origin_of(_landed))
            for j in local_script_src:
                _jh = _host_of(j)
                if datastore._host_in_scope(_jh):
                    _script_hosts.add(_jh)
                elif _jh and not _THIRD_PARTY.search(_jh):
                    _outside.setdefault(_jh, set()).add(j)
                if _js_scope(j):
                    js_urls.add(j)

            for j in local:
                if _is_js(j) and _js_scope(j):
                    js_urls.add(j)

    _host_delay = {}
    _thr_lock = threading.Lock()
    _throttle_max = float(fetch_throttle) if (fetch_throttle and fetch_throttle > 0) else 0.0
    _plain_http = {u.rstrip("/") for u in html_pages if u.startswith("http://")}
    _done_pages = {u.split("#")[0] for u in html_pages}
    _done_pages |= {u + "/" for u in _done_pages if u.count("/") == 2}
    _todo_pages, _room = html_pages, min(max(MAX_NEXT_PAGES, len(html_pages)), html_cap)
    for _hop in range(3):       # the pages, then what they load by themselves, two steps deep
        if not _todo_pages or skip_requested():
            break
        with ThreadPoolExecutor(max_workers=max(2, threads)) as pool:
            _wait_all([pool.submit(_scan_html, p) for p in _todo_pages])
        _more_todo = _order_pages(_follow - _done_pages, domain)
        _todo_pages = _more_todo[:_room]
        if len(_more_todo) > len(_todo_pages):
            progress.warn(t(f"Sayfaların yönlendirdiği {len(_more_todo)} sayfadan {len(_todo_pages)} tanesi taranacak (--js-html-max ile artır)",
                            f"{len(_todo_pages)} of {len(_more_todo)} pages that the pages lead to are scanned (raise with --js-html-max)"))
        _room -= len(_todo_pages)
        _done_pages.update(_todo_pages)
        if _todo_pages and _hop < 2:
            progress.info(t(f"{len(_todo_pages)} sayfa daha taranıyor (iframe / yönlendirme hedefi)",
                            f"Scanning {len(_todo_pages)} more pages (frames / redirect targets)"))
    if _elsewhere:
        _top = sorted(_elsewhere, key=lambda h: (-len(_elsewhere[h]), h))
        _names = ", ".join(_top[:5]) + (" …" if len(_top) > 5 else "")
        _n = len(set().union(*_elsewhere.values()))
        progress.info(t(f"{_n} sayfa kapsam dışı bir siteye yönleniyor, oradaki sayfa analiz edilmedi: {_names} → hedefe aitse --scope ile ekle",
                        f"{_n} pages lead to a site out of scope, the page there was not analyzed: {_names} → if it belongs to the target, add it with --scope"))
    if _outside:
        _n_out = sum(map(len, _outside.values()))
        _top = sorted(_outside, key=lambda h: (-len(_outside[h]), h))
        progress.warn(t(f"{_n_out} JS dosyası kapsam dışı {len(_top)} hosttan yükleniyor, indirilmedi: {', '.join(_top[:5])}"
                        f"{' …' if len(_top) > 5 else ''} → senin CDN'inse --scope ile ekle (liste: raw/_js_out_of_scope.txt)",
                        f"{_n_out} JS files are loaded from {len(_top)} out-of-scope hosts and were not downloaded: {', '.join(_top[:5])}"
                        f"{' …' if len(_top) > 5 else ''} → if it is the target's CDN, add it with --scope (list: raw/_js_out_of_scope.txt)"))
        if raw_dir:
            try:
                with open(_os.path.join(raw_dir, "_js_out_of_scope.txt"), "w", encoding="utf-8") as f:
                    f.write("\n".join(u for h in _top for u in sorted(_outside[h])) + "\n")
            except OSError:
                log_exception("jsanalyzer: _js_out_of_scope.txt could not be written")

    _copies = {}        # content key -> the other addresses of the same file
    js_urls, _cb_removed = _dedup_js_urls(js_urls, _copies)
    if _cb_removed > 0:
        try:
            progress.info(t(f"{_cb_removed} cache-buster tekrarı elendi → {len(js_urls)} unique JS "
                          f"(aynı dosyanın ?ver= kopyaları tek'e indi, rate-limit önlendi)",
                          f"{_cb_removed} cache-buster duplicates removed → {len(js_urls)} unique JS "
                          f"(?ver= copies of the same file collapsed to one, rate-limit avoided)"))
        except Exception:
            pass

    _context = set()            # read before: only for the values that the new files take from them
    if only_pages is not None:
        _asked = datastore.__dict__.setdefault("js_asked", set())
        _new_js = {u for u in js_urls if _canon_js_url(u) not in _asked}
        if _new_js:
            _context = set(sorted(js_urls - _new_js, key=lambda u: (bool(VENDOR_FILE.search(safe_urlparse(u).path)), u))[:12])
        js_urls = _new_js | _context
    analyzed, queue = set(), set(js_urls)
    _seen_canon = {_canon_js_url(u) for u in js_urls} | (_asked if only_pages is not None else set())
    _wp_state = {}
    _manifests = set()
    _xdedup_total = 0
    inflight = [0]
    budget_hit = [False]

    fetch_stat = {"attempt": 0, "ok": 0, "failed": set(), "ok_hosts": set(), "store_hit": 0,
                  "fail_status": {}}

    fstat_lock = threading.Lock()
    _retried = set()
    _named_man = set()
    reset_skip()

    _max_depth = max_depth if (max_depth and max_depth > 0) else MAX_DEPTH
    for depth in range(_max_depth):
        if map_guess and not har_fetch and not _ja_offline and not skip_requested():
            _todo = [m for m in dict.fromkeys(sorted(_named_man) + manifest_urls(queue))
                     if m not in _manifests and _js_scope(m)]
            _todo = _some_of_each_host(_todo, MAX_MANIFESTS, _manifests)
            _manifests.update(_todo)

            def _manifest(_mu):
                if skip_requested():
                    return ()
                if _throttle_max > 0:
                    _time.sleep(_host_delay.get(_host_of(_mu), 0.0))
                return refs_in_manifest(get_text(_mu, timeout=8, retries=1, expect_json=False) or "", _mu)
            with ThreadPoolExecutor(max_workers=max(1, min(threads, 4))) as pool:
                _more = sorted({_u for _s in pool.map(_manifest, _todo) for _u in _s})
            if _more:
                for _u in _more:
                    if _js_scope(_u) and _canon_js_url(_u) not in _seen_canon:
                        _seen_canon.add(_canon_js_url(_u))
                        queue.add(_u)
        # First-party files first, so that a full --js-max drops libraries and not the application.
        batch = sorted((u for u in queue if u not in analyzed),
                       key=lambda u: (bool(VENDOR_FILE.search(safe_urlparse(u).path)), u))[:js_cap - len(analyzed)]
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

            content, _landed = None, None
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
                _landed = last_fetch_url()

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
                        content, _landed = _alt, None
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
                    _more_copies = _copies.get(_canon_js_url(jsurl)) or []
                    _copy = _more_copies.pop(0) if _more_copies else None
                if _copy:
                    _scan_js(_copy)
                    with fstat_lock:
                        if _copy not in fetch_stat["failed"]:       # same file, so nothing is missing
                            fetch_stat["failed"].discard(jsurl)
                            fetch_stat["fail_status"].pop(jsurl, None)
                return
            with fstat_lock:
                fetch_stat["ok"] += 1
                fetch_stat["failed"].discard(jsurl)
                fetch_stat["fail_status"].pop(jsurl, None)
                fetch_stat["ok_hosts"].add(safe_host(jsurl))

            _content_bytes = len(content.encode("utf-8", "replace"))
            if _content_bytes >= js_byte_cap - 1024:
                datastore.add("meta",
                    f"js_finding=warning|truncated|{_m(jsurl)}|"
                    + t(f"JS dosyasi {js_byte_cap//1024//1024}MB sinirinda kesildi; son endpoint'ler kayip olabilir (--js-max-mb ile artir)",
                        f"JS file truncated at {js_byte_cap//1024//1024}MB limit; last endpoints may be lost (increase with --js-max-mb)"),
                    "jsanalyzer")
            _harvest_emails(content, domain, datastore, lock)
            clen = len(content)
            with nlock:
                inflight[0] += clen
                if inflight[0] > MAX_TOTAL_BYTES:
                    budget_hit[0] = True
            try:
                if _is_sourcemap(content):
                    _mblob = _app_sources(content)
                    for _nm, _ver in _libs_from_sourcemap(content):
                        with lock:
                            F["library"].append((_nm, _ver, jsurl))
                    with lock:
                        if not any(mu == jsurl for mu, _, _ in F["sourcemap"]):
                            F["sourcemap"].append((jsurl, jsurl, bool(_mblob)))
                    for _part in _mblob or [content]:
                        _analyze(_part, jsurl + (" (source)" if _mblob else ""), F, lock)
                    return
                with lock:
                    F["files"].add(jsurl)
                    try:
                        import hashlib as _hl
                        F["hashes"][jsurl] = _hl.sha256(content.encode("utf-8", "replace")).hexdigest()[:16]
                    except Exception:
                        pass
                _inline_map = ""
                _im = content.rfind("sourceMappingURL=data:")
                if _im != -1:
                    _inline_map = _decode_inline_map(content[_im + len("sourceMappingURL="):])
                    if _inline_map:
                        content = content[:_im] + re.sub(r"^[^\s'\"]+", "", content[_im:], count=1)
                _js = _analyze(content, jsurl, F, lock)
                _built = [x[1] for x in _built_strings(_js)] if _js else ()
                _js = None
                if _inline_map:
                    blob = _app_sources(_inline_map)
                    with lock:
                        F["sourcemap"].append((jsurl + "#inline-map", jsurl, bool(blob)))
                        for nm, ver in _libs_from_sourcemap(_inline_map):
                            F["library"].append((nm, ver, jsurl))
                    for _part in blob:
                        _analyze(_part, jsurl + " (source)", F, lock)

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
                    if not _js_scope(map_url):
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

                        blob = _app_sources(mc)
                        has_src = bool(blob)
                        map_libs = _libs_from_sourcemap(mc)
                        with lock:
                            if not any(mu == map_url for mu, _, _ in F["sourcemap"]):
                                F["sourcemap"].append((map_url, jsurl, has_src))
                            for nm, ver in map_libs:
                                F["library"].append((nm, ver, map_url))
                        for _part in blob:
                            _analyze(_part, map_url + " (source)", F, lock)
                refs = set()
                _pp_js = extract_public_path(content)
                _named_man.update(named_manifests(content, _landed or jsurl))
                for ref in refs_in_js(content, _landed or jsurl, domain, public_path=_pp_js, ds=datastore, built=_built):
                    if _is_js(ref) and _js_scope(ref):
                        refs.add(ref)

                _found = _webpack_chunks(content, jsurl, domain, datastore)
                # The runtime and the import() calls may live in different files.
                _host, _ids_here = _host_of(jsurl), loaded_chunk_ids(content)
                with nlock:
                    _st = _wp_state.setdefault(_host, {"rt": [], "ids": set()})
                    _new_ids = _ids_here - _st["ids"]
                    _st["ids"] |= _ids_here
                    _others, _all_ids = list(_st["rt"]), set(_st["ids"])
                    if _found or webpack_chunk_files(content, {"0"})[1]:
                        _st["rt"].append((content, jsurl))
                        _is_rt = True
                    else:
                        _is_rt = False
                if _is_rt and _all_ids - _ids_here:
                    _found |= _webpack_chunks(content, jsurl, domain, datastore, extra_ids=_all_ids)
                for _rc, _ru in (_others[:4] if _new_ids else ()):
                    _found |= _webpack_chunks(_rc, _ru, domain, datastore, extra_ids=_new_ids)
                for churl in _found:
                    if _is_js(churl) and _js_scope(churl):
                        refs.add(churl)
                with lock:
                    _on = F["pages"].get(_canon_js_url(jsurl), set())
                    for churl in refs if _on else ():
                        F["pages"].setdefault(_canon_js_url(churl), set()).update(_on)
                with nlock:
                    new.update(refs)
            finally:
                with nlock:
                    inflight[0] -= clen

        with ThreadPoolExecutor(max_workers=max(2, threads)) as pool:
            _wait_all([pool.submit(_scan_js, u) for u in batch])
        analyzed.update(batch)

        # "Busy" is not "missing": ask those files once more, later and more slowly.
        _busy = [u for u in sorted(fetch_stat["failed"] - _retried)
                 if fetch_stat["fail_status"].get(u) in (429, 500, 502, 503, 504)
                 or (fetch_stat["fail_status"].get(u) is None and _host_of(u) in fetch_stat["ok_hosts"])]
        if _busy and not (_ja_offline or har_fetch or budget_hit[0] or skip_requested()):
            _retried.update(_busy)
            _time.sleep(RETRY_PAUSE)
            with fstat_lock:
                fetch_stat["attempt"] -= len(_busy)
            with ThreadPoolExecutor(max_workers=2) as pool:
                _wait_all([pool.submit(_scan_js, u) for u in _busy])

        _new_dd, _xcb = _dedup_js_urls(new - analyzed, _copies)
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

    else:
        _left = len([u for u in queue if u not in analyzed])
        if _left:
            progress.warn(t(f"JS derinlik sınırı ({_max_depth}) doldu — {_left} dosya indirilmedi",
                            f"JS depth limit ({_max_depth}) reached — {_left} files not downloaded"))

    def _load_config(url, src):
        """e = await fetch("/config.json"); fetch(e.apiRoot + "/users"): the base address is in that file."""
        text = get_text(url, timeout=12, retries=1, expect_json=False, max_bytes=1_000_000)
        if text and text.lstrip()[:1] in "{[":
            _analyze("window.__config=" + text.strip().rstrip(";"), url + " (json)", F, lock)
            with lock:
                F["bases"].update((b, src) for b in _collect_base_urls(text) if classify_base_role("", b) == "api")

    if not (har_fetch or _ja_offline or skip_requested()):
        _confs = {}
        for _ep, _i, _src in F["endpoint"]:
            if _CONFIG_FILE.search(_ep.split("?")[0]):
                _file = source_file(_src)
                for _o in sorted(F["pages"].get(_canon_js_url(_file), ())) or [origin_of(_file)]:
                    _u = _ep if _is_abs_scheme(_ep) else safe_urljoin(_o + "/", _ep)
                    if _u.startswith("http") and datastore._host_in_scope(_host_of(_u)):
                        _confs.setdefault(_u, _file)
        _wanted_confs = set(_some_of_each_host(sorted(_confs), 30))
        with ThreadPoolExecutor(max_workers=max(2, min(6, threads))) as pool:
            _wait_all([pool.submit(_load_config, u, f) for u, f in sorted(_confs.items()) if u in _wanted_confs])

    try:
        _drop_echoes(F)
        if F.get("link_cut"):
            progress.warn(t(f"{F['link_cut']} JS dosyası çok büyük ya da bellek sınırı doldu: diğer dosyalardan aldığı değerler okunamadı, adresleri eksik olabilir",
                            f"{F['link_cut']} JS files are too big or the memory limit is reached: the values they take from other files are not known, addresses may be incomplete"))
        _n_linked, _n_new = _link_files(F, lock)
        if _n_new:
            progress.info(t(f"{_n_linked} JS dosyası, değerlerini aldığı diğer dosyalarla birlikte okundu → {_n_new} adres tamamlandı",
                            f"{_n_linked} JS files read together with the files they take values from → {_n_new} addresses completed"))
    except Exception:
        log_exception("jsanalyzer: linking the files of a bundle failed, the results of the single files stay")

    if F.get("short"):
        progress.info(t(f"{len(F['short'])} JS dosyasında uzun süre yeni adres çıkmadığı için iz sürme durduruldu, çoğu kütüphane kodudur (liste: raw/_js_files_short.txt)",
                        f"{len(F['short'])} JS files: following the code was stopped after a long time without a new address, mostly library code (list: raw/_js_files_short.txt)"))
        try:
            if raw_dir:
                with open(_os.path.join(raw_dir, "_js_files_short.txt"), "w", encoding="utf-8") as f:
                    f.write("\n".join(sorted(F["short"])) + "\n")
        except OSError:
            log_exception("jsanalyzer: _js_files_short.txt could not be written")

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

    datastore.js_asked = _seen_canon
    datastore.js_pages_read = getattr(datastore, "js_pages_read", set()) | _done_pages
    if _context:                # everything of these files is known
        _of = lambda x: any(isinstance(v, str) and source_file(v) in _context for v in x)
        for _cat in ("secret", "endpoint", "param_endpoint", "sink", "infra", "logic", "comment", "hidden", "dev", "library", "sourcemap"):
            F[_cat] = [x for x in F[_cat] if not _of(x)]
        F["files"] -= _context
        F["hashes"] = {u: h for u, h in F["hashes"].items() if u not in _context}
    _store(F, datastore, domain, raw_dir)
    if F["unreadable"]:
        progress.warn(t(f"{len(F['unreadable'])} JS dosyası çözülemedi (tanınmayan karartma): içindeki adresler EKSİK olabilir → "
                        "raporda listeli; elle bak veya --headless ile sayfanın gönderdiği istekleri yakala",
                        f"{len(F['unreadable'])} JS files could not be decoded (unknown obfuscation): addresses in them may be MISSING → "
                        "listed in the report; look at them by hand or use --headless to record the requests of the page"))

    _att = fetch_stat["attempt"]; _ok = fetch_stat["ok"]
    _failed_urls = fetch_stat.get("failed") or set()
    _failed = len(_failed_urls)         # a file that came from another address of the same file is not missing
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

    _cf_challenge = bool(_challenge_js)
    _all_cdncgi = bool(F["files"] or _challenge_js) and all("/cdn-cgi/" in f for f in F["files"])
    _mostly_blocked = (_att >= 10 and _ok <= max(3, int(_att * 0.15))
                       and (_n_waf + _n_empty) >= _n_dead)
    _waf = (_cf_challenge or _all_cdncgi or _mostly_blocked) and _failed > 0 and not _ja_offline

    if not _ja_offline and only_pages is None:
        for _h, _urls in _fail_by_host.items():
            _tag = ("WAF_BLOCKED" if _waf else "UNFETCHED") if _h in _blocked_hosts else "PARTIAL"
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
                       t("# HOST etiketi: [WAF-BLOKLU]=TÜM JS başarısız+WAF/CF kanıtı · [ÇEKİLEMEDİ]=TÜM JS başarısız,", "# HOST tag: [WAF-BLOCKED]=ALL JS failed+WAF/CF evidence · [UNFETCHED]=ALL JS failed,"),
                       t("#   WAF kanıtı yok (çoğu 404/ölü) · [KISMİ]=bazı JS geldi.", "#   no WAF evidence (mostly 404/dead) · [PARTIAL]=some JS fetched."),
                       t("# URL etiketi (gerçek HTTP status): [404/ölü]=stale-hash/silinmiş (KAÇINILMAZ, aksiyon yok) ·", "# URL tag (actual HTTP status): [404/dead]=stale-hash/deleted (UNAVOIDABLE, no action) ·"),
                       t("#   [WAF/401|403]=forbidden/challenge (browser-dl / tarayıcı-HAR → `--js-urls` / auth dene) ·", "#   [WAF/401|403]=forbidden/challenge (browser-dl / browser-HAR → `--js-urls` / try auth) ·"),
                       t("#   [throttle/429|5xx] veya [boş/throttle]=rate-limit/geçici/boş (daha yavaş / taze-IP / retry).", "#   [throttle/429|5xx] or [empty/throttle]=rate-limit/transient/empty (slower / fresh-IP / retry)."), ""]
                for _h in sorted(_fail_by_host):
                    if _h in _blocked_hosts:
                        _tag = "WAF_BLOCKED" if _waf else "UNFETCHED"
                    else:
                        _tag = "PARTIAL"
                    _tagr = t({"WAF_BLOCKED": "WAF-BLOKLU", "UNFETCHED": "ÇEKİLEMEDİ", "PARTIAL": "KISMİ"}.get(_tag, _tag),
                              {"WAF_BLOCKED": "WAF-BLOCKED", "UNFETCHED": "UNFETCHED", "PARTIAL": "PARTIAL"}.get(_tag, _tag))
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

    if only_pages is not None:
        return F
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

_ZIGGY = re.compile(r'"uri"\s*:\s*"((?:[^"\\]|\\.){1,300})"\s*,\s*"methods"\s*:\s*\[')
_FOS = re.compile(r'"tokens"\s*:\s*(\[\[.{1,2000}?\]\])')

def _route_tables(blob):
    """Server routes that a page or a script carries as a table: Laravel Ziggy, Symfony FOSJsRouting."""
    out = []
    flat = re.sub(r"\\+(?=[/\"])", "", blob) if re.search(r'uri\\*"|tokens\\*"', blob) else ""
    for m in _ZIGGY.finditer(flat):
        out.append("/" + re.sub(r"\{[^{}]*\}", "{}", m.group(1)).lstrip("/"))
    for m in _FOS.finditer(flat):
        try:            # the last part comes first: [["variable", "/", "[^/]++", "id"], ["text", "/api/users"]]
            parts = json.loads(m.group(1))
            out.append("".join(str(p[1]) + ("{}" if p[0] == "variable" else "") for p in reversed(parts)))
        except (ValueError, IndexError, TypeError):
            continue
    return [p for p in dict.fromkeys(out) if len(p) > 2][:MAX_DYNAMIC_EPS]

_ADDRESS_LITERAL = re.compile(
    r"""['"`](?:(?:(?:https?|wss?):)?(?:\\?/){2}([\w.\-]+)|\\?/(?=\w)|(?!(?:text|application|image|AW-\d+)/)[A-Za-z][\w\-]*/(?=\w)"""
    r"""|([\w\-]+(?:\.[\w\-]+)+\.[a-z]{2,})['"`:/])""")

def _has_own_address(code):
    """Does an inline script name an address other than the ones of tracking services? {api: "/svc/v2", intercomId: "x"}"""
    return any(not _THIRD_PARTY.search((m.group(1) or m.group(2) or "").lower()) for m in _ADDRESS_LITERAL.finditer(code))

def _analyze(content, source, F, lock, tracking=False):
    """tracking: the code also holds a tracking snippet, whose own servers are not reported."""
    if not content:
        return
    blob = readable(content)
    _why = unreadable(content)
    if _why:
        with lock:
            F["unreadable"][source] = _why
    js = _js_model(blob)
    sec, eps, sinks, infra, logic, comments, hidden, dev = [], [], [], [], [], [], [], []
    route_eps = []
    libs = _detect_libraries(content, source)
    low = blob.lower()
    is_vendor = bool(VENDOR_FILE.search(safe_urlparse(source).path or source))

    for label, pat in _possible(HIGH_SECRETS, low):
        for m in pat.finditer(blob):
            v = m.group(1)
            if _is_example_secret(v) or label == "Private Key (base64)" and any(v[:24] in x[2] for x in sec):     # reported with its header
                continue
            sec.append((label, source, v))
    for m in GENERIC_SECRET.finditer(blob):
        _sv = m.group(2) or m.group(3) or m.group(4)
        if any(_sv in x[2] for x in sec):       # already reported with a specific label
            continue
        if _looks_secret(_sv, m.group(1)):
            sec.append((m.group(1), source, _sv))

    def _placeholder_creds(creds: str) -> bool:

        if "<" in creds or ">" in creds:
            return True
        _u, _, _p = creds.partition(":")
        if re.fullmatch(r"(?i)(?:user(?:name)?|usr|login|foo|name)", _u) \
                and re.fullmatch(r"(?i)(?:pass(?:word|wd)?|pwd|pw|secret|bar)", _p):
            return True
        return _is_example_secret(creds.split(":", 1)[-1])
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

    _fragments, _standalone = set(), set()
    for _pi, pat in enumerate(ENDPOINT_PATTERNS):
        for m in pat.finditer(blob):
            ep = m.group(1).strip()
            if _pi == 0 and not ep.startswith(("/", "http", "ws", "\\/")) and _is_lookup_call(blob, m.start(), ep):
                continue
            if _NO_HOST.match(ep) or _REGEX_TAIL.match(ep) and not js.is_literal(m.start(1) - 1):      # "/sms" is an address
                continue
            _is_frag = _is_continuation(blob, m.start(1) - 1)

            if "${" in ep:
                ep = re.sub(r"\$\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}", "{}", ep)

            if "\\" in ep:
                ep = ep.replace("\\/", "/")
                if ep.endswith("\\") and ep.count("\\") == 1:       # "<form action=\"/save\">": the end of an attribute
                    ep = ep[:-1]
                if "\\" in ep or '"' in ep or "'" in ep:
                    continue
            ep = _unslash_scheme(ep)
            if len(ep) < 3 or _is_no_address(ep, _pi < 2):
                continue
            if _is_route_pattern(ep):

                rep = ep if (_is_abs_scheme(ep) or ep.startswith("/")) else ("/" + ep if "/" in ep else None)
                if rep:
                    route_eps.append((rep, bool(_INTERESTING_EP.search(rep))))
                continue

            if "{}" in ep and not re.search(r"[A-Za-z0-9]", ep.replace("{}", "")):
                continue
            if (_is_abs_scheme(ep) or ep.startswith("/")):
                (_fragments if _is_frag else _standalone).add(ep)
                eps.append((ep, bool(_INTERESTING_EP.search(ep))))
            elif _RELATIVE_EP.match(ep):
                ep = "/" + ep
                eps.append((ep, bool(_INTERESTING_EP.search(ep))))

    _static_eps_seen = {e for e, _ in eps}

    _dyn_reconstructed = set()
    _asked = set()
    _rebuilt = _reconstruct_dynamic(blob, js, _asked)
    if js:
        _src = re.sub(r" \((?:inline|json|source)\)$", "", source)
        with lock:
            F.setdefault("bases", set()).update((_b, _src) for _b in _wrapper_bases(js) if classify_base_role("", _b) == "api")
            F.setdefault("bases", set()).update((_b, _src) for _b in js.bases if classify_base_role("api", _b) == "api")
            _hints = F.setdefault("base_hints", {}).setdefault(_host_of(_src), {})
            _more = {_b: 1 for _b in _wrapper_bases(js, False) if _b.startswith("/")}
            for _b, _rank in {**_more, **js.hints}.items():
                if classify_base_role("", _b) == "api" or re.match(r"/[a-z]{2}/?$", _b):     # "/hr": tried, never assumed
                    _hints[_b] = min(_rank, _hints.get(_b, 9))
            _full = F.setdefault("full_hints", {}).setdefault(_host_of(_src), {})
            for _b, _rank in _written_bases(js).items():
                _full[_b] = min(_rank, _full.get(_b, 9))
            F.setdefault("open_paths", {}).setdefault(_host_of(_src), set()).update(
                (not _r, _e[2:].split("?")[0]) for _p, _e, _r in _built_strings(js)
                if _e.startswith("{}/") and "{}" not in _e[2:])
            F.setdefault("base_refs", set()).update((_p, _n, _src) for _p, _n in js.open_refs)
            for _n, _vals in js.named.items():
                F.setdefault("base_names", {}).setdefault((_host_of(_src), _n), set()).update(_vals)
    for ep in _rebuilt:
        if "${" in ep:
            ep = re.sub(r"\$\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}", "{}", ep)
        ep = _unslash_scheme(ep)
        if _NO_HOST.match(ep):
            continue
        if len(ep) < 3 or _is_no_address(ep, ep in _asked):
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

    for ep in _route_tables(blob):
        if ep not in _static_eps_seen and not _ENDPOINT_JUNK.search(ep):
            (route_eps if _is_route_pattern(ep) else eps).append((ep, bool(_INTERESTING_EP.search(ep))))
            _dyn_reconstructed.add(ep)
            _asked.add(ep)              # a route of the server, not a page of the application: worth a request

    for ep in _axios_reconstruct(blob):
        if len(ep) < 3 or _is_no_address(ep, True):
            continue
        if ep not in _static_eps_seen:
            eps.append((ep, bool(_INTERESTING_EP.search(ep))))
            _dyn_reconstructed.add(ep)

    # "/users/"+id+"/roles": once "/users/{}/roles" is rebuilt, a bare "/roles" is an invention.
    # Dropped only when the full path was really rebuilt, so nothing is lost.
    _fragments -= _standalone
    _fragments -= set(_rebuilt)     # base unknown: the fragment is all we have, keep it
    if _fragments:
        _tails = set()
        for e in _rebuilt:
            for i in range(1, len(e)):
                if e[i] == "/":
                    _tails.add(e[i:])
                    if "{}" in e[i:]:
                        _tails.add(e[i:e.index("{}", i)])
        eps = [x for x in eps if x[0] not in _fragments or x[0] not in _tails]
        route_eps = [x for x in route_eps if x[0] not in _fragments or x[0] not in _tails]

    for label, pat in _possible(INFRA_PATTERNS, low):
        _seen_mt = set()
        for m in pat.finditer(blob):
            _mt = m.group(0)
            if _mt in _seen_mt:
                continue
            if label == "İç IP" and not _is_real_ip(blob, m.start(), m.end()):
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
            for label, pat in _possible(DOM_XSS_SINKS, low):
                cnt = 0
                for m in pat.finditer(blob):
                    if label in _VALUE_SINKS and is_constant_rhs(blob, m.end()):
                        continue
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

        for label, pat in _possible(CODE_EXEC_SINKS, low):
            for m in list(pat.finditer(blob))[:PER_FILE_CAP["sink"]]:
                sinks.append((f"Kod exec: {label}", source, _ctx(blob, m.start())))

        for pm in list(POSTMESSAGE.finditer(blob))[:PER_FILE_CAP["sink"]]:
            sinks.append((t("postMessage handler — origin kontrolü doğrula", "postMessage handler — verify origin check"),
                          source, _ctx(blob, pm.start())))
        for label, pat in _possible(LOGIC_PATTERNS, low):
            for m in list(pat.finditer(blob))[:PER_FILE_CAP["logic"]]:
                logic.append((label, source, _ctx(blob, m.start(), m.group(0))))
        for label, pat in _possible(DEV_PATTERNS, low):
            m = pat.search(blob)
            if m:
                dev.append((label, source, _ctx(blob, m.start())))

    seen_c = set()
    for rx in (LINE_COMMENT, BLOCK_COMMENT):
        for m in rx.finditer(blob):
            if js.in_string(m.start()):
                continue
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

            _first = dec_raw.strip().split("\n")[0].strip()
            _in_b64 = [(_first, True)] if re.match(r"(?:(?:https?|wss?)://|/)[^\s/*]\S*$", _first) else []     # not "/* a stylesheet */"
            _in_b64 += [(em.group(1).strip(), n < 2) for n, pat in enumerate(ENDPOINT_PATTERNS) for em in pat.finditer(dec_raw)]
            for ep, _called in _in_b64:
                if "${" in ep:
                    ep = re.sub(r"\$\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}", "{}", ep)
                if len(ep) >= 3 and (_is_abs_scheme(ep) or ep.startswith("/")) and not _is_no_address(ep, _called):
                    (route_eps if _is_route_pattern(ep) else eps).append((ep, bool(_INTERESTING_EP.search(ep))))

    if tracking:
        eps = [x for x in eps if not (_is_abs_scheme(x[0]) or x[0][:2] == "//") or not _THIRD_PARTY.search(_host_of(x[0]))]
    with lock:
        F["secret"].extend(sec)
        for ep, interesting in eps:

            _src = f"[dyn] {source}" if ep in _dyn_reconstructed else source
            F["endpoint"].append((ep, interesting, _src))
            if ep in _asked:
                F.setdefault("joined", set()).add((ep, _src))
        for ep, interesting in route_eps:
            _src = f"[dyn] {source}" if ep in _dyn_reconstructed else source
            F["param_endpoint"].append((ep, interesting, _src))
            if ep in _asked:
                F.setdefault("joined", set()).add((ep, _src))
        F["sink"].extend(sinks)
        F["infra"].extend(infra)
        F["logic"].extend(logic)
        F["comment"].extend(comments)
        F["hidden"].extend(hidden)
        F["dev"].extend(dev)
        F["library"].extend((name, ver, source) for name, ver in libs)
    if getattr(js, "short", False):
        with lock:
            F.setdefault("short", set()).add(source_file(source))
    if not source.endswith(("(json)", "(source)")):
        _remember_page(js, blob, source, F, lock)
    if not source.endswith(("(inline)", "(json)", "(source)")):
        _remember_links(js, blob, source, F, lock)
    return js

LINK_FILE, LINK_TOTAL = 8_000_000, 200_000_000      # characters of a file that asks others for values; bytes of all of them, compressed

def _keep_text(F, source, blob):
    """The text for _link_files, or None if there is no room for it. Call it with the lock."""
    kept = F.setdefault("texts", {})
    if source not in kept:
        kept[source] = None
        if len(blob) <= LINK_FILE and F["link_size"] < LINK_TOTAL:
            kept[source] = zlib.compress(blob.encode("utf-8", "surrogatepass"), 1)
            F["link_size"] += len(kept[source])
        else:
            F["link_cut"] = F.get("link_cut", 0) + 1
    return kept[source]

def _remember_links(js, blob, source, F, lock):
    """What this file gives to the other files of the bundle and what it needs from them, see core/js_link.py."""
    try:
        (gives, words), needs = js_link.given(js, source), js_link.asked(js, source)
    except Exception:
        log_exception("js_link: the modules of a file could not be read")
        return
    host = _host_of(source)
    with lock:
        for mod, names in gives.items():
            F["given"].setdefault(mod if "://" in mod else (host, mod), []).append(names)
        for mod, names in words.items():
            F.setdefault("given_words", {}).setdefault(mod if "://" in mod else (host, mod), []).append(names)
        if needs and _keep_text(F, source, blob):
            F["needs"][source] = needs, _keep_text(F, source, blob), getattr(js, "asks_by_name", False)

def _remember_page(js, blob, source, F, lock):
    """What this script leaves in window for the other scripts of the page, and what it takes from there, see core/js_link.py."""
    if js is None:
        return
    inline = source.endswith("(inline)")
    try:
        gives = js_link.page_values(js, inline or len(blob) < 20_000 and not js.modules and not re.search(r"\b(?:import|export)\b", blob))
        asks = set() if inline else js_link.asked_of_page(js)
    except Exception:
        log_exception("js_link: the values that scripts leave in window could not be read")
        return
    with lock:
        if gives:
            F.setdefault("page_gives", {})[source] = gives
        if asks and _keep_text(F, source, blob):
            F.setdefault("page_asks", {})[source] = asks, _keep_text(F, source, blob)

def _origins(F, source):
    page = _PAGE_LABEL.sub("", source)
    return F["pages"].get(_canon_js_url(page)) or {origin_of(page)}

def _from_pages(F):
    """{file: code} of what the pages that load the file leave in window for it"""
    by_origin, out = {}, {}
    for source, names in sorted((F.get("page_gives") or {}).items()):
        for o in _origins(F, source):
            for name, have in names.items():
                for k, code in have.items():
                    codes = by_origin.setdefault(o, {}).setdefault(name, {}).setdefault(k, [])
                    if code not in codes:
                        codes.append(code)
    for source, (asks, blob) in (F.get("page_asks") or {}).items():
        names = {}
        for o in sorted(_origins(F, source)):
            for name in asks & set(by_origin.get(o, ())):
                for k, codes in by_origin[o][name].items():
                    mine = names.setdefault(name, {}).setdefault(k, [])
                    mine += [c for c in codes if c not in mine]
        code = js_link.page_code(names) if names else ""
        if code:
            out[source] = code
    return out

_LANG_PART = re.compile(r"^/[a-z]{2}(?:[-_][A-Za-z]{2,4})?(?=/|$)")

def _no_lang(path):
    return _LANG_PART.sub("", unquote(path or "")).rstrip("/")

def _drop_echoes(F):
    """The page "not found" repeats the address that was asked for, once for each language: /de/text/css, /fr/text/css.
    That the page names it proves nothing. The same address from any other place stays."""
    def echo(ep, src):
        page = _PAGE_LABEL.sub("", src)
        asked = F["echoes"].get(page)
        return bool(asked) and _no_lang(safe_urlparse(ep).path) == asked and ("//" not in ep.split("?")[0] or safe_host(ep) == safe_host(page))
    if F["echoes"]:
        for k in ("endpoint", "param_endpoint"):
            F[k] = [x for x in F[k] if not echo(x[0], x[2])]

_PAGE_LABEL = re.compile(r"^\[dyn\] | \((?:inline|json)\)$")

def _read_again(F, lock, source, packed, more):
    """The addresses of a file with `more` lines from the other files. -> its model, how many are new"""
    blob = zlib.decompress(packed).decode("utf-8", "surrogatepass")
    js = _js_model(blob + more)
    own, tail, asked = {}, {x[1] for x in _built_strings(_js_model(more))}, set()
    for ep in _reconstruct_dynamic(blob + more, js, asked):
        if ep not in tail and not _is_no_address(ep, ep in asked):
            own[ep if ep.startswith("/") or _is_abs_scheme(ep) else "/" + ep] = ep in asked
    with lock:
        had = {ep for k in ("endpoint", "param_endpoint") for ep, _i, src in F[k] if source_file(src) == source}
        new = {ep: a for ep, a in own.items() if ep not in had and ep.startswith(("/", "http", "ws"))}
        # "/orders" alone is what was left of ROOT + "/orders", unless another call of the file still asks for it
        cut = {ep for ep in had if ep.startswith("/") and ep not in own and any(n != ep and n.endswith(ep) and n[:-len(ep)][-1:] != "/" for n in new)}
        for k in ("endpoint", "param_endpoint") if cut else ():
            F[k] = [x for x in F[k] if x[0] not in cut or source_file(x[2]) != source]
        for ep, a in new.items():
            src = f"[dyn] {source}"
            F["param_endpoint" if _is_route_pattern(ep) else "endpoint"].append((ep, bool(_INTERESTING_EP.search(ep)), src))
            if a:
                F.setdefault("joined", set()).add((ep, src))
        F["bases"].update((b, source) for b in [*_wrapper_bases(js), *js.bases] if classify_base_role("api", b) == "api")
    return js, len(new)

def _link_files(F, lock):
    """Second look at the files that take their base address, HTTP client or address table from another file. -> files, addresses"""
    done, added, before, by_names = set(), 0, {}, {}
    given_words = F.setdefault("given_words", {})
    wanted = {mod if "://" in mod else (_host_of(source), mod) for source, (needs, *_x) in F["needs"].items() for mod in needs}
    # a client in one file, its base address in a second one, the requests in a third: what a file gives can be known only after it
    # got something itself. Later rounds are for the files that get more than in the round before.
    pages = _from_pages(F)
    todo = {**{source: ({}, F["page_asks"][source][1], False) for source in pages}, **F["needs"]}
    for source, (needs, packed, by_name) in sorted(todo.items()) * 3:
        known, host = {}, _host_of(source)
        by_name = by_name or by_names.get(source)
        for mod in needs:
            have = F["given"].get(mod if "://" in mod else (host, mod)) or []
            if have and all(x == have[0] for x in have):        # the same number in two bundles: which one is meant?
                known[mod] = have[0]
            have = by_name and given_words.get(mod if "://" in mod else (host, mod)) or []
            if have and all(x == have[0] for x in have):
                known[mod] = {**known.get(mod, {}), **have[0]}
        more = js_link.link_code(needs, known) + pages.get(source, "")
        if not more or more == before.get(source) or skip_requested():
            continue
        before[source] = more
        js, new = _read_again(F, lock, source, packed, more)
        by_names[source] = js.asks_by_name
        own_mods = {source} | {(host, str(k)) for k in js.modules if str(k) not in needs}
        if own_mods & wanted:
            for into, now in zip((F["given"], given_words), js_link.given(js, source)):
                for mod, names in now.items():
                    key = mod if "://" in mod else (host, mod)
                    old = into.get(key) or []
                    if key in own_mods and len(old) < 2 and names != (old[0] if old else None):
                        into[key] = [names]
        done.add(source)
        added += new
    F["needs"], F["given"], F["given_words"], F["page_gives"], F["page_asks"], F["texts"] = {}, {}, {}, {}, {}, {}
    return len(done), added

def _jwt_kind(source, token):
    """What tokens of the same purpose have in common: the host, the header, the names of the claims and who issued it for whom."""
    try:
        head, claims = (json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4))) for p in token.split(".")[:2])
        return (_host_of(source), str(head.get("alg")), str(head.get("kid")), tuple(sorted(claims)),
                *(str(claims.get(k)) for k in ("iss", "aud", "role", "scope", "admin")))
    except Exception:
        return (token,)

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
            return ("info", t("JWT header decode edilemedi", "JWT header could not be decoded"))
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

_LABEL_EN = {
    "İç IP": "Internal IP", "İç/test host": "Internal/test host",
    "Yetki: rol karşılaştırma": "Authz: role comparison", "Yetki: auth fonksiyonu": "Authz: auth function",
    "Yetki: rol/izin alanı": "Authz: role/permission field", "Yetki: rol alanı": "Authz: role field",
    "Dev izi: debugger": "Dev trace: debugger", "Dev izi: backdoor/bypass": "Dev trace: backdoor/bypass",
    "DB Connection String (kimlikli)": "DB Connection String (with credentials)",
}

def _label(x):
    """Labels are matched by their Turkish name internally; translate only on output."""
    if x in _LABEL_EN:
        return t(x, _LABEL_EN[x])
    return t(x, x.replace("(değişken)", "(variable)").replace("Kod exec:", "Code exec:"))

def _store(F, ds, domain=None, raw_dir=None):

    seen_s, kinds, more_tokens = set(), {}, []
    for label, source, val in F["secret"]:
        if label == "JWT":
            kinds.setdefault(_jwt_kind(source, val), {}).setdefault(val, source)
    for label, source, val in F["secret"]:
        key = f"{label}|{val}"
        if key in seen_s:
            continue
        seen_s.add(key)

        if label == "JWT":
            risk, note = _jwt_analyze(val)
            same = kinds[_jwt_kind(source, val)]
            if len(same) > 2:           # made anew for every visit: one finding, the others in a file
                if val != next(iter(same)):
                    more_tokens.append(f"{source}  {val}")
                    continue
                note += " · " + t(f"bu hostta aynı türden {len(same) - 1} token daha (sayfa her açılışta yenisini üretiyor) → raw/_js_tokens_same_kind.txt",
                                  f"{len(same) - 1} more tokens of the same kind on this host (the page makes a new one at every visit) → raw/_js_tokens_same_kind.txt")

            enriched_label = f"JWT[{risk}] {note}"
            ds.add("meta", f"js_secret={_m(enriched_label)}|{_m(source)}|{_m(val)}", "jsanalyzer")
        elif label in _PUBLIC_CLIENT_SECRETS:

            enriched_label = f"PUBLIC[info] {label} " + t("(public client-side — frontend'de normal, exploit edilemez)", "(public client-side — normal in frontend, not exploitable)")
            ds.add("meta", f"js_secret={_m(enriched_label)}|{_m(source)}|{_m(val)}", "jsanalyzer")
        else:
            ds.add("meta", f"js_secret={_m(_label(label))}|{_m(source)}|{_m(val)}", "jsanalyzer")

    if more_tokens and raw_dir:
        try:
            with open(_os.path.join(raw_dir, "_js_tokens_same_kind.txt"), "w", encoding="utf-8") as f:
                f.write("\n".join(more_tokens) + "\n")
        except OSError:
            log_exception("jsanalyzer: _js_tokens_same_kind.txt could not be written")

    for source, why in F["unreadable"].items():
        ds.add("meta", f"js_unreadable={why}|{_m(source)}", "jsanalyzer")

    seen_ep = set()
    joined = {(_host_of(source), ep) for ep, source in F.get("joined", ())}     # in one file a string, in the next one a request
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
        if ep.startswith("/") and (_host_of(source), ep) in joined:     # put together from a request: tried on every host and prefix
            ds.add("meta", f"js_joined={_m(source)}|{_m(ep)}", "jsanalyzer")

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
        if ep.startswith("/") and (_host_of(source), ep) in joined:
            ds.add("meta", f"js_joined={_m(source)}|{_m(ep)}", "jsanalyzer")

    seen_f = set()
    for cat in ("sink", "logic", "hidden", "infra", "comment", "dev"):
        for label, source, snip in F[cat]:
            key = f"{cat}|{label}|{source}|{snip[:50]}"
            if key in seen_f:
                continue
            seen_f.add(key)
            ds.add("meta", f"js_finding={cat}|{_m(_label(label))}|{_m(source)}|{_m(snip)}", "jsanalyzer")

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

    for _host, _hints in (F.get("full_hints") or {}).items():
        _near = [b for b in sorted(_hints, key=lambda b: (_hints[b], b.count("/"), b)) if ds._host_in_scope(_host_of(b))]
        for _b in _near[:12]:
            ds.add("meta", f"js_basehint={_hints[_b]}|{_m(_b)}|{_m(_host)}", "jsanalyzer")
    for _host, _hints in (F.get("base_hints") or {}).items():
        for _b in sorted(_hints, key=lambda b: (_hints[b], b.count("/"), b))[:40]:
            ds.add("meta", f"js_basehint={_hints[_b]}|{_m(_b)}|{_m(_host)}", "jsanalyzer")
        if _hints:              # built from an unknown base: the best paths to try the short addresses with
            _open = sorted(F["open_paths"].get(_host, ()), key=lambda x: (x[0], -x[1].count("/"), x[1]))
            for _n, _p in enumerate(list(dict.fromkeys(x[1] for x in _open))[:20]):        # arguments of a request first
                ds.add("meta", f"js_openpath={_n}|{_m(_p)}|{_m(_host)}", "jsanalyzer")
    # config.js: {core: {url: "/svc"}}; app.js: H.core.url + "/users". The name leads to the value, if it is not ambiguous.
    for _parent, _name, _src in F.get("base_refs") or ():
        _vals = F["base_names"].get((_host_of(_src), _name), set())
        _vals = {v for p, v in _vals if p and p == _parent} or {v for _p, v in _vals}
        if len(_vals) <= 4:
            F["bases"].update((v, _src) for v in _vals if classify_base_role("", v) == "api")
    for base, page in sorted(F.get("bases") or ()):
        bh = _host_of(base) if base.startswith("http") else ""
        if not bh or ds._host_in_scope(bh):
            ds.add("meta", f"js_apibase={_m(base)}|{_m(page)}", "jsanalyzer")

    _files = {f: f for f in F["files"] | F["moved"]}
    _files.update((map_url, src_js) for map_url, src_js, _has in F.get("sourcemap", []))
    for _file, _of in _files.items():       # the pages that load a file say which server its relative addresses mean
        _on = {o for o in F.get("pages", {}).get(_canon_js_url(_of), ()) if o and ds._host_in_scope(safe_host(o))}
        if _on - {origin_of(_file)}:
            for o in sorted(_on, key=lambda o: (o != origin_of(_file), len(o), o))[:MAX_PAGE_ORIGINS]:
                ds.add("meta", f"js_page={_m(_file)}|{_m(o)}", "jsanalyzer")

    for jsurl, h in (F.get("hashes") or {}).items():
        ds.add("meta", f"js_hash={_m(jsurl)}|{_m(h)}", "jsanalyzer")
