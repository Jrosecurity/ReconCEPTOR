
import re
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse as _urlparse
from core.http_client import get_text
from core.js_eval import JsEval
from core.js_readable import readable
from core.url_constructor import classify_base_role
from modules.active.spa_routes import extract_spa_routes as _extract_spa_routes
from core.i18n import t
from core.logger import log_exception
from core.runner import skip_requested, reset_skip

_REL_BASE_VALUE = re.compile(r"^[A-Za-z][A-Za-z0-9_\-]{1,40}(?:/[A-Za-z0-9_\-]{1,40})*/$")

_HTTP_CALL_LITERAL = re.compile(
    r"""
    (?:^|[\s,;=({[!&|?:>])                      # baslangic siniri (`>` arrow fn)
    (?:
        fetch                                    # fetch("/api/x") — native + Next.js server comp
        | (?:window|globalThis|self)\s*\.\s*fetch   # window.fetch / globalThis.fetch / self.fetch
        | (?:navigator\s*\.\s*)?sendBeacon          # navigator.sendBeacon("/collect", data)
        | axios\s*\.\s*(?i:get|post|put|delete|patch|head|options|request)
        | ky\s*\.\s*(?i:get|post|put|delete|patch|head|options|extend)   # ky (12M DL/hafta)
        | ky                                     # ky("/api/x") — default call
        | wretch                                 # wretch("/api/x").get()
        | \$fetch                                # Nuxt 3
        | useFetch | useAsyncData | useLazyFetch | useLazyAsyncData  # Nuxt composables
        | useSWR | useSWRMutation | useSWRInfinite                    # SWR
        | useQuery | useMutation | useInfiniteQuery | useSuspenseQuery  # TanStack Query
        | useSubscription                        # TanStack Query + Apollo + tRPC
        | request                                # graphql-request: request("/graphql", gql)
    )
    \s*\(\s*
    (['"`])                                     # quote ($1)
    (
        (?:https?|wss?)://[^'"`\s]{4,250}       # absolute URL
        |
        /[\w\-./%~?=&:${}+,@\[\]()!;*]{2,200}              # /path (Unicode-aware: /api/ürün; ${id} template → normalize)
    )
    \1                                          # kapanis quote
    """,
    re.VERBOSE
)

_HTTP_INSTANCE_CALL = re.compile(
    r"""
    [\w$)\]]                                     # identifier son char veya ) ] (chaining)
    \s*\.\s*
    (?i:get|post|put|delete|patch|head|options)  # HTTP verb (P0-N: scoped case-insensitive → .POST()/.GET() de)
    \s*\(\s*
    (['"`])                                     # quote ($1)
    (
        (?:https?|wss?)://[^'"`\s]{4,250}       # absolute URL
        |
        /[\w\-./%~?=&:${}+,@\[\]()!;*]{2,200}              # /path (Unicode-aware; ${id} template → normalize)
    )
    \1                                          # kapanis quote
    """,
    re.VERBOSE
)

_XHR_OPEN = re.compile(
    r"""\.\s*open\s*\(\s*['"](?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)['"]\s*,\s*(['"`])((?:https?://[^'"`\s]{4,250}|/[\w\-./%~?=&:${}+,@\[\]()!;*]{2,200}))\1""",
    re.I
)

_AXIOS_CONFIG = re.compile(
    r"""(?<![\w$])(?:axios|request|fetch)\s*\(\s*\{(?:[^{}]|\{[^{}]*\}){0,400}?\burl\s*:\s*(['"`])((?:https?://[^'"`\s]{4,250}|/[\w\-./%~?=&:${}+,@\[\]()!;*]{2,200}))\1"""
)

_WEBSOCKET_LITERAL = re.compile(
    r"""
    (?:^|[\s,;=({[!&|?:>])
    (?:
        new\s+WebSocket                          # native WebSocket
        | io                                     # socket.io: io('wss://...')
        | new\s+SockJS                           # SockJS legacy
        | new\s+ReconnectingWebSocket            # reconnecting-websocket lib
        | new\s+EventSource                      # SSE — new EventSource("/api/stream")
        | EventSource                            # bare call (const es = EventSource(...))
        | new\s+SharedWorker                     # SharedWorker (msg passing, farkli scope)
        | new\s+Worker                           # Web Worker (dosya path)
    )
    \s*\(\s*
    (['"`])                                     # quote ($1)
    (
        (?:https?|wss?)://[^'"`\s]{4,250}       # absolute wss:// veya https://
        |
        /[\w\-./%~?=&:${}+,@\[\]()!;*]{2,200}              # /api/stream (SSE, Unicode-aware; ${id} → normalize)
    )
    \1
    """,
    re.VERBOSE
)

_TRPC_PROCEDURE = re.compile(
    r"""
    \btrpc\s*\.\s*
    ([a-zA-Z_$][\w$]{0,30}(?:\s*\.\s*[a-zA-Z_$][\w$]{0,30}){0,4})   # router.subrouter.procedure ($1)
    \s*\.\s*
    (useQuery|useMutation|useSubscription|useInfiniteQuery|query|mutate|subscribe)
    \s*\(
    """,
    re.VERBOSE
)

_TRPC_CLIENT_VAR = re.compile(
    r"(?:const|let|var)\s+([a-zA-Z_$][\w$]{0,30})\s*=\s*createTRPC(?:React|Next|Client|ProxyClient|Vue)\b"
)

_NEXT_SERVER_ACTION = re.compile(
    r"""createServerReference\s*\(\s*(['"`])([0-9a-fA-F]{8,}|[\w\-]{6,40})\1"""
)

_RTKQ_BASE_URL = re.compile(
    r"""
    fetchBaseQuery\s*\(\s*\{
    (?:[^{}]|\{[^{}]*\}){0,600}?
    baseUrl\s*:\s*
    (['"`])                                     # quote ($1)
    ((?:https?://[^'"`\s]{4,200}|/[A-Za-z0-9_\-./%~]{1,150}))  # URL ($2)
    \1
    """,
    re.VERBOSE | re.DOTALL
)

# b.query({query: e => `users/${e}`}), b.mutation({query: e => ({url: "users", method: "POST"})}): joined to baseUrl
_RTKQ_ENDPOINT = re.compile(
    r"""\.(?:query|mutation)\s*\(\s*\{\s*query\s*:\s*(?:\w+|\([^()]*\))\s*=>\s*(?:\(\s*\{[^{}]{0,80}?\burl\s*:\s*)?"""
    r"""(?:"([\w\-./]{2,150})"|'([\w\-./]{2,150})'|`([\w\-./${}()]{2,200})`)(?:[^{}]{0,60}?\bmethod\s*:\s*["'](\w+)["'])?""")

_GRAPHQL_ENDPOINT = re.compile(
    r"""
    (?:
        new\s+ApolloClient\s*\(\s*\{                   # Apollo Client
        | createClient\s*\(\s*\{                        # urql / graphql-hooks
        | new\s+HttpLink\s*\(\s*\{                      # Apollo HttpLink
    )
    (?:[^{}]|\{[^{}]*\}){0,600}?
    (?:uri|url|endpoint)\s*:\s*
    (['"`])                                     # quote ($1)
    ((?:https?://[^'"`\s]{4,200}|/[A-Za-z0-9_\-./%~]{1,150}))  # URL ($2)
    \1
    """,
    re.VERBOSE | re.DOTALL
)

_GRAPHQL_REQUEST_DIRECT = re.compile(
    r"""
    new\s+GraphQLClient\s*\(\s*
    (['"`])                                     # quote ($1)
    ((?:https?://[^'"`\s]{4,200}|/[A-Za-z0-9_\-./%~]{1,150}))  # URL ($2)
    \1
    """,
    re.VERBOSE
)

_EMBER_STORE_CALL = re.compile(
    r"""
    (?:this\s*\.\s*)?                            # opsiyonel this.
    \bstore\s*\.\s*                              # \b: restore/mystore FP engelle
    (findAll|findRecord|query|queryRecord|createRecord|peekAll|peekRecord)
    \s*\(\s*
    (['"`])                                     # quote ($1)
    ([a-z][a-zA-Z0-9_\-]{1,40})                 # model adi ($2) — kebab-case
    \2
    """,
    re.VERBOSE
)

_HTTP_CALL_DOTTED = re.compile(
    r"""
    (?:^|[\s,;=({[!&|?:>])                       # `>` arrow fn
    (?:
        fetch
        | axios\s*\.\s*(?:get|post|put|delete|patch|head|options|request)
        | \$fetch
        | (?:[A-Za-z_$][\w$]{0,30}|[)\]])\s*\.\s*(?i:get|post|put|delete|patch|head|options)
    )
    \s*\(\s*
    (
        [A-Za-z_$][\w$]{0,15}(?:\.[a-zA-Z_$][\w$]{0,25}){1,4}   # var.dotted.chain
    )
    (?:\s*\+\s*[a-zA-Z_$][\w$]{0,15})?          # opsiyonel VAR + var (concat)
    \s*[,)]
    """,
    re.VERBOSE
)

_JS_NATIVE_METHOD_TARGETS = frozenset({

    "length", "size", "count", "index", "key", "value", "type", "name",
    "id", "code", "status", "message", "error", "data", "result",
    "target", "currentTarget", "source", "detail", "item", "element", "el",
    "node", "ref", "field", "column", "row", "content", "label", "text",

    "href", "src", "url", "pathname", "hostname", "host", "origin",
    "protocol", "port", "search", "hash", "path",

    "textContent", "innerHTML", "outerHTML", "innerText", "className",
    "title", "alt", "checked", "selected", "disabled", "hidden", "readOnly",
    "tagName", "nodeName", "nodeType", "nodeValue", "dataset", "classList",
    "style", "parentNode", "childNodes", "firstChild", "lastChild",
    "nextSibling", "previousSibling", "children", "parent", "child",

    "width", "height", "top", "left", "right", "bottom", "x", "y",
    "offsetWidth", "offsetHeight", "offsetTop", "offsetLeft",
    "scrollTop", "scrollLeft", "scrollWidth", "scrollHeight",
    "clientWidth", "clientHeight", "color", "icon",

    "state", "props", "params", "query", "current", "context",
})

_JS_BUILTIN_METHODS = frozenset({
    "map", "filter", "reduce", "reduceRight", "foreach", "forEach", "find", "findIndex",
    "findLast", "findLastIndex", "some", "every", "includes", "indexOf", "lastIndexOf",
    "slice", "splice", "join", "split", "concat", "push", "pop", "shift", "unshift",
    "sort", "reverse", "flat", "flatMap", "fill", "copyWithin", "at",
    "keys", "values", "entries", "fromEntries", "assign", "freeze", "create",
    "prototype", "constructor", "__proto__", "call", "apply", "bind",
    "hasOwnProperty", "isPrototypeOf", "propertyIsEnumerable", "toString", "toLocaleString",
    "valueOf", "then", "catch", "finally", "all", "race", "allSettled", "any", "resolve", "reject",
    "trim", "trimStart", "trimEnd", "padStart", "padEnd", "repeat", "replace", "replaceAll",
    "startsWith", "endsWith", "match", "matchAll", "search", "substring", "substr",
    "toLowerCase", "toUpperCase", "charAt", "charCodeAt", "codePointAt", "normalize",
})

_CONST_API_TABLE_REF = re.compile(
    r"""
    \b
    ([A-Z][\w$]{0,20})                          # UPPER root (tek-harf minified `C.API.x`
                                                #   kaçmasın → ≥1 char. FP-guard: ZORUNLU `.API.`/`.BACKEND.`
                                                #   tablo-kelimesi güçlü sinyal → `Math.x` gibi FP girmez)
    \.
    (API|BACKEND|FRONTEND|ROUTES|ENDPOINTS|URLS|API_URL|API_BASE)   # tablo isimi
    \.
    ([A-Za-z_$][\w$]{1,50}(?:\.[A-Za-z_$][\w$]{1,40}){0,3})         # dotted endpoint
    """,
    re.VERBOSE
)

_SUPABASE_FROM = re.compile(
    r"""(?<!Array)(?<!Buffer)\.from\(\s*['"`]([a-zA-Z_][a-zA-Z0-9_]{1,60})['"`]\s*\)\s*\.\s*"""
    r"""(?:select|insert|update|delete|upsert|eq|neq|gt|gte|lt|lte|like|ilike|"""
    r"""order|limit|range|single|maybeSingle|match|filter|contains|overlaps|textSearch)""")
_SUPABASE_RPC = re.compile(r"""\.rpc\(\s*['"`]([a-zA-Z_][a-zA-Z0-9_]{1,60})['"`]""")
_SUPABASE_STORAGE = re.compile(r"""\.storage\s*\.\s*from\(\s*['"`]([a-zA-Z_][a-zA-Z0-9_\-]{1,60})['"`]""")
_SUPABASE_FUNC = re.compile(r"""\.functions\s*\.\s*invoke\(\s*['"`]([a-zA-Z_][a-zA-Z0-9_\-]{1,60})['"`]""")
_SUPABASE_CTX = re.compile(r"supabase|@supabase/|\.supabase\.(?:co|in)", re.I)

_FIRESTORE_MODULAR = re.compile(
    r"""\b(?:collection|collectionGroup)\(\s*[A-Za-z_$][\w$.]*(?:\([^()]*\))?\s*,\s*['"`]([a-zA-Z_][a-zA-Z0-9_\-/]{1,60})['"`]""")
_FIRESTORE_NS = re.compile(r"""\.collection\(\s*['"`]([a-zA-Z_][a-zA-Z0-9_\-/]{1,60})['"`]""")
_FIREBASE_CALLABLE = re.compile(r"""httpsCallable\(\s*(?:[A-Za-z_$][\w$.]*(?:\([^()]*\))?\s*,\s*)?['"`]([a-zA-Z_][a-zA-Z0-9_\-]{1,60})['"`]""")
_FIRESTORE_CTX = re.compile(r"firestore|getFirestore|initializeFirestore|firebase|httpsCallable|getFunctions", re.I)

_MIME_TYPE = re.compile(
    r"^(?:application|text|image|audio|video|multipart|font|model|message)/"
    r"([a-z0-9.\-+]{1,40})$",
    re.I
)

_KNOWN_MIME_SUB = frozenset({
    "json", "xml", "html", "plain", "css", "javascript", "x-javascript", "ecmascript",
    "octet-stream", "pdf", "zip", "gzip", "x-www-form-urlencoded", "form-data",
    "png", "jpeg", "jpg", "gif", "webp", "avif", "bmp", "svg+xml", "x-icon", "vnd.microsoft.icon",
    "mpeg", "mp4", "webm", "ogg", "wav", "aac", "x-wav", "quicktime",
    "woff", "woff2", "ttf", "otf", "sfnt", "eot",
    "event-stream", "x-ndjson", "ld+json", "hal+json", "problem+json", "vnd.api+json",
    "markdown", "csv", "yaml", "x-yaml", "calendar", "vcard",
})

def _is_mime_type(s):
    m = _MIME_TYPE.match(s or "")
    if not m:
        return False
    sub = m.group(1).lower()
    return sub in _KNOWN_MIME_SUB or sub.endswith(("+json", "+xml"))

_XML_NAMESPACE_HOST = re.compile(
    r"^https?://(?:"
    r"www\.w3\.org|"
    r"xmlns\.|"
    r"schemas\.(?:microsoft|xmlsoap|openxmlformats|google)\.(?:com|org)|"
    r"[a-z0-9]+\.openxmlformats\.org|"
    r"purl\.(?:org|oclc\.org)|"
    r"xml\.apache\.org|"
    r"docbook\.org|"
    r"ns\.adobe\.com|"
    r"iptc\.org|"
    r"relaxng\.org|"
    r"[a-z0-9.\-]*\.oasis-open\.org"
    r")/",
    re.I
)

_DOC_INTERNAL_PATH = re.compile(
    r"""
    (?:^|/)
    (?:
        xl/(?:worksheets|workbook|styles|sharedStrings|_rels|theme|charts|drawings|media|pivotTables|tables|calcChain|metadata)
        | word/(?:document|styles|settings|fontTable|numbering|header|footer|endnotes|footnotes|_rels|media|theme|webSettings|comments)
        | ppt/(?:slides|slideLayouts|slideMasters|notesSlides|notesMasters|theme|media|_rels|presentation|tableStyles|viewProps|presProps)
        | docProps/                          # metadata: core.xml, app.xml, custom.xml
        | customXml/
        | _rels/                             # ilişki dosyaları: .rels
        | META-INF/                          # ODF/JAR manifest
        | \[Content_Types\]\.xml             # OOXML content types
        | persons/person\.xml                # Excel persons (kullanıcı örneği)
        | theme/theme\d*\.xml                # tema tanımları
    )
    |
    # ODF/OOXML kök dosyaları — SADECE Office/ODF'ye ÖZGÜ isimler.
    # manifest.xml/settings.xml/index.xml/sitemap.xml web'de GERÇEK endpoint olabilir → KORUNUR.
    ^/?(?:content|styles|meta|workbook|sharedStrings|calcChain|
        objectdata|comments\d*|drawing\d*|sheet\d+)\.xml$
    |
    ^\.xml$ | \.rels$                        # bare .xml + relationship dosyaları
    """,
    re.VERBOSE | re.I
)

_CONCAT_PATTERN = re.compile(
    r"""
    (?<![.\w$])                          # property erisimi degil (obj.i + "px" FP'sini ele)
    ([A-Za-z_$][A-Za-z0-9_$]{0,30})      # variable adi ($1)
    \s*\+\s*
    (['"`])                              # acilis tirnagi ($2)
    ([/?A-Za-z0-9][A-Za-z0-9_/\-.?=&:%]{1,120}) # endpoint segment ($3)
    \2                                   # kapanis tirnagi
    """,
    re.VERBOSE
)

_TEMPLATE_LITERAL = re.compile(
    r"""
    `                                    # acilis backtick
    \$\{
    \s*([A-Za-z_$][A-Za-z0-9_$]{0,30})\s*  # variable adi ($1)
    \}
    ([/A-Za-z0-9_\-.?=&:%]{1,150})       # ilk path segmenti ($2)
    (.{0,200}?)                          # opsiyonel devam (ek ${...} veya path olabilir) ($3)
    `                                    # kapanis backtick
    """,
    re.VERBOSE | re.DOTALL
)

_TEMPLATE_PLACEHOLDER = re.compile(r"\$\{[^}]*\}")

_PASCAL_ROUTE = re.compile(
    r"""
    (?:^|[,{;])                          # object baslangici
    \s*
    (?:['"`])?                           # opsiyonel key quote
    ([a-zA-Z][a-zA-Z0-9_]{1,40})         # key ($1); PascalCase only if it names a route
    (?:['"`])?
    \s*:\s*
    (['"`])                              # acilis tirnagi ($2)
    ([A-Z][a-zA-Z0-9]{2,50}(?:/[A-Za-z0-9_\-.]{2,50}){0,3})  # PascalCase value ($3)
    \2
    """,
    re.VERBOSE
)

_STATIC_ASSET = re.compile(
    r"\.(css|scss|less|png|jpe?g|gif|svg|webp|avif|bmp|ico|"
    r"woff2?|ttf|eot|otf|map|js|"
    r"mp4|webm|wav|mp3|aac|ogg|"
    r"pdf|zip|gz|tar|rar)(\?|#|$)",
    re.I
)

_API_SHAPE = re.compile(
    r"(?:^|/)(?:api|apis|rest|graphql|rpc|webhooks?|oauth2?|"
    r"v\d+|_next|admin|internal|auth|token)(?:/|\?|$|-)",
    re.I
)

_FRAMEWORK_TYPES = frozenset({

    "Boolean", "Number", "String", "Object", "Array", "Function", "Error",
    "Symbol", "Promise", "RegExp", "Date", "Math", "JSON", "Map", "Set",
    "WeakMap", "WeakSet", "WeakRef", "FinalizationRegistry",
    "ArrayBuffer", "SharedArrayBuffer", "DataView", "Atomics",
    "Uint8Array", "Uint8ClampedArray", "Uint16Array", "Uint32Array",
    "Int8Array", "Int16Array", "Int32Array",
    "Float32Array", "Float64Array",
    "BigInt", "BigInt64Array", "BigUint64Array",
    "Proxy", "Reflect", "Iterator", "AsyncIterator", "Generator", "AsyncGenerator",
    "TypeError", "SyntaxError", "RangeError", "ReferenceError", "URIError",
    "EvalError", "InternalError", "AggregateError", "Module",
    "Intl", "TextEncoder", "TextDecoder", "TextEncoderStream", "TextDecoderStream",
    "ReadableStream", "WritableStream", "TransformStream", "ByteLengthQueuingStrategy",
    "CountQueuingStrategy",
    "WebAssembly",

    "HTMLElement", "Element", "Node", "Document", "Window", "Event",
    "HTMLDivElement", "HTMLInputElement", "HTMLFormElement", "HTMLAnchorElement",
    "MouseEvent", "KeyboardEvent", "TouchEvent", "FormData", "Blob", "File",
    "URL", "URLSearchParams", "Response", "Request", "Headers",
    "Image", "Video", "Audio", "Canvas",

    "MSPointerCancel", "MSPointerDown", "MSPointerMove", "MSPointerUp",
    "MSPointerOver", "MSPointerOut", "MSPointerEnter", "MSPointerLeave",

    "Component", "PureComponent", "Fragment", "StrictMode", "Suspense",
    "Provider", "Consumer", "Context", "Portal", "Profiler",
    "Children", "React", "ReactDOM", "Hook", "State", "Ref", "Props",
    "AsyncComponentWrapper", "ThemeDynamicContentRenderer",

    "Vue", "Directive", "Filter", "Mixin", "Plugin", "Watch", "Computed",
    "Reactive", "Setup", "Composition", "BaseTransition",
    "RouterLink", "RouterView", "Route",
    "Splide", "SplideSlide", "SplideTrack", "AppLayout",

    "NgModule", "Injectable", "Pipe", "OnInit", "OnDestroy", "OnChanges",
    "AfterViewInit", "ChangeDetectorRef",

    "Observable", "Subject", "BehaviorSubject", "ReplaySubject", "AsyncSubject",
    "Subscription", "Observer", "Operator", "Scheduler",

    "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "CONNECT", "TRACE",

    "Default", "Success", "Warning", "Info", "None", "Null", "Undefined",
    "True", "False", "Loading", "Loaded", "Idle", "Active", "Inactive",
    "Normal", "Fake", "Skip", "Dark", "Light", "Auto", "System", "Global",
    "New", "Old", "All", "App", "Block", "Get", "Insert", "Update", "Delete",
    "Save", "Cancel", "Close", "Login", "Logout", "Register",
    "Next", "Previous", "Order", "Payment", "Contact", "Notifications", "User",
    "Admin", "Dashboard", "Localization", "Gamification", "Marketplace",
    "Partners", "Partnership", "PaymentMethod", "Currency", "Balance",
    "Product", "Stock", "SKU", "Production", "Daily", "Weekly", "Monthly",
    "NotFound", "Favicon", "Logo", "Logos", "Theme1",

    "USD", "EUR", "TRY", "GBP", "JPY", "CAD", "AUD", "CHF", "SEK", "NZD",
    "RUB", "CNY", "INR", "BRL", "MXN", "HKD", "SGD", "KRW", "ZAR", "AED",

    "Arial", "Calibri", "Helvetica", "Verdana", "Georgia", "Tahoma", "Impact",
    "Roman", "Courier", "Palatino",

    "Facebook", "Twitter", "Instagram", "YouTube", "Youtube", "TikTok", "Tiktok",
    "WhatsApp", "Telegram", "LinkedIn", "Discord", "Slack", "GitHub", "GitLab",
    "Google", "Apple", "Microsoft", "Amazon", "Kick", "Twitch",
    "NimoTV", "NimoTv", "NonoLive", "Nonolive", "Dlive", "DLive",
    "Tencent", "NetGSM", "VatanSMS", "Verimor", "Twilio",

    "Production", "Development", "Staging", "Preview", "Local",
})

_UI_LABEL_LOWERCASE = frozenset({

    "onayla", "iptal", "sil", "kaydet", "ekle", "kapat", "vazgec", "vazgeç",
    "filtrele", "uygula", "temizle", "yenile", "ara", "sat", "ac", "aç",
    "kur", "sonraki", "geri", "detay", "detaylar", "beklemede", "onay",
    "bekliyor", "aktif", "pasif", "tamamlandi", "tamamlandı", "reddedildi",
    "durum", "tarih", "kullan", "engelle", "ekleme", "silme", "sabit",
    "sorgula", "azalt", "bayrak", "bilinmiyor", "hepsi", "kuyrukta",
    "limitli", "orta", "hata", "evet", "hayir", "hayır", "yok", "var",
    "sonuc", "sonuç", "konum", "header", "result", "you", "xxxx",

    "pop", "push", "replace", "goback", "goforward",
    "unknown", "pending", "fulfilled", "rejected", "failure", "failed",
    "idle", "ready", "init", "initial", "done", "retry", "abort", "aborted",
    "start", "started", "stop", "stopped", "pause", "paused", "resume",
    "open", "opened", "closed", "empty", "full", "min", "max", "auto", "manual",
    "sync", "async", "true", "false", "yes", "no", "on", "off", "up", "down",
    "left", "right", "top", "bottom", "center", "begin", "end", "middle",
    "asc", "desc", "ascending", "descending", "enabled", "disabled",
    "connect", "connected", "disconnect", "disconnected", "online", "offline",

    "save", "delete", "cancel", "close", "add", "edit", "update", "insert",
    "skip", "next", "previous", "prev", "get", "post", "put", "patch",
    "all", "app", "default", "success", "warning", "info", "error",
    "loading", "loaded", "idle", "active", "inactive", "yes", "no", "ok",
    "cancel", "confirm", "submit", "reset", "clear", "apply", "search",
    "notifications", "contact", "user", "admin", "login", "logout",
    "register", "signup", "signin", "profile", "settings", "dashboard",
    "block", "route", "iterator", "module", "image", "logo", "favicon",
    "fake", "new", "order", "payment", "balance", "currency", "global",
})

_IANA_TZ = re.compile(
    r"^(?:Africa|America|Antarctica|Arctic|Asia|Atlantic|Australia|Brazil|Canada|Chile|"
    r"Etc|Europe|Indian|Mexico|Pacific|US)/[A-Za-z]", re.I)

_PASCAL_FP = re.compile(
    r"^HTTP/\d"
    r"|^(?:Mozilla|Chrome|Chromium|Safari|Firefox|Edge|Edg|OPR|Opera|"
    r"AppleWebKit|Gecko|Version|Mobile|Trident|KHTML)/\d")

_PDFLIB_API_METHOD = frozenset({

    "pdfobject", "ttffont", "addjs", "addsvgasimage", "autoprint",
    "processdatabyfilters", "processrgba", "puttotalpages",
    "setlinedash", "setlinedashpattern", "viewerpreferences",
    "getcoordinatestring", "getlineheightfactor", "setlineheightfactor",

    "hasownproperty", "push", "pop", "shift", "unshift", "foreach", "tounit",

})

_DATA_DISPLAY_KEY = frozenset({
    "value", "children", "label", "title", "text", "name", "placeholder",
    "option", "tooltip", "caption", "description", "content", "message",
    "alt", "displayname", "heading", "header", "footer", "subtitle", "hint",
})

def _looks_like_ui_label(value):
    if not value:
        return False
    vlower = value.lower()
    return vlower in _UI_LABEL_LOWERCASE

_ROUTEY_ROOTS = frozenset({
    "admin", "user", "users", "order", "orders", "payment", "payments", "paymentmethod",
    "balance", "login", "logout", "register", "signup", "signin", "profile", "settings",
    "dashboard", "product", "products", "contact", "notifications", "marketplace",
    "partners", "partnership", "stock", "wallet", "merchant", "transfer",
    "campaign", "campaigns", "company", "companies", "email", "emails", "mail",
    "message", "messages", "fraud", "invoice", "invoices", "report", "reports",
    "account", "accounts", "ticket", "tickets", "customer", "customers",
})

_CONST_REF_EXEMPT = _ROUTEY_ROOTS | frozenset({
    "delete", "create", "update", "get", "list", "remove", "add", "edit", "fetch",
    "save", "approve", "reject", "detail", "details", "search", "query",
    "set", "find", "count", "upsert", "patch", "export", "import", "verify",
})

def _is_pure_label_value(value):
    if not value:
        return False
    segs = [s for s in value.split("/") if s]
    if not segs:
        return False
    for s in segs:
        sl = s.lower()
        if sl in _ROUTEY_ROOTS:
            return False
        if sl not in _UI_LABEL_LOWERCASE and s not in _FRAMEWORK_TYPES:
            return False
    return True

_ROUTE_KEY_HINT = re.compile(
    r"(?:^|_)"
    r"(?:url|path|endpoint|route|api|href|link|action|fetch|redirect|"
    r"resource|target|controller|module|method|request)"
    r"(?:$|_|[A-Z])"
    r"|"
    r"(?:url|path|endpoint|route|action|api|href|link|redirect)$",
    re.IGNORECASE,
)

def _key_signals_route(key_name):
    if not key_name:
        return False
    return bool(_ROUTE_KEY_HINT.search(key_name))

def _is_framework_type(value):
    if not value:
        return True
    stem = value.split("/", 1)[0]
    return stem in _FRAMEWORK_TYPES

def _score_confidence(pattern, url, is_absolute, has_api_shape):
    if is_absolute and has_api_shape:
        return "high"
    if is_absolute:
        return "medium"
    if pattern in ("var_concat", "template_literal") and has_api_shape:
        return "medium"
    return "low"

def _join_url(base, endpoint):
    if not base:
        return endpoint or ""
    if not endpoint:
        return base
    ep = endpoint.strip()
    if re.match(r"^(?:https?|wss?|ftp)://", ep, re.I):
        return ep
    if ep.startswith("//"):
        return ep if ep.strip("/") else ""
    if ep[:1] in ("?", "#"):
        return base.rstrip("/") + ep

    _cut = len(ep)
    for _ch in "?#":
        _i = ep.find(_ch)
        if _i >= 0:
            _cut = min(_cut, _i)
    ep_path, ep_rest = ep[:_cut], ep[_cut:]
    try:
        bp = _urlparse(base)
        origin = (bp.scheme + "://" + bp.netloc) if (bp.scheme and bp.netloc) else ""
        b_path = bp.path or ""
    except Exception:
        origin, b_path = "", ""
    if not origin:
        _base_abs = base.startswith("/")
        _b_segs = [s for s in b_path.split("/") if s]
        _e_segs = [s for s in ep_path.split("/") if s]
        _ov = 0
        for _k in range(min(len(_b_segs), len(_e_segs)), 0, -1):
            if [x.lower() for x in _b_segs[-_k:]] == [x.lower() for x in _e_segs[:_k]]:
                _ov = _k
                break
        _merged = "/".join(_b_segs + _e_segs[_ov:])
        return ("/" if _base_abs else "") + _merged + ep_rest
    b_segs = [s for s in b_path.split("/") if s]
    e_segs = [s for s in ep_path.split("/") if s]
    ov = 0
    for k in range(min(len(b_segs), len(e_segs)), 0, -1):
        if [x.lower() for x in b_segs[-k:]] == [x.lower() for x in e_segs[:k]]:
            ov = k
            break
    merged = "/" + "/".join(b_segs + e_segs[ov:])
    return origin + merged + ep_rest

def _clean_hint(text, max_len=60):
    text = " ".join(text.split())
    if len(text) > max_len:
            text = text[:max_len - 3] + "..."
    return text

_CONCAT_ANCHOR = re.compile(r"""(['"])((?:https?://[^'"`\s\\]{4,160}|/[^'"`\s\\]{0,160}?))\1\s*\.concat\s*\(""")

def _split_call_args(s, i):
    n = len(s); depth = 1; cur = ""; args = []
    while i < n and depth > 0:
        c = s[i]
        if c in "\"'":
            q = c; cur += c; i += 1
            while i < n:
                if s[i] == "\\" and i + 1 < n:
                    cur += s[i:i + 2]; i += 2; continue
                cur += s[i]
                if s[i] == q:
                    i += 1; break
                i += 1
            continue
        if c == "`":
            cur += c; i += 1
            while i < n and s[i] != "`":
                cur += s[i]; i += 1
            if i < n:
                cur += "`"; i += 1
            continue
        if c in "([{":
            depth += 1; cur += c; i += 1; continue
        if c in ")]}":
            depth -= 1
            if depth == 0:
                i += 1; break
            cur += c; i += 1; continue
        if c == "," and depth == 1:
            args.append(cur); cur = ""; i += 1; continue
        cur += c; i += 1
    if cur.strip() or args:
        args.append(cur)
    return args, i

def _classify_concat_arg(a):
    a = a.strip()
    if not a:
        return (None, None)
    if len(a) >= 2 and a[0] in "\"'" and a[-1] == a[0]:
        q = a[0]; inner = a[1:-1]
        if re.search(r"(?<!\\)" + re.escape(q), inner):
            return (None, None)
        inner = inner.replace("\\/", "/").replace('\\"', '"').replace("\\'", "'")
        return ("str", inner)
    m = re.match(r"^([A-Za-z_$][\w$]{0,30})", a)
    return ("var", m.group(1) if m else "x")

def _reconstruct_concat_paths(blob):
    out = []
    for m in _CONCAT_ANCHOR.finditer(blob):
        prefix = m.group(2)
        if not re.search(r"[A-Za-z]", prefix):
            continue
        path = prefix; named = prefix
        i = m.end()
        ok = False; total_args = 0
        for _ in range(8):
            seg, j = _split_call_args(blob, i)
            if not seg:
                break
            for raw in seg:
                kind, val = _classify_concat_arg(raw)
                if kind is None:
                    continue
                total_args += 1
                if total_args > 24:
                    break
                if kind == "str":
                    path += val; named += val
                else:
                    path += "{}"; named += "{" + val + "}"
            ok = True
            mm = re.match(r"\s*\.concat\s*\(", blob[j:j + 40])
            if mm:
                i = j + mm.end(); continue
            break
        if not ok or total_args < 1:
            continue
        path = path.split("\n", 1)[0].split("\r", 1)[0].strip()
        named = named.split("\n", 1)[0].split("\r", 1)[0].strip()
        if len(path) > 300 or len(path) < 3:
            continue
        if re.search(r'[<>"`\x00-\x1f\x7f]', path):
            continue
        path_part = path.split("?", 1)[0]
        seg_count = path_part.lstrip("/").count("/")
        if seg_count < 1 and "?" not in path and not _API_SHAPE.search(path):
            continue
        out.append((path, prefix, named))
    return out

_BASE_URL_DEF = re.compile(
    r"""
    \b                                          # kelime siniri (getBaseURL/xbaseURL FP engelle)
    (                                           # KEY ADI yakala (grup1) → classify_base_role
        # ── HTTP client config key'leri (build sonrasi KALIR — en değerli) ──
        baseURL | baseUrl | base_url            # axios (baseURL) + RTK Query/genel (baseUrl)
        | prefixUrl | prefix_url                # ky (prefixUrl)
        | basePath | base_path                  # OpenAPI/swagger codegen (basePath)
        | apiHost | apiUrl | apiBase | apiBaseUrl | apiEndpoint | apiRoot | apiPrefix
        | rootUrl | serverUrl | serviceUrl | gatewayUrl | hostUrl | backendUrl | baseApi
        # ── env var isimleri (runtime config / window.__ENV__'de kalanlar) ──
        # Framework prefix + API/BASE/BACKEND/URL/ENDPOINT içeren
        | (?:VITE|REACT_APP|NEXT_PUBLIC|NUXT_PUBLIC|VUE_APP|PUBLIC|GATSBY|EXPO_PUBLIC|NG_APP)
          _[A-Z0-9_]*(?:API|BASE|BACKEND|URL|ENDPOINT|HOST|GATEWAY|SERVER)[A-Z0-9_]*
        # ── generic uppercase constant'lar ──
        | API_URL | API_BASE | API_BASE_URL | API_ENDPOINT | API_HOST | API_ROOT | API_PREFIX
        | BASE_URL | BASE_API | BACKEND_URL | SERVER_URL | SERVICE_URL
        | GATEWAY_URL | ROOT_URL | HOST_URL
        | (?-i:API|BASE|BACKEND|GATEWAY|SERVER)     # n.d(t,{Z:()=>r});const r={API:"/gw/v2"}, used by other chunks
    )
    (?:['"])?
    \s*[:=]\s*
    (['"`])                                     # grup2 = tırnak
    (
        (?:https?://[^'"`\s]{4,120}
        | /[A-Za-z0-9_\-./%~]{1,80})           # grup3 = URL (/api/proxy gibi relative base)
    )
    \2
    """,
    re.VERBOSE | re.IGNORECASE
)

# "/shop/v2/", "/svc/api": a whole string that ends like this is a base URL, whatever holds it
_BASE_LITERAL = re.compile(r"""(["'`])(/(?:[\w\-]{1,30}/){0,3}(?:v\d{1,2}(?:\.\d)?|api|rest|bff)/?)\1""")

def _collect_base_urls(blob):
    _api = []
    _other = []
    seen = set()
    blob = readable(blob).replace("\\/", "/")      # PHP writes "https:\\/\\/api.example.com"
    for m in _BASE_URL_DEF.finditer(blob):
        key = m.group(1)
        b = m.group(3)

        if not b.startswith(("http", "/")):
            continue
        if _STATIC_ASSET.search(b) or _XML_NAMESPACE_HOST.search(b):
            continue
        if b in seen:
            continue
        seen.add(b)

        if classify_base_role(key, b) == "api":
            _api.append(b)
        else:
            _other.append(b)
    _literal = [m.group(2) for m in _BASE_LITERAL.finditer(blob)]
    return (_api + [b for b in dict.fromkeys(_literal) if b not in seen][:6] + _other)[:20]

def _sanitize_meta_field(text, max_len):
    if not text:
        return ""

    return text.replace("|", "%7C").replace("\n", "").replace("\r", "").replace("\x00", "")[:max_len]

_URL_MAX = 2000        # a cut address is a wrong address, and a cut file name no longer leads to its page

def _rest_of_call(blob, at, most=230):
    """What follows in the same call: fetch("/a"), x({method: "POST"}) says nothing about "/a"."""
    depth = 0
    for i, c in enumerate(blob[at:at + most]):
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth < 0:
                return blob[at:at + i]
    return blob[at:at + most]

def _extract_candidates_from_blob(blob, src_js):
    if not blob or len(blob) < 20:
        return []

    blob = readable(blob)
    seen_keys = set()
    candidates = []

    base_urls = _collect_base_urls(blob)

    _vars = JsEval(blob) if _CONCAT_PATTERN.search(blob) or _TEMPLATE_LITERAL.search(blob) else None

    def _url_var(name, pos):
        v = _vars.get(name, pos)
        if v and re.match(r"https?://[^'\"`\s]{4,200}$|/[A-Za-z0-9_\-./%~]{1,150}$", v) \
                and not _STATIC_ASSET.search(v) and not _XML_NAMESPACE_HOST.search(v):
            return v
        return None

    def _rel_var(name, pos):
        v = _vars.get(name, pos)
        if v and _REL_BASE_VALUE.match(v) and not _STATIC_ASSET.search(v):
            return v
        return None

    for m in _CONCAT_PATTERN.finditer(blob):
        var_name = m.group(1)
        endpoint_str = m.group(3)

        base = _url_var(var_name, m.start())
        if base:
            full = _join_url(base, endpoint_str)
            if _STATIC_ASSET.search(full):
                continue
            key = ("var_concat", full)
            if key in seen_keys:
                continue
            seen_keys.add(key)
            is_abs = full.startswith("http")
            has_api = bool(_API_SHAPE.search(full))
            conf = _score_confidence("var_concat", full, is_abs, has_api)
            hint = _clean_hint('%s + "%s"' % (var_name, endpoint_str))
            candidates.append((conf, "var_concat", full, hint))
            continue

        base = _rel_var(var_name, m.start())
        if base:
            rel_path = base.rstrip("/") + "/" + endpoint_str.lstrip("/") if endpoint_str.startswith("/") else base + endpoint_str
            if _STATIC_ASSET.search(rel_path):
                continue
            key = ("relative_base", rel_path)
            if key in seen_keys:
                continue
            seen_keys.add(key)

            has_api = bool(_API_SHAPE.search(rel_path))
            conf = "medium" if has_api else "low"
            hint = _clean_hint('%s + "%s" (manual: prepend baseURL)' % (var_name, endpoint_str))

            candidates.append((conf, "relative_base", "[relative] " + rel_path, hint))

    for m in _TEMPLATE_LITERAL.finditer(blob):
        var_name = m.group(1)
        path = m.group(2)
        tail = m.group(3) or ""
        base = _url_var(var_name, m.start())
        if not base:
            continue

        tail_norm = _TEMPLATE_PLACEHOLDER.sub("{}", tail)
        full_path = path + tail_norm

        full_path = full_path.split("\n", 1)[0].split("\r", 1)[0]
        if re.search(r"""[<>"'`\s\x00-\x1f]""", full_path):
            continue
        full = _join_url(base, full_path)
        if _STATIC_ASSET.search(full):
            continue
        key = ("template_literal", full)
        if key in seen_keys:
            continue
        seen_keys.add(key)
        is_abs = full.startswith("http")
        has_api = bool(_API_SHAPE.search(full))
        conf = _score_confidence("template_literal", full, is_abs, has_api)
        hint = _clean_hint('`${%s}%s%s`' % (var_name, path, tail_norm[:30]))
        candidates.append((conf, "template_literal", full, hint))

    for regex in (_HTTP_CALL_LITERAL, _HTTP_INSTANCE_CALL, _XHR_OPEN, _AXIOS_CONFIG):
        for m in regex.finditer(blob):
            url = m.group(2)
            if not url:
                continue

            if "${" in url:
                url = _TEMPLATE_PLACEHOLDER.sub("{}", url)
            if "{" in url:
                url = re.sub(r"\{[^{}]*\}", "{}", url)
            if "${" in url:        # nested template cut in half; the evaluator handles it
                continue
            if not re.search(r"[^\W_]", url):
                continue

            if _is_mime_type(url):
                continue
            if _STATIC_ASSET.search(url):
                continue

            if _XML_NAMESPACE_HOST.search(url):
                continue

            if len(url) < 3:
                continue
            key = ("http_call", url)
            if key in seen_keys:
                continue
            seen_keys.add(key)
            is_abs = url.startswith(("http", "ws"))
            has_api = bool(_API_SHAPE.search(url))

            if is_abs and has_api:
                conf = "high"
            else:
                conf = "medium"

            match_prefix = m.group(0)[:60].strip()
            _method_hint = "call"
            for verb in ("fetch", "axios.get", "axios.post", "axios.put", "axios.delete",
                         "axios.patch", "$fetch", "useFetch", "useSWR", "useQuery",
                         "useMutation", ".get(", ".post(", ".put(", ".delete(", ".patch("):
                if verb in match_prefix.lower() or verb in match_prefix:
                    _method_hint = verb.rstrip("(").lstrip(".")
                    break
            _head = m.group(0)[:m.start(2) - m.start()]
            _mt = re.search(r"(?i)open\s*\(\s*['\"](post|put|patch|delete)\b", _head) or (
                regex in (_HTTP_CALL_LITERAL, _AXIOS_CONFIG) and re.match(
                    r"(?i)(?:(?!fetch\s*\()[^;]){0,200}?\bmethod['\"]?\s*:\s*['\"](post|put|patch|delete)\b",
                    _rest_of_call(blob, m.end()))) or ("sendBeacon" in _head and re.match("(POST)", "POST"))
            if _mt:
                _method_hint += " method=" + _mt.group(1).upper()
            hint = _clean_hint(f"{_method_hint}: {url}")
            candidates.append((conf, "http_call", url, hint))

    for path, prefix, named in _reconstruct_concat_paths(blob):
        if _is_mime_type(path) or _STATIC_ASSET.search(path) or _XML_NAMESPACE_HOST.search(path):
            continue
        key = ("concat_path", path)
        if key in seen_keys:
            continue
        seen_keys.add(key)
        has_api = bool(_API_SHAPE.search(path))
        conf = "high" if has_api else "medium"
        hint = _clean_hint(f'concat: "{prefix}".concat(..) → {named}')
        candidates.append((conf, "concat_path", path, hint))

    for m in _WEBSOCKET_LITERAL.finditer(blob):

        url = m.group(2)
        if not url or len(url) < 3:
            continue
        if "${" in url:
            url = _TEMPLATE_PLACEHOLDER.sub("{}", url)
        if "{" in url:
            url = re.sub(r"\{[^{}]*\}", "{}", url)
        if _is_mime_type(url) or _STATIC_ASSET.search(url):
            continue
        if _XML_NAMESPACE_HOST.search(url):
            continue
        key = ("ws_call", url)
        if key in seen_keys:
            continue
        seen_keys.add(key)
        is_abs = url.startswith(("http", "ws"))
        has_api = bool(_API_SHAPE.search(url))
        conf = "high" if (is_abs and has_api) else "medium"

        head = m.group(0)[:60]
        _typ = "WebSocket" if "WebSocket" in head else \
               "EventSource" if "EventSource" in head else \
               "socket.io" if head.strip().startswith("io") else \
               "Worker" if "Worker" in head else "WS-like"
        hint = _clean_hint(f"{_typ}: {url}")
        candidates.append((conf, "ws_call", url, hint))

    for m in _TRPC_PROCEDURE.finditer(blob):
        proc_chain = m.group(1).replace(" ", "")
        method = m.group(2)

        endpoint_hint = f"/api/trpc/{proc_chain}"
        cand_display = f"[trpc] {endpoint_hint}"
        key = ("trpc_call", cand_display)
        if key in seen_keys:
            continue
        seen_keys.add(key)
        hint = _clean_hint(f"trpc.{proc_chain}.{method}() — try {endpoint_hint} or /trpc/{proc_chain}")
        candidates.append(("medium", "trpc_call", cand_display, hint))

    _trpc_vars = {m.group(1) for m in _TRPC_CLIENT_VAR.finditer(blob)} - {"trpc"}
    for _cv in _trpc_vars:
        _cv_re = re.compile(
            r"\b" + re.escape(_cv) + r"\s*\.\s*"
            r"([a-zA-Z_$][\w$]{0,30}(?:\s*\.\s*[a-zA-Z_$][\w$]{0,30}){0,4})"
            r"\s*\.\s*(useQuery|useMutation|useSubscription|useInfiniteQuery|query|mutate|subscribe)\s*\(")
        for m in _cv_re.finditer(blob):
            proc_chain = m.group(1).replace(" ", "")
            endpoint_hint = f"/api/trpc/{proc_chain}"
            cand_display = f"[trpc] {endpoint_hint}"
            key = ("trpc_call", cand_display)
            if key in seen_keys:
                continue
            seen_keys.add(key)
            hint = _clean_hint(f"{_cv}.{proc_chain}.{m.group(2)}() — try {endpoint_hint} or /trpc/{proc_chain}")
            candidates.append(("medium", "trpc_call", cand_display, hint))

    for m in _NEXT_SERVER_ACTION.finditer(blob):
        _aid = m.group(2)
        cand_display = f"[next-action] {_aid}"
        key = ("next_server_action", cand_display)
        if key in seen_keys:
            continue
        seen_keys.add(key)
        hint = _clean_hint(f"Next.js Server Action — POST route'a 'Next-Action: {_aid}' header'ı ile (auth/IDOR)")
        candidates.append(("low", "next_server_action", cand_display, hint))

    for m in _RTKQ_ENDPOINT.finditer(blob):
        path = re.sub(r"\$\{[^{}]*\}", "{}", m.group(1) or m.group(2) or m.group(3))
        key = ("relative_base", path)
        if path.startswith(("/", "{}", ".")) or "$" in path or not re.search(r"[A-Za-z]", path) or key in seen_keys:
            continue
        seen_keys.add(key)
        verb = (m.group(4) or "").upper()
        candidates.append(("medium", "relative_base", "[relative] " + path,
                           _clean_hint("RTK Query" + (" method=" + verb if verb not in ("", "GET") else ""))))

    for m in _RTKQ_BASE_URL.finditer(blob):
        base_url = m.group(2)
        if not base_url or _STATIC_ASSET.search(base_url) or _XML_NAMESPACE_HOST.search(base_url):
            continue

        key = ("rtkq_baseurl", base_url)
        if key in seen_keys:
            continue
        seen_keys.add(key)
        is_abs = base_url.startswith("http")
        has_api = bool(_API_SHAPE.search(base_url))
        conf = "medium" if (is_abs and has_api) else "low"
        hint = _clean_hint(f"RTK Query baseUrl: {base_url} — endpoints buna eklenir")
        candidates.append((conf, "rtkq_baseurl", base_url, hint))

    for regex, kind_default in [
        (_GRAPHQL_ENDPOINT, "GraphQL"),
        (_GRAPHQL_REQUEST_DIRECT, "graphql-request"),
    ]:
        for m in regex.finditer(blob):
            url = m.group(2)
            if not url or _STATIC_ASSET.search(url) or _XML_NAMESPACE_HOST.search(url):
                continue
            key = ("graphql", url)
            if key in seen_keys:
                continue
            seen_keys.add(key)
            is_abs = url.startswith("http")
            conf = "high" if is_abs else "medium"
            head = m.group(0)[:40]
            _typ = ("Apollo" if "Apollo" in head else
                    "urql/graphql-hooks" if "createClient" in head else
                    "graphql-request" if "GraphQLClient" in head else kind_default)
            hint = _clean_hint(f"{_typ}: {url}")
            candidates.append((conf, "graphql", url, hint))

    for m in _EMBER_STORE_CALL.finditer(blob):
        method = m.group(1)

        model = m.group(3)

        endpoint_hint = f"/{model}" + ("" if model.endswith("s") else "s")
        cand_display = f"[ember] {endpoint_hint}"
        key = ("ember_store", cand_display)
        if key in seen_keys:
            continue
        seen_keys.add(key)
        hint = _clean_hint(f"store.{method}('{model}') — try {endpoint_hint}")
        candidates.append(("low", "ember_store", cand_display, hint))

    for m in _HTTP_CALL_DOTTED.finditer(blob):
        dotted = m.group(1)
        if not dotted or "." not in dotted:
            continue

        last_seg = dotted.rsplit(".", 1)[1]
        if (last_seg in _JS_NATIVE_METHOD_TARGETS or last_seg in _JS_BUILTIN_METHODS) \
                and last_seg.lower() not in _CONST_REF_EXEMPT:
            continue

        cand_display = f"[dotted-ref] {dotted}"
        key = ("http_dotted", cand_display)
        if key in seen_keys:
            continue
        seen_keys.add(key)

        _method = "call"
        head = m.group(0)[:40]
        for v in ("fetch", "axios.get", "axios.post", "axios.put", "axios.delete",
                  "$fetch", ".get(", ".post(", ".put(", ".delete("):
            if v in head:
                _method = v.rstrip("(")
                break
        hint = _clean_hint(f"{_method}({dotted}) — manual: constant table grep")
        candidates.append(("low", "http_dotted", cand_display, hint))

    for m in _CONST_API_TABLE_REF.finditer(blob):
        root = m.group(1)
        table = m.group(2)
        dotted_ep = m.group(3)
        last_seg = dotted_ep.split(".")[-1]

        if len(last_seg) < 2:
            continue

        if _is_framework_type(last_seg) and last_seg.lower() not in _CONST_REF_EXEMPT:
            continue

        if ((last_seg in _JS_NATIVE_METHOD_TARGETS or last_seg in _JS_BUILTIN_METHODS
                or last_seg.lower() in _PDFLIB_API_METHOD)
                and last_seg.lower() not in _CONST_REF_EXEMPT):
            continue
        full_ref = f"{root}.{table}.{dotted_ep}"

        cand_display = f"[const-ref] {dotted_ep}"
        key = ("const_ref", cand_display)
        if key in seen_keys:
            continue
        seen_keys.add(key)

        _parent = dotted_ep.split(".")[-2] if "." in dotted_ep else table
        hint = _clean_hint(t(f"{full_ref} — grep '{last_seg}:' ({_parent} objesi içinde)", f"{full_ref} — grep '{last_seg}:' (inside {_parent} object)"))
        candidates.append(("low", "const_ref", cand_display, hint))

    for m in _PASCAL_ROUTE.finditer(blob):
        key_name = m.group(1)
        value = m.group(3)

        if _STATIC_ASSET.search(value):
            continue

        if _is_mime_type(value):
            continue

        if _IANA_TZ.match(value):
            continue

        if _PASCAL_FP.match(value):
            continue

        if (key_name and key_name.lower() in _DATA_DISPLAY_KEY
                and not _key_signals_route(key_name) and "/" in value):
            _dsegs = [s for s in value.split("/") if s]
            if _dsegs and all(s[:1].isupper() for s in _dsegs):
                continue

        has_slash = "/" in value
        key_hint = _key_signals_route(key_name)
        if key_name[:1].isupper() and not (key_hint and has_slash):
            continue
        stem = value.split("/", 1)[0]

        double_signal = has_slash and key_hint
        if not double_signal:

            if _is_pure_label_value(value):
                continue

        long_mixed = (len(value) > 20 and
                      any(c.isupper() for c in value[1:]) and
                      any(c.islower() for c in value) and
                      any(c.isdigit() for c in value))
        if not (has_slash or key_hint or long_mixed):
            continue

        key = ("pascal_route", value)
        if key in seen_keys:
            continue
        seen_keys.add(key)

        if key_hint and has_slash:
            conf = "medium"
        elif key_hint:
            conf = "medium"
        else:
            conf = "low"
        hint = _clean_hint('%s: "%s"' % (key_name, value))
        candidates.append((conf, "pascal_route", value, hint))

    candidates = [c for c in candidates
                  if not _DOC_INTERNAL_PATH.search(re.sub(r"^\[[^\]]+\]\s+", "", c[2]))]

    _sb_tables = set(m.group(1) for m in _SUPABASE_FROM.finditer(blob))
    _sb_storage = set(m.group(1) for m in _SUPABASE_STORAGE.finditer(blob))
    _sb_funcs = set(m.group(1) for m in _SUPABASE_FUNC.finditer(blob))
    _is_supabase = bool(_SUPABASE_CTX.search(blob)) or bool(_sb_storage or _sb_funcs)
    if _is_supabase:
        for _tbl in sorted(_sb_tables):
            _k = ("supabase_table", _tbl)
            if _k not in seen_keys:
                seen_keys.add(_k)
                _h = _clean_hint(f"Supabase tablo → /rest/v1/{_tbl} (RLS: anon okuma/yazma test et, IDOR)")
                candidates.append(("medium", "supabase_table", "[supabase] /rest/v1/" + _tbl, _h))
        for _m in _SUPABASE_RPC.finditer(blob):
            _fn = _m.group(1)
            _k = ("supabase_rpc", _fn)
            if _k not in seen_keys:
                seen_keys.add(_k)
                _h = _clean_hint(t(f"Supabase RPC → POST /rest/v1/rpc/{_fn} (anon çağrılabilir mi? admin fonksiyon)", f"Supabase RPC → POST /rest/v1/rpc/{_fn} (anon-invocable? admin function)"))
                candidates.append(("medium", "supabase_rpc", "[supabase-rpc] /rest/v1/rpc/" + _fn, _h))
        for _bkt in sorted(_sb_storage):
            _k = ("supabase_table", "storage:" + _bkt)
            if _k not in seen_keys:
                seen_keys.add(_k)
                _h = _clean_hint(t(f"Supabase Storage bucket → /storage/v1/object/list/{_bkt} (public/anon erişim test et)",
                                   f"Supabase Storage bucket → /storage/v1/object/list/{_bkt} (test public/anon access)"))
                candidates.append(("medium", "supabase_table", "[supabase-storage] /storage/v1/object/list/" + _bkt, _h))
        for _fn in sorted(_sb_funcs):
            _k = ("supabase_rpc", "func:" + _fn)
            if _k not in seen_keys:
                seen_keys.add(_k)
                _h = _clean_hint(t(f"Supabase Edge Function → POST /functions/v1/{_fn} (anon çağrılabilir mi?)",
                                   f"Supabase Edge Function → POST /functions/v1/{_fn} (anon-invocable?)"))
                candidates.append(("medium", "supabase_rpc", "[supabase-fn] /functions/v1/" + _fn, _h))

    _is_firestore = bool(_FIRESTORE_CTX.search(blob))
    _fs_cols = set()
    if _is_firestore:
        for _m in _FIRESTORE_MODULAR.finditer(blob):
            _fs_cols.add(_m.group(1))
        for _m in _FIRESTORE_NS.finditer(blob):
            _fs_cols.add(_m.group(1))
        for _col in sorted(_fs_cols):

            if len(_col) < 2 or (_looks_like_ui_label(_col) and _col.lower() not in _CONST_REF_EXEMPT):
                continue
            _k = ("firestore_collection", _col)
            if _k not in seen_keys:
                seen_keys.add(_k)
                _h = _clean_hint(f"Firestore collection → /v1/projects/<proj>/databases/(default)/"
                                 f"documents/{_col} (Security Rules: anon okuma test et)")
                candidates.append(("medium", "firestore_collection", "[firestore] " + _col, _h))
        for _m in _FIREBASE_CALLABLE.finditer(blob):
            _fn = _m.group(1)
            if len(_fn) < 2 or (_looks_like_ui_label(_fn) and _fn.lower() not in _CONST_REF_EXEMPT):
                continue
            _k = ("firestore_collection", "callable:" + _fn)
            if _k not in seen_keys:
                seen_keys.add(_k)
                _h = _clean_hint(t(f"Firebase Cloud Function (callable) → {_fn} (anon çağrılabilir mi?)",
                                   f"Firebase Cloud Function (callable) → {_fn} (anon-invocable?)"))
                candidates.append(("medium", "firestore_collection", "[firebase-callable] " + _fn, _h))

    if base_urls:
        _bhint = t("olası kök: ", "possible root: ") + ", ".join(base_urls[:2])
        patched = []
        for conf, pat, url, hint in candidates:

            if (pat in ("pascal_route", "relative_base", "const_ref", "http_dotted")
                    and not url.startswith(("http://", "https://"))):
                hint = _clean_hint(f"{hint} · {_bhint}", max_len=110)
            patched.append((conf, pat, url, hint))
        candidates = patched

    return candidates

def _fetch_js(url, timeout=15, js_store=None):
    try:
        if js_store is not None:
            c = js_store.get(url)
            if c:
                return c
        return get_text(url, timeout=timeout, retries=1, max_bytes=8_000_000, use_cache=True)
    except Exception:
        return None

def analyze_deep_js(datastore, progress, threads=10, verify_max=None, js_store=None, fetch_throttle=0.0):
    pname = "deep_js"
    try:
        progress.start(pname, t("Deep JS analizi (manuel review adaylari)",
                                 "Deep JS analysis (manual review candidates)"))
    except Exception:
        pass

    js_urls = set()
    try:
        for v in datastore.get_values("meta"):
            if v.startswith("js_file="):
                url = v.split("=", 1)[1]
                if url.startswith(("http://", "https://")):
                    js_urls.add(url)
    except Exception:
        pass

    if not js_urls:
        try:
            progress.finish(pname, "skipped",
                            t("JS dosyasi yok", "no JS files"))
        except Exception:
            pass
        return {"candidates": 0, "high": 0, "medium": 0, "low": 0}

    js_urls = sorted(js_urls)

    found = []
    found_routes = []
    api_bases = {}
    lock = threading.Lock()

    _host_delay = {}
    _thr_lock = threading.Lock()
    _throttle_max = float(fetch_throttle) if (fetch_throttle and fetch_throttle > 0) else 0.0

    def _host_of_url(u):
        try:
            from urllib.parse import urlsplit as _us
            return (_us(u).hostname or "").lower()
        except Exception:
            return u

    def _process(js_url):
        if skip_requested():
            return
        if _throttle_max > 0:
            import time as _tt, random as _rnd
            _h = _host_of_url(js_url)
            with _thr_lock:
                _d = _host_delay.get(_h, 0.0)
            if _d > 0:
                _tt.sleep(_d + _rnd.uniform(0, _d * 0.25))
        blob = _fetch_js(js_url, js_store=js_store)
        if _throttle_max > 0:
            _h = _host_of_url(js_url)
            with _thr_lock:
                if blob:
                    _host_delay[_h] = max(0.0, _host_delay.get(_h, 0.0) - 0.05)
                else:
                    _host_delay[_h] = min(_throttle_max, _host_delay.get(_h, 0.0) * 2 + 0.1)
        if not blob:
            return
        cands = _extract_candidates_from_blob(blob, js_url)
        bases = _collect_base_urls(blob)
        try:
            routes = _extract_spa_routes(readable(blob), js_url)
        except Exception:
            routes = []
        with lock:
            if cands:
                for conf, pat, url_or_path, hint in cands:
                    found.append((conf, pat, js_url, url_or_path, hint))
            for _rp, _fw in routes:
                found_routes.append((_rp, js_url, _fw))
            for b in bases:
                api_bases.setdefault((b, _host_of_url(js_url)), js_url)     # two sites may have the same "/api/v2"

    workers = max(2, min(threads, len(js_urls)))
    reset_skip()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for _f in as_completed([pool.submit(_process, u) for u in js_urls]):
            try:
                _f.result()
            except Exception:
                log_exception("deep_js: a file could not be analysed")

    seen = {}
    deduped = []
    for conf, pat, src, url_or_path, hint in found:
        # The same relative path in the JS of two hosts is two endpoints (5 hosts at most).
        _hosts = seen.setdefault((pat, url_or_path), set())
        _h = "" if url_or_path.startswith(("http", "//")) else _host_of_url(src)
        if _h in _hosts or len(_hosts) >= 5:
            continue
        _hosts.add(_h)
        deduped.append((conf, pat, src, url_or_path, hint))

    _conf_rank = {"high": 0, "medium": 1, "low": 2}
    deduped.sort(key=lambda x: (_conf_rank.get(x[0], 3), x[1], x[3]))

    def _cand_is_ext(_uop):
        _c = ("https:" + _uop) if _uop.startswith("//") else re.sub(r"^ws(s?)://", r"http\1://", _uop)
        if _c.startswith(("http://", "https://")):
            try:
                _h = (_urlparse(_c).hostname or "").lower().rstrip(".")
                return not (datastore._host_in_scope(_h) if _h else False)
            except Exception:
                return True
        return False

    if verify_max and verify_max > 0:
        _in_cands = [c for c in deduped if not _cand_is_ext(c[3])]
        _ext_cands = [c for c in deduped if _cand_is_ext(c[3])]
        if len(_in_cands) > verify_max:
            progress.warn(t(f"Deep JS: {len(_in_cands)} adaydan {verify_max} tanesi tutuldu (--deep-js-max; 0 = hepsi)",
                            f"Deep JS: kept {verify_max} of {len(_in_cands)} candidates (--deep-js-max; 0 = all)"))
            _in_cands = _in_cands[:verify_max]
        deduped = _in_cands + _ext_cands

    counts = {"high": 0, "medium": 0, "low": 0}
    _ext_cand = 0
    for conf, pat, src, url_or_path, hint in deduped:

        if _cand_is_ext(url_or_path):
            try:
                if datastore.add("meta", "js_external=1|" + _sanitize_meta_field(src, _URL_MAX)
                                 + "|" + _sanitize_meta_field(url_or_path, _URL_MAX), pname) is True:
                    _ext_cand += 1
            except Exception:
                pass
            continue
        safe_src = _sanitize_meta_field(src, _URL_MAX)
        safe_url = _sanitize_meta_field(url_or_path, _URL_MAX)
        safe_hint = _sanitize_meta_field(hint, 100)
        meta_val = "js_candidate=" + conf + "|" + pat + "|" + safe_src + "|" + safe_url + "|" + safe_hint
        try:
            datastore.add("meta", meta_val, pname)
            counts[conf] = counts.get(conf, 0) + 1
        except Exception:
            pass

    _ext_bases = 0
    for (base, _), src in sorted(api_bases.items()):
        safe_b = _sanitize_meta_field(base, _URL_MAX)
        safe_s = _sanitize_meta_field(src, _URL_MAX)

        if base.startswith(("http://", "https://")):
            try:
                _bh = (_urlparse(base).hostname or "").lower().rstrip(".")
                _in_scope = datastore._host_in_scope(_bh) if _bh else False
            except Exception:
                _in_scope = False

            if not _in_scope:

                try:
                    if datastore.add("meta", "js_external=1|" + safe_s + "|" + safe_b, pname) is True:
                        _ext_bases += 1
                except Exception:
                    pass
                continue
        try:
            datastore.add("meta", "js_apibase=" + safe_b + "|" + safe_s, pname)
        except Exception:
            pass

    _route_seen = {}
    _route_n = 0
    for _rp, _src, _fw in found_routes:         # the same route on two sites is two pages (5 hosts at most)
        _on, _h = _route_seen.setdefault(_rp, set()), _host_of_url(_src)
        if _h in _on or len(_on) >= 5:
            continue
        _on.add(_h)
        try:
            if datastore.add("meta", "js_route=" + _sanitize_meta_field(_rp, 120) + "|"
                             + _sanitize_meta_field(_src, _URL_MAX) + "|"
                             + _sanitize_meta_field(_fw, 30), pname) is True:
                _route_n += 1
        except Exception:
            pass

    _real_cand = counts.get("high", 0) + counts.get("medium", 0) + counts.get("low", 0)
    _ext_total = _ext_cand + _ext_bases
    _ext_tr = (" · %d dış ref" % _ext_total) if _ext_total else ""
    _ext_en = (" · %d external" % _ext_total) if _ext_total else ""
    _base_tr = (" · %d baseURL" % len(api_bases)) if api_bases else ""
    try:
        progress.finish(pname, "done" if _real_cand else "empty",
                        t("%d aday (%d yuksek, %d orta, %d dusuk)%s%s" % (
                            _real_cand, counts.get("high", 0),
                            counts.get("medium", 0), counts.get("low", 0), _ext_tr, _base_tr),
                          "%d candidates (%d high, %d medium, %d low)%s%s" % (
                            _real_cand, counts.get("high", 0),
                            counts.get("medium", 0), counts.get("low", 0), _ext_en, _base_tr)))
    except Exception:
        pass

    return {"candidates": _real_cand, "external": _ext_total,
            "baseurls": len(api_bases), **counts}
