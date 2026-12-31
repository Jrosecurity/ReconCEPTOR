
import re
import ipaddress
import hashlib
from urllib.parse import urlsplit, parse_qsl, urlencode, urlunsplit

class NormalizeError(Exception):
    pass

def safe_urlparse(url):
    from urllib.parse import urlparse as _urlparse
    try:
        return _urlparse(url)
    except Exception:
        return _urlparse("")

def safe_urljoin(base, url):
    from urllib.parse import urljoin as _urljoin
    try:
        return _urljoin(base or "", url or "")
    except Exception:
        return ""

_SRC_LABEL = re.compile(r"^\[dyn\] | \((?:inline|json|source)\)$")

def _bare_url(url):
    """JS sources are labelled "https://h (inline)"; without the slash the label would become part of the host."""
    return _SRC_LABEL.sub("", url) if url[-1:] == ")" or url[:1] == "[" else url

def safe_host(url):
    if not url or not isinstance(url, str):
        return ""
    url = _bare_url(url)
    try:
        h = safe_urlparse(url if "//" in url else "//" + url).hostname
    except ValueError:
        return ""
    return (h or "").lower().rstrip(".")

def safe_host_port(url, default_scheme="https"):
    if not url or not isinstance(url, str):
        return "", (443 if default_scheme == "https" else 80)
    url = _bare_url(url)
    pr = safe_urlparse(url if "//" in url else "//" + url)
    scheme = (pr.scheme or default_scheme).lower()
    try:
        host = (pr.hostname or "").lower().rstrip(".")
        port = pr.port
    except ValueError:
        host, port = "", None
    if port is None:
        port = 443 if scheme == "https" else 80
    return host, port

def safe_netloc(url, default_scheme="https"):
    if not url or not isinstance(url, str):
        return ""
    url = _bare_url(url)
    pr = safe_urlparse(url if "//" in url else "//" + url)
    scheme = (pr.scheme or default_scheme).lower()
    try:
        host = (pr.hostname or "").lower().rstrip(".")
        port = pr.port
    except ValueError:
        return ""
    if not host:
        return ""
    hb = f"[{host}]" if ":" in host else host
    std = 443 if scheme == "https" else 80
    return f"{hb}:{port}" if (port and port != std) else hb

def origin_of(url):
    """'https://h', 'https://h:8443' or 'http://h:8080' ('' if not an http(s) URL)."""
    url = _bare_url(url or "")
    scheme = (safe_urlparse(url).scheme or "").lower()
    if scheme not in ("http", "https"):
        return ""
    net = safe_netloc(url, scheme)
    return f"{scheme}://{net}" if net else ""

def source_target(src):
    """Probe target for paths found in a JS file: 'host', 'host:8443' or 'http://host:8080'."""
    src = (src or "").strip()
    o = origin_of(src[6:] if src.startswith("[dyn] ") else src)
    return o[8:] if o.startswith("https://") else o

def source_file(src):
    """The address of the file in the source of a finding: "[dyn] https://h/a.js (source)"."""
    return re.sub(r"^\[dyn\] | \((?:inline|json|source)\)$", "", (src or "").strip())

def page_origins(meta_values):
    """{JS file: [origin of the pages that load it]}, only where that is not simply the host of the file.

    A browser resolves fetch("/users") against the page, not against the script: a file on cdn.x.com that
    panel.x.com loads talks to panel.x.com, and the same bundle on two sites talks to two servers.
    """
    out = {}
    for v in meta_values:
        if v.startswith("js_page="):
            f, _, o = v[len("js_page="):].partition("|")
        elif v.startswith("browser_request=GET|"):          # --headless: the browser saw which page loads the file
            f, _, o = v.split("|", 1)[1].partition("|")
            f, o = source_file(f), origin_of(o)
            if not re.search(r"\.m?js(?:\?|$)", f):
                continue
        else:
            continue
        if o and o not in out.setdefault(f, []) and len(out[f]) < 5:
            out[f].append(o)
    return {f: os for f, os in out.items() if os != [origin_of(f)]}

def http_only_hosts(meta_values):
    """host[:port] values the JS referenced with http:// and never with https://.

    js_live/js_candidate records store no scheme; consumers that send requests use this
    instead of assuming https.
    """
    seen = {"http": set(), "https": set()}
    for v in meta_values:
        if v.startswith("js_endpoint="):
            o = origin_of(v.rsplit("|", 1)[-1])
            if o:
                sch, net = o.split("://", 1)
                seen[sch].add(net)
    return seen["http"] - seen["https"]

def plain_http_hosts(datastore):
    """Hosts to be asked with http://: only that answered, or the JS never names them with https."""
    bases = getattr(datastore, "host_bases", {})
    named = {h for h in http_only_hosts(datastore.get_values("meta")) if not bases.get(h, "").startswith("https:")}
    return named | {h for h, b in bases.items() if b.startswith("http:")}

def normalize(data_type: str, value: str) -> str:
    if not value or not isinstance(value, str):
        raise NormalizeError(f"Boş veya geçersiz değer: {repr(value)}")
    value = value.strip()
    if not value:
        raise NormalizeError("Boşluktan ibaret değer")
    dispatch = {
        "subdomain": _normalize_subdomain, "url": _normalize_url,
        "port": _normalize_port, "ip": _normalize_ip,
        "technology": _normalize_technology, "secret": _normalize_secret,
        "parameter": _normalize_parameter, "email": _normalize_email,
        "meta": _normalize_meta,
    }
    fn = dispatch.get(data_type)
    if not fn:
        raise NormalizeError(f"Bilinmeyen veri tipi: {data_type}")
    try:
        return fn(value)
    except NormalizeError:
        raise
    except Exception as e:
        raise NormalizeError(f"Normalize hatası [{data_type}] {repr(value)}: {e}")

def _normalize_subdomain(value: str) -> str:
    value = re.sub(r"^https?://", "", value, flags=re.IGNORECASE)
    value = value.split("/")[0].split("?")[0].split("#")[0].split(":")[0]
    value = value.lower().rstrip(".").lstrip("*.")
    if not value:
        raise NormalizeError("Subdomain boş")
    if ".." in value or value.startswith(".") or value.endswith("."):
        raise NormalizeError(f"Geçersiz nokta dizilimi: {value}")

    labels = value.split(".")
    if len(labels) < 2:
        raise NormalizeError(f"Tek etiketli host: {value}")
    for lbl in labels:

        if not re.match(r"^(?![-_])[a-z0-9_-]{1,63}(?<!-)$", lbl):
            raise NormalizeError(f"Geçersiz etiket: {lbl!r} ({value})")
    return value

_CODE_ESC = re.compile(r"(?:\\|%5C)+(?:u00([0-9a-f]{2})|(/))", re.I)
_CODE_ROOT = re.compile(r"^(https?://[^/?#]+)/(?:[^?#]*/)?(?=(?:\\|%5C)+(?:u002f|/)[^/\\%])", re.I)     # h/en/\/api\/x: joined to the page by mistake
_CODE_END = re.compile(r"(?:\\|%5C)+$", re.I)

def _unescape_code(url):
    """Crawlers cut addresses out of JSON inside of scripts: "https:\\/\\/h\\/en?a=1\\u0026b=2\\" is https://h/en?a=1&b=2"""
    if "\\" not in url and "%5c" not in url.lower():
        return url
    def char(m):
        c = "/" if m.group(2) else chr(int(m.group(1), 16))
        return c if c in "/&=?-_.:+%#" else m.group(0)
    url = _CODE_ESC.sub(char, _CODE_ROOT.sub(r"\1", url))
    rest = _CODE_END.sub("", url)
    in_value = "?" in rest and re.search(r"\\|%5C|(?:=|%3A|:)$", rest.partition("?")[2], re.I)       # ?dir=C:\ is meant so
    return url if in_value else rest

def _normalize_url(value: str) -> str:
    import posixpath

    value = _unescape_code(value)
    if value.startswith("//"):
        value = "https:" + value
    elif not value.lower().startswith(("http://", "https://")):
        value = "https://" + value
    parts = urlsplit(value)

    scheme = parts.scheme.lower()
    netloc = parts.netloc.lower()
    netloc = netloc.removesuffix(":443" if scheme == "https" else ":80")       # the same address, written twice
    path = parts.path or "/"

    path = posixpath.normpath(path)
    if value.rstrip("/").endswith(path) and value.endswith("/") and path != "/":
        pass
    path = re.sub(r"/{2,}", "/", path)
    if path != "/":
        path = path.rstrip("/")

    q = [x for x in parse_qsl(parts.query, keep_blank_values=True) if not x[0].startswith("__cf_chl_")]     # Cloudflare's check: new each time
    query = urlencode(sorted(q), doseq=True)
    out = urlunsplit((scheme, netloc, path, query, ""))
    if not out:
        raise NormalizeError(f"URL normalize edilemedi: {value}")
    return out

def _normalize_port(value: str) -> str:
    digits = re.sub(r"[^0-9]", "", value.split("/")[0])
    if not digits:
        raise NormalizeError("Port boş")
    port = int(digits)
    if not (1 <= port <= 65535):
        raise NormalizeError(f"Geçersiz port: {port}")
    return str(port)

def _normalize_ip(value: str) -> str:
    value = value.strip()
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        raise NormalizeError(f"Geçersiz IP: {value}")

def _normalize_technology(value: str) -> str:
    value = re.sub(r"\s+", " ", value.strip())
    if not value:
        raise NormalizeError("Teknoloji boş")
    return value[:120]

def _normalize_secret(value: str) -> str:
    if ":" in value:
        label, raw = value.split(":", 1)
        label = label.strip() or "secret"
    else:
        label, raw = "secret", value
    raw = raw.strip()
    if len(raw) < 6:
        raise NormalizeError("Secret çok kısa, muhtemelen false positive")
    return f"{label} = {raw}"

def _normalize_parameter(value: str) -> str:
    value = value.lstrip("?&").split("=")[0].lower().strip()
    if not value:
        raise NormalizeError("Parametre boş")
    if not re.match(r"^[a-z0-9_\-\[\]\.]+$", value):
        raise NormalizeError(f"Geçersiz parametre: {value}")
    if len(value) > 60:
        raise NormalizeError("Parametre fazla uzun")
    return value

def _normalize_email(value: str) -> str:
    value = value.lower().strip()
    if not re.match(r"^[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}$", value):
        raise NormalizeError(f"Geçersiz email: {value}")
    return value

def _normalize_meta(value: str) -> str:
    value = value.strip()
    if not value:
        raise NormalizeError("Meta değer boş")

    return value[:4000]
