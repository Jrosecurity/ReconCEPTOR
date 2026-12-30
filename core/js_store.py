
import os
import re
import gzip
import zlib
import ipaddress
from urllib.parse import urlsplit, parse_qsl, urlencode, urlunsplit

def _is_meta_ssrf_host(h):
    h = (h or "").lower().strip().strip("[]").rstrip(".")
    if not h:
        return False
    if h in ("metadata.google.internal", "metadata", "metadata.goog"):
        return True
    try:
        ip = ipaddress.ip_address(h.split("%")[0])
        return bool(ip.is_link_local or ip.is_unspecified)
    except ValueError:
        return False

_BUSTER_NAMES = {"ver", "v", "version", "_", "ts", "timestamp", "cache", "rev", "hash", "cb",
                 "nocache", "rand", "random", "buildid"}
# These also select content (load.js?d=checkout), so the value has to look like a version/hash.
_BUSTER_MAYBE = {"t", "time", "r", "h", "d"}
_BUSTER_VALUE = re.compile(r"^(?:\d{8,}|\d+(?:\.\d+)+|(?=[0-9a-f]*\d)[0-9a-f]{6,})$", re.I)

def is_cache_buster(name, value):
    n = name.lower()
    return n in _BUSTER_NAMES or (n in _BUSTER_MAYBE and (not value or bool(_BUSTER_VALUE.match(value))))

_JS_EXT_RE = re.compile(r"\.(?:[mc]?js|jsx|ts|tsx)(?:$|[?#])", re.I)

_HTML_HEAD_RE = re.compile(r"^\s*(?:﻿)?<(?:!doctype\s+html|html|head|body|script[\s>])", re.I)
_CHALLENGE_RE = re.compile(r"just a moment|challenge-platform|cf-chl|_cf_chl|cdn-cgi/challenge|"
                           r"checking your browser|enable javascript and cookies", re.I)

_CHALLENGE_PAGE_RE = re.compile(
    r"just a moment(?:\.\.\.|…|\s*<|\s*\|)|checking (?:your|if the site) |"
    r"enable javascript and cookies to continue|attention required[^<]{0,40}cloudflare|"
    r"_cf_chl_opt|cf-chl-widget|cf-challenge-running|challenge-error-text|"
    r"window\._cf_chl", re.I)

# The beginning of a script or of JSON; a challenge is markup or a plain sentence.
_JS_START_RE = re.compile(
    r"^[\ufeff\s]*(?:(?://[^\n]*\n|/\*.*?\*/)\s*)*(?:[\"'`!(\[{;+~]|/[/*]|(?:var|let|const|function|import|export|class|async|if|try|"
    r"for|while|window|self|this|globalThis|global|document|module|exports|define|require|webpack\w*|new|void|typeof|return|switch|throw|await)"
    r"(?![\w-])|[\w$]+(?:\.[\w$]+|\[[^\]\n]{1,80}\])*\s*(?:=|\())", re.S)

_JS_HASH_RE = re.compile(r"[.\-][0-9a-f]{8,}(?:\.[0-9a-f]{6,})?\.(?:[mc]?js)(?:$|[?#])", re.I)

def _canon(u):
    try:
        s = urlsplit(u.strip())
        base = s.path.rsplit("/", 1)[-1]
        if base and _JS_HASH_RE.search(base):
            return "\x00xhost\x00" + base
        q = [(k, v) for k, v in parse_qsl(s.query, keep_blank_values=True)
             if not is_cache_buster(k, v)]

        _p = re.sub(r"/{2,}", "/", s.path) if s.path else s.path
        if _p and _p != "/":
            _p = _p.rstrip("/") or _p
        return urlunsplit((s.scheme.lower(), s.netloc.lower(), _p, urlencode(sorted(q)), ""))
    except Exception:
        return (u or "").strip()

def _looks_js_url(u):
    try:
        path = urlsplit(u).path
    except Exception:
        path = u or ""
    return bool(_JS_EXT_RE.search(path)) or bool(_JS_EXT_RE.search(u or ""))

def _dechunk(body: bytes) -> bytes:
    out = bytearray()
    i = 0
    n = len(body)
    while i < n:
        j = body.find(b"\r\n", i)
        if j == -1:
            break
        try:
            size = int(body[i:j].split(b";")[0].strip(), 16)
        except Exception:
            break
        if size <= 0:
            break
        out += body[j + 2:j + 2 + size]
        i = j + 2 + size + 2
    return bytes(out) if out else body

def _parse_response_body(path):
    try:
        raw = open(path, "rb").read()
    except Exception:
        return None

    m = re.search(rb"(?:^|\r?\n)(HTTP/[0-9.]+ \d{3})", raw)
    if not m:
        return None
    _hs = raw.find(b"HTTP/", m.start())
    resp = raw[_hs:]
    sep = resp.find(b"\r\n\r\n")
    seplen = 4
    if sep == -1:
        sep = resp.find(b"\n\n")
        seplen = 2
    if sep == -1:
        return None
    headers = resp[:sep].decode("utf-8", "replace").lower()
    body = resp[sep + seplen:]
    if "transfer-encoding: chunked" in headers:
        body = _dechunk(body)

    if "content-encoding: gzip" in headers:
        try:
            body = gzip.decompress(body)
        except Exception:
            return None
    elif "content-encoding: deflate" in headers:
        try:
            body = zlib.decompress(body)
        except Exception:
            try:
                body = zlib.decompress(body, -zlib.MAX_WBITS)
            except Exception:
                return None
    elif "content-encoding: br" in headers:
        try:
            import brotli
            body = brotli.decompress(body)
        except Exception:
            return None
    return body.decode("utf-8", "replace")

def _is_html_challenge(body):
    if not body:
        return True
    head = body[:2048]
    if _HTML_HEAD_RE.search(head):
        return True

    if _CHALLENGE_PAGE_RE.search(head):         # "Just a moment..." may also be a text of the application
        return not _JS_START_RE.match(head)
    return False

_HAR_NONJS_MIME = re.compile(r"^(?:text/html|image/|font/|text/css|application/json\b|"
                             r"application/xml|text/xml|video/|audio/)", re.I)
_HAR_JS_MIME = re.compile(r"(?:javascript|ecmascript)", re.I)

def _decode_har_bytes(raw: bytes) -> str:
    if not raw:
        return ""
    if raw[:2] == b"\x1f\x8b":
        try:
            raw = gzip.decompress(raw)
        except Exception:
            return ""
    elif raw[:4] == b"\x28\xb5\x2f\xfd":
        try:
            import zstandard as _zstd
            raw = _zstd.ZstdDecompressor().decompress(raw)
        except Exception:
            return ""
    elif raw[:1] == b"\x78" and raw[1:2] in (b"\x01", b"\x9c", b"\xda", b"\x5e"):
        try:
            raw = zlib.decompress(raw)
        except Exception:
            pass

    try:
        return raw.decode("utf-8")
    except Exception:
        pass
    try:
        import brotli as _brotli
        return _brotli.decompress(raw).decode("utf-8", "replace")
    except Exception:
        pass
    try:
        return zlib.decompress(raw, -zlib.MAX_WBITS).decode("utf-8", "replace")
    except Exception:
        pass
    _sample = raw[:4096]
    _bad = _sample.count(0) + sum(1 for _b in _sample if _b < 9 or 13 < _b < 32)
    if _bad * 20 > len(_sample):
        return ""
    return raw.decode("latin-1", "replace")

_MAP_EXT_RE = re.compile(r"\.(?:[mc]?js|jsx|ts|tsx|css)\.map(?:$|[?#])|\.map(?:$|[?#])", re.I)

def _looks_map_url(u):
    try:
        path = urlsplit(u).path
    except Exception:
        path = (u or "").split("?", 1)[0].split("#", 1)[0]
    return bool(_MAP_EXT_RE.search(path))

def _har_is_js(url, mime, body):
    if _looks_map_url(url):
        return True
    if mime and _HAR_JS_MIME.search(mime):
        return True
    if mime and _HAR_NONJS_MIME.search(mime):
        # some servers send every file as text/html
        return mime.startswith("text/html") and _looks_js_url(url) and bool(body) and not body.lstrip("\ufeff \t\r\n").startswith("<")
    return bool(_looks_js_url(url))

def _iter_har_entries(har_path):
    """The requests of a HAR file, one after the other. Fiddler writes a BOM, some tools UTF-16, and an export that
    was cut off still has all requests before the cut."""
    import json
    with open(har_path, "rb") as fh:
        raw = fh.read()
    text = raw.decode("utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig", "replace")
    del raw
    m = re.search(r'"entries"\s*:\s*\[', text)
    if not m:
        raise ValueError("no \"entries\" list: not a HAR file")
    decode, i, n = json.JSONDecoder(strict=False).raw_decode, m.end(), 0
    skip = re.compile(r"[\s,]*")
    while True:
        i = skip.match(text, i).end()
        if text[i:i + 1] != "{":            # "]" at the end, nothing if the file was cut off
            return
        try:
            ent, i = decode(text, i)
        except ValueError:
            if not n:
                raise
            return
        n += 1
        yield ent


def har_pages(har_path, in_scope):
    """[(JS file, origin of the page that loaded it)]: relative addresses in the file belong to that page."""
    out = set()
    for ent in _iter_har_entries(har_path):
        try:
            req = ent.get("request") or {}
            url = (req.get("url") or "").split("#")[0]
            body = (ent.get("response") or {}).get("content") or {}
            if not _har_is_js(url, (body.get("mimeType") or "").lower(), body.get("text") or "") or not in_scope(urlsplit(url).hostname or ""):
                continue
            ref = next((h.get("value") or "" for h in req.get("headers") or [] if (h.get("name") or "").lower() == "referer"), "")
            p, u = urlsplit(ref), urlsplit(url)
            if p.scheme in ("http", "https") and p.netloc and p.netloc.lower() != u.netloc.lower():
                out.add((url, f"{p.scheme}://{p.netloc.lower()}"))
        except Exception:
            continue
    return sorted(out)


class JsResponseStore:

    def __init__(self):
        self._index = {}
        self._mem = {}
        self._mem_urls = []
        self._html_mem = {}
        self._html_urls = []
        self.hits = 0
        self.misses = 0
        self.rejected = 0

    def load_katana_dir(self, srd_dir):
        try:
            idx = os.path.join(srd_dir, "index.txt")
            if not os.path.isfile(idx):
                return 0
        except Exception:
            return 0
        added = 0
        try:
            with open(idx, "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    sp = line.split(" ", 1)
                    if len(sp) != 2:
                        continue
                    fpath, rest = sp[0], sp[1]

                    mm = re.match(r"(\S+)\s+\((.+)\)\s*$", rest)
                    if not mm:
                        continue
                    url, status_txt = mm.group(1), mm.group(2).strip()
                    if not (status_txt.upper().startswith("OK") or re.match(r"2\d\d", status_txt)):
                        continue
                    if not _looks_js_url(url):
                        continue
                    c = _canon(url)
                    if c not in self._index:
                        self._index[c] = fpath
                        added += 1
        except Exception:
            return added
        return added

    def size(self):
        return len(self._index) + len(self._mem)

    def has(self, url):
        c = _canon(url)
        return c in self._mem or c in self._index

    def get_html(self, url):
        c = _canon(url)
        hb = self._html_mem.get(c)
        if hb and hb.strip():
            return hb
        return None

    def html_size(self):
        return len(self._html_mem)

    def get(self, url):
        c = _canon(url)

        mb = self._mem.get(c)
        if mb is not None:
            if not mb.strip() or _is_html_challenge(mb):
                self.rejected += 1
                return None
            self.hits += 1
            return mb

        fp = self._index.get(c)
        if not fp:
            self.misses += 1
            return None
        body = _parse_response_body(fp)
        if body is None or not body.strip() or _is_html_challenge(body):
            self.rejected += 1
            return None
        self.hits += 1
        return body

    def load_har(self, har_path, domain, max_bytes=16 * 1024 * 1024, scope_check=None):
        import base64 as _b64, hashlib as _hl
        st = {"ok": 0, "non_200": 0, "missing_body": 0, "html_poison": 0,
              "out_of_scope": 0, "non_js": 0, "dup_conflict": 0, "too_big": 0,
              "binary_corrupt": 0, "html_page": 0}
        oos = {}
        seen = {}
        seen_status = {}
        dom = (domain or "").lower().strip().lstrip(".")
        for ent in _iter_har_entries(har_path):
            try:
                req = ent.get("request", {}) or {}
                resp = ent.get("response", {}) or {}
                if (req.get("method", "") or "").upper() != "GET":
                    continue
                try:
                    status = int(resp.get("status", 0) or 0)
                except Exception:
                    status = 0

                if status not in (200, 304):
                    st["non_200"] += 1
                    continue
                url = (resp.get("url") or req.get("url") or "").strip()
                if not url:
                    continue
                s = urlsplit(url)
                if s.scheme.lower() not in ("http", "https"):
                    continue
                if "@" in s.netloc:
                    _hn = (s.hostname or "")
                    _np = f"[{_hn}]" if ":" in _hn else _hn
                    if s.port:
                        _np += ":" + str(s.port)
                    url = urlunsplit((s.scheme, _np, s.path, s.query, s.fragment))
                    s = urlsplit(url)
                host = (s.hostname or "").lower().rstrip(".")

                if _is_meta_ssrf_host(host):
                    st["out_of_scope"] += 1
                    continue
                if scope_check is not None:
                    _ok = bool(host) and scope_check(host)
                else:
                    _ok = (host == dom or (host and host.endswith("." + dom)))
                if not _ok:
                    st["out_of_scope"] += 1
                    if host:
                        oos[host] = oos.get(host, 0) + 1
                    continue
                content = resp.get("content", {}) or {}
                mime = (content.get("mimeType", "") or "").lower()
                text = content.get("text")
                if text is None or text == "":
                    st["missing_body"] += 1
                    continue
                if mime.startswith(("image/", "font/", "audio/", "video/", "model/")) \
                        and not _looks_map_url(url):
                    st["non_js"] += 1
                    continue
                if (content.get("encoding", "") or "").lower() == "base64":
                    _t = "".join(text.split())
                    _pad = "=" * (-len(_t) % 4)
                    _rawb = None
                    try:
                        if "-" in _t or "_" in _t:
                            _rawb = _b64.b64decode(_t + _pad, altchars=b"-_")
                        else:
                            _rawb = _b64.b64decode(_t + _pad)
                    except Exception:
                        try:
                            _rawb = _b64.b64decode(_t + _pad, altchars=b"-_")
                        except Exception:
                            _rawb = None
                    if not _rawb:
                        st["missing_body"] += 1
                        continue
                    body = _decode_har_bytes(_rawb)
                    if not body:
                        st["binary_corrupt"] += 1
                        continue
                else:
                    body = text
                if not body or not body.strip():
                    st["missing_body"] += 1
                    continue
                if not _har_is_js(url, mime, body):
                    if _CHALLENGE_PAGE_RE.search(body[:4096]):
                        st["html_poison"] += 1
                        continue
                    if _HTML_HEAD_RE.search(body[:2048]):
                        _hc = _canon(url)
                        _hb = body if len(body) <= max_bytes else body[:max_bytes]
                        if _hc not in self._html_mem:
                            self._html_urls.append(url)
                            st["html_page"] = st.get("html_page", 0) + 1
                        self._html_mem[_hc] = _hb
                        continue
                    st["non_js"] += 1
                    continue
                if len(body) > max_bytes:
                    body = body[:max_bytes]
                    st["too_big"] += 1
                c = _canon(url)
                h = _hl.sha256(body.encode("utf-8", "replace")).hexdigest()
                if c in seen:
                    if seen[c] == h:
                        continue
                    st["dup_conflict"] += 1
                    _prev = seen_status.get(c, 200)
                    if _prev == 200 and status == 304:
                        continue
                    if not (_prev == 304 and status == 200):
                        if len(body) <= len(self._mem.get(c, "")):
                            continue
                seen[c] = h
                seen_status[c] = status
                if c not in self._mem:
                    self._mem_urls.append(url)
                    st["ok"] += 1
                self._mem[c] = body
            except Exception:
                continue
        st["oos_top"] = sorted(oos.items(), key=lambda kv: -kv[1])[:3]
        return st
