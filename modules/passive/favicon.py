
import http.client
from core.ssl_context import make_ssl_context
from core import cf_gate
from core.i18n import t
from core.normalizer import safe_urlparse
import hashlib
import base64
import html
import re
import socket
import ipaddress
from urllib.parse import unquote, unquote_to_bytes, urljoin

def _is_safe_public_host(host: str) -> bool:
    if not host:
        return False
    h = host.strip().strip("[]").lower()
    if h in ("localhost",) or h.endswith(".local") or h.endswith(".internal") or h == "metadata.google.internal":
        return False
    try:
        infos = socket.getaddrinfo(h, None)
    except Exception:
        return False
    for info in infos:
        try:
            ipo = ipaddress.ip_address(info[4][0])
        except ValueError:
            return False
        if (ipo.is_private or ipo.is_loopback or ipo.is_link_local or ipo.is_reserved
                or ipo.is_multicast or ipo.is_unspecified):
            return False
    return True

def _is_valid_favicon(data: bytes, content_type: str = "") -> bool:
    if not data or len(data) < 70:
        return False

    MAGIC_BYTES = [
        b"\x00\x00\x01\x00",
        b"\x89PNG",
        b"\xff\xd8\xff",
        b"GIF87a", b"GIF89a",
        b"RIFF",
        b"\x00\x00\x02\x00",
    ]

    _d = data.lstrip(b"\xef\xbb\xbf").lstrip()
    if any(_d[:len(m)].lower() == m.lower() for m in MAGIC_BYTES):
        return True

    _head = _d[:512].lower()
    if _d[:5].lower() == b"<?xml" or _d[:4].lower() == b"<svg":
        return b"<svg" in _head

    if _d[:1] in (b"<", b"{", b"["):
        return False

    ct = content_type.lower()
    if ct.startswith("image/"):

        sample = data[:256]
        nonprintable = sum(1 for b in sample if b < 9 or (13 < b < 32))
        if nonprintable >= len(sample) * 0.10:
            return True
    return False

_MAX_ICON = 1_000_000       # a cut file has another hash: such a file is left out
_MAX_HTML = 300_000

def _get(url: str, own_host: str, timeout: float, limit: int, hops: int = 5):
    """(body, content type, final address) of a 200 answer, redirects followed, or None"""
    for _ in range(hops):
        parsed = safe_urlparse(url)
        host = (parsed.hostname or "").lower()
        if parsed.scheme not in ("http", "https") or not host or (host != own_host and not _is_safe_public_host(host)):
            return None
        conn = None
        try:
            if parsed.scheme == "https":
                conn = http.client.HTTPSConnection(host, parsed.port or 443, timeout=timeout, context=make_ssl_context())
            else:
                conn = http.client.HTTPConnection(host, parsed.port or 80, timeout=timeout)
            conn.request("GET", (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else ""),
                         headers=cf_gate.merge({"User-Agent": "Mozilla/5.0", "Accept": "*/*"}, host))
            resp = conn.getresponse()
            if resp.status in (301, 302, 303, 307, 308) and resp.getheader("Location"):
                url = urljoin(url, resp.getheader("Location").strip())
                continue
            if resp.status != 200:
                return None
            data = resp.read(limit + 1)
            return data, resp.getheader("Content-Type") or "", url
        except Exception:
            return None
        finally:
            if conn is not None:
                conn.close()
    return None

def _icon_at(url, own_host, timeout):
    if url.startswith("data:"):
        head, _, body = url[5:].partition(",")
        try:
            data, ct = (base64.b64decode(unquote(body)) if ";base64" in head.lower() else unquote_to_bytes(body)), head
        except Exception:
            return None
    else:
        got = _get(url, own_host, timeout, _MAX_ICON)
        if not got or len(got[0]) > _MAX_ICON:
            return None
        data, ct = got[0], got[1]
    return data if _is_valid_favicon(data, ct) else None

def _fetch_favicons(hostname: str, timeout: float = 8.0) -> list:
    """The icon at /favicon.ico and the one the page names, if it is another one."""
    out = []
    for scheme in ("https", "http"):
        page = _get(f"{scheme}://{hostname}/", hostname, timeout, _MAX_HTML)
        named = _extract_favicon_url(page[0].decode("utf-8", "replace"), page[2]) if page else None
        for url in (f"{scheme}://{hostname}/favicon.ico", named):
            data = _icon_at(url, hostname, timeout) if url else None
            if data and data not in out:
                out.append(data)
        if out:
            break
    return out

_ATTR_RE = re.compile(r"""([a-zA-Z-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))""")

def _extract_favicon_url(page: str, page_url: str) -> str | None:
    base = page_url
    for tag in re.findall(r"""<(?:base|link)\b(?:[^>"']|"[^"]*"|'[^']*')*>""", page, re.I):
        attrs = {k.lower(): html.unescape(a or b or c).strip() for k, a, b, c in _ATTR_RE.findall(tag)}
        href = attrs.get("href")
        if not href:
            continue
        if tag[1:5].lower() == "base":
            base = urljoin(page_url, href)
        elif "icon" in attrs.get("rel", "").lower().split():
            return href if href.startswith("data:") else urljoin(base, href)
    return None

def _mmh3_hash(data: bytes) -> int:

    b64 = base64.encodebytes(data).decode("utf-8")

    seed = 0
    key  = b64.encode("utf-8")
    length = len(key)
    c1, c2 = 0xcc9e2d51, 0x1b873593
    h1 = seed

    for i in range(0, length - (length % 4), 4):
        k = int.from_bytes(key[i:i+4], "little")
        k = (k * c1) & 0xFFFFFFFF
        k = ((k << 15) | (k >> 17)) & 0xFFFFFFFF
        k = (k * c2) & 0xFFFFFFFF
        h1 ^= k
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
        h1 = (h1 * 5 + 0xe6546b64) & 0xFFFFFFFF

    remaining = length % 4
    if remaining:
        tail = key[length - remaining:]
        k = int.from_bytes(tail.ljust(4, b'\x00'), "little")
        k = (k * c1) & 0xFFFFFFFF
        k = ((k << 15) | (k >> 17)) & 0xFFFFFFFF
        k = (k * c2) & 0xFFFFFFFF
        h1 ^= k

    h1 ^= length
    h1 ^= (h1 >> 16)
    h1  = (h1 * 0x85ebca6b) & 0xFFFFFFFF
    h1 ^= (h1 >> 13)
    h1  = (h1 * 0xc2b2ae35) & 0xFFFFFFFF
    h1 ^= (h1 >> 16)

    if h1 >= 0x80000000:
        h1 -= 0x100000000

    return h1

def _shodan_favicon_ips(fav_hash, api_key, timeout=15):
    if not api_key or fav_hash in (None, "", 0):
        return []
    try:
        import json as _json
        from core.http_client import get_text
        url = (f"https://api.shodan.io/shodan/host/search?key={api_key}"
               f"&query=http.favicon.hash:{fav_hash}")
        raw = get_text(url, timeout=timeout, retries=2, expect_json=True)
        if not raw:
            return []
        data = _json.loads(raw)
        ips = []
        for m in (data.get("matches", []) or []):
            ip = m.get("ip_str")
            if ip and ip not in ips:
                ips.append(ip)
        return ips[:50]
    except Exception:
        return []

def _drop_cdn_ips(ips):
    if not ips:
        return [], 0
    try:
        from modules.active.origin.cdnfilter import filter_cdn_ips
    except Exception:
        return list(ips), 0
    try:

        origin, cdn = filter_cdn_ips(list(ips))
        return origin, len(cdn)
    except Exception:
        return list(ips), 0

def module_favicon(domain: str, shodan_key: str = None) -> dict:
    icons = _fetch_favicons(domain)
    if not icons:
        return {"status": "error", "error": t("favicon indirilemedi", "favicon could not be downloaded"), "values": []}

    values, hashes, origin_ips, cdn_dropped = [], [], [], 0
    for data in icons:
        h = _mmh3_hash(data)
        hashes.append(h)
        values += [
            f"meta:favicon_hash={h}",
            f"meta:favicon_md5={hashlib.md5(data).hexdigest()}",
            f"meta:favicon_size={len(data)}",
            f"meta:shodan_favicon_query=http.favicon.hash:{h}",
        ]
        ips, dropped = _drop_cdn_ips(_shodan_favicon_ips(h, shodan_key))
        cdn_dropped += dropped
        for ip in ips:
            if ip not in origin_ips:
                origin_ips.append(ip)
                values.append(f"meta:favicon_origin={ip}|{h}")
    return {
        "status": "ok",
        "favicon_hash": hashes[0],
        "shodan_query": " · ".join(f"http.favicon.hash:{h}" for h in hashes),
        "origin_ips": origin_ips,
        "cdn_filtered": cdn_dropped,
        "values": values,
    }
