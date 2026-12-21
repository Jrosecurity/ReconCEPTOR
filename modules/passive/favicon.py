
import http.client
from core.ssl_context import make_ssl_context
import hashlib
import base64
import re
import socket
import ipaddress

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

def _fetch_favicon(hostname: str, timeout: float = 8.0) -> bytes | None:
    for scheme in ["https", "http"]:
        conn = None
        try:
            if scheme == "https":
                ctx = make_ssl_context()
                conn = http.client.HTTPSConnection(hostname, 443, timeout=timeout, context=ctx)
            else:
                conn = http.client.HTTPConnection(hostname, 80, timeout=timeout)

            conn.request("GET", "/favicon.ico", headers={"User-Agent": "Mozilla/5.0"})
            resp = conn.getresponse()

            if resp.status == 200:
                headers    = {k.lower(): v for k, v in resp.getheaders()}
                ct         = headers.get("content-type", "")
                cl         = int(headers.get("content-length", "0") or "0")

                max_size   = min(cl, 100_000) if cl > 0 else 100_000
                data       = resp.read(max_size)
                if _is_valid_favicon(data, ct):
                    return data

            conn.close(); conn = None

            if scheme == "https":
                conn = http.client.HTTPSConnection(hostname, 443, timeout=timeout, context=ctx)
            else:
                conn = http.client.HTTPConnection(hostname, 80, timeout=timeout)

            conn.request("GET", "/", headers={"User-Agent": "Mozilla/5.0"})
            resp = conn.getresponse()
            html = resp.read(8192).decode("utf-8", errors="replace")

            favicon_url = _extract_favicon_url(html, scheme, hostname)
            if favicon_url:
                return _fetch_url(favicon_url, timeout)

        except Exception:
            continue
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    return None

def _extract_favicon_url(html: str, scheme: str, hostname: str) -> str | None:
    patterns = [
        r'<link[^>]+rel=["\'](?:shortcut )?icon["\'][^>]+href=["\']([^"\']+)["\']',
        r'<link[^>]+href=["\']([^"\']+)["\'][^>]+rel=["\'](?:shortcut )?icon["\']',
    ]
    for pattern in patterns:
        match = re.search(pattern, html, re.IGNORECASE)
        if match:
            url = match.group(1).strip()
            if url.startswith("//"):
                return f"{scheme}:{url}"
            if url.startswith("/"):
                return f"{scheme}://{hostname}{url}"
            if url.startswith("http"):
                return url
    return None

def _fetch_url(url: str, timeout: float = 8.0) -> bytes | None:
    conn = None
    try:
        from urllib.parse import urlparse
        parsed = urlparse(url)
        scheme = parsed.scheme
        host   = (parsed.hostname or "").lower()
        if scheme not in ("http", "https") or not _is_safe_public_host(host):
            return None
        path   = parsed.path or "/"
        if parsed.query:
            path += f"?{parsed.query}"

        if scheme == "https":
            ctx = make_ssl_context()
            conn = http.client.HTTPSConnection(host, 443, timeout=timeout, context=ctx)
        else:
            conn = http.client.HTTPConnection(host, 80, timeout=timeout)

        conn.request("GET", path, headers={"User-Agent": "Mozilla/5.0"})
        resp = conn.getresponse()
        if resp.status == 200:
            data = resp.read(100_000)
            return data if data and len(data) > 10 else None
    except Exception:
        pass
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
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
    data = _fetch_favicon(domain)

    if not data:
        return {
            "status": "error",
            "error":  "Favicon indirilemedi",
            "values": []
        }

    shodan_hash = _mmh3_hash(data)

    md5_hash = hashlib.md5(data).hexdigest()

    sha256_hash = hashlib.sha256(data).hexdigest()

    shodan_query = f"http.favicon.hash:{shodan_hash}"

    values = [
        f"meta:favicon_hash={shodan_hash}",
        f"meta:favicon_md5={md5_hash}",
        f"meta:favicon_size={len(data)}",
        f"meta:shodan_favicon_query={shodan_query}",
    ]

    origin_ips = _shodan_favicon_ips(shodan_hash, shodan_key)

    origin_ips, cdn_dropped = _drop_cdn_ips(origin_ips)
    for ip in origin_ips:
        values.append(f"meta:favicon_origin={ip}|{shodan_hash}")

    return {
        "status":        "ok",
        "favicon_hash":  shodan_hash,
        "favicon_md5":   md5_hash,
        "favicon_sha256": sha256_hash,
        "favicon_size":  len(data),
        "shodan_query":  shodan_query,
        "origin_ips":    origin_ips,
        "cdn_filtered":  cdn_dropped,
        "values":        values,
    }
