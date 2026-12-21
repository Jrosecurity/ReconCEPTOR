
import http.client
import socket
import ssl
import hashlib
import re
from core.i18n import t

_TITLE_RE = re.compile(r"<title[^>]*>([^<]+)", re.I)

_CDN_HEADER_NAME_RE = re.compile(
    r"(?im)^(?:"
    r"cf-ray|cf-cache-status|x-vercel-id|x-vercel-cache|x-amz-cf-id|x-amz-cf-pop|"
    r"x-sucuri-id|x-sucuri-cache|x-iinfo|x-qrator|x-stormwall|x-nf-request-id|"
    r"x-fastly[\w-]*|x-akamai-[\w-]*|x-ec-[\w-]*|x-edgecast|x-cdn-geo|x-cdn-pop|"
    r"x-wangsu|x-swiftserve|x-llnw-[\w-]*|x-limelight|x-instart-[\w-]*|x-yottaa-[\w-]*|"
    r"x-reblaze|x-rbzid|x-wallarm|x-rdwr-[\w-]*|x-airee|x-section-io|x-cld-[\w-]*|"
    r"fly-request-id|x-render-origin-server|rndr-id|x-railway-edge|x-shopify-stage|"
    r"x-sorting-hat-shopid|x-github-request-id|cdn-pullzone|x-gcore-[\w-]*|"
    r"x-azure-ref|x-msedge-ref"
    r"):",
    )

_CDN_HEADER_VALUE_RE = re.compile(
    r"(?im)^(?:"
    r"set-cookie:[^\n]*\b(?:incap_ses|visid_incap)|"
    r"server:[^\n]*(?:akamaighost|bunnycdn|ddos-guard)|"
    r"via:[^\n]*\bvegur\b|"
    r"x-served-by:[^\n]*\bcache-"

    r")",
    )
_PARKING_RE = re.compile(
    r"default web page|welcome to nginx|apache.*default|it works!|test page|"
    r"parking|coming soon|under construction|domain is for sale|buy this domain|"
    r"godaddy|namecheap parking|cpanel default|plesk default|sedo\b|dan\.com|afternic",
    re.I)

_EMPTY_MD5 = "d41d8cd98f00b204e9800998ecf8427e"

def _domain_matches(domain, cert_name):
    d = (domain or "").lower().strip(".")
    c = (cert_name or "").lower().strip(".")
    if not d or not c:
        return False
    if d == c:
        return True
    if c.startswith("*."):
        base = c[2:]

        return d == base or (d.endswith("." + base) and d.count(".") == base.count(".") + 1)
    return False

def _ssl_ctx():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx

def _maybe_decompress(data, enc):
    e = (enc or "").lower()
    if not e:
        return data
    try:
        if "gzip" in e or "x-gzip" in e:
            import gzip as _gz
            return _gz.decompress(data)
        if "br" in e:
            try:
                import brotli as _br
                return _br.decompress(data)
            except Exception:
                return data
        if "deflate" in e:
            import zlib as _zl
            try:
                return _zl.decompress(data)
            except Exception:
                return _zl.decompress(data, -_zl.MAX_WBITS)
    except Exception:
        return data
    return data

def _follow_one_redirect(r, ip, host, proto, timeout, ua):
    try:
        if not r or r.get("status", 0) not in (301, 302, 303, 307, 308):
            return r
        loc = (r.get("headers", {}) or {}).get("location", "")
        if not loc:
            return r
        new_path = None
        new_host = host
        if loc.startswith("/") and not loc.startswith("//"):
            new_path = loc
        else:
            from urllib.parse import urlparse
            lu = loc if not loc.startswith("//") else ("https:" + loc)
            u = urlparse(lu)
            hn = (u.hostname or "").lower()
            h = host.lower()

            allowed = {h, "www." + h}
            if h.startswith("www."):
                allowed.add(h[4:])
            if hn and hn in allowed:
                new_host = hn
                new_path = (u.path or "/") + (("?" + u.query) if u.query else "")
        if not new_path:
            return r
        r2 = _probe_ip(ip, new_host, proto, path=new_path, timeout=timeout, ua=ua)
        if r2 and r2.get("body") is not None and len(r2["body"]) > 0:
            return r2
        return r
    except Exception:
        return r

def _probe_ip(ip, host, proto, path="/", timeout=8, ua="Mozilla/5.0", raw=False):
    conn = None
    raw_sock = None
    try:
        if proto == "https":
            ctx = _ssl_ctx()
            raw_sock = socket.create_connection((ip, 443), timeout=timeout)
            ssock = ctx.wrap_socket(raw_sock, server_hostname=host)
            conn = http.client.HTTPSConnection(host, 443, timeout=timeout, context=ctx)
            conn.sock = ssock
        else:
            conn = http.client.HTTPConnection(ip, 80, timeout=timeout)
        conn.request("GET", path, headers={"Host": host, "User-Agent": ua,
                                           "Accept": "text/html,*/*"})
        resp = conn.getresponse()
        rawbytes = resp.read(200000)
        _gh = resp.getheaders()
        headers = {k.lower(): v for k, v in _gh}
        raw_headers = [(k.lower(), v) for k, v in _gh]
        if not raw:
            rawbytes = _maybe_decompress(rawbytes, headers.get("content-encoding", ""))
        body = rawbytes if raw else rawbytes.decode("utf-8", "replace")
        return {"status": resp.status, "body": body, "headers": headers,
                "raw_headers": raw_headers, "server": headers.get("server", "")}
    except Exception:
        return None
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
        if raw_sock is not None:
            try:
                raw_sock.close()
            except Exception:
                pass

def _cert_cn(ip, host, timeout=6):
    info = _cert_info(ip, host, timeout=timeout, use_sni=True)
    return info.get("cn", "") if info else ""

def _cert_info(ip, host, timeout=6, use_sni=True):
    try:
        ctx = _ssl_ctx()
        with socket.create_connection((ip, 443), timeout=timeout) as sock:
            server_name = host if use_sni else None
            with ctx.wrap_socket(sock, server_hostname=server_name) as ssock:
                der = ssock.getpeercert(binary_form=True)
        return {"cn": _cn_from_der(der), "sans": _sans_from_der(der)}
    except Exception:
        return None

def _der_tlv(buf, p):
    l = buf[p + 1]
    if l < 0x80:
        ln, hl = l, 2
    else:
        n = l & 0x7f
        ln = int.from_bytes(buf[p + 2:p + 2 + n], "big"); hl = 2 + n
    return p + hl, p + hl + ln

def _sans_from_der(der):

    try:
        from cryptography import x509
        from cryptography.x509.oid import ExtensionOID
        c = x509.load_der_x509_certificate(der)
        ext = c.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        out = []
        for n in ext.value.get_values_for_type(x509.DNSName):
            n = (n or "").strip().lower()
            if n and "." in n:
                out.append(n)
        return list(dict.fromkeys(out))
    except ImportError:
        pass
    except Exception:
        pass

    sans = []
    try:
        idx = der.find(b"\x06\x03\x55\x1d\x11")
        if idx < 0:
            return sans
        p = idx + 5
        if der[p:p + 1] == b"\x01":
            _, p = _der_tlv(der, p)
        clean = False
        if der[p:p + 1] == b"\x04":
            vs, ve = _der_tlv(der, p)
            region = der[vs:ve]
            clean = True
        else:
            region = der[idx:idx + 8192]
        if clean:

            if region[:1] == b"\x30":
                s, e = _der_tlv(region, 0)
                region = region[s:e]
            i = 0
            while i < len(region) - 1:
                tag = region[i]
                try:
                    cs, ce = _der_tlv(region, i)
                except Exception:
                    break
                if ce > len(region) or ce <= cs:
                    break
                if tag == 0x82:
                    name = region[cs:ce].decode("utf-8", "replace")
                    if "." in name and all(ch.isprintable() for ch in name):
                        sans.append(name.lower())
                i = ce
        else:

            i = 0
            while i < len(region) - 2:
                if region[i] == 0x82:
                    ln = region[i + 1]
                    if 0 < ln < 128 and i + 2 + ln <= len(region):
                        name = region[i + 2:i + 2 + ln].decode("utf-8", "replace")
                        if "." in name and all(ch.isprintable() for ch in name):
                            sans.append(name.lower())
                        i += 2 + ln
                        continue
                i += 1
    except Exception:
        pass
    return list(dict.fromkeys(sans))

def _cn_from_der(der):
    try:
        from cryptography import x509
        from cryptography.x509.oid import NameOID
        c = x509.load_der_x509_certificate(der)
        a = c.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        if a:
            v = a[0].value
            return (v if isinstance(v, str) else str(v)).strip()
        return ""
    except ImportError:
        pass
    except Exception:
        return ""

    try:
        def _tlv(buf, p):
            l = buf[p + 1]
            if l < 0x80:
                ln, hl = l, 2
            else:
                n = l & 0x7f
                ln = int.from_bytes(buf[p + 2:p + 2 + n], "big"); hl = 2 + n
            return p + hl, p + hl + ln
        vs, _ = _tlv(der, 0)
        p, _ = _tlv(der, vs)
        if der[p] == 0xA0:
            _, p = _tlv(der, p)
        _, p = _tlv(der, p)
        _, p = _tlv(der, p)
        _, p = _tlv(der, p)
        _, p = _tlv(der, p)
        svs, snext = _tlv(der, p)
        subj = der[svs:snext]
        idx = subj.find(b"\x06\x03\x55\x04\x03")
        if idx < 0:
            return ""
        q = idx + 5
        if q + 2 > len(subj) or subj[q] not in (0x13, 0x0c, 0x16):
            return ""
        cs, ce = _tlv(subj, q)
        return subj[cs:ce].decode("utf-8", "replace").strip()
    except Exception:
        return ""

def _title(body):
    m = _TITLE_RE.search(body or "")
    return m.group(1).strip()[:200] if m else ""

def verify_candidate(ip, fp, ports_open=None, source_count=1, timeout=8, ua="Mozilla/5.0"):
    score = 0
    penalty = 0
    details = []
    domain = fp.get("domain", "")

    p443 = p80 = False
    if ports_open:
        p443 = 443 in ports_open
        p80 = 80 in ports_open

    resp = None
    https_connected = False
    empty_https_resp = None
    for proto in ("https", "http"):
        r = _probe_ip(ip, domain, proto, timeout=timeout, ua=ua)
        r = _follow_one_redirect(r, ip, domain, proto, timeout, ua)
        if r is None:
            continue
        if proto == "https":
            https_connected = True
        if r.get("body") is not None and len(r["body"]) > 0:
            resp = r
            if proto == "https":
                p443 = True
            else:
                p80 = True
            break
        elif proto == "https":
            p443 = True
            empty_https_resp = r

    if resp is None:

        if https_connected:
            resp = empty_https_resp if empty_https_resp is not None else \
                {"status": 0, "body": "", "headers": {}, "server": ""}
            p443 = True
        else:
            return {"ip": ip, "score": 0, "verdict": "unlikely",
                    "details": [t("baglanti-yok", "no-connection")], "signals": {}}

    body = resp["body"] or ""
    headers = resp["headers"]
    status = resp["status"]

    hdr_blob = "\n".join(f"{k}: {v}" for k, v in (resp.get("raw_headers") or list(headers.items())))

    _cdn_header_hit = bool(_CDN_HEADER_NAME_RE.search(hdr_blob) or
                           _CDN_HEADER_VALUE_RE.search(hdr_blob))
    if _cdn_header_hit:
        penalty += 50
        details.append("CDN-HEADER")

    if _PARKING_RE.search(body[:4000]):
        penalty += 40
        details.append("PARKING-SAYFA")

    if p443:
        score += 5; details.append("443")
    if p80:
        score += 3; details.append("80")

    if status == 200:
        score += 10; details.append("HTTP-200")
    elif 300 <= status < 400:
        score += 3; details.append(f"HTTP-{status}")
    elif status in (401, 403):
        score += 5; details.append(f"HTTP-{status}")
    elif status == 404:
        score += 2; details.append("HTTP-404")

    ip_title = _title(body)
    tt = fp.get("title", "")
    if tt and ip_title:
        if ip_title == tt:
            score += 25; details.append("TITLE-TAM")
        elif tt[:25] and (ip_title.startswith(tt[:25]) or tt.startswith(ip_title[:25])):
            score += 12; details.append("TITLE-KISMEN")

    ip_body_hash = hashlib.md5(body[:10000].encode("utf-8", "replace")).hexdigest()
    if fp.get("body_hash") and ip_body_hash == fp["body_hash"]:
        score += 30; details.append("BODY-TAM")

    tcl = fp.get("content_length", 0) or 0
    if tcl > 0 and len(body) > 0:
        diff = abs(tcl - len(body))
        pct = diff * 100 // tcl if tcl else 100
        if pct < 5:
            score += 10; details.append(f"SIZE-AYNI(%{pct})")
        elif pct < 15:
            score += 5; details.append(f"SIZE-YAKIN(%{pct})")

    if domain and domain.lower() in body.lower():
        score += 5; details.append("DOMAIN-REF")

    ts = fp.get("server", "")
    if ts and resp.get("server") and resp["server"].strip() == ts.strip():
        score += 5; details.append("SERVER-ESLESTI")

    tfav = fp.get("favicon_md5", "")
    if tfav and tfav != _EMPTY_MD5 and (p443 or p80):
        proto = "https" if p443 else "http"
        fr = _probe_ip(ip, domain, proto, path="/favicon.ico", timeout=timeout, ua=ua, raw=True)
        if fr and fr.get("body"):

            ip_fav_md5 = hashlib.md5(fr["body"]).hexdigest()
            if ip_fav_md5 == tfav:
                score += 15; details.append("FAVICON-ESLESTI")

    trob = fp.get("robots_hash", "")
    if trob and trob != _EMPTY_MD5 and (p443 or p80):
        proto = "https" if p443 else "http"
        rr = _probe_ip(ip, domain, proto, path="/robots.txt", timeout=timeout, ua=ua)
        if rr and rr.get("body") and "<html" not in rr["body"].lower():
            ip_rob_hash = hashlib.md5(rr["body"].encode("utf-8", "replace")).hexdigest()
            if ip_rob_hash == trob:
                score += 10; details.append("ROBOTS-ESLESTI")

    tcn = fp.get("cert_cn", "")
    if p443 and (tcn or domain):

        info = _cert_info(ip, domain, timeout=6, use_sni=True)
        if info:
            ip_cn = info.get("cn", "")
            sans = info.get("sans", [])

            san_match = any(_domain_matches(domain, s) for s in sans)
            if san_match:
                score += 40; details.append("SSL-SAN-ESLESTI")
            elif tcn and ip_cn == tcn and _domain_matches(domain, ip_cn):
                score += 15; details.append("SSL-CN-TAM")
            elif _domain_matches(domain, ip_cn):
                score += 8; details.append("SSL-CN-DOMAIN")

        info_nosni = _cert_info(ip, domain, timeout=6, use_sni=False)
        if info_nosni:
            leak = _domain_matches(domain, info_nosni.get("cn", "")) or \
                   any(_domain_matches(domain, s) for s in info_nosni.get("sans", []))
            if leak:
                score += 25; details.append("NO-SNI-DEFAULT-VHOST-SIZINTISI")

    if source_count >= 3:
        score += 7; details.append(f"x{source_count}-KAYNAK")
    elif source_count >= 2:
        score += 3; details.append(f"x{source_count}-KAYNAK")

    score = max(0, score - penalty)

    _CERT_PROOF = ("SSL-SAN-ESLESTI", "SSL-CN-TAM", "SSL-CN-DOMAIN",
                   "NO-SNI-DEFAULT-VHOST-SIZINTISI")
    _has_cert_proof = any(d in _CERT_PROOF for d in details)
    if _cdn_header_hit:

        verdict = "unlikely"
        details.append(t("CDN-HEADER-VETO(edge→origin-değil)", "CDN-HEADER-VETO(edge→not-origin)"))
    elif score >= 60 and _has_cert_proof:
        verdict = "confirmed"
    elif score >= 60 and not _has_cert_proof:
        verdict = "likely"
        details.append("CERT-KANITI-YOK(CDN-edge-olabilir)")
    elif score >= 35:
        verdict = "likely"
    else:
        verdict = "unlikely"
    return {"ip": ip, "score": score, "verdict": verdict, "details": details,
            "signals": {"status": status, "title": ip_title[:80]}}
