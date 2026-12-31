
"""Is this address a server of the target behind its CDN?

Three answers are compared: what the CDN shows for the host, what the address shows for the same host, and what the
address shows for a name that has nothing to do with the target. Without the third one every server with a wildcard
certificate of the target (mail, Jenkins, ...) looks like the origin of its web site.
"""
import errno
import http.client
import re
import selectors
import socket
import ssl
import time
from urllib.parse import urljoin, urlsplit

from modules.active.origin import page as _page

UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"
PORTS = (443, 80, 8443, 8080)
STRANGER = "www.example.com"            # a name that no server of the target knows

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
    try:                                # an old server behind a CDN often speaks nothing newer
        ctx.minimum_version = ssl.TLSVersion.TLSv1
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    except Exception:
        pass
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

def open_ports(ips, ports=PORTS, timeout=2.5, batch=200):
    """{ip: [open ports]}: one round of connections side by side, so that dead addresses cost almost nothing."""
    todo = [(ip, p) for ip in ips for p in ports]
    found = {}
    for i in range(0, len(todo), batch):
        sel, end = selectors.DefaultSelector(), time.time() + timeout
        try:
            for ip, port in todo[i:i + batch]:
                s = socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM)
                s.setblocking(False)
                try:
                    if s.connect_ex((ip, port)) not in (0, errno.EINPROGRESS):
                        raise OSError
                    sel.register(s, selectors.EVENT_WRITE, (ip, port))
                except (OSError, ValueError):
                    s.close()
            while sel.get_map() and time.time() < end:
                for key, _ in sel.select(max(0.01, end - time.time())):
                    if key.fileobj.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0:
                        found.setdefault(key.data[0], []).append(key.data[1])
                    sel.unregister(key.fileobj)
                    key.fileobj.close()
        finally:
            for key in list(sel.get_map().values()):
                key.fileobj.close()
            sel.close()
    return {ip: [p for p in ports if p in got] for ip, got in found.items()}

def _probe_ip(ip, host, proto, path="/", timeout=8, ua=UA, raw=False, port=None, sni=True):
    """GET `path` of `host` at this address -> {"status", "body", "headers", "raw_headers", "server", "cert"} or None."""
    port, sock, cert = port or (443 if proto == "https" else 80), None, None
    end = time.time() + 2 * timeout
    try:
        sock = socket.create_connection((ip, port), timeout=timeout)
        if proto == "https":
            sock = _ssl_ctx().wrap_socket(sock, server_hostname=host if sni else None)
            der = sock.getpeercert(binary_form=True)
            cert = {"cn": _cn_from_der(der), "sans": _sans_from_der(der)} if der else None
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
        conn.sock = sock
        conn.request("GET", path, headers={"Host": host if port in (80, 443) else f"{host}:{port}", "User-Agent": ua, "Accept": "text/html,*/*",
                                           "Accept-Encoding": "identity", "Connection": "close"})
        resp = conn.getresponse()
        data = b""
        while len(data) < 200000 and time.time() < end:
            part = resp.read1(65536)
            if not part:
                break
            data += part
        raw_headers = [(k.lower(), v) for k, v in resp.getheaders()]
        headers = dict(raw_headers)
        if not raw:
            data = _maybe_decompress(data, headers.get("content-encoding", ""))
        return {"status": resp.status, "body": data if raw else data.decode("utf-8", "replace"), "headers": headers,
                "raw_headers": raw_headers, "server": headers.get("server", ""), "cert": cert}
    except Exception:
        return None
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass

def _family(host):
    return {host, host[4:] if host.startswith("www.") else "www." + host}

def walk(get, proto, host, path="/"):
    """Follow redirects between http/https and with/without www. `get(proto, host, path)` asks.

    The answer gets "to" when it leads to another site, and "moved" when the next step was not possible."""
    r = get(proto, host, path)
    for _ in range(3):
        to = (r or {}).get("headers", {}).get("location", "") if r and 300 <= r["status"] < 400 else ""
        if not to:
            return r
        u = urlsplit(urljoin(f"{proto}://{host}{path}", to))
        name = (u.hostname or "").lower()
        if name not in _family(host):
            return {**r, "to": u.geturl()}
        step = (u.scheme, name, (u.path or "/") + ("?" + u.query if u.query else ""))
        nxt = get(*step) if step != (proto, host, path) and step[0] in ("http", "https") else None
        if not nxt:
            return {**r, "moved": True}
        (proto, host, path), r = step, nxt
    return r

def is_edge(answer):
    """The CDN itself, or a server that hands the request on to it."""
    blob = "\n".join(f"{k}: {v}" for k, v in (answer.get("raw_headers") or []))
    return bool(_CDN_HEADER_NAME_RE.search(blob) or _CDN_HEADER_VALUE_RE.search(blob) or _page.INJECTED.search(answer.get("body") or ""))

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

def _covers(host, cert):
    """"exact": the certificate names this host, "wildcard": only *.parent, "": another name."""
    names = [n for n in [(cert or {}).get("cn", "")] + ((cert or {}).get("sans") or []) if n]
    if any(n.lower().strip(".") in _family(host) for n in names):
        return "exact"
    return "wildcard" if any(_domain_matches(host, n) for n in names) else ""

_RANK = {"confirmed": 3, "likely": 2, "other-content": 1}

def judge(ref, ans, ctl, second=None):
    """(verdict, score, details) of one answer. `ctl`: the answer for a foreign name, `second()`: for a made-up name of the target."""
    host = ref["host"]
    if not ans or ans.get("moved"):
        return "", 0, []
    sig = _page.signature(ans, host)
    ctl_sig = _page.signature(ctl, STRANGER) if ctl else None
    own = ctl_sig is None or not _page.same(sig, ctl_sig)       # this server treats the name in a special way
    cert = _covers(host, ans.get("cert"))
    marks = {"exact": ["SSL-SAN-ESLESTI"], "wildcard": ["SSL-WILDCARD"]}.get(cert, []) + (["HOST-SPECIFIC"] if own and ctl_sig else [])
    weak = _page.why_unusable(sig, ans.get("body") or "")
    parked = bool(_PARKING_RE.search((ans.get("body") or "")[:4000]))
    if ref.get("sig"):
        like = _page.similarity(ref["sig"], sig)
        if _page.same(ref["sig"], sig):
            small = not sig["html"] and not sig["to"] and len(sig["marks"]) < 40       # {"error": "not found"} is not a proof by itself
            if small and not (own and ctl_sig) and cert != "exact":
                return "", 0, []
            details = [f"PAGE-SAME(%{round(like * 100)})"] + (["TITLE-TAM"] if sig["title"] and sig["title"] == ref["sig"]["title"] else []) + marks
            if own and ctl_sig or cert:
                return "confirmed", 85 + 5 * len(marks), details
            return "likely", 60, details + ["CERT-KANITI-YOK(kopya-olabilir)"]           # the same page for every name, no certificate
        if parked:
            return "", 0, []
        name = sig["title"]
        if name and name == ref["sig"]["title"] and not _page.GENERIC_TITLE.match(name) and (cert or own):
            return "likely", 55, ["TITLE-TAM", f"PAGE-PARTLY(%{round(like * 100)})"] + marks
        if cert == "exact" and own and ctl_sig:
            if sig["status"] in (401, 403):
                return "likely", 50, [f"HTTP-{sig['status']}", "DIRECT-ACCESS-DENIED"] + marks
            if not weak:
                return "other-content", 30, [f"PAGE-DIFFERENT(%{round(like * 100)})"] + marks
        return "", 0, []
    if weak or parked or sig["status"] >= 500:
        return "", 0, []
    if cert != "exact":
        if not (own and ctl_sig):
            return "", 0, []
        other = second() if second else None            # a server that shows one page for every name of the domain
        if not other or _page.same(sig, _page.signature(other[1], other[0])):
            return "", 0, []
        again = second()                                # answers that change by themselves prove nothing
        if not again or not _page.same(_page.signature(again[1], again[0]), _page.signature(other[1], other[0])):
            return "", 0, []
    return "likely", 60 if cert == "exact" else 50, [f"NO-REFERENCE({ref.get('why') or 'no-answer'})"] + marks

def examine(ip, refs, ports, timeout=8, stop=None):
    """What this address is for the given hosts -> {"ip", "verdict", "score", "details", "hosts", "names"}.

    verdict: confirmed | likely | other-content | edge (the CDN or a proxy to it) | unlikely"""
    out = {"ip": ip, "verdict": "unlikely", "score": 0, "details": [], "hosts": [], "names": []}
    ways = [("https" if p in (443, 8443) else "http", p) for p in ports]
    default = {}
    for proto, port in ways:
        r = default[port] = _probe_ip(ip, STRANGER, proto, port=port, sni=False, timeout=timeout) or \
            (_probe_ip(ip, STRANGER, proto, port=port, timeout=timeout) if proto == "https" else None)
        if r and is_edge(r):
            return {**out, "verdict": "edge"}
        if r and r.get("cert"):
            out["names"] += [n for n in [r["cert"]["cn"], *r["cert"]["sans"]] if n and n not in out["names"]]
    refs = refs(out["names"]) if callable(refs) else refs
    for ref in refs:
        if stop and stop():
            break
        best = ("", 0, [])
        for proto, port in ways:
            def get(pr, host, path, base=(proto, port)):
                pt = base[1] if pr == base[0] else next((p for w, p in ways if w == pr), None)
                return _probe_ip(ip, host, pr, path=path, port=pt, timeout=timeout) if pt else None
            ans = walk(get, proto, ref["host"], ref.get("path") or "/")
            if ans and is_edge(ans):
                return {**out, "verdict": "edge"}

            def follow(name, first, get=get, proto=proto):
                """The control answers go the same way as `ans`: otherwise a redirect that everybody gets looks special."""
                if not first or not 300 <= first["status"] < 400:
                    return first
                at, todo = ref.get("path") or "/", [first]
                r = walk(lambda *a: todo.pop() if todo else get(*a), proto, name, at)
                return {**r, "to": urljoin(f"{proto}://{name}{at}", r.get("headers", {}).get("location", ""))} if r.get("moved") else r

            def second(proto=proto, port=port):
                import secrets
                name = f"{secrets.token_hex(6)}.{ref['host'].split('.', 1)[1]}"
                r = follow(name, _probe_ip(ip, name, proto, path=ref.get("path") or "/", port=port, timeout=timeout))
                return (name, r) if r else None
            ctl = default[port]
            if ctl and (ref.get("path") or "/") != "/":
                ctl = _probe_ip(ip, STRANGER, proto, path=ref["path"], port=port, sni=False, timeout=timeout)
            ctl = follow(STRANGER, ctl)
            got = judge(ref, ans, ctl, second)
            if port not in (443, 80) and got[0]:
                got[2].append(f"PORT-{port}")
            if _RANK.get(got[0], 0) > _RANK.get(best[0], 0):
                best = got
            if best[0] == "confirmed":
                break
        if best[0]:
            out["hosts"].append((ref["host"], *best))
    if out["hosts"]:
        out["hosts"].sort(key=lambda h: (-_RANK[h[1]], -h[2]))
        _, out["verdict"], out["score"], out["details"] = out["hosts"][0]
        out["hosts"] = [h for h in out["hosts"] if h[1] == out["verdict"]]
    return out
