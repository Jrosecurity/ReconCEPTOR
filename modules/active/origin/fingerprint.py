
import hashlib
import socket
import ssl
from core.http_client import get_text

_EMPTY_MD5 = "d41d8cd98f00b204e9800998ecf8427e"

def _ssl_ctx():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx

def _cert_cn(domain, timeout=6):
    from modules.active.origin.verify import _cn_from_der
    try:
        ctx = _ssl_ctx()
        with socket.create_connection((domain, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                der = ssock.getpeercert(binary_form=True)
        return _cn_from_der(der)
    except Exception:
        return ""

def build_fingerprint(domain, datastore, timeout=10):
    fp = {"domain": domain, "title": "", "body_hash": "", "favicon_md5": "",
          "robots_hash": "", "cert_cn": "", "server": "", "content_length": 0}

    for v in datastore.get_values("meta"):
        if v.startswith("favicon_md5="):
            fp["favicon_md5"] = v[len("favicon_md5="):].strip()
            break

    apex_in_scope = True
    try:
        apex_in_scope = datastore._host_in_scope(domain)
    except Exception:
        pass

    if apex_in_scope:

        body = get_text(f"https://{domain}", timeout=timeout, retries=1)
        if not body:
            body = get_text(f"http://{domain}", timeout=timeout, retries=1)
        if body:
            import re
            m = re.search(r"<title[^>]*>([^<]+)", body, re.I)
            if m:
                fp["title"] = m.group(1).strip()[:200]
            fp["body_hash"] = hashlib.md5(body[:10000].encode("utf-8", "replace")).hexdigest()
            fp["content_length"] = len(body)

        robots = get_text(f"https://{domain}/robots.txt", timeout=timeout, retries=1)
        if robots and "<html" not in robots.lower() and "<!doctype" not in robots.lower():
            rh = hashlib.md5(robots.encode("utf-8", "replace")).hexdigest()
            if rh != _EMPTY_MD5:
                fp["robots_hash"] = rh

        if not fp["favicon_md5"]:
            try:
                from modules.active.origin.verify import _probe_ip
                fr = _probe_ip(domain, domain, "https", path="/favicon.ico",
                               timeout=timeout, raw=True)
                if fr and fr.get("body") and len(fr["body"]) > 20:
                    fh = hashlib.md5(fr["body"]).hexdigest()
                    if fh != _EMPTY_MD5:
                        fp["favicon_md5"] = fh
            except Exception:
                pass

    fp["cert_cn"] = _cert_cn(domain, timeout=6) if apex_in_scope else fp.get("cert_cn")

    from core import http_client

    for v in datastore.get_values("meta"):
        if v.startswith("server="):
            fp["server"] = v[len("server="):].strip()
            break

    return fp
