"""What a page is made of, without the parts that change with every request (nonces, ids, times, scripts added by a CDN)."""
import hashlib
import re

_MASK = re.compile(r"[0-9a-f]{8,}|\d{2,}|[A-Za-z0-9+/_-]{28,}={0,2}", re.I)
_TITLE = re.compile(r"<title[^>]*>([^<]+)", re.I)
_ATTR = re.compile(r"\b(?:src|href|action|class|id|name|content|placeholder)\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s>\"']+))", re.I)
_DROP = re.compile(r"<!--.*?-->|<style\b.*?</style\s*>", re.I | re.S)
_INLINE = re.compile(r"(<script\b[^>]*>).*?</script\s*>", re.I | re.S)
_HTML = re.compile(r"<(?:!doctype|html|head|body|title|div|script)\b", re.I)
# Titles that half of the internet has: they say nothing about whose page it is.
GENERIC_TITLE = re.compile(
    r"(?:error\s*)?\d{3}\b.*$|just a moment|attention required|access denied|forbidden|not found|(?:page )?error\b|index of|"
    r"welcome to nginx|apache|iis windows|test page|bad request|service unavailable|redirecting|moved|object moved|login$|sign in$|"
    r"home$|index$|untitled|document$|loading|please wait|ddos|checking your browser|-$", re.I)
_DEFAULT_PAGE = re.compile(r"welcome to (?:nginx|openresty|caddy|centos)|apache2? .*default|it works!|iis windows|test page for|default web ?(?:site )?page|"
                           r"(?:plesk|cpanel|directadmin).*(?:default|page)|domain default page", re.I)
_CHALLENGE = re.compile(r"just a moment|attention required|checking your browser|verify(?:ing)? you are (?:a )?human|ddos protection|security check|"
                        r"access denied|request unsuccessful|pardon our interruption|you have been blocked", re.I)
# Written into a page by the CDN on its way: a server that sends this is reached through the CDN.
INJECTED = re.compile(r"window\.__CF\$cv\$params|/cdn-cgi/(?:challenge-platform|l/email-protection|scripts/)|_Incapsula_Resource|/_sec/cp_challenge", re.I)


def title(body):
    m = _TITLE.search(body or "")
    return re.sub(r"\s+", " ", m.group(1)).strip()[:200] if m else ""


def _mask(s):
    return _MASK.sub("#", re.sub(r"\s+", " ", s)).strip()


def signature(answer, host):
    """{"title", "marks", "norm", "html", "status", "to"} of one answer; the asked name itself is masked, because many servers repeat it."""
    body = (answer.get("body") or "")[:200000]
    if host:
        body = re.sub(re.escape(host), "HOST", body, flags=re.I)
    name, html, marks = title(body), bool(_HTML.search(body[:3000])), set()
    if html:
        body = _INLINE.sub(r"\1", _DROP.sub(" ", body))
        for m in _ATTR.finditer(body):
            v = _mask((m.group(1) or m.group(2) or m.group(3) or "").split("?")[0])
            if v and len(v) < 200 and "/cdn-cgi/" not in v:
                marks.add("@" + v)
        marks.update(x[:80] for x in (_mask(p) for p in re.sub(r"<[^>]*>", "\n", body).split("\n")) if len(x) >= 3)
    else:
        marks.update(re.findall(r"[A-Za-z_][\w-]{2,}", _MASK.sub("#", body)))
    to = answer.get("to") or ""
    return {"title": name, "marks": marks, "html": html, "status": answer.get("status") or 0, "size": len(body),
            "norm": hashlib.md5(_mask(body).encode("utf-8", "replace")).hexdigest(),
            "to": _mask(re.sub(re.escape(host), "HOST", to, flags=re.I) if host else to)}


def why_unusable(sig, body=""):
    """"" when this answer can be recognised again on another server, otherwise the reason."""
    if sig["to"]:
        return ""
    if _CHALLENGE.search(sig["title"]) or (sig["status"] in (401, 403, 429, 503) and (_CHALLENGE.search(body[:6000]) or INJECTED.search(body[:20000]))):
        return "challenge"
    if _DEFAULT_PAGE.search(sig["title"]):
        return "default-page"
    if len(sig["marks"]) < 6 or (GENERIC_TITLE.match(sig["title"]) and len(sig["marks"]) < 20):
        return "too-little-content"
    return ""


def similarity(a, b):
    """0..1: how much of two pages is the same."""
    if a["to"] or b["to"]:
        return float(a["to"] == b["to"])
    if a["norm"] == b["norm"]:
        return 1.0
    if a["html"] != b["html"] or min(len(a["marks"]), len(b["marks"])) < 8:
        return 0.0
    return len(a["marks"] & b["marks"]) / len(a["marks"] | b["marks"])


def same(a, b):
    s = similarity(a, b)
    return s >= 0.85 or (s >= 0.6 and a["title"] == b["title"])
