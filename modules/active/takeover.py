
import os
import threading
from concurrent.futures import ThreadPoolExecutor

from utils.dns_utils import get_cname_chain
from core.http_client import get_response
from core.i18n import t
from core.runner import skip_requested, reset_skip

FINGERPRINTS = [
    ("GitHub Pages",  ["github.io"],                          "There isn't a GitHub Pages site here"),
    ("AWS S3",        ["s3.amazonaws.com", "s3-website", "s3.dualstack"], "NoSuchBucket"),
    ("Heroku",        ["herokuapp.com", "herokudns.com"],     "No such app"),
    ("Shopify",       ["myshopify.com"],                      "Sorry, this shop is currently unavailable"),
    ("Fastly",        ["fastly.net"],                         "Fastly error: unknown domain"),
    ("Pantheon",      ["pantheonsite.io"],                    "The gods are wise"),
    ("Tumblr",        ["domains.tumblr.com"],                 "Whatever you were looking for doesn't currently exist"),
    ("WordPress.com", ["wordpress.com"],                      "Do you want to register"),
    ("Ghost",         ["ghost.io"],                           "The thing you were looking for is no longer here"),
    ("Surge.sh",      ["surge.sh"],                           "project not found"),
    ("Bitbucket",     ["bitbucket.io"],                       "Repository not found"),
    ("Webflow",       ["proxy.webflow.com", "webflow.io"],    "The page you are looking for doesn't exist"),
    ("Read the Docs", ["readthedocs.io"],                     "unknown to Read the Docs"),
    ("Unbounce",      ["unbouncepages.com"],                  "The requested URL was not found on this server"),
    ("Helpjuice",     ["helpjuice.com"],                      "We could not find what you're looking for"),
    ("Help Scout",    ["helpscoutdocs.com"],                  "No settings were found for this company"),
    ("Cargo",         ["cargocollective.com"],                "If you're moving your domain away from Cargo"),
    ("JetBrains",     ["myjetbrains.com"],                    "is not a registered InCloud YouTrack"),
    ("Intercom",      ["custom.intercom.help"],               "This page is reserved for artistic dogs"),
    ("Wix",           ["wixdns.net"],                         "Error ConnectYourDomain occurred"),
    ("Netlify",       ["netlify.app"],                        "Not found - Request ID"),
    ("Tilda",         ["tilda.ws"],                           "Please renew your subscription"),
    ("Uptimerobot",   ["stats.uptimerobot.com"],              "page not found"),
    ("Gemfury",       ["furyns.com"],                         "404: This page could not be found"),
    ("Strikingly",    ["s.strikinglydns.com"],                "you're looking to build your own website"),
]

_MULTI_SUFFIX = {
    "com.tr","net.tr","org.tr","gen.tr","web.tr","av.tr","dr.tr","name.tr","tel.tr",
    "gov.tr","bel.tr","pol.tr","mil.tr","k12.tr","edu.tr","kep.tr","biz.tr","info.tr",
    "co.uk","org.uk","gov.uk","ac.uk","me.uk","com.au","net.au","org.au","co.nz",
    "com.br","com.de","co.in","co.jp","com.cn","com.ru","co.za","com.sa","com.mx",
}

def _registrable_apex(host):
    host = (host or "").strip().strip(".").lower()
    if not host or "." not in host:
        return host or None
    try:
        import tldextract
        ext = tldextract.extract(host)
        reg = getattr(ext, "top_domain_under_public_suffix", None) or getattr(ext, "registered_domain", "")
        if reg:
            return reg
    except Exception:
        pass
    parts = host.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in _MULTI_SUFFIX:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host

def _cname_is_nxdomain(host):
    try:
        from utils.dns_utils import _HAS_DNS
        if not _HAS_DNS:
            return False
        import dns.resolver, dns.exception
        from utils.dns_utils import _resolver
        for rdtype in ("A", "AAAA"):
            try:
                _resolver.resolve(host, rdtype)
                return False
            except dns.resolver.NXDOMAIN:
                return True
            except dns.resolver.NoAnswer:
                continue
            except (dns.resolver.NoNameservers, dns.exception.Timeout, dns.exception.DNSException):
                return False
        return False
    except Exception:
        return False

def check_takeovers(datastore, progress, threads=20, limit=3000):
    try:
        progress.section(t("Subdomain Takeover Kontrolü", "Subdomain Takeover Check"))
    except Exception:
        pass
    subs = list(datastore.get_values("subdomain"))
    if len(subs) > limit:
        progress.warn(t(f"takeover: {len(subs)} subdomainden ilk {limit} tanesi kontrol edilecek",
                        f"takeover: only the first {limit} of {len(subs)} subdomains are checked"))
        subs = subs[:limit]
    if not subs:
        try:
            progress.finish("takeover", "skipped", t("subdomain yok","no subdomains"))
        except Exception:
            pass
        return {"found": 0, "items": []}

    found = []
    dangling = []
    lock = threading.Lock()
    wildcards, reported = {}, set()

    def _is_wildcard(sub, chain):
        """The record *.parent answers for this name: made-up names have the same chain."""
        parent = sub.partition(".")[2]
        with lock:
            slot = wildcards.setdefault(parent, [threading.Lock(), None])
        with slot[0]:
            if slot[1] is None:
                slot[1] = get_cname_chain(f"zz9{os.urandom(6).hex()}.{parent}")
        return slot[1] == chain

    def _check(sub):
        if skip_requested():
            return
        chain = get_cname_chain(sub)
        if not chain:
            return
        cname = " → ".join(chain)
        apex = _registrable_apex(sub)

        matched_service = None
        for service, patterns, fp in FINGERPRINTS:
            if any(p in hop for p in patterns for hop in chain):
                matched_service = service
                body = None
                for scheme in ("https", "http"):
                    try:

                        _r = get_response(f"{scheme}://{sub}", timeout=10, retries=1, follow_redirects=True)
                        body = (_r or {}).get("body") or None
                    except Exception:
                        body = None
                    if body:
                        break

                if body and fp.lower() in body.lower():
                    with lock:
                        found.append((service, sub, cname))
                        datastore.add("meta", f"takeover={service}|{sub}|{cname}", "takeover")
                    return

                break

        cname_clean = chain[-1]
        if "." not in cname_clean:
            return

        if apex and (cname_clean == apex or cname_clean.endswith("." + apex)):
            return

        if not _cname_is_nxdomain(cname_clean):
            return

        if _is_wildcard(sub, chain):            # one record, one finding
            with lock:
                key = (sub.partition(".")[2], cname_clean)
                if key in reported:
                    return
                reported.add(key)

        label = f"Dangling CNAME ({matched_service})" if matched_service else "Dangling CNAME"
        with lock:
            dangling.append((sub, cname))
            datastore.add("meta", f"takeover={label}|{sub}|{cname} (NXDOMAIN)", "takeover")

    try:
        reset_skip()
        with ThreadPoolExecutor(max_workers=max(4, threads)) as pool:
            list(pool.map(_check, subs))
    except Exception:
        pass

    total = len(found) + len(dangling)
    try:
        msg = f"{len(found)} " + t("olasi takeover", "possible takeover") + \
              (f" + {len(dangling)} " + t("dangling CNAME", "dangling CNAME") if dangling else "")
        progress.finish("takeover", "ok" if total else "empty",
                        msg if total else t("takeover adayi yok","no takeover candidates"))
    except Exception:
        pass
    return {"found": len(found), "dangling": len(dangling), "items": found, "dangling_items": dangling}
