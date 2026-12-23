
import re
from core.runner import skip_requested, reset_skip

try:
    from core.i18n import t
except Exception:
    def t(tr, en):
        return tr

try:
    import dns.resolver as _dnsresolver
    _HAS_DNS = True
except Exception:
    _HAS_DNS = False

_VERIFY_TOKENS = {
    "google-site-verification": ("Google Workspace/Search Console", None),
    "ms=ms": ("Microsoft 365 (legacy MS= format)", None),
    "ms-domain-verification": ("Microsoft 365", None),
    "facebook-domain-verification": ("Meta Business Manager", None),
    "atlassian-domain-verification": ("Atlassian (Jira/Confluence/Bitbucket)", "{org}.atlassian.net"),
    "apple-domain-verification": ("Apple Business/Pay", None),
    "stripe-verification": ("Stripe (payment)", None),
    "adobe-idp-site-verification": ("Adobe IdP/SSO", None),
    "adobe-sign-verification": ("Adobe Sign", None),
    "zoho-verification": ("Zoho", None),
    "brevo-code": ("Brevo/Sendinblue (e-posta)", None),
    "docusign": ("DocuSign", None),
    "zoom-domain-verification": ("Zoom", None),
    "1password-site-verification": ("1Password", None),
    "mongodb-site-verification": ("MongoDB Atlas", None),
    "pardot": ("Salesforce Pardot (pazarlama)", None),
    "mandrill_verify": ("Mailchimp Mandrill", None),
    "slack-domain-verification": ("Slack", None),
    "hubspot-developer-verification": ("HubSpot", None),
    "mixpanel-domain-verify": ("Mixpanel (analitik)", None),
    "airtable-verification": ("Airtable", None),
    "linear-domain-verification": ("Linear", None),
    "openai-domain-verification": ("OpenAI", None),
    "citrix-verification-code": ("Citrix", None),
    "dropbox-domain-verification": ("Dropbox Business", None),
    "notion-domain-verification": ("Notion", None),
    "canva-site-verification": ("Canva", None),
    "workplace-domain-verification": ("Meta Workplace", None),
    "logmein-verification-code": ("LogMeIn/GoTo", None),
    "webexdomainverification": ("Cisco Webex", None),
    "globalsign-domain-verification": ("GlobalSign (sertifika)", None),
    "_globalsign-domain-verification": ("GlobalSign (sertifika)", None),
    "yandex-verification": ("Yandex", None),
    "cisco-ci-domain-verification": ("Cisco", None),
    "shopify": ("Shopify (e-ticaret)", None),
    "wrike-verification": ("Wrike", None),
    "smartsheet-site-validation": ("Smartsheet", None),
    "sendinblue-code": ("Sendinblue/Brevo", None),
    "status-page-domain-verification": ("Atlassian Statuspage", None),
    "loom-verification": ("Loom", None),
    "calendly-verification": ("Calendly", None),
    "segment-site-verification": ("Segment (analitik)", None),
    "twilio-domain-verification": ("Twilio", None),

    "heroku-domain-verification": ("Heroku", None),
    "vercel-domain-verify": ("Vercel", None),
    "vercel-domain-verification": ("Vercel", None),
    "netlify-verification": ("Netlify", None),
    "netlify-domain-verification": ("Netlify", None),
    "klaviyo-site-verification": ("Klaviyo (e-posta)", None),
    "postmark-domain-verification": ("Postmark (e-posta)", None),
    "datadog-site-verification": ("Datadog", None),
    "sentry-verification": ("Sentry", None),
    "gorgias-verification": ("Gorgias", None),
    "asana-domain-verification": ("Asana", None),
    "grammarly-domain-verification": ("Grammarly", None),
    "github-verification": ("GitHub Pages/Enterprise", None),
    "gitlab-verification": ("GitLab", None),
    "cloudflare-verify": ("Cloudflare", None),
    "amazonses": ("Amazon SES", None),
    "typeform-verification": ("Typeform", None),
    "miro-verification": ("Miro", None),
    "figma-domain-verification": ("Figma", None),
    "monday-verification": ("Monday.com", None),
    "clickup-verification": ("ClickUp", None),
    "supabase-verify": ("Supabase", None),
    "cypress-verification": ("Cypress Cloud", None),
    "sanity-domain-verification": ("Sanity CMS", None),
    "contentful-domain-verification": ("Contentful CMS", None),
}

_COMMON_DKIM_SELECTORS = [
    "default", "dkim", "mail", "email",
    "google", "google2048",
    "k1", "k2", "k3",
    "s1", "s2",
    "selector1", "selector2",
    "mailgun", "mg", "smtp",
    "postmark", "20161025",
    "smtpapi",
    "mandrill", "sparkpost",
    "zoho", "zmail",
    "amazonses", "resend",
    "hs1-", "hs2-",
    "protonmail", "protonmail2", "protonmail3",
    "brevo", "sendinblue",
    "klaviyo", "klaviyo2",
    "elasticemail",
]

_MARKETPLACE_TOKENS = ("dan-ownership-verification", "afternic-verification", "sedo",
                       "4.cn", "west.cn", "17ex", "aliyun-site-verification")

_SPF_VENDORS = {
    "_spf.google.com": "Google Workspace",
    "spf.protection.outlook.com": "Microsoft 365",
    "sendgrid.net": "SendGrid",
    "spf.mandrillapp.com": "Mailchimp Mandrill",
    "servers.mcsv.net": "Mailchimp",
    "mailgun.org": "Mailgun",
    "_spf.elasticemail.com": "ElasticEmail",
    "aspmx.pardot.com": "Salesforce Pardot",
    "spf.mailjet.com": "Mailjet",
    "_spf.salesforce.com": "Salesforce",
    "amazonses.com": "Amazon SES",
    "_spf.intercom.io": "Intercom",
    "helpscout.net": "Help Scout",
    "zendesk.com": "Zendesk",
    "spf.constantcontact.com": "Constant Contact",
    "_spf.hubspot.com": "HubSpot",
    "spf.brevo.com": "Brevo",
    "_spf.qualtrics.com": "Qualtrics",
    "spf.exclaimer.net": "Exclaimer",
    "mktomail.com": "Marketo",
    "cmail.com": "Campaign Monitor",
    "_spf.freshdesk.com": "Freshdesk",
    "stspg-customer.com": "Statuspage",
}

def _resolve_txt(name, timeout=6):
    if not _HAS_DNS or not name:
        return []
    out = []
    try:
        res = _dnsresolver.Resolver()
        res.lifetime = res.timeout = timeout
        for rec in res.resolve(name, "TXT"):
            if hasattr(rec, "strings"):

                txt = b"".join(rec.strings).decode("utf-8", "replace")
            else:
                txt = str(rec).strip('"')
            if txt:
                out.append(txt)
    except Exception:
        pass
    return out

def _resolve_generic(name, rdtype, timeout=6):
    if not _HAS_DNS or not name:
        return []
    try:
        res = _dnsresolver.Resolver()
        res.lifetime = res.timeout = timeout
        return [str(r).strip() for r in res.resolve(name, rdtype)]
    except Exception:
        return []

def _has_record(name, rdtype, timeout=6):
    if not _HAS_DNS or not name:
        return False
    try:
        res = _dnsresolver.Resolver()
        res.lifetime = res.timeout = timeout
        return len(list(res.resolve(name, rdtype))) > 0
    except Exception:
        return False

def _scan_dkim_selectors(apex, timeout=5, limit=None):
    found = []
    sels = _COMMON_DKIM_SELECTORS if limit is None else _COMMON_DKIM_SELECTORS[:limit]
    for sel in sels:
        if skip_requested():
            break
        recs = _resolve_txt(f"{sel}._domainkey.{apex}", timeout=timeout)
        if not recs:
            continue

        for txt in recs:
            low = txt.lower()
            if ("v=dkim" in low) or ("k=" in low and "p=" in low) or ("p=" in low and len(txt) > 100):
                found.append(sel)
                break
    return found

def classify_txt(txt_records):
    services, marketplace, spf_records = [], [], []
    for txt in txt_records or []:
        if not txt:
            continue
        low = str(txt).strip().lower()
        if low.startswith("v=spf1"):
            spf_records.append(txt.strip())
            continue

        matched = False
        for prefix, (svc, hint) in _VERIFY_TOKENS.items():

            if low.startswith(prefix) or low.startswith(prefix + "=") or low.startswith(prefix + ":"):
                if (svc, hint) not in [(s["service"], s["hint"]) for s in services]:
                    services.append({"service": svc, "hint": hint, "token": prefix, "raw": txt.strip()[:80]})
                matched = True
                break
        if matched:
            continue

        for mp in _MARKETPLACE_TOKENS:
            if low.startswith(mp):
                marketplace.append(mp)
                break
    return {"services": services, "marketplace": marketplace, "spf": spf_records}

def parse_spf(spf_text):
    if not spf_text:
        return {}
    low = spf_text.lower()
    includes = re.findall(r"include:([a-z0-9._\-]+)", low)
    redirect = re.findall(r"redirect=([a-z0-9._\-]+)", low)
    ip4 = re.findall(r"ip4:([0-9./]+)", low)
    ip6 = re.findall(r"ip6:([0-9a-f:./]+)", low)
    a_mech = re.findall(r"\ba:([a-z0-9._\-]+)", low)
    exists = re.findall(r"exists:([a-z0-9._%\-{}]+)", low)

    all_qual = None
    for _tok in low.split():
        _s = _tok[1:] if _tok[:1] in "+-~?" else _tok
        if _s == "all":
            all_qual = (_tok[0] if _tok[0] in "+-~?" else "+") + "all"
            break

    def _strip_qual(tok):
        return tok[1:] if tok and tok[0] in "+-~?" else tok
    def _mech_count(low_spf, mech):
        n = 0
        for tok in low_spf.split():
            s = _strip_qual(tok)
            if s == mech or s.startswith(mech + ":"):
                n += 1
        return n
    mx_count = _mech_count(low, "mx")
    ptr_count = _mech_count(low, "ptr")

    a_bare = sum(1 for _t in low.split() if (_t[1:] if _t[:1] in "+-~?" else _t).split("/")[0] == "a")
    lookups = len(includes) + len(redirect) + len(a_mech) + a_bare + len(exists) + mx_count + ptr_count
    vendors = []
    for inc in includes + redirect:
        for vd, name in _SPF_VENDORS.items():

            if inc == vd or inc.endswith("." + vd):
                vendors.append(name)
                break
    return {"includes": includes, "redirect": redirect, "ip4": ip4, "ip6": ip6,
            "a": a_mech, "vendors": sorted(set(vendors)), "all_qual": all_qual, "lookups": lookups}

def _spf_chain(domain, seen=None, depth=0, max_depth=3):
    if seen is None:
        seen = set()
    agg = {"ip4": set(), "ip6": set(), "includes": set(), "vendors": set()}
    if depth > max_depth or not domain or domain in seen:
        return agg
    seen.add(domain)
    for txt in _resolve_txt(domain):
        if not txt.lower().startswith("v=spf1"):
            continue
        p = parse_spf(txt)
        agg["ip4"].update(p.get("ip4", []))
        agg["ip6"].update(p.get("ip6", []))
        agg["vendors"].update(p.get("vendors", []))
        for inc in p.get("includes", []) + p.get("redirect", []):
            agg["includes"].add(inc)
            if len(seen) < 30:
                sub = _spf_chain(inc, seen, depth + 1, max_depth)
                agg["ip4"].update(sub["ip4"]); agg["ip6"].update(sub["ip6"])
                agg["includes"].update(sub["includes"]); agg["vendors"].update(sub["vendors"])
    return agg

def parse_dmarc(domain, timeout=6):
    for txt in _resolve_txt("_dmarc." + domain, timeout):
        if "v=dmarc1" in txt.lower():
            low = txt.lower()
            pol = re.search(r"\bp=([a-z]+)", low)
            sp = re.search(r"\bsp=([a-z]+)", low)
            pct = re.search(r"\bpct=(\d+)", low)
            rua = re.findall(r"rua=([^;]+)", txt, re.I)
            ruf = re.findall(r"ruf=([^;]+)", txt, re.I)
            mails = re.findall(r"mailto:([^,\s;]+)", " ".join(rua + ruf), re.I)
            return {"present": True,
                    "policy": pol.group(1) if pol else "none",
                    "sp": sp.group(1) if sp else None,
                    "pct": int(pct.group(1)) if pct else 100,
                    "rua_ruf_mails": sorted(set(mails)),
                    "raw": txt.strip()[:120]}
    return {"present": False}

def _derive_org(domain):
    if not domain:
        return ""
    parts = domain.lower().lstrip("*.").split(".")

    _skip = {"www", "mail", "api", "app", "apps", "m", "web", "portal", "shop", "store",
             "blog", "docs", "help", "support", "cdn", "static", "assets", "images", "img"}
    for p in parts:
        if p in _skip or not p:
            continue
        core = re.sub(r"[^a-z0-9\-]", "", p)
        if core and len(core) > 1:
            return core
    return ""

def analyze_dns_intel(domain, datastore, progress, scope_check=None):
    pname = "dnsintel"
    reset_skip()
    try:
        progress.start(pname, t("DNS istihbaratı (TXT/SPF/DMARC)", "DNS intel (TXT/SPF/DMARC)"))
    except Exception:
        pass
    if not _HAS_DNS:
        try: progress.finish(pname, "skipped", t("dnspython yok", "dnspython missing"))
        except Exception: pass
        return
    apex = (domain or "").lower().lstrip("*.").split("/")[0]
    if not apex:
        try: progress.finish(pname, "skipped", "no domain")
        except Exception: pass
        return
    org = _derive_org(apex)
    n_saas = n_takeover = 0
    try:
        txts = _resolve_txt(apex)
        cls = classify_txt(txts)

        for svc in cls["services"]:
            datastore.add("meta", f"dnsintel=saas|{svc['service']}|{svc['token']}", pname)
            n_saas += 1
            hint = svc.get("hint")
            if hint and org:
                hint_sub = hint.replace("{org}", org)

                in_scope = False
                if scope_check:
                    try:
                        in_scope = bool(scope_check(hint_sub))
                    except Exception:
                        in_scope = False
                if in_scope:
                    datastore.add("subdomain", hint_sub, "dnsintel")
                    datastore.add("meta", f"dnsintel=takeover|{svc['service']}|{hint_sub}", pname)
                else:

                    datastore.add("meta", f"dnsintel=takeover_ext|{svc['service']}|{hint_sub}", pname)
                n_takeover += 1

        if not cls["spf"]:

            datastore.add("meta", "dnsintel=spf_missing|none|", pname)
        else:
            for spf in cls["spf"]:
                p = parse_spf(spf)
                chain = _spf_chain(apex)
                vendors = sorted(set(p.get("vendors", []) + list(chain["vendors"])))
                if vendors:
                    datastore.add("meta", f"dnsintel=spf_vendor|{','.join(vendors[:12])}|{len(chain['includes'])}", pname)

                all_ip = sorted(chain["ip4"])[:40]
                if all_ip:
                    datastore.add("meta", f"dnsintel=spf_infra|{len(all_ip)}|{','.join(all_ip[:20])}", pname)

                aq = p.get("all_qual")
                lk = p.get("lookups", 0)
                if aq in ("+all", "?all") or lk > 10:
                    datastore.add("meta", f"dnsintel=spf_weak|{aq or 'none'}|{lk}", pname)
                else:

                    datastore.add("meta", f"dnsintel=spf_ok|{aq or 'default'}|{lk}", pname)

        dm = parse_dmarc(apex)
        if not dm.get("present"):
            datastore.add("meta", "dnsintel=dmarc_missing|none|", pname)
        else:
            pol = dm.get("policy", "none")
            pct = dm.get("pct", 100)
            sp = dm.get("sp")
            mails = dm.get("rua_ruf_mails", [])

            weak_reasons = []
            if pol in ("none",) or not pol:
                weak_reasons.append(f"p={pol or 'none'}")

            if pol in ("quarantine", "reject") and pct < 100:
                weak_reasons.append(f"pct={pct}(monitor)")
            if sp == "none":
                weak_reasons.append(t("sp=none(subdomain'ler açık)", "sp=none(subdomains open)"))
            if weak_reasons:
                datastore.add("meta", f"dnsintel=dmarc_weak|{pol}|{','.join(weak_reasons)}", pname)
            elif mails:
                datastore.add("meta", f"dnsintel=dmarc_mails|{pol}|{','.join(mails[:5])}", pname)
            else:

                datastore.add("meta", f"dnsintel=dmarc_ok|{pol}|pct={pct}", pname)

        if cls["marketplace"]:
            datastore.add("meta", f"dnsintel=parked|{','.join(cls['marketplace'][:5])}|", pname)

        caa_recs = _resolve_generic(apex, "CAA")
        if not caa_recs:
            datastore.add("meta", "dnsintel=caa|missing|", pname)
        else:
            issuers = set()
            for r in caa_recs:

                low = r.lower()
                m = re.search(r'issue(?:wild)?\s*"?([^"\s;]+)"?', low)
                if m:
                    v = m.group(1).strip().rstrip(";")
                    if v and v != ";":
                        issuers.add(v)
            if issuers:
                datastore.add("meta", f"dnsintel=caa|present|{','.join(sorted(issuers)[:5])}", pname)
            else:

                datastore.add("meta", "dnsintel=caa|blocked|", pname)

        mtasts = _resolve_txt(f"_mta-sts.{apex}")
        if mtasts and any("v=stsv1" in t.lower() for t in mtasts):
            _rec = next((t for t in mtasts if "v=stsv1" in t.lower()), mtasts[0])
            datastore.add("meta", f"dnsintel=mta_sts|present|{_rec[:80]}", pname)
        else:
            datastore.add("meta", "dnsintel=mta_sts|missing|", pname)

        tlsrpt = _resolve_txt(f"_smtp._tls.{apex}")
        if tlsrpt and any("v=tlsrptv1" in t.lower() for t in tlsrpt):
            _rec = next((t for t in tlsrpt if "v=tlsrptv1" in t.lower()), tlsrpt[0])
            _mails = re.findall(r"mailto:([^,\s;]+)", _rec, re.I)
            datastore.add("meta", f"dnsintel=tlsrpt|present|{','.join(_mails[:3])}", pname)

        bimi = _resolve_txt(f"default._bimi.{apex}")
        if bimi and any("v=bimi1" in t.lower() for t in bimi):
            _rec = next((t for t in bimi if "v=bimi1" in t.lower()), bimi[0])
            _logo = re.search(r"\bl=([^;\s]+)", _rec, re.I)
            _vmc = re.search(r"\ba=([^;\s]+)", _rec, re.I)
            datastore.add("meta",
                          f"dnsintel=bimi|present|{(_logo.group(1) if _logo else '')}|{(_vmc.group(1) if _vmc else '')}",
                          pname)

        dkim_found = _scan_dkim_selectors(apex, timeout=4, limit=12)
        if dkim_found:
            datastore.add("meta", f"dnsintel=dkim|found|{','.join(dkim_found[:5])}", pname)

        dnssec_on = _has_record(apex, "DNSKEY")
        if dnssec_on:
            datastore.add("meta", "dnsintel=dnssec|enabled|", pname)
        else:
            datastore.add("meta", "dnsintel=dnssec|disabled|", pname)

        ns_list = _resolve_generic(apex, "NS")
        if ns_list:
            providers = set()
            _NS_PROVIDERS = [
                ("awsdns", "AWS Route53"), ("cloudflare.com", "Cloudflare"),
                ("googledomains.com", "Google Domains"), ("google.com", "Google Cloud DNS"),
                ("azure-dns.", "Azure DNS"), ("godaddy.com", "GoDaddy"),
                ("dnsmadeeasy.com", "DNS Made Easy"), ("dnsimple.com", "DNSimple"),
                ("nsone.net", "NS1"), ("dyn.com", "Dyn"), ("ultradns.", "UltraDNS"),
                ("akamai", "Akamai"), ("registrar-servers.com", "Namecheap"),
                ("digitalocean.com", "DigitalOcean"), ("linode.com", "Linode"),
                ("hetzner.com", "Hetzner"), ("ovh.", "OVH"), ("gandi.net", "Gandi"),
                ("name.com", "Name.com"), ("dreamhost.com", "DreamHost"),
                ("registrar.amazon.com", "AWS Registrar"),
            ]
            for ns in ns_list:
                nsl = ns.lower().rstrip(".")
                segs = nsl.split(".")
                for pat, prov in _NS_PROVIDERS:
                    matched = False
                    if pat.endswith("."):

                        stem = pat[:-1]
                        matched = any(s == stem or s.startswith(stem + "-") for s in segs)
                    elif "." not in pat:

                        matched = any(s == pat or s.startswith(pat + "-") for s in segs)
                    else:

                        matched = nsl == pat or nsl.endswith("." + pat)
                    if matched:
                        providers.add(prov)
                        break
            _prov = ",".join(sorted(providers)[:3]) if providers else "unknown"
            datastore.add("meta", f"dnsintel=ns|{_prov}|{len(ns_list)}", pname)

        try:
            progress.finish(pname, "done",
                            t(f"{n_saas} SaaS, {n_takeover} takeover yüzeyi",
                              f"{n_saas} SaaS, {n_takeover} takeover surfaces"))
        except Exception:
            pass
    except Exception as e:
        try: progress.finish(pname, "error", str(e)[:60])
        except Exception: pass
