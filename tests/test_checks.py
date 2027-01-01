"""The verification rule and the security checks, against small servers on localhost."""
import base64
import json
import os
import re
import time

import pytest

SHELL = "<!doctype html><html><head><title>App</title></head><body><div id=root></div>" + "x" * 300 + "</body></html>"
JSON = {"Content-Type": "application/json"}


def _judge(ds):
    from modules.active.analyzer import _probe_once, _probe_sig
    from modules.active.live_judge import Judge, hosts_of
    return Judge(lambda u, **k: _probe_sig(u, **k), lambda u, **k: _probe_once(u, **k), hosts_of(ds))


def _kind(judge, base, path, **k):
    return judge.verdict(base, path, judge.ask(base, path, **k))


def test_judge_rule(site, ds):
    def answer(r):
        p = r.path.split("?")[0]
        if p == "/api/real":
            return 200, JSON, '{"ok":1}'
        if p.startswith("/wall/"):
            return 401, JSON, '{"error":"login"}'
        if p.startswith("/api/"):
            return 404, JSON, '{"error":"no route"}'
        return 200, {"Content-Type": "text/html"}, SHELL
    base, j = str(site(answer)), _judge(ds)
    assert _kind(j, base, "/api/real") == "live"
    assert _kind(j, base, "/api/nothing") == "dead"
    assert _kind(j, base, "/wall/orders") == "same"         # everything there wants a login
    assert _kind(j, base, "/dashboard") == "same"           # shell of an application


def test_slow_host_is_waited_for(site, ds, monkeypatch):
    from modules.active import live_judge
    monkeypatch.setattr(live_judge.Judge, "SLOW", 4.0)

    def answer(r):
        time.sleep(1.2)
        return (200, JSON, '{"ok":1}') if r.path == "/v2/export" else (404, JSON, "{}")
    from modules.active.analyzer import _probe_once, _probe_sig
    quick = lambda f: lambda u, **k: f(u, **{"timeout": 0.6, **k})
    j = live_judge.Judge(quick(_probe_sig), quick(_probe_once), live_judge.hosts_of(ds))
    base_site = site(answer)
    base = str(base_site)
    monkeypatch.setattr(live_judge, "SLOW_FROM", 0.5)
    assert _kind(j, base, "/v2/export", patient=True) == "live"
    # The next stage does not wait for the same answers again, but a second question of one stage is a new request.
    hits = len(base_site.seen)
    j2 = live_judge.Judge(quick(_probe_sig), quick(_probe_once), live_judge.hosts_of(ds))
    assert _kind(j2, base, "/v2/export", patient=True) == "live" and len(base_site.seen) == hits
    j2.probe(base + "/v2/export")
    assert len(base_site.seen) == hits + 1


class _Paced:
    """A host on a clock of its own: `takes(path, n)` seconds for the n-th answer, no answer if the timeout is shorter."""

    def __init__(self, monkeypatch, takes, real=("/v2/export/summary",)):
        self.now, self.n, self.takes, self.real = 1000.0, 0, takes, real
        from modules.active import live_judge
        self.live_judge = live_judge
        monkeypatch.setattr(live_judge.cf_gate, "clock", lambda: self.now)

    def probe(self, usual):
        def ask(url, timeout=usual, **kw):
            path = "/" + url.split("/", 3)[3]
            self.n += 1
            t = self.takes(path, self.n)
            self.now += min(t, timeout)
            if t >= timeout:
                return None
            ok = path in self.real
            return {"status": 200 if ok else 404, "length": 13 if ok else 25, "is_html": False, "keys": ((ok,), (ok,)), "first_url": url}
        return ask

    def judge(self, usual, hosts):
        return self.live_judge.Judge(self.probe(usual), self.probe(usual), hosts)


def _verdict(judge, path="/v2/export/summary"):
    return judge.verdict("https://h.test", path, judge.ask("https://h.test", path, patient=True))


def test_a_host_that_is_just_quick_enough_for_the_first_stage(monkeypatch):
    """7 s: in time for the 8 s of deep_js_verify, too late for the 6 s of js_endpoint_verify."""
    host, hosts = _Paced(monkeypatch, lambda path, n: 7.0), {}
    assert _verdict(host.judge(8.0, hosts)) == "live"
    second = host.judge(6.0, hosts)
    assert _verdict(second) == "live" and second.slow("https://h.test")


def test_a_slow_place_on_a_quick_host(monkeypatch):
    """The made-up names next to a slow endpoint are as slow; the host as a whole is not."""
    host = _Paced(monkeypatch, lambda path, n: 7.0 if path.startswith("/v2/export/") else 0.1, ("/v2/export/summary", "/v1/me"))
    judge = host.judge(6.0, {})
    assert [_verdict(judge, p) for p in ("/v1/me", "/v2/export/summary", "/v2/export/gone")] == ["live", "live", "dead"]
    assert not judge.slow("https://h.test")


def test_only_the_first_answer_is_slow(monkeypatch):
    """A server that has to start first is not a slow host."""
    host = _Paced(monkeypatch, lambda path, n: 5.5 if n == 1 else 0.1)
    judge = host.judge(6.0, {})
    assert _verdict(judge) == "live" and not judge.slow("https://h.test")


@pytest.mark.parametrize("quick_rest", [True, False])
def test_a_slow_start_page_is_not_a_slow_host(site, ds, monkeypatch, quick_rest):
    from modules.active import analyzer, live_judge
    monkeypatch.setattr(live_judge, "SLOW_FROM", 0.3)
    monkeypatch.setattr(analyzer, "SLOW_FROM", 0.3)

    def answer(r):
        if r.path == "/" or not quick_rest:
            time.sleep(0.5)
        return 200, {}, "x"
    base = str(site(answer))
    assert analyzer.answers(base + "/", ds) == (1 if quick_rest else 2)
    assert live_judge.host_state(ds, base).slow is not quick_rest


def test_cors_reports_the_worst_of_a_host(site, ds, progress):
    """A harmless answer of the start page must not hide the one of an API route."""
    from modules.active import cors

    def answer(r):
        o = r.headers.get("Origin") or ""
        if r.path == "/api/me":
            return 200, {"Access-Control-Allow-Origin": o, "Access-Control-Allow-Credentials": "true"}, "{}"
        return 200, {"Access-Control-Allow-Origin": "null"} if o == "null" else {}, "x"
    base = str(site(answer))
    ds.add("meta", f"js_live={base.partition('://')[2]}|200|/api/me", "t")
    got = cors.check_cors([base], ds, progress)["items"]
    assert [(level, url) for level, url, _text in got] == [("critical", base + "/api/me")]


def test_logged_in_nothing_is_destroyed(site, ds, progress, monkeypatch):
    from core import http_client
    from modules.active import analyzer
    base = site(lambda r: (200, JSON, '{"done":1}') if r.path != "/x" and "notfound" not in r.path else (404, JSON, "{}"))
    ds.add("url", base + "/api/users?action=delete&id=5", "historical")
    ds.add("url", base + "/api/report", "historical")
    http_client.set_auth_headers([("Cookie", "sid=1")], "localhost")
    try:
        out = analyzer._analyze_urls(ds, 4)
    finally:
        http_client.set_auth_headers([], None)
    assert not [p for _m, p, _h in base.seen if "delete" in p]
    assert out["unprobed_count"] == 1


# ------------------------------------------------------------------ exposure
def _exposure(site, ds, progress, answer):
    from modules.active.exposure import check_exposures
    base = site(answer)
    return check_exposures([str(base)], ds, progress, threads=4), base


def test_real_env_file(site, ds, progress):
    out, _ = _exposure(site, ds, progress, lambda r: (200, {}, "APP_KEY=abc123\nDB_PASSWORD=x1\n") if r.path == "/.env" else (404, {}, "no"))
    assert [x[0] for x in out["items"]] == ["env"]


def test_server_that_answers_everything_like_a_config(site, ds, progress):
    out, _ = _exposure(site, ds, progress, lambda r: (200, {"Content-Type": "text/plain"}, "error=missing\nservice=edge\n"))
    assert not out["items"]


@pytest.fixture
def lost(monkeypatch):
    """lost(n): the first n questions for made-up names get no answer."""
    from modules.active import analyzer, cachedeceptor

    def start(n):
        left = [n]
        for module, name in ((analyzer, "_probe_once"), (cachedeceptor, "get_response")):
            def ask(url, *a, _real=getattr(module, name), **k):
                if "zz9" in url and left[0] > 0:
                    left[0] -= 1
                    return None
                return _real(url, *a, **k)
            monkeypatch.setattr(module, name, ask)
        return left
    return start


def test_unanswered_control_proves_nothing(site, ds, progress, lost):
    lost(2)
    out, _ = _exposure(site, ds, progress, lambda r: (200, {"Content-Type": "text/plain"}, "error=missing\nservice=edge\n"))
    assert not out["items"]


def test_real_file_where_made_up_names_get_no_answer(site, ds, progress, lost):
    lost(10 ** 6)
    out, _ = _exposure(site, ds, progress, lambda r: (200, {}, "APP_KEY=abc123\nDB_PASSWORD=x1\n") if r.path == "/.env" else (404, {}, "no"))
    assert [x[0] for x in out["items"]] == ["env"]


def test_cache_check_needs_the_answer_to_a_made_up_name(site, lost):
    from modules.active import cachedeceptor as C
    page = "<html><body>" + "the same page for every address " * 20 + "</body></html>"
    base = site(lambda r: (200, {"Content-Type": "text/html", "X-Cache": "HIT" if ".css" in r.path else "MISS"}, page))
    lost(1)
    assert C._wcd_baseline(base + "/me", 5) == page
    C._WCD_BASELINE.clear()
    lost(10 ** 6)
    assert C._wcd_baseline(base + "/me", 5) is False and C.probe_wcd(base + "/me")["finding"] is None


def test_old_urls_survive_one_lost_answer(site, ds, progress, lost, monkeypatch):
    from modules.passive import historical as H
    base = site(lambda r: (200, {"Content-Type": "application/json"}, '{"rows":[1,2,3]}') if r.path == "/backup/db.sql" else (404, {}, "no"))
    for name in ("_fetch_wayback", "_fetch_otx", "_fetch_urlscan"):
        monkeypatch.setattr(H, name, lambda *a, **k: [base + "/backup/db.sql"])
    lost(1)
    H.mine_historical("localhost", ds, progress, scope_check=lambda h: True)
    assert [v for v in ds.get_values("meta") if v.startswith("discovery=backup/db.sql|")]


def test_firewall_does_not_fill_the_bypass_list(site, ds, progress):
    _exposure(site, ds, progress, lambda r: (403, {}, "denied"))
    assert len([v for v in ds.get_values("meta") if v.startswith("blocked403=")]) <= 3


def test_single_403_is_kept_for_the_bypass(site, ds, progress):
    _exposure(site, ds, progress, lambda r: (403, {}, "denied") if r.path == "/actuator/env" else (404, {}, "no"))
    assert [v.split("|")[0] for v in ds.get_values("meta") if v.startswith("blocked403=")] == ["blocked403=/actuator/env"]


# ------------------------------------------------------------------ takeover
def _takeover(ds, progress, monkeypatch, chains, body="", nx=()):
    from modules.active import takeover
    monkeypatch.setattr(takeover, "get_cname_chain", lambda h: chains.get(h, chains.get("*") if h.startswith("zz9") or h in chains.get("wild", ()) else []) or [])
    monkeypatch.setattr(takeover, "get_response", lambda u, **k: {"body": body})
    monkeypatch.setattr(takeover, "_cname_is_nxdomain", lambda h: h in nx)
    takeover.check_takeovers(ds, progress, threads=2)
    return sorted(v for v in ds.get_values("meta") if v.startswith("takeover="))


def test_takeover_behind_an_alias(ds, progress, monkeypatch):
    ds.add("subdomain", "docs.acme.com", "x")
    got = _takeover(ds, progress, monkeypatch, {"docs.acme.com": ["alias.partner.net", "acme.github.io"]},
                    body="There isn't a GitHub Pages site here.")
    assert len(got) == 1 and got[0].startswith("takeover=GitHub Pages|docs.acme.com|")


def test_dangling_names_under_a_wildcard(ds, progress, monkeypatch):
    for h in ("a.acme.com", "b.acme.com", "old.acme.com"):
        ds.add("subdomain", h, "x")
    dead = "acme.gone-service.net"
    got = _takeover(ds, progress, monkeypatch, {"*": [dead], "wild": ("a.acme.com", "b.acme.com"), "old.acme.com": ["x.other-dead.net"]},
                    nx=(dead, "x.other-dead.net"))
    assert len(got) == 2, got            # the wildcard record once, and the name with a record of its own


def test_internal_alias_is_no_takeover(ds, progress, monkeypatch):
    ds.add("subdomain", "a.acme.com", "x")
    assert not _takeover(ds, progress, monkeypatch, {"a.acme.com": ["b.acme.com"]}, nx=("b.acme.com",))


# ------------------------------------------------------------------ CORS, GraphQL, API specs
def test_cors_on_a_route_and_suffix_match(site, ds, progress):
    from modules.active.cors import check_cors

    def answer(r):
        o = r.headers.get("Origin") or ""
        ok = r.path == "/v1/me" and o.endswith("localhost")
        return 200, ({"Access-Control-Allow-Origin": o, "Access-Control-Allow-Credentials": "true"} if ok else {}), "{}"
    base = str(site(answer))
    ds.add("meta", f"js_live={base.split('//')[1]}|200|/v1/me|{base}/a.js", "x")
    out = check_cors([base], ds, progress, threads=2)
    assert [x[:2] for x in out["items"]] == [("critical", base + "/v1/me")]


def test_graphql_at_an_address_from_the_js(site, ds, progress):
    from modules.active.graphql import check_graphql
    schema = '{"data":{"__schema":{"queryType":{"name":"Query"}}}}'
    base = str(site(lambda r: (200, JSON, schema) if r.path == "/internal/shop-graphql" and r.command == "POST" else (404, {}, "")))
    ds.add("meta", f"js_live={base.split('//')[1]}|400|/internal/shop-graphql|x", "x")
    assert check_graphql([base], ds, progress, threads=2)["items"] == [base + "/internal/shop-graphql"]


def test_spec_with_references_is_checked(site, ds, progress):
    from modules.active.apispec import check_apispec
    spec = {"openapi": "3.0.0", "paths": {
        "/tenants/{tid}": {"parameters": [{"$ref": "#/components/parameters/Tid"}], "get": {}}, "/status": {"get": {}},
        "/planned": {"get": {}}, "/jobs/cancel": {"get": {}}, "/orders": {"post": {}}},
        "components": {"parameters": {"Tid": {"name": "tid", "in": "path"}}}}

    def answer(r):
        if r.path == "/openapi.json":
            return 200, JSON, json.dumps(spec)
        return (200, JSON, '{"up":1}') if r.path == "/status" else (404, JSON, '{"e":"none"}')
    base = site(answer)
    check_apispec([str(base)], ds, progress, threads=2)
    ops = {tuple(v[11:].split("|")[:3]): (v.split("|") + [""] * 6)[5] for v in ds.get_values("meta") if v.startswith("openapi_op=")}
    assert ops == {("GET", "/tenants/{tid}", "tid"): "", ("GET", "/status", ""): "live:200", ("GET", "/planned", ""): "dead",
                   ("GET", "/jobs/cancel", ""): "", ("POST", "/orders", ""): ""}
    assert not [p for _m, p, _h in base.seen if "cancel" in p or p == "/orders"]


# ------------------------------------------------------------------ DNS records
def test_a_failed_query_is_not_a_missing_record(ds, progress, monkeypatch):
    dns = pytest.importorskip("dns")
    import dns.exception
    import dns.resolver
    from modules.active import dnsintel

    def fail(self, name, kind, **k):
        raise dns.exception.Timeout()
    monkeypatch.setattr(dns.resolver.Resolver, "resolve", fail)
    dnsintel.analyze_dns_intel("acme.com", ds, progress)
    assert not [v for v in ds.get_values("meta") if "missing" in v or "disabled" in v]

    def none(self, name, kind, **k):
        raise dns.resolver.NoAnswer()
    monkeypatch.setattr(dns.resolver.Resolver, "resolve", none)
    dnsintel.analyze_dns_intel("acme.com", ds, progress)
    assert len([v for v in ds.get_values("meta") if "missing" in v or "disabled" in v]) == 5


def test_txt_and_spf():
    from modules.active.dnsintel import _dkim_key, classify_txt, parse_spf
    assert not classify_txt(["shopify.com is our partner"])["services"]
    assert [s["service"] for s in classify_txt(["docusign=0c1d2e3f", "MS=ms12345678"])["services"]] == ["DocuSign", "Microsoft 365 (legacy MS= format)"]
    assert parse_spf("v=spf1 mx/24 a/24 include:x.com -all")["lookups"] == 3
    assert parse_spf("v=spf1 include:x.com redirect=y.com -all")["lookups"] == 1
    assert _dkim_key("v=DKIM1; k=ed25519; p=" + "A" * 44) and not _dkim_key("v=DKIM1; p=")


# ------------------------------------------------------------------ blind SSRF
@pytest.mark.parametrize("mode", ["CTR", "CFB"])
def test_oob_round_trip(ds, progress, monkeypatch, mode):
    """A server that encrypts like interactsh; the target asks for every address it is given in `url`."""
    import os
    import re
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
    from modules.active import oob
    state, waiting = {}, []

    class Ok:
        status = 200
        __enter__ = lambda s: s
        __exit__ = lambda s, *a: None

    def register(req, timeout=0):
        d = json.loads(req.data)
        assert re.fullmatch(r"[0-9a-v]{19}[0g]", d["correlation-id"])
        state.update(key=serialization.load_pem_public_key(base64.b64decode(d["public-key"])), id=d["correlation-id"])
        return Ok()

    def poll(url, **k):
        aes, items = os.urandom(32), []
        while waiting:
            iv, msg = os.urandom(16), waiting.pop(0)
            enc = Cipher(algorithms.AES(aes), {"CTR": oob._CTR, "CFB": oob._CFB}[mode](iv)).encryptor()
            items.append(base64.b64encode(iv + enc.update(json.dumps(msg).encode()) + enc.finalize()).decode())
        key = state["key"].encrypt(aes, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
        return json.dumps({"aes_key": base64.b64encode(key).decode(), "data": items})

    def target(url, headers=None, **k):
        from urllib.parse import parse_qs, urlsplit
        for param, protos in (("url", ("dns", "http")), ("host", ("dns",))):
            for v in parse_qs(urlsplit(url).query).get(param, []):
                m = re.search(state["id"] + "[a-z0-9]{13}", v)
                if m:
                    waiting.extend({"protocol": p, "full-id": m.group(0), "remote-address": "1.2.3.4"} for p in protos)
    monkeypatch.setattr(oob.urllib.request, "urlopen", register)
    monkeypatch.setattr(oob, "get_text", poll)
    monkeypatch.setattr(oob, "get_response", target)
    ds.add("url", "https://acme.com/fetch?url=1", "x")
    ds.add("url", "https://acme.com/lookup?host=1", "x")
    oob.check_oob(ds, progress, wait=1, poll_interval=0.3, domain="acme.com", headers=False)
    got = {tuple(v[9:].split("|")[:3:2]) for v in ds.get_values("meta") if v.startswith("oob_ssrf=")}
    assert got == {("url", "http"), ("host", "dns")}


# ------------------------------------------------------------------ origin, cloud, Postman
def _page(title, words, extra=""):
    return (f'<html><head><title>{title}</title><meta name="csrf" content="{extra}"></head><body>'
            + "".join(f'<div class="{w}"><a href="/{w}">{w} of our company</a></div>' for w in words.split()) + "</body></html>")


SITE = _page("Acme Portal", "invoices orders reports projects contact", "a1b2c3d4e5f60718")
NGINX = "<html><head><title>404 Not Found</title></head><body><h1>404 Not Found</h1><hr>nginx</body></html>"


def _examine(monkeypatch, answers, reference=SITE, status=200, cert=None, default_cert=None, headers=()):
    """`answers`: host -> body or (status, body); "*" for every other name. Returns the verdict for www.acme.com."""
    from modules.active.origin import page, verify
    cert = cert and {"cn": cert, "sans": [cert]}

    def probe(ip, host, proto, path="/", **k):
        a = answers.get(host, answers.get("*", NGINX))
        st, body = a if isinstance(a, tuple) else (200, a)
        return {"status": st, "body": body, "headers": dict(headers), "raw_headers": list(headers), "server": "", "cert": cert}
    monkeypatch.setattr(verify, "_probe_ip", probe)
    sig = page.signature({"status": status, "body": reference}, "www.acme.com")
    why = page.why_unusable(sig, reference)
    return verify.examine("203.0.113.5", [{"host": "www.acme.com", "sig": None if why else sig, "why": why, "path": "/"}], [443])


def test_origin_is_proven_by_the_page_not_by_the_certificate(monkeypatch):
    v = lambda *a, **k: _examine(monkeypatch, *a, **k)["verdict"]
    again = _page("Acme Portal", "invoices orders reports projects contact", "ffffeeee00001111")        # another token in every answer
    assert v({"www.acme.com": again}) == "confirmed"                                    # own answer for this name
    assert v({"*": again}, cert="*.acme.com") == "confirmed"                            # one site for every name, certificate of the target
    assert v({"*": again}) == "likely"                                                  # could be a copy somewhere else
    webmail = _page("Webmail", "login password language www.acme.com help mobile")
    assert v({"*": webmail}, cert="*.acme.com") == "unlikely"                           # was "confirmed" before
    assert v({"www.acme.com": webmail}, cert="*.acme.com") == "unlikely"
    assert v({"www.acme.com": (403, NGINX.replace("404 Not Found", "403 Forbidden"))}, cert="www.acme.com") == "likely"
    assert v({"www.acme.com": again}, headers=[("cf-ray", "1-IST")]) == "edge"          # a proxy to the CDN
    assert v({"www.acme.com": again.replace("</body>", "<script>window.__CF$cv$params={}</script></body>")}) == "edge"


def test_origin_behind_a_browser_check(monkeypatch):
    check = "<html><head><title>Just a moment...</title></head><body>Enable JavaScript and cookies to continue</body></html>"
    v = lambda *a, **k: _examine(monkeypatch, *a, reference=check, status=403, **k)["verdict"]
    assert v({"www.acme.com": SITE}, cert="www.acme.com") == "likely"
    assert v({"www.acme.com": SITE}, cert="*.acme.com") == "likely"
    import secrets
    monkeypatch.setattr(secrets, "token_hex", lambda n: "madeup")
    assert v({"www.acme.com": SITE, "madeup.acme.com": SITE}, cert="*.acme.com") == "unlikely"      # shows this page for every name of the domain
    assert v({"*": SITE}, cert="*.acme.com") == "unlikely"
    assert v({"www.acme.com": check}, cert="www.acme.com") == "unlikely"


def test_origin_default_pages_match_nothing(monkeypatch):
    forbidden = NGINX.replace("404 Not Found", "403 Forbidden")
    assert _examine(monkeypatch, {"*": forbidden}, reference=forbidden, status=403)["verdict"] == "unlikely"
    apache = _page("Apache2 Ubuntu Default Page: It works", " ".join(f"part{chr(97 + i)}" for i in range(24)))
    assert _examine(monkeypatch, {"*": apache}, reference=apache)["verdict"] == "unlikely"
    api = '{"error":"route_not_found","service":"acme-api","docs":"https://docs.acme.com","hint":"use version two"}'
    assert _examine(monkeypatch, {"www.acme.com": (404, api)}, reference=api, status=404)["verdict"] == "confirmed"
    assert _examine(monkeypatch, {"*": (404, api)}, reference=api, status=404)["verdict"] == "unlikely"     # the same error for everybody


def test_origin_ranges_with_ordinary_servers(monkeypatch):
    from modules.active.origin import cdnfilter
    monkeypatch.setattr(cdnfilter, "_cdncheck_batch", lambda ips: None)
    monkeypatch.setattr(cdnfilter, "_cdn_by_cdncheck", lambda ip: None)
    monkeypatch.setattr(cdnfilter, "_AWS_EDGE_NETWORKS", [])
    ips = ["150.109.20.20", "104.16.1.1"]
    assert cdnfilter.filter_cdn_ips(ips)[0] == []
    assert cdnfilter.filter_cdn_ips(ips, {"Cloudflare"})[0] == ["150.109.20.20"]          # a server at Tencent behind Cloudflare
    assert cdnfilter.filter_cdn_ips(ips, {"Tencent CDN"})[0] == []


def test_origin_sources_say_why_they_are_empty(monkeypatch):
    from modules.active.origin import freesources, sources
    monkeypatch.setattr(freesources, "get_text", lambda *a, **k: None)
    monkeypatch.setattr(freesources, "last_fetch_status", lambda: 429)
    with pytest.raises(freesources.SourceError, match="429"):
        freesources.mnemonic(["acme.com"])
    row = {"rrtype": "a", "answer": "203.0.113.9", "firstSeenTimestamp": 1546300800000, "lastSeenTimestamp": 1672531200000}
    monkeypatch.setattr(freesources, "get_text", lambda *a, **k: json.dumps({"data": [row, {"rrtype": "ns", "answer": "ns1.x"}]}))
    assert freesources.mnemonic(["acme.com"]) == [("203.0.113.9", "acme.com", 2019, 2023)]
    monkeypatch.setattr(freesources, "get_text", lambda *a, **k: json.dumps({"Services": [{"ip": "203.0.113.7"}], "Leaks": None}))
    monkeypatch.setattr(sources, "_fetch", freesources._fetch)
    assert sources.leakix(["acme.com"], "k") == [("203.0.113.7", None, None, None)]
    assert sources._all_ips({"hits": [{"host_v1": {"resource": {"ip": "203.0.113.8"}}}]}) == ["203.0.113.8"]


def test_origin_keeps_what_a_source_said_before_its_limit(monkeypatch):
    from modules.active.origin import candidates, freesources

    def ask(host):
        if host == "c.acme.com":
            raise freesources.SourceError("limit (429)")
        return [("45.77.10.20", host, 2019, 2023)]
    monkeypatch.setattr(freesources, "FREE_SOURCES", [("history", lambda hosts: freesources._per_host(ask, hosts))])
    monkeypatch.setattr(candidates._keyed, "with_keys", lambda: [])

    class Store:
        def get_values(self, kind):
            return []
    cand, report = candidates.collect("acme.com", Store(), ["b.acme.com", "c.acme.com", "d.acme.com"], {})
    assert cand["45.77.10.20"]["hosts"] == {"acme.com", "b.acme.com"} and cand["45.77.10.20"]["seen"] == (2019, 2023)
    assert "429" in report["history"] and "2" in report["history"] and "1" in report["history"]


def test_origin_says_which_hosts_were_left_out(monkeypatch):
    from modules.active import origin
    behind = {h: (["104.16.1.1"], "Cloudflare") for h in ["acme.com", "www.acme.com", "app.acme.com", "api.acme.com"]}
    seen = {}

    def refs(domain, ds, b, limit, **k):
        seen["hosts"] = sorted(b, key=lambda h: (h not in ("acme.com", "www.acme.com"), h != "acme.com"))[:limit]
        return [{"host": h, "sig": None, "why": "challenge", "path": "/", "title": ""} for h in seen["hosts"]]
    monkeypatch.setattr(origin._fp, "survey", lambda *a, **k: (behind, {}))
    monkeypatch.setattr(origin._fp, "references", refs)
    monkeypatch.setattr(origin._fp, "cert_cn", lambda d: "")
    monkeypatch.setattr(origin._cand, "collect", lambda *a, **k: ({}, {}))
    monkeypatch.setattr(origin._dorks, "print_dorks", lambda *a, **k: None)
    said = []

    class Say:
        def __getattr__(self, name):
            return lambda msg, *a: said.append((name, msg))

    class Store:
        def get_values(self, kind):
            return []

        def add(self, *a):
            pass
    origin.check_origin("acme.com", Store(), Say(), max_hosts=3)
    assert seen["hosts"] == ["acme.com", "www.acme.com", "app.acme.com"]
    assert any(n == "warn" and "--origin-hosts 4" in m and "api.acme.com" in m for n, m in said)
    said.clear()
    origin.check_origin("acme.com", Store(), Say(), max_hosts=30)
    assert not [m for n, m in said if n == "warn"]


def test_company_name_is_never_the_ending():
    from modules.active.dnsintel import _derive_org
    assert [_derive_org(d) for d in ("www.mail.api.acme.com", "shop.acme.co.uk", "shop.com", "x.com")] == ["acme", "acme", "shop", "x"]


def test_every_key_of_the_origin_search_can_be_checked():
    import re as _re
    from core import keycheck
    from modules.active.origin import sources
    known = set(keycheck._CHECKERS)
    assert {key for _, key, _ in sources.KEYED.values()} <= known
    offered = set(_re.findall(r"^([A-Z_]+)=", open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "origin_keys.conf.example")).read(), _re.M))
    assert offered - known <= {"CENSYS_API_SECRET", "CENSYS_ORG_ID", "FOFA_EMAIL"}


def test_origin_neighbours_take_turns():
    from modules.active.origin.asnscan import neighbor_ips
    got = neighbor_ips(["45.77.10.20", "88.99.5.5"], cap=6)
    assert {"45.77.10.21", "45.77.10.19", "88.99.5.4", "88.99.5.6"} <= set(got) and len(got) == 6


def test_bucket_in_another_region(monkeypatch):
    from modules.active import cloud
    asked = []

    class Conn:
        def __init__(self, host, **k):
            self.host = host

        def request(self, m, path, headers=None):
            asked.append(self.host + path)

        def getresponse(self):
            here = "eu-west-1" in self.host

            class R:
                status = 200 if here else 301
                read = lambda s, n: b"<ListBucketResult>" if here else b"<Code>PermanentRedirect</Code>"
                getheader = lambda s, k: "eu-west-1"
            return R()

        def close(self):
            pass
    monkeypatch.setattr(cloud.http.client, "HTTPSConnection", Conn)
    assert cloud._classify(*cloud._probe("acme-data.s3.amazonaws.com", "/")) == "public"
    assert asked == ["acme-data.s3.amazonaws.com/", "acme-data.s3.eu-west-1.amazonaws.com/"]
    assert cloud._endpoints("files.acme.com")[0][1:] == ("s3.amazonaws.com", "/files.acme.com/")
    assert "acme" in cloud._gen_candidates("app.eu.acme.co.uk", [])[:3]
    names = cloud._gen_candidates("acme.com", ["www.acme.com", "data-lake.acme.com"] + [f"h{i}.acme.com" for i in range(900)])
    assert len(names) == 400 and {"acme-backup", "data-lake.acme.com", "acme-data-lake"} <= set(names) and "data-lake" not in names
    assert ("azure", "acmedata/public") in cloud._extract_buckets("https://acmedata.blob.core.windows.net/public/a.pdf")


def test_postman_graphql_body():
    from modules.passive.postman import _extract_body_secrets
    out = []
    _extract_body_secrets({"mode": "graphql", "graphql": {"query": "mutation{x}", "variables": '{"apiKey":"k9Zp3LmQ7vXw2RtY8uBn"}'}}, {}, "c", out)
    assert out and "k9Zp3LmQ7vXw2RtY8uBn" in out[0]


# ------------------------------------------------------------------ seen in the scan of a real target (1.4.4)
def _discover(site, ds, progress, answer, monkeypatch, paths=()):
    from modules.active import discovery as D
    monkeypatch.setattr(D, "_GENERIC_PATHS", ["admin", "backup.sql", ".env", ".git/config", "api/v1", "status", "console"])
    monkeypatch.setattr(D, "_TECH_PATHS", {})
    base = site(answer)
    for p in ("/", *paths):
        ds.add("url", base + p, "t")
    ds.host_bases = {base.split("//")[1]: str(base)}
    D.check_discovery(ds, "localhost", progress, threads=2)
    return ({v.split("|")[0].split("=")[1] for v in ds.get_values("meta") if v.startswith("discovery=")},
            {v.split("|")[0].split("=")[1] for v in ds.get_values("meta") if v.startswith("blocked403=")})


REFUSED = (403, {"Content-Type": "text/html"}, "<html><title>Access Denied</title>You do not have permission</html>")


def test_a_host_that_refuses_now_and_then_has_no_content(site, ds, progress, monkeypatch):
    """134 of 139 "found" addresses of one scan: 503 for the first requests, then 403 or 503 for any name."""
    n = []

    def answer(r):
        n.append(r.path)
        return (503, {"Content-Type": "text/html"}, "<html><title>Service Unavailable</title></html>") if len(n) < 9 or len(n) % 3 == 0 else REFUSED
    found, blocked = _discover(site, ds, progress, answer, monkeypatch)
    assert not found and blocked


def test_words_that_a_firewall_refuses_everywhere(site, ds, progress, monkeypatch):
    rule = re.compile(r"admin|\.env|\.git|\.sql$")
    found, blocked = _discover(site, ds, progress, lambda r: REFUSED if rule.search(r.path) else (404, {}, "no"), monkeypatch)
    assert not found and {"/admin", "/.env", "/.git/config", "/backup.sql"} <= blocked


@pytest.mark.parametrize("changing", [False, True])
def test_a_page_for_every_name_in_a_directory(site, ds, progress, monkeypatch, changing):
    """/slots/config, /slots/admin, ...: pages/slots/[slotId] answers 200 to any name, "not found" appears in the browser only."""
    n = []

    def answer(r):
        n.append(1)
        html = {"Content-Type": "text/html"}
        if r.path == "/slots/status":
            return 200, {"Content-Type": "application/json"}, '{"up":true}'
        if r.path == "/slots/config":
            return 200, html, "<!doctype html><title>Config</title><form action=/slots/config/run><input name=cmd></form>" + "<p>help</p>" * 40
        if re.fullmatch(r"/slots/[\w.-]+", r.path):
            slug, seen = r.path.split("/")[2], f"<i>{len(n)} visits</i>" if changing else ""
            return 200, html, ('<!doctype html><title>Slots</title><div id="__next"></div>' + "<script src=/_next/static/chunks/a.js></script>" * 9
                               + f'{seen}<script id="__NEXT_DATA__" type="application/json">{{"page":"/slots/[slotId]","query":{{"slotId":"{slug}"}}}}</script>')
        return (200, html, "<!doctype html><title>Home</title>" + "<p>welcome</p>" * 90) if r.path == "/" else (404, html, "<title>404</title>")
    found, _ = _discover(site, ds, progress, answer, monkeypatch, [f"/slots/{x}" for x in ("big-juan", "cash-bonanza", "fire-portals")])
    assert found == {"slots/status", "slots/config"}


def test_real_refusals_stay_content(site, ds, progress, monkeypatch):
    real = {"/admin": REFUSED, "/.git/config": REFUSED, "/api/v1": (401, {"Content-Type": "application/json"}, '{"message":"no token"}'),
            "/status": (200, {"Content-Type": "application/json"}, '{"up":true}'), "/console": (302, {"Location": "/console/login"}, "")}
    found, blocked = _discover(site, ds, progress, lambda r: real.get(r.path, (404, {}, "no")), monkeypatch)
    assert {"admin", ".git/config", "api/v1", "status"} <= found and not blocked


def test_directories_worth_a_look():
    from modules.active.discovery import _dirs, _DIR
    assert not any(map(_DIR.fullmatch, ("", "*!sc*", ".well-known", "a/{}", "x y"))) and all(map(_DIR.fullmatch, ("api/v1", "Image", "svc-a/b.c", "~me")))
    got = _dirs({("h", "small"): 1, ("h", "api/v1"): 50, ("other", "big"): 900}, "h", 6)
    assert got[:3] == ["api/v1", "small", "big"] and got[3] == "api/v1/users"


def test_bypass_takes_turns(ds):
    from modules.active.bypass import _collect_targets, _MAX_TARGETS
    ds.host_bases = {}
    for i in range(60):
        ds.add("meta", f"blocked403=/.env|https://h{i}.acme.com/.env", "exposure")
    for i in range(30):
        ds.add("meta", f"js_live=api.acme.com|403|/v1/item{i}|https://acme.com/a.js", "js_verify")
    ds.add("meta", "discovery=.git/config|https://dev.acme.com/.git/config|403", "discovery")
    urls = [t[0] for t in _collect_targets(ds, "acme.com", 2)]
    assert len(urls) == _MAX_TARGETS == len(set(urls)) and "https://dev.acme.com/.git/config" in urls
    assert sum("/v1/item" in u for u in urls) > 10 and sum(u.endswith("/.env") for u in urls) > 10


def test_origin_redirect_that_everybody_gets(monkeypatch):
    """A short-link service sends every unknown name to its own page: no origin (it was "likely" in a real scan)."""
    from modules.active.origin import verify
    check = "<html><head><title>Just a moment...</title></head><body></body></html>"

    def run(answer):
        def probe(ip, host, proto, path="/", **k):
            st, to, body = answer(host)
            return {"status": st, "body": body, "headers": {"location": to} if to else {}, "raw_headers": [], "server": "", "cert": None}
        monkeypatch.setattr(verify, "_probe_ip", probe)
        return verify.examine("203.0.113.5", [{"host": "www.acme.com", "sig": None, "why": "challenge", "path": "/"}], [443])["verdict"]
    assert run(lambda h: (302, f"https://links.example/landing?bsd={h}", "")) == "unlikely"
    assert run(lambda h: (302, "https://id.acme-login.com/start", "") if h == "www.acme.com" else (404, "", NGINX)) == "likely"
    n = []
    assert run(lambda h: n.append(h) or (200, "", _page(f"Shop {'abcdefgh'[len(n) % 8]}", " ".join(f"w{'abcdefgh'[len(n) % 8]}{c}" for c in "qwertyuiop")))) == "unlikely"


# ------------------------------------------------------------------ pages that only the verification meets (1.4.5)
def _web_page(*scripts, code="", title="x"):
    return 200, {"Content-Type": "text/html"}, (f"<!doctype html><title>{title}</title>" + "".join(f'<script src="{s}"></script>' for s in scripts)
                                                + (f"<script>{code}</script>" if code else "") + f"<h1>{title}</h1>")


def _js(code):
    return 200, {"Content-Type": "application/javascript"}, code


def _scan_js(ds, progress, base, raw):
    from modules.active import analyzer, jsanalyzer
    how = dict(threads=4, raw_dir=raw, map_guess=False)
    ds.add("url", base + "/", "t")
    jsanalyzer.run_js_analysis("localhost", ds, progress, **how)
    analyzer._verify_js_endpoints(ds, "localhost", 4, raw)
    rounds = []
    while len(rounds) < 5:
        before, pages = set(ds.get_values("meta")), jsanalyzer.unread_pages(ds, "localhost")
        if not pages:
            break
        rounds.append([p[len(base):] for p in pages])
        with analyzer._adding_to(raw, analyzer._JS_LISTS):
            jsanalyzer.run_js_analysis("localhost", ds, progress, only_pages=pages, **how)
            analyzer._verify_js_endpoints(ds, "localhost", 4, raw, before=before)
    return rounds, [v.split("=", 1)[1].split("|")[2] for v in ds.get_values("meta") if v.startswith("js_live=")]


def test_scripts_of_pages_that_only_the_verification_meets(site, ds, progress, tmp_path):
    """/components/asyncAPIPlayground was confirmed as the last step of a scan, its script was never read."""
    pages = {
        "/": _web_page("/app.js"), "/app.js": _js('fetch("/svc/users");const open=()=>{f.src="/components/play"};const r=["/reports/daily","/reports/weekly"];'
                                              'location.href="/old/page";' + "var filler=1;" * 9),
        "/components/play": _web_page("/app.js", "/play.js", title="play"), "/play.js": _js('fetch("/svc/specs");f.src="/components/inner";' + "var filler=2;" * 9),
        "/components/inner": _web_page("/inner.js", title="inner"), "/inner.js": _js('fetch("/svc/rows").then(r=>r.json());fetch("/svc/users");' + "var filler=3;" * 9),
        "/reports/daily": _web_page("/app.js", code='fetch("/svc/daily-rows").then(r=>r.json())', title="daily report"),
        "/reports/weekly": _web_page("/app.js", code='fetch("/svc/daily-rows").then(r=>r.json())', title="weekly report"),
        "/old/page": _web_page("/app.js", title="old"),
        **{f"/svc/{n}": (200, {"Content-Type": "application/json"}, f'{{"{n}":[]}}') for n in ("users", "specs", "rows", "daily-rows")}}
    base = site(lambda r: pages.get(r.path, (404, {"Content-Type": "text/html"}, "<title>404</title>nothing here")))
    rounds, live = _scan_js(ds, progress, base, str(tmp_path))
    assert {"/svc/users", "/svc/specs", "/svc/rows", "/svc/daily-rows", "/components/play", "/components/inner"} <= set(live)
    assert len(live) == len(set(live)), "asked and listed once"
    assert len(rounds) == 2 and rounds[0][0] == "/components/play" and len(rounds[0]) == 2 and rounds[1] == ["/components/inner"]
    files = (tmp_path / "_js_files.txt").read_text()
    assert all(f"/{n}.js" in files for n in ("app", "play", "inner"))
    assert sum(v.startswith("js_file=") for v in ds.get_values("meta")) == 3


def test_an_application_without_new_scripts_is_not_read_again(site, ds, progress, tmp_path):
    """Hundreds of pages of one application, with the same monitoring code in each: nothing to do."""
    agent = 'window.NREUM={id:"%s"};var x=new XMLHttpRequest;x.open("POST","/beacon/collect")'
    n = []

    def answer(r):
        n.append(r.path)
        if r.path == "/app.js":
            return _js("const pages=[" + ",".join(f'"/shop/item-{c}"' for c in "abcdefghijklmnop") + "];" + "var filler=1;" * 9)
        return _web_page("/app.js", code=agent % os.urandom(8).hex(), title=r.path) if r.path == "/" or r.path.startswith("/shop/item-") else (404, {}, "no")
    rounds, live = _scan_js(ds, progress, site(answer), str(tmp_path))
    assert len([p for p in live if p.startswith("/shop/item-")]) == 16 and rounds == []


def test_scripts_with_a_new_address_on_every_page(site, ds, progress):
    """A firewall can give its script another address each time: the second look has an end, and says so."""
    from modules.active import jsanalyzer
    from modules.active.live_judge import host_state
    ds.js_asked, state = set(), host_state(ds, "https://localhost")
    for i in range(900):
        state.note_page({"final_url": f"https://localhost/p{i}", "status": 200, "scripts": (frozenset({f"https://localhost/s{chr(97 + i % 26)}{i}/x.js"}), frozenset())})
    first = jsanalyzer.unread_pages(ds, "localhost", progress=progress)
    ds.js_pages_read |= set(first)
    assert len(first) == jsanalyzer.LATE_LOADS and jsanalyzer.unread_pages(ds, "localhost", progress=progress) == []
