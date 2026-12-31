"""Names, addresses, HTTP client, storage."""
import json
import os
import pathlib
import re
import time

import pytest

from core import http_client, reporter
from core.normalizer import normalize, plain_http_hosts, safe_host
from core.url_constructor import destructive, fill_placeholders


@pytest.mark.parametrize("label", ["https://shop.acme.com (inline)", "https://shop.acme.com/ (inline)", "[dyn] https://shop.acme.com/a.js",
                                   "https://shop.acme.com/a.js (source)", "https://shop.acme.com:8443 (json)"])
def test_host_of_a_labelled_source(label):
    from modules.active import analyzer, jsanalyzer
    assert safe_host(label) == analyzer._host_of(label) == jsanalyzer._host_of(label) == "shop.acme.com"


def test_same_address_is_stored_once(ds):
    ds.add("url", "https://acme.com:443/a", "x")
    ds.add("url", "https://acme.com/a", "y")
    ds.add("url", "http://acme.com:80/a", "y")
    assert sorted(ds.get_values("url")) == ["http://acme.com/a", "https://acme.com/a"]
    with pytest.raises(Exception):
        normalize("ip", "010.1.1.1")         # octal for some programs, decimal for others


def test_iter_values_does_not_hold_the_lock(ds):
    import threading
    for i in range(5):
        ds.add("url", f"https://acme.com/{i}", "x")
    it = ds.iter_values("url")
    next(it)
    t = threading.Thread(target=ds.add, args=("url", "https://acme.com/new", "x"), daemon=True)
    t.start()
    t.join(2)
    assert not t.is_alive()


@pytest.mark.parametrize("url,yes", [
    ("/auth/logout", 1), ("/user/signOut", 1), ("/users/7/delete", 1), ("/x?action=delete&id=5", 1), ("/x?logout", 1), ("/users/{}/remove", 1),
    ("/cancel/policy", 0), ("/deleted-items", 0), ("/orders/create", 0), ("/reset-password", 0), ("/catalog/outdoor", 0),
    ("https://logout.acme.com/", 0), ("/x?remove=false", 0), ("/api/v1/transfers", 0)])
def test_destructive(url, yes):
    assert destructive(url) == bool(yes)


def test_optional_part_of_a_route():
    assert fill_placeholders("/users/:id?/posts") == "/users/999999999/posts"


def test_plain_http_hosts(ds):
    ds.host_bases = {"legacy.acme.com": "http://legacy.acme.com", "www.acme.com": "https://www.acme.com"}
    assert plain_http_hosts(ds) == {"legacy.acme.com"}


# ------------------------------------------------------------------ HTTP client
@pytest.fixture
def login():
    http_client.set_auth_headers([("Cookie", "sid=secret"), ("X-Api-Key", "secret")], "localhost")
    yield
    http_client.set_auth_headers([], None)


def test_login_is_not_sent_to_another_host(site, login, client):
    other = site(lambda r: (200, {}, "{}"))
    away = other.replace("localhost", "127.0.0.1")
    base = site(lambda r: (302, {"Location": away + "/x"}, "") if r.path == "/" else (200, {}, "{}"))
    http_client.get_text(base + "/", retries=1)
    http_client.get_status(base + "/")
    http_client.get_response(base + "/", follow_redirects=True, headers={"Authorization": "Bearer mine"})
    assert base.seen and all(h.get("cookie") == "sid=secret" for _m, _p, h in base.seen)
    assert len(other.seen) == 3 and not any("secret" in str(h) or "mine" in str(h) for _m, _p, h in other.seen)


def test_utf8_without_charset(site):
    base = site(lambda r: (200, {"Content-Type": "application/javascript"}, 'var a="ş€";'))
    assert "ş€" in http_client.get_text(base + "/a.js", retries=1)


def test_broken_body_is_asked_again(site, nosleep, client):
    n = []

    def answer(r):
        n.append(1)
        body = "x" * 5000
        return 200, {"Content-Length": "5000"}, body[:100] if len(n) == 1 else body
    text = http_client.get_text(site(answer) + "/a.js", retries=3)
    assert len(text) == 5000 and len(n) == 2


def test_a_redirect_with_308(site, client):
    base = site(lambda r: (308, {"Location": "/b"}, "") if r.path == "/a" else (200, {}, "arrived"))
    assert http_client.get_text(base + "/a", retries=1) == "arrived"
    assert http_client.get_response(base + "/a", follow_redirects=True)["body"] == "arrived"
    assert http_client.get_response(base + "/a")["status"] == 308


def test_challenge_words_inside_real_js():
    from core.js_store import _is_html_challenge
    js = '"use strict";(self.webpackChunk=self.webpackChunk||[]).push([[1],{2:()=>{const n={w:"Just a moment..."}}}]);'
    assert not _is_html_challenge(js)
    assert _is_html_challenge("<!DOCTYPE html><html><head><title>Just a moment...</title></head></html>")


# ------------------------------------------------------------------ running tools
def test_children_of_a_finished_tool_are_stopped(tmp_path):
    from core.runner import run_tool
    pid = tmp_path / "pid"
    run_tool(["bash", "-c", f"sleep 300 & echo $! > {pid}; echo done"], timeout=20)
    time.sleep(0.3)
    stat = pathlib.Path("/proc", pid.read_text().strip(), "stat")
    assert not stat.exists() or stat.read_text().rpartition(")")[2].split()[0] == "Z"


def test_one_odd_finding_does_not_cost_the_report(tmp_path, monkeypatch):
    from core import reporter
    bad = {"kind": "dnsintel", "value": "dnsintel=saas||", "sources": ["x"]}
    good = {"kind": "graphql", "value": "graphql=https://api.acme.com/graphql", "sources": ["x"]}
    monkeypatch.setattr(reporter, "_supplychain_detail", lambda *a: 1 / 0)
    broken = {"kind": "supplychain", "value": "supplychain=red|package|x|y", "sources": ["x"]}
    a = {"domain": "acme.com", "meta_findings": [bad, broken, good], "subdomains": [], "urls": {}, "stats": {}, "parameters": {},
         "technologies": [], "secrets": [], "ips": [], "emails": [], "ports": []}
    _d, rows, _s = reporter._html_dataset(a)
    assert {r["type"] for r in rows} >= {"dnsintel", "supplychain", "graphql"}
    out = tmp_path / "r.html"
    reporter.save_html(a, str(out))
    assert "api.acme.com/graphql" in out.read_text()


def test_version_is_the_same_everywhere():
    from core.version import VERSION
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    assert VERSION == open(os.path.join(root, "VERSION")).read().strip()
    assert json.dumps(VERSION)


def test_an_earlier_report_is_comparable(tmp_path):
    from core.monitor import _normalize_url_for_diff as norm, compute_diff, import_from_report
    (tmp_path / "raw").mkdir()
    (tmp_path / "report.json").write_text('{"domain":"acme.com","urls":{"interesting":[]}}')
    (tmp_path / "raw" / "urls_all.txt").write_text("https://acme.com/a\n")
    (tmp_path / "raw" / "meta_js_hash.txt").write_text("https://acme.com/a.js|111\n")
    now = {"urls": ["https://acme.com/a", "https://acme.com/b"], "js_hashes": {"https://acme.com/a.js": "222"}}
    assert compute_diff(now, import_from_report(str(tmp_path / "report.json"))) == {"urls": ["https://acme.com/b"], "changed_js": ["https://acme.com/a.js"]}
    (tmp_path / "raw" / "urls_all.txt").unlink()
    assert "urls" not in compute_diff(now, import_from_report(str(tmp_path / "report.json")))
    assert norm("https://a.com/docs/version-2024final") != norm("https://a.com/docs/version-2023final")
    assert norm("https://a.com/js/main.8d7e6f5a.js") == norm("https://a.com/js/main.1a2b3c4d.js")


def _analysis(*metas, **more):
    kinds = [{"kind": k, "value": v, "sources": ["x"]} for k, v in metas]
    return {"domain": "acme.com", "stats": {}, "subdomains": [], "ports": [], "technologies": [], "meta_findings": kinds,
            "urls": {"interesting": [], "total": 0}, **more}


def test_a_public_key_is_no_leak(tmp_path, capsys):
    a = _analysis(("js_secret", "js_secret=PUBLIC[info] Google OAuth ID (public)|https://acme.com/a.js|1-x.apps.googleusercontent.com"),
                  ("js_secret", "js_secret=JWT[info] exp EXPIRED|https://acme.com/a.js|eyJa.b.c"),
                  ("js_secret", "js_secret=JWT[kritik] alg=none|https://acme.com/a.js|eyJd.e.f"),
                  ("js_secret", "js_secret=Twilio SID|https://acme.com/a.js|AC0"), ("js_secret", "js_secret=AWS Access Key|https://acme.com/a.js|AKIA1"))
    reporter.save_findings_jsonl(a, tmp_path / "f.jsonl")
    want = {"1-x.apps.googleusercontent.com": "info", "eyJa.b.c": "info", "eyJd.e.f": "critical", "AC0": "medium", "AKIA1": "critical"}
    assert {r["value"]: r["severity"] for r in map(json.loads, (tmp_path / "f.jsonl").read_text().splitlines())} == want
    assert {r["value"]: r["severity"] for r in reporter._html_dataset(a)[1]} == want
    reporter.save_markdown(a, tmp_path / "r.md")
    reporter.print_report(a)
    for text in ((tmp_path / "r.md").read_text(), capsys.readouterr().out):
        at = [text.index(v + end) for v, end in (("eyJd.e.f", ""), ("eyJa.b.c", ""))]
        assert at[0] < at[1]                                    # the worst first
        assert not re.search(r"(?:YÜKSEK|HIGH|KRİTİK|CRITICAL)[^\n]*(?:PUBLIC|EXPIRED|Twilio)", text)


def test_links_lead_to_the_right_server(ds):
    for v in ("js_page=https://cdn.acme.com/a.js|https://panel.acme.com", "js_page=https://cdn.acme.com/a.js|https://app.acme.com"):
        ds.add("meta", v, "x")
    a = _analysis(("js_endpoint", "js_endpoint=0|https://cdn.acme.com/a.js|/svc/users/{}"), ("js_endpoint", "js_endpoint=0|http://old.acme.com:8080/b.js|/svc/old"),
                  ("js_route", "js_route=/admin|https://cdn.acme.com/a.js|router"), ("js_live", "js_live=old.acme.com|200|/x.php|https://acme.com/a.js"),
                  ("js_live", "js_live=acme.com|401|/api/users/credentials|https://acme.com/a.js"),
                  ("js_param_endpoint", r"js_param_endpoint=0|https://acme.com/c.js|/u/:id(\d+)/:kind(new|old)"),
                  subdomains=[{"subdomain": "old.acme.com", "base": "http://old.acme.com", "priority": "low"}])
    rows = {(r["type"], r["value"]): r for r in reporter._html_dataset(a)[1]}
    first = rows["js_endpoint", "/svc/users/{}"]
    assert [first["link"], *first["links"]] == ["https://app.acme.com/svc/users/999999999", "https://panel.acme.com/svc/users/999999999"]
    assert rows["js_endpoint", "/svc/old"]["link"] == "http://old.acme.com:8080/svc/old"
    assert rows["js_route", "/admin"]["link"] == "https://app.acme.com/admin"
    assert rows["js_live", "/x.php"]["link"] == "http://old.acme.com/x.php" and rows["subdomain", "old.acme.com"]["link"] == "http://old.acme.com"
    assert rows["js_live", "/api/users/credentials"]["severity"] == "medium"        # a path of the API, not a leaked file
    assert rows["js_param_endpoint", r"/u/:id(\d+)/:kind(new|old)"]["link"] == "https://acme.com/u/1/new"


def test_a_working_key_is_in_every_report(tmp_path):
    a = _analysis(("secret_verified", "secret_verified=GitHub|valid|user x|ghp_…abcd"))
    a["urls"]["blocked_count"] = 7
    reporter.save_markdown(a, tmp_path / "r.md")
    text = (tmp_path / "r.md").read_text()
    assert "ghp_…abcd" in text and "_urls_blocked.txt" in text


def test_check_of_cloudflare_is_no_part_of_the_address():
    from core.normalizer import normalize
    assert normalize("url", "https://h.test/hc/a?__cf_chl_tk=x.1&__cf_chl_rt_tk=y") == "https://h.test/hc/a"
    assert normalize("url", "https://h.test/hc/a?b=2&__cf_chl_f_tk=x&a=1") == "https://h.test/hc/a?a=1&b=2"
