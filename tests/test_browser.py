"""--headless, the login guard of the crawler, files that cannot be decoded, and HAR files."""
import base64
import json
import re

import pytest

from core import http_client, js_readable
from core.js_store import JsResponseStore, har_pages
from core.normalizer import page_origins
from core.parser import parse_output
from core.url_constructor import crawler_stop, destructive
from modules.active import browser_pages as bp
from modules.active.har_analyzer import analyze_har_file


class Store:
    _scope_spec = None

    def __init__(self):
        self.rows = []

    def _host_in_scope(self, host):
        return True

    def add(self, kind, value, source):
        self.rows.append((kind, value))
        return True


# ---- katana

def test_katana_reports_what_the_browser_sent():
    line = json.dumps({"request": {"method": "GET", "endpoint": "https://a.t.com/"}, "response": {"xhr_requests": [
        {"method": "GET", "endpoint": "https://a.t.com/rt/1|2", "headers": {"Referer": "https://a.t.com/"}},
        {"method": "POST", "endpoint": "https://api.t.com/save", "headers": {"Referer": "https://a.t.com/"}},
        {"method": "OPTIONS", "endpoint": "https://api.t.com/save"}, {"endpoint": None}]}})
    failed = json.dumps({"request": {"endpoint": "https://b.t.com/"}, "error": "deadline"})
    v = parse_output("katana", "\n".join([line, line, failed, "https://c.t.com/x", "{broken"])).values
    assert v.count("url:https://a.t.com/") == 1 and "url:https://b.t.com/" in v and "url:https://c.t.com/x" in v
    assert "meta:browser_request=GET|https://a.t.com/rt/1%7C2|https://a.t.com/" in v
    assert "meta:browser_request=POST|https://api.t.com/save|https://a.t.com/" in v
    assert "url:https://api.t.com/save" not in v and not any("OPTIONS" in x for x in v)


@pytest.mark.parametrize("url", """https://h/logout https://h/auth/sign-out https://h/users/logoff.php https://h/?logout=1 https://h/users/7/delete
    https://h/delete-account https://h/x?action=delete&id=5 https://h/admin/restart/ https://h/cancel/policy https://h/deleted-items https://h/about
    https://h/login https://h/password-reset https://h/layout https://h/dropbox https://h/x?mode=dark https://h/undelete""".split())
def test_crawler_keeps_away_from_what_ends_the_login(url):
    assert bool(re.search(crawler_stop(), url)) == destructive(url)


def test_crawler_stop_is_one_option_for_katana():
    assert "," not in crawler_stop()            # katana splits the option at a comma and then crawls nothing


# ---- the browser step

def test_page_that_loads_a_script_owns_its_addresses():
    meta = ["js_page=https://cdn.t.com/w.js|https://a.t.com", "browser_request=GET|https://b.t.com/x.js|https://b.t.com/", "js_page=https://b.t.com/y.js|https://b.t.com"]
    assert page_origins(meta) == {"https://cdn.t.com/w.js": ["https://a.t.com"]}


def test_one_page_of_each_kind():
    seen, per = set(), {}
    got = bp._next_pages(["https://h/", "https://h/shop/1", "https://h/shop/2", "https://h/a.png", "https://h/b"], seen, per)
    more = bp._next_pages(["https://h/c", "https://h/d", "https://h/e"], seen, per)
    assert got == ["https://h/", "https://h/b", "https://h/shop/1"] and len(got + more) == bp.PAGES_PER_HOST


class Wire:
    def __init__(self):
        self.on, self.out, self.alive = {}, [], True

    def post(self, method, params=None, session=None, wait=None):
        self.out.append((method, params))


def _page(monkeypatch, headers=None):
    monkeypatch.setattr(http_client, "_AUTH_HEADERS", headers or {})
    monkeypatch.setattr(http_client, "_AUTH_APEX", "t.com" if headers else None)
    p = bp._Page(Wire(), "https://a.t.com/", "UA", lambda h: h.endswith("t.com"))
    p._sessions, p.frame = ["s"], "f"
    return p


def _ask(p, url, kind="Fetch", **headers):
    p.c.out.clear()
    p._event("s", "Fetch.requestPaused", {"requestId": "1", "resourceType": kind, "request": {"url": url, "headers": headers}})
    return p.c.out[0]


def test_login_goes_to_the_target_only(monkeypatch):
    p = _page(monkeypatch, {"Authorization": "Bearer s3cret", "Cookie": "sid=1"})
    assert {"name": "Authorization", "value": "Bearer s3cret"} in _ask(p, "https://api.t.com/me")[1]["headers"]
    for url in ("https://evil.com/x", "https://t.com.evil.com/x"):
        assert "s3cret" not in json.dumps(_ask(p, url, Authorization="Bearer s3cret"))      # also when a redirect brought it along
    assert _ask(p, "https://a.t.com/logout", "Document")[0] == "Fetch.failRequest"
    assert _ask(p, "https://a.t.com/api/orders")[0] == "Fetch.continueRequest"


def test_without_a_login_only_pictures_are_left_out(monkeypatch):
    p = _page(monkeypatch)
    assert _ask(p, "https://a.t.com/logout", "Document")[0] == "Fetch.continueRequest"
    assert _ask(p, "https://a.t.com/x.png", "Image")[0] == "Fetch.failRequest"


def test_requests_become_candidates(monkeypatch):
    p, ds, calls = _page(monkeypatch), Store(), {}
    def sent(i, url, kind, method="GET", status=200, mime="application/json"):
        p._event("s", "Network.requestWillBeSent", {"requestId": i, "type": kind, "documentURL": "https://a.t.com/app", "request": {"url": url, "method": method}})
        p._event("s", "Network.responseReceived", {"requestId": i, "response": {"status": status, "mimeType": mime}})
    sent("1", "https://api.t.com/v1/x?a=1#f", "Fetch")
    sent("2", "https://a.t.com/save", "XHR", "POST", 201)
    sent("3", "https://cdn.t.com/late.js", "Script", mime="text/javascript")
    sent("4", "https://other.org/track", "Fetch")
    p._event("s", "Network.webSocketCreated", {"requestId": "5", "url": "wss://a.t.com/live"})
    bp._keep(p, ds, lambda h: h.endswith("t.com"), calls)
    meta = {v for k, v in ds.rows if k == "meta"}
    assert meta == {"browser_request=GET|https://api.t.com/v1/x?a=1|https://a.t.com/app|200", "browser_request=POST|https://a.t.com/save|https://a.t.com/app|201",
                    "js_page=https://cdn.t.com/late.js|https://a.t.com", "browser_request=GET|wss://a.t.com/live|https://a.t.com/|"}
    assert ("url", "https://cdn.t.com/late.js") in ds.rows and not any("other.org" in v for _, v in ds.rows)


# ---- files that cannot be decoded

CODE = 'fetch("/api/hidden/list").then(function(r){return r.json()});' * 40


def test_code_that_cannot_be_read_is_named():
    coded = base64.b64encode(bytes(c ^ 91 for c in CODE.encode())).decode()
    assert js_readable.unreadable(f'var d="{coded}";eval(atob(d).split("").map(function(c){{return String.fromCharCode(c.charCodeAt(0)^91)}}).join(""));') == "packed"
    assert js_readable.unreadable("(![]+[])[+[]]+(!![]+[])[+!+[]]+" * 200) == "symbols"
    assert js_readable.unreadable("var a=_0x4f21;" + "".join(f"x[_0x4f21(0x{i:x})](_0x4f21(0x{i + 1:x}));" for i in range(80))) == "strings"
    assert js_readable.unreadable("var q=z;" + "".join(f"x[q({i})](q({i + 1}));" for i in range(100))) == "strings"


def test_ordinary_code_is_not_named():
    picture = base64.b64encode(bytes(range(256)) * 20).decode()
    for ok in (CODE, 'eval(atob("' + base64.b64encode(CODE.encode()).decode() + '"))', f'var i="data:image/png;base64,{picture}";show(i);',
               f'var t="{picture}";function f(a){{return new Function("a",a)}}' + CODE * 2, "e.exports=n(12);var a=n(345),b=n(17);" * 60, ""):
        assert js_readable.unreadable(ok) == ""


def test_long_text_with_many_quotes_is_fast():
    import time
    blob = "var _0x1a2b=['a','b'];(function(a,b){a.push(a.shift())}(_0x1a2b,0x1f));var _0x3c=function(a){return _0x1a2b[a]};var s=\"" + '\\"key\\":1,' * 40_000 + '";'
    t0 = time.time()
    js_readable.tidy(blob)
    assert time.time() - t0 < 2
    assert js_readable.tidy("""x='a'+"b"+'c';y='d'+'e'.length""") == 'x="abc";y="d"+"e".length'


# ---- HAR

def _entry(url, body, mime="application/javascript", ref="", b64=False):
    c = {"mimeType": mime, "text": base64.b64encode(body.encode()).decode() if b64 else body, **({"encoding": "base64"} if b64 else {})}
    return {"request": {"method": "GET", "url": url, "headers": [{"name": "Referer", "value": ref}]}, "response": {"status": 200, "headers": [], "content": c}}


@pytest.mark.parametrize("name,enc,cut", [("Chrome", "utf-8", 0), ("Fiddler", "utf-8-sig", 0), ("utf-16", "utf-16", 0), ("cut off", "utf-8", 60)])
def test_har_of_other_tools(tmp_path, name, enc, cut):
    entries = [_entry("https://t.com/a.js", CODE), _entry("https://t.com/c.js", CODE + "//c", b64=True), _entry("https://t.com/api/me", '{"id":1}', "application/json"), _entry("https://t.com/b.js", CODE + "//b")]
    text = json.dumps({"log": {"pages": [], "entries": entries}})
    f = tmp_path / "x.har"
    f.write_bytes(text[:len(text) - cut].encode(enc))
    st = JsResponseStore()
    assert st.load_har(str(f), "t.com")["ok"] == (2 if cut else 3)
    assert st.get("https://t.com/c.js") == CODE + "//c"
    assert analyze_har_file(str(f), "t.com", Store(), lambda h: True)["stats"]["live_eps"] == 1


def test_har_names_the_page_of_a_script_and_reads_wrong_types(tmp_path):
    f = tmp_path / "x.har"
    f.write_text(json.dumps({"log": {"entries": [_entry("https://cdn.t.com/a.js", CODE, "text/html", "https://panel.t.com/x"), _entry("https://t.com/own.js", CODE, ref="https://t.com/"),
                                                 _entry("https://t.com/gone.js", "<!doctype html><title>404</title>", "text/html")]}}))
    assert har_pages(str(f), lambda h: True) == [("https://cdn.t.com/a.js", "https://panel.t.com")]
    st = JsResponseStore()
    assert st.load_har(str(f), "t.com")["ok"] == 2 and st.get("https://cdn.t.com/a.js") == CODE
    f.write_text("not json")
    with pytest.raises(ValueError):
        st.load_har(str(f), "t.com")


def test_har_answer_that_every_name_gets_is_not_live(tmp_path, monkeypatch):
    from modules.active import analyzer
    now = {"/api/ghost": ("same", 200), "/api/real": ("live", 200), "/api/mine": ("same", 401)}      # /api/mine: 200 with the login of the browser
    asked = []
    monkeypatch.setattr(analyzer, "make_judge", lambda ds: None)
    monkeypatch.setattr(analyzer, "_judge_url", lambda j, u: asked.append(u) or dict(zip(("kind", "status"), now[u[13:]])))
    f = tmp_path / "x.har"
    f.write_text(json.dumps({"log": {"entries": [_entry("https://t.com" + p, '{"id":1}', "application/json") for p in now]}}))
    offline, checked = Store(), Store()
    analyze_har_file(str(f), "t.com", offline, lambda h: True)
    assert not asked and sum(v.startswith("js_live=") for _, v in offline.rows) == 3
    analyze_har_file(str(f), "t.com", checked, lambda h: True, verify=True)
    live = [v.split("|")[2] for _, v in checked.rows if v.startswith("js_live=")]
    assert sorted(live) == ["/api/mine", "/api/real"]
    assert ("meta", "browser_request=GET|https://t.com/api/ghost|https://t.com/api/ghost|") in checked.rows      # listed as not confirmed, with the reason


def test_one_bad_cookie_does_not_cost_the_others():
    """Chrome drops the whole list of a call for one entry that it does not like."""
    class Chrome:
        jar = []

        def post(self, _method, params):
            if not any("\x01" in c["value"] or c["name"].startswith("__Host-") and c["url"].startswith("http:") for c in params["cookies"]):
                self.jar += [{"name": c["name"], "domain": c["url"].split("/")[2]} for c in params["cookies"]]

        def call(self, _method):
            return {"cookies": self.jar}
    a, b, chrome = "https://a.test/", "http://b.test/", Chrome()
    names = [("__Host-s", "1", a), ("x", "1", a), ("odd", "\x01", a), ("__Host-s", "1", b), ("x", "1", b)]
    assert bp._set_cookies(chrome, [{"name": n, "value": v, "url": u} for n, v, u in names]) == ["odd (a.test)"]
    assert [(c["name"], c["domain"]) for c in chrome.jar] == [("__Host-s", "a.test"), ("x", "a.test"), ("x", "b.test")]
