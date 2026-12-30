"""--cf-browser with a made-up window: who waits, which cookie goes where, and what happens if nobody comes."""
import http.client
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from core import cf_gate, http_client
from core.runner import reset_skip, request_skip

AGENT = "Mozilla/5.0 (X11; Linux x86_64) Chrome/156.0.0.0 Safari/537.36"
CHALLENGE = (403, {"cf-mitigated": "challenge", "Content-Type": "text/html"}, "<title>Just a moment...</title>")


class Window:
    """Stands in for Chrome: `ticks` says when the box is ticked (None: never) and which cookie comes of it."""
    def __init__(self, cf, url):
        self.cf, self.url, self.began, self.closed = cf, url, time.monotonic(), False
        cf.windows.append(self)

    def cookie(self, host):
        if self.closed or self.cf.closes:
            return None
        if self.cf.ticks is None or time.monotonic() - self.began < self.cf.ticks:
            return ()
        value = f"v{len(self.cf.windows)}" if self.cf.works else f"x{time.monotonic()}"          # each click may bring a new one
        if self.cf.works:
            self.cf.good.add(value)
        return self.cf.domain or host, value, AGENT

    def close(self):
        self.closed = True


class Cloudflare:
    """The fake site and the state of the test."""
    def __init__(self):
        self.good, self.windows, self.ticks, self.works, self.closes, self.domain, self.never = set(), [], 0.0, True, False, "", "/never"

    def answer(self, r):
        cookies = dict(c.strip().partition("=")[::2] for c in (r.headers.get("Cookie") or "").split(";"))
        if cookies.get("cf_clearance") not in self.good or r.headers.get("User-Agent") != AGENT or r.path.startswith(self.never):
            return CHALLENGE
        return 200, {"Content-Type": "application/json"}, '{"path":"%s"}' % r.path


@pytest.fixture
def cf(site, progress, monkeypatch):
    cf = Cloudflare()
    cf.site, cf.said = site(cf.answer), progress.said
    monkeypatch.setattr(cf_gate.Gate, "PAUSE", 0.1)
    monkeypatch.setattr(cf_gate.Gate, "POLL", 0.1)
    reset_skip()

    def start(minutes=0.5, in_scope=lambda h: h in ("localhost", "127.0.0.1")):
        cf_gate._gate = cf.gate = cf_gate.Gate(minutes * 60, progress, in_scope, lambda url: Window(cf, url))
        return cf
    cf.start = start
    yield cf
    cf_gate.disable()
    reset_skip()
    http_client.set_auth_headers([], None)


def ask(url):
    return http_client.get_text(url, retries=1, timeout=5)


def test_nothing_changes_without_the_option(cf):
    from modules.active.analyzer import _probe_once
    headers = {"User-Agent": "x", "Cookie": "a=1; cf_clearance=mine"}
    assert cf_gate.merge(headers, "localhost") is headers and not cf_gate.passed(cf.site + "/", 0) and not cf_gate.last_chance()
    assert ask(cf.site + "/api/1") is None and http_client.last_fetch_status() == 403
    assert _probe_once(cf.site + "/api/1")["blocked"] and "challenge" not in _probe_once(cf.site + "/api/1", method="POST")
    assert not cf.windows


def test_one_window_for_all_who_wait(cf):
    from modules.active.analyzer import _probe_once
    cf.ticks = 1.5
    cf.start()
    with ThreadPoolExecutor(12) as pool:
        texts = list(pool.map(lambda i: ask(f"{cf.site}/api/{i}"), range(8)))
        probes = list(pool.map(lambda m: _probe_once(cf.site + "/api/p", method=m), ("GET", "POST", "OPTIONS")))
    assert all(texts) and [p["status"] for p in probes] == [200] * 3
    assert len(cf.windows) == 1 and cf.windows[0].closed and cf.windows[0].url == cf.site + "/"


def test_every_module_that_asks_by_itself(cf, ds, progress, monkeypatch):
    """They have an HTTP client of their own; with and without the option."""
    from modules.active import bypass, cors, discovery, graphql
    from modules.passive import favicon
    from utils import dns_utils
    host, port = cf.site[7:].split(":")
    real = http.client.HTTPConnection
    monkeypatch.setattr(http.client, "HTTPConnection", lambda h, p=None, **k: real(h, int(port) if p == 80 else p, **k))
    for on in (0, 1):
        if on:
            cf.start()
        assert dns_utils.http_probe(cf.site[7:]).get("status") == (200 if on else 403)
        for call in (lambda: cors._fetch_acao(cf.site + "/api"), lambda: graphql._introspect(cf.site + "/graphql"),
                     lambda: discovery._fingerprint(host, scheme="http"), lambda: favicon._get(cf.site + "/favicon.ico", host, 5, 1000),
                     lambda: bypass._raw_fetch("http", host, int(port), "/api/1")):
            seen = len(cf.site.seen)
            call()
            assert len(cf.site.seen) > seen
            assert not on or "cf_clearance" in cf.site.seen[-1][2].get("cookie", "")


def test_the_cookie_ends(cf):
    cf.start()
    assert ask(cf.site + "/api/1")
    cf.good.clear()
    with ThreadPoolExecutor(6) as pool:
        assert all(pool.map(lambda i: ask(f"{cf.site}/api/{i}"), range(6)))
    assert len(cf.windows) == 2


def test_waiting_for_the_user_does_not_make_a_host_slow(cf, ds):
    from modules.active.analyzer import answers
    from modules.active.live_judge import SLOW_FROM
    cf.ticks = SLOW_FROM + 1.5
    cf.start()
    assert answers(cf.site, ds) == 1


def test_nobody_comes_and_then_somebody_does(cf):
    cf.ticks = None
    cf.start(0.01)
    began = time.monotonic()
    assert [ask(f"{cf.site}/api/{i}") for i in range(4)] == [None] * 4
    assert time.monotonic() - began < 4 and len(cf.windows) == 1 and not cf.windows[0].closed      # asked once, still open
    assert not cf_gate.last_chance()
    threading.Timer(0.2, lambda: setattr(cf, "ticks", 0)).start()
    cf.gate.wait = 10
    assert cf_gate.last_chance() and ask(cf.site + "/api/1") and len(cf.windows) == 1


def test_ctrl_k_ends_the_wait(cf):
    cf.ticks = None
    cf.start(5)
    threading.Timer(0.5, request_skip).start()
    began = time.monotonic()
    assert ask(cf.site + "/api/1") is None and time.monotonic() - began < 4


def test_a_closed_window_is_a_no(cf):
    cf.closes = True
    cf.start()
    assert [ask(f"{cf.site}/api/{i}") for i in range(3)] == [None] * 3 and len(cf.windows) == 1


def test_a_cookie_that_works_only_in_the_browser(cf):
    cf.works = False
    cf.start()
    assert [ask(f"{cf.site}/api/{i}") for i in range(3)] == [None] * 3 and len(cf.windows) == 1
    assert any("--js-har" in str(x) for x in cf.said)


def test_an_address_that_always_wants_more(cf):
    cf.start()
    assert ask(cf.site + "/api/1")
    assert [ask(f"{cf.site}/never/{i}") for i in range(4)] == [None] * 4
    assert len(cf.windows) == 2 and ask(cf.site + "/api/2")         # asked once more for this host, not for every address
    cf.good.clear()
    assert ask(cf.site + "/api/3") and len(cf.windows) == 3         # and the cookie is renewed as before


def test_an_ended_cookie_is_noticed_next_to_closed_addresses(cf):
    cf.start()
    assert ask(cf.site + "/api/1") and ask(cf.site + "/never/1") is None and ask(cf.site + "/never/2") is None
    cf.good.clear()
    assert ask(cf.site + "/api/2") and len(cf.windows) == 3


def test_two_hosts_below_the_same_domain_with_cookies_of_their_own(cf, monkeypatch):
    """x.test has a cookie for all; a.x.test and b.x.test are zones of their own that do not take it."""
    gate = cf.start().gate
    good = {}                                       # value: domain it is good for

    def answer(url, timeout=0):
        host = cf_gate._host(url)
        value = gate.merge({}, host).get("Cookie", "").rpartition("=")[2]
        want = host if host in ("a.x.test", "b.x.test") else "x.test"
        return {"status": 403 if good.get(value) != want else 200, "headers": {"cf-mitigated": "challenge"} if good.get(value) != want else {}, "body": ""}

    class Own(Window):
        def cookie(self, host):
            if self.closed:
                return None
            d = host if host in ("a.x.test", "b.x.test") else "x.test"
            value = f"n{len(cf.windows)}"
            good[value] = d
            return "." + d, value, AGENT
    gate.opener, gate.in_scope = (lambda url: Own(cf, url)), (lambda h: True)
    monkeypatch.setattr(http_client, "get_response_once", answer)

    def challenged(host):
        since, url = cf_gate.mark(), f"https://{host}/api"
        while answer(url)["status"] == 403:
            if not cf_gate.passed(url, since):
                return True
        return False
    hosts = ("x.test", "a.x.test", "c.x.test", "b.x.test", "a.x.test")
    assert not any(map(challenged, hosts)) and len(cf.windows) == 3
    for _ in range(2):                              # all of them end, in any order
        good.clear()
        assert not any(map(challenged, hosts))
    assert len(cf.windows) == 9


def test_a_silent_host_is_asked_once(cf, monkeypatch):
    cf.start().gate.in_scope = lambda h: True
    asked = []
    monkeypatch.setattr(http_client, "get_response", lambda url, **k: asked.append(url))
    for _ in range(5):
        cf_gate.fresh("down.test")
    assert len(asked) == 2


def test_who_says_no_three_times_is_left_alone(cf, monkeypatch):
    monkeypatch.setattr(cf_gate, "_host", lambda url: url.split("/")[3])        # /host/...: many hosts on one server
    cf.closes = True
    cf.start(in_scope=lambda h: True)
    for i in range(6):
        ask(f"{cf.site}/h{i}/x")
    assert len(cf.windows) == 3


def test_hosts_out_of_scope_get_no_window(cf):
    cf.start(in_scope=lambda h: False)
    assert ask(cf.site + "/api/1") is None and not cf.windows


def test_the_cookie_stays_with_its_host(client, cf, site):
    away = site(lambda r: (200, {}, "{}"))
    other = away.replace("localhost", "127.0.0.1")
    front = site(lambda r: (302, {"Location": other + "/x"}, "") if cf.answer(r)[0] == 200 else CHALLENGE)
    http_client.set_auth_headers([("cookie", "sid=me; cf_clearance=old"), ("User-Agent", "mine")], "localhost")
    cf.start()
    http_client.get_text(front + "/go", retries=1)
    http_client.get_response(front + "/go", follow_redirects=True)
    sent = [h for _m, p, h in front.seen if p == "/go"][-1]
    assert sent["cookie"] == "sid=me; cf_clearance=v1" and sent["user-agent"] == AGENT
    assert away.seen and not any("cf_clearance" in str(h) for _m, _p, h in away.seen)


@pytest.mark.parametrize("domain,host,yes", [(".acme.com", "acme.com", 1), (".acme.com", "a.b.acme.com", 1), ("acme.com", "www.acme.com", 0),
                                             (".acme.com", "notacme.com", 0), ("www.acme.com", "www.acme.com", 1)])
def test_hosts_of_a_cookie(domain, host, yes):
    assert cf_gate._Pass(domain, "v", AGENT, "", 1).fits(host) == bool(yes)


@pytest.mark.parametrize("status,headers,body,yes", [
    (403, {"cf-mitigated": "challenge"}, "", 1), (503, {}, "<script>window._cf_chl_opt={}</script>", 1),
    (403, {"server": "cloudflare"}, "Sorry, you have been blocked", 0), (200, {}, 'x="_cf_chl_opt"', 0), (403, {}, "", 0)])
def test_what_is_a_challenge(status, headers, body, yes):
    assert cf_gate.is_challenge(status, headers, body) == bool(yes)


def test_no_screen_no_window(progress, monkeypatch):
    for name in ("DISPLAY", "WAYLAND_DISPLAY"):
        monkeypatch.delenv(name, raising=False)
    assert not cf_gate.enable(5, progress, lambda h: True) and not cf_gate.on() and progress.said[0][0] == "warn"


def test_a_host_out_of_scope_is_not_asked(cf, monkeypatch):
    cf.start().gate.in_scope = lambda h: False
    monkeypatch.setattr(http_client, "get_response", lambda url, **k: pytest.fail("asked " + url))
    cf_gate.fresh("example.test")
