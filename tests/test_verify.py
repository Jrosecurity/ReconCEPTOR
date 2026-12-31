"""Verification of JS endpoints on hosts that limit requests, behind a CDN; the hosts are functions, the clock runs faster."""
import collections
import json
import os
import re
import threading
import time

import pytest

PAGE = "https://www.x.test/en/faq (inline)"
FILE = "https://www.x.test/app.js"


class _Clock:
    """`speed` seconds pass in one."""
    def __init__(self, speed):
        self.speed = speed

    def __getattr__(self, name):
        return getattr(time, name)

    def monotonic(self):
        return time.monotonic() * self.speed

    def sleep(self, s):
        time.sleep(max(0, s) / self.speed)


@pytest.fixture
def world(monkeypatch, ds, tmp_path):
    """world(answer, endpoints, **options) verifies [(address, source)]; answer(host, path, method, now) -> (status, body)."""
    from core import cf_gate
    from modules.active import analyzer, live_judge
    clock = _Clock(150)
    for module in (analyzer, live_judge):
        monkeypatch.setattr(module, "time", clock)
    monkeypatch.setattr(cf_gate, "clock", clock.monotonic)

    def run(answer, endpoints, **options):
        asked, lock = [], threading.Lock()

        def probe(url, timeout=6.0, method="GET", echo="", **_k):
            host, _, path = url.split("://", 1)[1].partition("/")
            path = "/" + path
            clock.sleep(0.1)
            with lock:
                asked.append((host, path, method))
                got = answer(host, path, method, clock.monotonic())
            if got is None:
                return None
            status, body = got
            return {"status": status, "length": len(body), "title": "", "truncated": False, "location": "", "blocked": False, "allow": "", "acam": "",
                    "keys": live_judge.body_keys(body, url, echo), "retry_after": "", "is_html": body.startswith("<!doctype html>")}
        monkeypatch.setattr(analyzer, "_probe_once", probe)
        for ep, src in endpoints:
            ds.add("meta", f"js_endpoint=0|{src}|{ep}", "t")
        got = analyzer._verify_js_endpoints(ds, "x.test", 8, str(tmp_path), verify_max=0, **options)
        got["asked"] = asked
        got["found"] = {"{0}{2} {1}".format(*v.split("=", 1)[1].split("|")) for v in ds.get_values("meta") if v.startswith("js_live=")}
        got["file"] = lambda name: (tmp_path / name).read_text().split("\n")[:-1] if (tmp_path / name).exists() else []
        return got
    return run


def _made_up(path):
    return "zz9" in path.split("?")[0] or re.search(r"/q[a-z]{11}\b", path)


def test_a_host_that_refuses_does_not_stop_the_others(world):
    """The circuit breaker counted for all hosts together: 12,480 addresses of eleven hosts were skipped because of one."""
    def answer(host, path, method, now):
        if host == "busy.x.test":
            return 429, "slow down"
        return (200, '{"ok":"%s"}' % path) if re.fullmatch(r"/svc/item\d+", path) else (404, "no")
    eps = [(f"https://busy.x.test/svc/b{i}", FILE) for i in range(150)] + [(f"https://www.x.test/svc/item{i}", FILE) for i in range(150)]
    got = world(answer, eps)
    assert len(got["found"]) == 150 and all(x.startswith("www.x.test/svc/item") for x in got["found"])
    assert got["blocked"] == 150 and got["dead"] == 0               # refused is not dead


def test_a_host_that_refuses_for_minutes_is_asked_again(world):
    start = []

    def answer(host, path, method, now):
        start.append(now)
        if 1 < now - start[0] < 240:
            return 429, "slow down"
        return (200, '{"ok":"%s"}' % path) if re.fullmatch(r"/svc/item\d+", path) else (404, "no")
    got = world(answer, [(f"/svc/item{i}", FILE) for i in range(100)])
    assert len(got["found"]) == 100 and got["blocked"] == 0


def test_an_answer_kept_by_a_cdn_is_no_route(world):
    """One bad moment (503, 403), stored for one address: made-up names next to it get a fresh 404 each time."""
    kept = {}

    def answer(host, path, method, now):
        real = {"/api/admin": 403, "/api/report": 503, "/api/users": 200}.get(path.split("?")[0])
        if real:
            return real, '{"r":"%s"}' % real
        if path in ("/api/RPhFuAf", "/api/_app"):
            kept[path] = 503 if path.endswith("Af") else 403
        return kept.get(path, 404), '{"e":1}'
    got = world(answer, [(p, FILE) for p in ("/api/admin", "/api/report", "/api/users", "/api/RPhFuAf", "/api/_app")])
    assert got["found"] == {"www.x.test/api/admin 403", "www.x.test/api/report 503", "www.x.test/api/users 200"}
    assert {x.split()[0] for x in got["file"]("_js_endpoints_blocked.txt")} == {"/api/RPhFuAf", "/api/_app"}      # named, not lost


def test_one_refusal_of_options_is_no_route(world):
    first = set()

    def answer(host, path, method, now):
        if method == "OPTIONS" and path.startswith("/api/orders"):
            return 405, ""
        if method == "OPTIONS" and path.startswith("/api/ghost") and not first:
            first.add(path)
            return 403, ""
        return 404, ""
    got = world(answer, [("/api/orders", FILE), ("/api/ghost", FILE)])
    assert got["found"] == {"www.x.test/api/orders 405"}


class _Limit:
    """At most `n` answers in 10 seconds, then a pause of a minute; what the CDN has stored is not counted."""
    def __init__(self, n, store=()):
        self.n, self.store, self.times, self.until = n, store, collections.deque(), 0

    def refuses(self, path, now):
        if path in self.store:
            return False
        while self.times and self.times[0] < now - 10:
            self.times.popleft()
        if now < self.until or len(self.times) >= self.n:
            self.until = max(self.until, now + 60 if now >= self.until else 0)
            return True
        self.times.append(now)
        return False


@pytest.mark.parametrize("only", ["", "/api/"])
def test_a_limit_is_seen_behind_the_cdn(world, only):
    """The page asked for comparison came out of the store of the CDN, so the limit looked like the answer of single
    addresses and nobody slowed down. The same for a limit that counts only /api/."""
    real = {f"/api/{w}" for w in ("users", "orders", "auth/login", "cart", "stock")}
    limit = _Limit(60, {"/en/faq", "/api/first"})

    def answer(host, path, method, now):
        if path.startswith(only) and limit.refuses(path, now):
            return 429, "error 1015"
        p = path.split("?")[0]
        return (200, '{"ok":"%s"}' % p) if p in real or p == "/api/first" else (200, "<!doctype html>faq") if p == "/en/faq" else (404, "no")
    eps = [("/en/faq", FILE), ("/api/first", FILE)] + [(p, FILE) for p in real] + [(f"/api/gone/{i}", FILE) for i in range(120)]
    got = world(answer, eps)
    assert {x.split()[0][10:] for x in got["found"]} >= real | {"/api/first"}
    assert got["blocked"] == 0 and got["dead"] == 120


def test_endpoints_first_similar_pages_last(world):
    names, langs = [f"knife-{i}" for i in range(60)], ("en", "de", "fr", "es")
    pages = [(f"/{lang}/skin/{n}", PAGE) for n in names for lang in langs]
    limit = _Limit(50)

    def answer(host, path, method, now):
        if limit.refuses(path, now):
            return 429, "error 1015"
        if path.split("?")[0] == "/zz/late-endpoint":
            return 200, '{"a":1}'
        return (200, f"<!doctype html>{path}") if "/skin/knife-" in path else (404, "no")
    got = world(answer, pages + [("/zz/late-endpoint", FILE)], limited_minutes=0.5)
    asked = [p for _h, p, _m in got["asked"]]
    skins = [i for i, p in enumerate(asked) if "/skin/knife-" in p]
    assert "www.x.test/zz/late-endpoint 200" in got["found"]
    assert asked.index("/zz/late-endpoint") < skins[20]
    left = got["file"]("_js_endpoints_similar.txt")
    assert got["similar"] == len(left) > 100 and got["dead"] == got["blocked"] == 0
    assert len(left) + sum("/skin/" in x for x in got["found"]) == len(pages)        # each page is in one list


def test_without_a_limit_all_pages_are_asked(world):
    pages = [(f"/{lang}/skin/knife-{i}", PAGE) for i in range(25) for lang in ("en", "de", "fr")]
    got = world(lambda h, p, m, now: (200, f"<!doctype html>{p}") if "/skin/knife-" in p and h == "www.x.test" else (404, "no"), pages)
    assert len(got["found"]) == 75 and not got["similar"]


def test_a_repeated_check_replaces_the_earlier_one(world, ds, tmp_path):
    rows = {"js_live=www.x.test|503|/api/ghost|a": "js_verify", "js_live=www.x.test|200|/api/users|a": "js_verify", "js_live=www.x.test|405|/api/pay|a": "js_verify",
            "js_live=www.x.test|200|/api/seen|a": "har", "js_live=busy.x.test|200|/api/z|a": "js_verify",
            "js_live=down.x.test|200|/api/d|a": "js_verify", "js_live=www.x.test|405|/api/send|a": "js_verify", "js_live=www.x.test|200|/nocmp/a|a": "js_verify",
            "js_live=www.x.test|403|/api/old|a": "js_verify", "js_blocked_endpoint=/api/new|www.x.test|a": "js_verify"}
    for v, src in rows.items():
        ds.add("meta", v, src)

    def answer(host, path, method, now):
        if host == "busy.x.test":
            return 429, ""
        if host == "down.x.test":
            return None
        if path.startswith("/nocmp/"):                                  # nothing to compare with: made-up names are refused
            return (404, "no") if method == "OPTIONS" else (403, "a") if path == "/nocmp/a" else (429, "")
        if method == "OPTIONS" and path.startswith("/api/send"):        # OPTIONS does not answer today
            return 429, ""
        if method == "OPTIONS":
            return (405, "") if path.startswith("/api/pay") else (404, "")
        return (200, '{"p":"%s"}' % path) if path in ("/api/users", "/api/new") else (404, "no")
    (tmp_path / "_js_endpoints_blocked.txt").write_text("/api/new  <= www.x.test\n")
    got = world(answer, [("/api/new", FILE)])
    assert not (tmp_path / "_js_endpoints_blocked.txt").exists()
    assert got["found"] == {"www.x.test/api/new 200", "www.x.test/api/users 200", "www.x.test/api/pay 405", "www.x.test/api/seen 200", "busy.x.test/api/z 200",
                            "down.x.test/api/d 200", "www.x.test/api/send 405", "www.x.test/nocmp/a 200"}          # not clear: stays
    assert not [v for v in ds.get_values("meta") if v.startswith("js_blocked_endpoint=")]


def test_what_may_wait():
    from modules.active.analyzer import _similar_pages
    h = "x.test"
    pages = [(f"/{lang}/skin/a{i}", h) for lang in ("en", "de", "fr") for i in range(30)]
    code = [("/backend/getUser%d" % i, h) for i in range(30)]           # written in a script file
    single = [("/login", h), ("/en/faq", h), ("/de/faq", h), ("/fr/faq", h), ("/me/orders", h), ("/me", h), ("/ws", h), ("/qa", h), ("/x?a=1", h), ("/x?b=1", h)]
    paths = pages + code + single
    wait = _similar_pages(paths, {i for i, (p, _h) in enumerate(paths) if p.startswith("/backend/")})
    asked = {p for i, (p, _h) in enumerate(paths) if i not in wait}
    assert asked == {p for p, _h in code} | {"/login", "/en/faq", "/me/orders", "/me", "/ws", "/qa", "/x?a=1", "/x?b=1"}
    assert collections.Counter(wait.values()) == {1: 3, 2: 27, 3: 62}


def test_a_fragment_is_the_same_page(world):
    got = world(lambda h, p, m, now: (200, f"<!doctype html>{p}") if p.startswith("/en/faq") else (404, "no"),
                [(f"/en/faq{x}", PAGE) for x in ("", "#webpage", "#breadcrumb", "#/schema/logo/image/")])
    assert got["found"] == {"www.x.test/en/faq 200"}


# ------------------------------------------------------------------ addresses that are none
@pytest.mark.parametrize("raw, clean", [
    ("https://x.test/ja%5C", "https://x.test/ja"),
    ("https://x.test/en/p?ref=a\\u0026b=2", "https://x.test/en/p?b=2&ref=a"),
    ("https://x.test/de/%5Cu002Fpt%5Cu002Fmap.html", "https://x.test/pt/map.html"),
    ("https:\\/\\/x.test\\/api\\/v1", "https://x.test/api/v1"),
    ("https://x.test/a?dir=C:%5C", "https://x.test/a?dir=C%3A%5C"),
    ("https://x.test/a?f=..%5Cwin.ini", "https://x.test/a?f=..%5Cwin.ini"),
])
def test_addresses_cut_out_of_code(raw, clean):
    from core.normalizer import normalize
    assert normalize("url", raw) == clean


def test_error_texts_are_no_addresses():
    from modules.active.jsanalyzer import _reconstruct_dynamic
    got = _reconstruct_dynamic("let u=`/api/catalog?release=${r}`;fetch(u).then(x=>{if(!x.ok)throw Error(`${u}: HTTP ${x.status}`)});"
                               "fetch(`/api/q?query=query($id: ID!)`)")
    assert "/api/catalog?release={}" in got and not [x for x in got if "HTTP" in x]


def test_pages_of_the_firewall_and_echoes(site, ds, progress, monkeypatch):
    """Cloudflare's script has a new address on every page, a "not found" page repeats what was asked for, and a pattern
    of robots.txt is no page."""
    from modules.active.jsanalyzer import run_js_analysis
    cf = "<script src='/cdn-cgi/challenge-platform/scripts/jsd/main.js?ray=%d'></script>"

    def answer(r):
        if r.path.startswith("/cdn-cgi/"):
            return 200, {"Content-Type": "text/javascript"}, "fetch('/ALjG/junk')"
        if r.path == "/app.js":
            return 200, {"Content-Type": "text/javascript"}, "fetch('/svc/orders');fetch('/old/page')"
        if r.path == "/":
            return 200, {"Content-Type": "text/html"}, "<script src=/app.js></script>" + cf % 1
        links = json.dumps({"links": [f"/{x}{r.path}" for x in ("de", "fr")] + ["/help/contact"]})
        return 404, {"Content-Type": "text/html"}, f"<script>window.__STATE__={links};fetch('/svc/help')</script>" + cf % 2
    base = str(site(answer))
    for path in ("/", "/text/css", "/old/page", "/*openstat=", "/cdn-cgi/challenge-platform/scripts/jsd/main.js?ray=9"):
        ds.add("url", base + path, "katana")
    run_js_analysis("localhost", ds, progress, threads=2, scope="all")
    found = {v.split("|", 2)[2].replace(base, "") for v in ds.get_values("meta") if v.startswith("js_endpoint=")}
    assert {"/svc/orders", "/old/page", "/svc/help", "/help/contact"} <= found
    assert not {x for x in found if "junk" in x or x.endswith(("/text/css", "openstat=")) or x in ("/de/old/page", "/fr/old/page")}


# ------------------------------------------------------------------ nuclei and the memory
NUCLEI = """#!/bin/bash
while [ $# -gt 0 ]; do case $1 in -l) l=$2;; -o) o=$2;; esac; shift; done
n=$(wc -l < $l); echo $n >> $LOG
while read h; do echo '{"template-id":"t1","info":{"name":"X","severity":"high"},"matched-at":"'$h'"}' >> $o
[[ $h == *big* && $n -gt 3 || $h == *huge* ]] && kill -9 $$; done < $l; exit 0
"""


@pytest.mark.parametrize("hosts, unfinished", [([f"https://h{i}.t" for i in range(20)] + ["https://big.t"], 0), (["https://a.t", "https://huge.t", "https://b.t"], 1)])
def test_nuclei_that_runs_out_of_memory(tmp_path, monkeypatch, progress, hosts, unfinished):
    from modules.xtool import runner
    from modules.xtool.runner import XToolRunner
    monkeypatch.setattr(runner, "_free_memory", lambda: 2000)
    (tmp_path / "bin").mkdir()
    (tmp_path / "raw").mkdir()
    tool = tmp_path / "bin" / "nuclei"
    tool.write_text(NUCLEI)
    tool.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tool.parent}:{os.environ['PATH']}")
    monkeypatch.setenv("LOG", str(tmp_path / "log"))
    (tmp_path / "live").write_text("\n".join(hosts) + "\n")
    r, got = XToolRunner.__new__(XToolRunner), []
    r.raw_dir, r._live_file, r.config, r._tmult, r._max_out, r.progress = str(tmp_path / "raw"), str(tmp_path / "live"), {}, 0, 0, progress
    r._store = lambda tool, values: got.extend(values) or len(values)
    r._run_nuclei("xtool:nuclei")
    assert runner._go_memory_limit() == {"GOMEMLIMIT": "1200MiB"}
    assert sorted(v.rsplit("|", 1)[1] for v in got) == sorted(hosts)            # each host once, whatever crashed
    assert max(map(int, (tmp_path / "log").read_text().split())) <= 15
    left = tmp_path / "raw" / "_nuclei_unfinished.txt"
    assert (left.read_text().split() if left.exists() else []) == ["https://huge.t"] * unfinished
    assert [x for x in progress.said if x[0] == "warn"] and ("1/3" in str(progress.said[-1])) == bool(unfinished)


def test_hosts_do_not_share_the_limit():
    """One big host must not use up what the endpoints of the others need."""
    from modules.active import analyzer
    items = [("big.test", i) for i in range(900)] + [(f"h{h}.test", i) for h in range(20) for i in range(30)]
    kept, over = analyzer._each_host(items, 800, lambda x: x[0])
    assert len(over) == 100 and {h for h, _i in over} == {"big.test"} and len(kept) == 1400
    assert analyzer._each_host(items, 0, lambda x: x[0]) == (items, [])


def test_an_application_in_a_folder(world, ds):
    """/mfa of /auth/v3/_next/static/x.js is /auth/v3/mfa. The folder was given up after 40 pages of the help center."""
    app = "https://www.x.test/auth/v3/_next/static/chunks/x.js"
    routes = {f"/auth/v3/{r}" for r in ("mfa", "mfa/setup", "oauth/consent", "password/set", "tsv")}

    def answer(host, path, method, now):
        return (200, f"<!doctype html><title>{path}</title><main>form of {path}</main>") if host == "www.x.test" and path in routes else (404, "no")
    ds.add("meta", "js_apibase=/auth/v3|https://www.x.test/other.js", "t")
    got = world(answer, [(f"/a{n}/b{n}/c{n}", FILE) for n in range(120)] + [(r[len("/auth/v3"):], app) for r in routes])
    assert got["found"] == {f"www.x.test{r} 200" for r in routes}


def test_what_another_step_has_proven(world, ds):
    """Addresses that deep_js_reconstruct confirmed were in the report only; their short form was listed as unverified."""
    def answer(host, path, method, now):
        if path in ("/thing", "/other"):
            return 404, f"the page {path} is not in this part of the site, look at the shop or at the help center"
        return (200, '{"ok":1}') if path == "/svc/list" else (404, "no")
    for conf, url, basis in (("high", "https://www.x.test/deep/er/thing", "✅200·same-host-baseURL"), ("high", "https://www.x.test/svc/save", "✅OPTIONS-405·same-host-baseURL"),
                             ("low", "https://www.x.test/deep/other", "unverified(WAF)·same-host-baseURL"), ("high", "https://www.x.test/svc/list", "✅200·x")):
        ds.add("meta", f"js_reconstructed={conf}|{url}|{FILE}|p|{basis}", "t")
    got = world(answer, [("/thing", FILE), ("/other", FILE), ("/svc/list", FILE)])
    assert got["found"] == {"www.x.test/deep/er/thing 200", "www.x.test/svc/save 405", "www.x.test/svc/list 200"}
    left = got["file"]("_js_endpoints_unverified.txt") + got["file"]("_js_endpoints_dead.txt")
    assert any("/other" in x for x in left) and not any("/thing" in x for x in left)


def test_what_was_proven_in_an_earlier_run_is_asked_again(world, ds):
    """--resume: the notes of deep_js_reconstruct are still there, the address may be gone."""
    for name in ("gone", "here"):
        ds.add("meta", f"js_reconstructed=high|https://www.x.test/svc/{name}|{FILE}|p|✅200·same-host-baseURL", "t")
        ds.add("meta", f"js_live=www.x.test|200|/svc/{name}|{FILE}", "js_verify")
    got = world(lambda host, path, method, now: (200, '{"ok":1}') if path == "/svc/here" else (404, "no"), [("/x", FILE)])
    assert got["found"] == {"www.x.test/svc/here 200"}
