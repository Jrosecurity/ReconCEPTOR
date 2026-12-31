"""Supply chain, keys, icons and external tools."""
import json
import os

import pytest


def _supply(monkeypatch, status, nx=(), bodies=None):
    """status: address -> code; everything else gives no answer"""
    from core import http_client
    from modules.active import supplychain, takeover
    monkeypatch.setattr(supplychain, "_get_status", lambda u, **k: status.get(u))
    monkeypatch.setattr(takeover, "_cname_is_nxdomain", lambda h: h in nx)
    monkeypatch.setattr(http_client, "get_response", lambda u, **k: {"body": (bodies or {}).get(u, "")})
    return supplychain


NPM = "https://registry.npmjs.org/"


def test_a_private_package_is_not_unclaimed(monkeypatch):
    s = _supply(monkeypatch, {NPM + "@acme%2Fui": 404, NPM + "-/org/acme/package": 200, NPM + "@nobody%2Fui": 404,
                              NPM + "-/org/nobody/package": 404, NPM + "acme-internal": 404, NPM + "left-pad": 200})
    assert [s._npm_exists(p) for p in ("@acme/ui", "@nobody/ui", "acme-internal", "left-pad", "no-answer")] == \
        ["private", "unclaimed", "unclaimed", "exists", "unknown"]


def test_only_places_that_are_free_are_red(monkeypatch):
    gone, bucket = "https://cdnjs.cloudflare.com/ajax/libs/x/1/a.js", "https://acme-js.s3.amazonaws.com/a.js"
    s = _supply(monkeypatch, {gone: 404, bucket: 404, "https://rdap.org/domain/gone-cdn.com": 404, "https://cdn.jsdelivr.net/npm/acme-w/a.js": 404,
                              NPM + "acme-w": 404, "https://unpkg.com/lodash@9/none.js": 404, "https://raw.githubusercontent.com/nouser/r/m/a.js": 404,
                              "https://github.com/nouser": 404, "https://rdap.org/domain/held.com": 200},
                nx=("x.gone-cdn.com", "gone-cdn.com", "x.held.com", "held.com", "old.partner.com"), bodies={bucket: "<Code>NoSuchBucket</Code>"})
    assert {u: s._cdn_state(u) for u in (gone, bucket, "https://x.gone-cdn.com/a.js", "https://x.held.com/a.js", "https://old.partner.com/a.js",
                                         "https://cdn.jsdelivr.net/npm/acme-w/a.js", "https://unpkg.com/lodash@9/none.js",
                                         "https://raw.githubusercontent.com/nouser/r/m/a.js", "https://down.partner.com/a.js")} == {
        gone: "missing", bucket: "free:bucket acme-js", "https://x.gone-cdn.com/a.js": "free:gone-cdn.com", "https://x.held.com/a.js": "missing",
        "https://old.partner.com/a.js": "missing", "https://cdn.jsdelivr.net/npm/acme-w/a.js": "free:npm acme-w",
        "https://unpkg.com/lodash@9/none.js": "missing", "https://raw.githubusercontent.com/nouser/r/m/a.js": "free:github nouser",
        "https://down.partner.com/a.js": "unknown"}


def test_manifest_names():
    from modules.active.supplychain import _extract_from_manifest as names
    assert names(json.dumps({"dependencies": {"@acme/ui": "^1.0.0", "local": "file:../x", "ws": "workspace:*", "fork": "acme/fork#v1", "al": "npm:real-name@2"},
                             "bundledDependencies": ["zzz"]})) == {"@acme/ui", "real-name"}
    assert names(json.dumps({"packages": {"": {"name": "app"}, "apps/web": {}, "node_modules/a1": {"resolved": "https://registry.npmjs.org/a1/-/a1-1.0.0.tgz"},
                             "node_modules/inner": {"resolved": "https://art.acme.com/api/npm/inner/-/inner-1.0.0.tgz"}, "node_modules/lnk": {"link": True},
                             "node_modules/gg": {"resolved": "git+ssh://git@github.com/a/gg.git#1"}}})) == {"a1", "inner"}
    assert names('# yarn lockfile v1\n\n"@acme/ui@^1.0.0":\n  version "1.0.0"\nleft-pad@^1:\n  version "1"\n') == {"@acme/ui", "left-pad"}
    assert not names("<html>\nmail me@acme.com\n</html>", "yarn.lock")


def test_own_hosts_are_no_third_party():
    from modules.active.supplychain import check_sri, extract_dependencies
    page = ('<script src="https://static.acme.com/a.js"></script><script src="https://cdn.other.net/b.js"></script>'
            '<script src="https://www.googletagmanager.com/gtag/js?id=1"></script>')
    assert [x["url"] for x in check_sri(extract_dependencies(page, "https://www.acme.com/", is_html=True)["scripts"])] == ["https://cdn.other.net/b.js"]


# ------------------------------------------------------------------ keys
def test_the_form_of_a_key_decides():
    from modules.active.secret_verifier import _classify
    slack = "xoxb-" + "1" * 12 + "-abcdefabcdef"
    assert _classify("github_token", slack)[0] == "slack"
    assert _classify("CLOUDFLARE_KEY", "v" * 40)[0] == "cloudflare"
    assert _classify("github_token", "changeme") is None


@pytest.mark.parametrize("code, body, want", [(200, '{"portalId": 5}', "valid"), (401, "", "invalid"), (403, '{"category":"MISSING_SCOPES"}', "valid"), (403, "blocked", "unknown")])
def test_a_key_without_permission_is_alive(monkeypatch, code, body, want):
    pytest.importorskip("requests")
    from modules.active import secret_verifier as v

    class R:
        status_code, text = code, body
        json = lambda s: json.loads(body)
    monkeypatch.setattr(v.requests, "get", lambda *a, **k: R())
    assert v._v_hubspot("pat-na1-x")[0] == want


def test_other_sk_keys_are_not_sent(monkeypatch):
    pytest.importorskip("requests")
    from modules.active import secret_verifier as v
    monkeypatch.setattr(v.requests, "get", lambda *a, **k: pytest.fail("sent"))
    assert v._v_openai("sk-or-v1-" + "a" * 40)[0] == "unknown"


# ------------------------------------------------------------------ icons
ICO = b"\x00\x00\x01\x00" + bytes(range(256)) * 2


def test_icons_behind_a_redirect_and_in_the_page(monkeypatch):
    from modules.passive import favicon
    pages = {"https://acme.com/": (b"<base href='/app/'><link href=i.png rel='shortcut icon'>", "text/html", "https://www.acme.com/"),
             "https://acme.com/favicon.ico": (ICO, "", "https://www.acme.com/favicon.ico"), "https://www.acme.com/app/i.png": (b"\x89PNG" + ICO, "image/png", "")}
    monkeypatch.setattr(favicon, "_get", lambda url, *a: pages.get(url))
    got = favicon.module_favicon("acme.com")
    assert len([v for v in got["values"] if v.startswith("meta:favicon_hash=")]) == 2
    pages["https://acme.com/favicon.ico"] = (ICO + b"x" * favicon._MAX_ICON, "", "")      # cut: its hash would be wrong
    assert len([v for v in favicon.module_favicon("acme.com")["values"] if v.startswith("meta:favicon_hash=")]) == 1


def test_favicon_redirects(site, monkeypatch):
    from modules.passive import favicon
    monkeypatch.setattr(favicon, "_is_safe_public_host", lambda h: h != "169.254.169.254")
    base = str(site(lambda r: (302, {"Location": "/real.ico"}, "") if r.path == "/favicon.ico" else
                    (302, {"Location": "http://169.254.169.254/"}, "") if r.path == "/meta" else (200, {}, "ICON")))
    host = base.split("//")[1].split(":")[0]
    assert favicon._get(base + "/favicon.ico", host, 3, 100)[0] == b"ICON"
    assert favicon._get(base + "/meta", host, 3, 100) is None


# ------------------------------------------------------------------ external tools, passive sources, config
def test_tool_output(ds, progress, tmp_path, monkeypatch):
    from modules.xtool import runner
    r = runner.XToolRunner("acme.com", str(tmp_path), ds, progress, {"api_keys": {"shodan": "k3y"}})
    keys = r._provider_config()
    assert "k3y" in open(keys).read() and not keys.startswith(str(tmp_path)) and os.stat(keys).st_mode & 0o077 == 0
    os.remove(keys)
    # one part that breaks the parser must not cost the parts behind it
    out = tmp_path / "gau.txt"
    out.write_text("".join(f"https://a.acme.com/{i}\n" for i in range(45000)))
    real, calls = runner.parse_output, []

    def parse(tool, text):
        calls.append(1)
        if len(calls) == 2:
            raise ValueError
        return real(tool, text)
    monkeypatch.setattr(runner, "parse_output", parse)
    assert r._ingest_raw("gau", runner.RunResult(stdout="", returncode=0, error=None, raw_path=str(out))) >= 25000


def test_urlscan_keeps_only_addresses_of_the_target(monkeypatch):
    from modules.passive import sources
    monkeypatch.setattr(sources, "get_json", lambda *a, **k: {"results": [
        {"page": {"domain": "www.acme.com", "url": "https://www.acme.com/x", "ip": "203.0.113.1"}},
        {"page": {"domain": "blog.other.net", "url": "https://blog.other.net/", "ip": "198.51.100.9"}}]})
    assert sorted(sources.module_urlscan("acme.com")["values"]) == ["ip:203.0.113.1", "subdomain:www.acme.com", "url:https://www.acme.com/x"]


def test_config_with_a_byte_order_mark(tmp_path):
    from core.config import _parse_yaml_simple
    f = tmp_path / "c.yaml"
    f.write_text('\ufeffapi_keys:\n  shodan: "abc"  # mine\n', encoding="utf-8")
    assert _parse_yaml_simple(str(f)) == {"api_keys": {"shodan": "abc"}}


# ------------------------------------------------------------------ sources for --origin
def test_a_host_without_history_does_not_end_the_questions(monkeypatch):
    from modules.active.origin import freesources as f
    status = {"new.test": 404, "full.test": 429}
    now = []
    monkeypatch.setattr(f, "get_text", lambda url, **k: now.append(url) or (None if url in status else "[]"))
    monkeypatch.setattr(f, "last_fetch_status", lambda: status[now[-1]])

    def ask(host):
        f._fetch(host)
        return [(host, host, None, None)]
    assert [r[0] for r in f._per_host(ask, ["a.test", "new.test", "b.test"])] == ["a.test", "b.test"]
    with pytest.raises(f.SourceError) as e:
        f._per_host(ask, ["a.test", "full.test", "b.test"])
    assert [r[0] for r in e.value.rows] == ["a.test"] and now[-1] == "full.test"
    with pytest.raises(f.SourceError):
        f._per_host(ask, ["new.test"])


def test_a_refused_question_does_not_cost_the_other_answers(monkeypatch):
    from modules.active.origin import freesources as f, sources
    n = []

    def answer(url, **k):
        n.append(url)
        if len(n) == 2:
            raise f.SourceError("limit")
        return {"matches": [{"ip_str": "9.9.9.9"}]}
    monkeypatch.setattr(sources, "_json", answer)
    with pytest.raises(f.SourceError) as e:
        sources.shodan(["acme.test"], "k")
    assert [r[0] for r in e.value.rows] == ["9.9.9.9"]


def test_a_source_says_why_it_has_nothing(monkeypatch):
    from modules.passive import sources as S
    monkeypatch.setattr(S, "_OTX_KEY", None)
    monkeypatch.setattr(S, "get_json", lambda *a, **k: None)
    monkeypatch.setattr(S, "last_fetch_status", lambda: 403)
    r = S.module_alienvault("acme.test")
    assert r["status"] == "skipped" and "config.yaml" in r["reason"]
    monkeypatch.setattr(S, "last_fetch_status", lambda: None)
    assert S.module_alienvault("acme.test")["status"] == "error"
    monkeypatch.setattr(S, "get_json", lambda *a, **k: [])
    monkeypatch.setattr(S, "get_text", lambda *a, **k: "[]")
    assert S.module_anubisdb("acme.test")["status"] == "empty"
