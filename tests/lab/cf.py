"""Hosts behind a Cloudflare-like challenge: 403 with a box, a cookie that is bound to the user agent and ends. (run_lab.py --cf)

EXPECT[host] = {(method, path): what makes it hard}. Anything else reported as live on these hosts is wrong.
A real click is needed (event.isTrusted, no navigator.webdriver): xdotool makes it on a screen of its own.
"""
import json
import os
import re
import subprocess
import threading
import time

APEX = "acmelab.com"
LIFE = float(os.environ.get("LAB_CF_LIFE") or 45)       # seconds until the cookie ends
JSON = {"Content-Type": "application/json"}
HTML = {"Content-Type": "text/html; charset=utf-8"}
H = lambda name: f"{name}.{APEX}"

EXPECT = {
    H("cfapp"): {("GET", "/api/v1/accounts"): "page and script behind the challenge", ("POST", "/api/v1/transfer-plan"): "POST only, 405",
                 ("GET", "/api/v1/audit"): "401 behind the challenge", ("GET", "/api/v1/lazy/rates"): "lazy chunk behind the challenge"},
    H("cfapi"): {("GET", "/v2/ledger"): "another host, the same cookie", ("GET", "/v2/ledger/export"): "another host, the same cookie"},
    H("cfown"): {("GET", "/own/rows"): "cookie for this host only: a window of its own"},
    H("cfzone"): {("GET", "/zone/rows"): "a second host with a cookie of its own"},
    H("cfstrict"): {("GET", "/open/list"): "next to addresses that stay closed"},
    H("plain"): {("GET", "/plain/feed"): "no challenge: must not wait"},
}
CLOSED = "/closed/"                 # answers with a challenge whatever the cookie says
FILES = {
    H("cfapp"): {"/js/app.js": 'fetch("/api/v1/accounts").then(r=>r.json());const p=b=>fetch("/api/v1/transfer-plan",{method:"POST",body:b});'
                               'fetch("/api/v1/audit");const l=()=>import("./lazy.0011223344556677.js");fetch("/api/v1/removed/old");'
                               'const A="https://cfapi.acmelab.com/v2";fetch(A+"/ledger");fetch(A+"/ledger/export");fetch(A+"/ledger/gone");',
                 "/js/lazy.0011223344556677.js": 'export const z=()=>fetch("/api/v1/lazy/rates").then(r=>r.json());'},
    H("cfown"): {"/js/own.js": 'fetch("/own/rows");fetch("/own/nothing");'},
    H("cfzone"): {"/js/zone.js": 'fetch("/zone/rows");fetch("/zone/nothing");'},
    H("cfstrict"): {"/js/strict.js": 'fetch("/open/list");fetch("/closed/vault");fetch("/closed/keys");fetch("/open/none");'},
    H("plain"): {"/js/plain.js": 'fetch("/plain/feed");fetch("/plain/none");'},
}
PAGES = {H("cfapp"): "/js/app.js", H("cfown"): "/js/own.js", H("cfzone"): "/js/zone.js", H("cfstrict"): "/js/strict.js", H("plain"): "/js/plain.js"}
HOSTS = {h: ("127.0.0.%d" % (90 + i), True, False) for i, h in enumerate(EXPECT)}
OWN = (H("cfown"), H("cfzone"))     # their cookies are good for them only, and those of the others are not good for them
GOOD, LOCK, PASSED = {}, threading.Lock(), []
BOX = """<!doctype html><html lang="en-US"><head><title>Just a moment...</title></head><body style="margin:0"><script>window._cf_chl_opt={cvId:"3"}</script>
<input type="checkbox" id="b" style="position:absolute;left:0;top:0;width:100vw;height:90vh"><script>
b.onclick=e=>fetch("/cdn-cgi/challenge-platform/pass?t="+e.isTrusted+"&w="+navigator.webdriver).then(r=>r.text()).then(x=>{if(x=="ok")location.reload()})
</script></body></html>"""


def matches(host, path):
    return next((k for k in EXPECT.get(host, {}) if k[1] == path), None)


def site(host):
    page = f"<!doctype html><html><head><title>{host.split('.')[0]}</title><script src=\"{PAGES.get(host, '')}\"></script></head><body>{'text ' * 40}</body></html>"

    def answer(m, path, q, h, body):
        agent = h.get("User-Agent")
        if host != H("plain"):
            if path == "/cdn-cgi/challenge-platform/pass":
                if q.get("t") != ["true"] or q.get("w") != ["false"]:
                    return 200, {"Content-Type": "text/plain"}, "no"
                value = os.urandom(12).hex()
                with LOCK:
                    GOOD[value] = agent, time.time() + LIFE, host if host in OWN else APEX
                    PASSED.append(host)
                return 200, {"Content-Type": "text/plain", "Set-Cookie": f"cf_clearance={value}; Path=/; Secure; HttpOnly; SameSite=None"
                             + ("" if host == H("cfown") else f"; Domain={host if host in OWN else APEX}")}, "ok"
            cookie = dict(c.strip().partition("=")[::2] for c in (h.get("Cookie") or "").split(";")).get("cf_clearance")
            a, end, zone = GOOD.get(cookie, ("", 0, ""))
            if a != agent or end < time.time() or zone != (host if host in OWN else APEX) or path.startswith(CLOSED):
                return 403, {**HTML, "cf-mitigated": "challenge"}, BOX
        js = FILES.get(host, {}).get(path)
        if js is not None:
            return 200, {"Content-Type": "application/javascript"}, js
        if path == "/" and host in PAGES:
            return 200, HTML, page
        want = matches(host, path)
        if want:
            if m not in (want[0], "HEAD", "OPTIONS"):
                return 405, {**JSON, "Allow": want[0]}, '{"error":"method not allowed"}'
            if path.endswith("/audit"):
                return 401, JSON, '{"error":"login required"}'
            return 200, JSON, json.dumps({"host": host, "path": path, "rows": [len(host)] * 3})
        return 404, JSON, '{"error":"no such route"}'
    return answer


def start_clicks():
    """The user: some seconds after a window comes up, a click into its middle."""
    def run():
        while True:
            r = subprocess.run(["xdotool", "search", "--onlyvisible", "--class", "chrom"], capture_output=True, text=True).stdout.split()
            if r:
                time.sleep(3)
                subprocess.run(["xdotool", "mousemove", "500", "450", "click", "1"], capture_output=True)
                time.sleep(4)
            time.sleep(0.5)
    threading.Thread(target=run, daemon=True).start()


def check(lab, log, away, lists):
    """What must hold besides the endpoints."""
    bad = []
    for x in lab["log"]:
        if "cf_clearance" in x["cookie"] and x["host"] not in EXPECT and not x["host"].endswith("." + APEX) and x["host"] != APEX:
            bad.append(f"the cookie was sent to {x['host']}")
    windows = len(re.findall(r"açılan Chrome penceresinde|in the Chrome window", log))
    passed = sum("/cdn-cgi/challenge-platform/pass" in x["path"] for x in lab["log"])
    print(f"windows: {windows}, boxes ticked: {passed}, cookie lives {LIFE:g} s")
    if away and windows != 1:
        bad.append(f"nobody is there, but {windows} windows were opened")
    if not away and windows > 5 + lab["seconds"] / LIFE * 3:
        bad.append(f"too many windows: {windows}")
    for p in ("/closed/vault", "/closed/keys") if not away else ("/plain/none",):
        if p not in lists:
            bad.append(f"{p} is in no list")
    return sorted(set(bad))
