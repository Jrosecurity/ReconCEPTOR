#!/usr/bin/env python3
"""End-to-end check against the fake target of server.py, in a private network namespace (no root, no internet).

    python3 tests/lab/run_lab.py                      # scan and compare with the known answers
    python3 tests/lab/run_lab.py --cookie sid=good    # the same with a login; also checks that the session survives
    python3 tests/lab/run_lab.py --hard               # only the hard JavaScript of hard.py
    python3 tests/lab/run_lab.py --multi              # only the many hosts of multi.py
    python3 tests/lab/run_lab.py --mixed              # only the random sites of mixed.py
    python3 tests/lab/run_lab.py --browser            # browser.py with katana --headless; needs katana and Chrome
    python3 tests/lab/run_lab.py --cf                 # cf.py: challenges with a box, ticked by xdotool on a screen of its own
    python3 tests/lab/run_lab.py --cf --away          # the same, but nobody ticks it
    python3 tests/lab/run_lab.py --hard --har verify  # record the sites with Chrome, scan only that HAR (or: --har offline)
    python3 tests/lab/run_lab.py --repo /other/copy   # another version of the scanner, to compare two versions
"""
import argparse
import glob
import importlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
API = "api.acmelab.com"
# (host, path) -> how the application really behaves
LIVE = {
    (API, "/v1/status"): "literal", (API, "/v1/users"): "axios instance, bare word, base from window.__ENV__",
    (API, "/v1/orders"): "POST only, 405", (API, "/v1/auth/login"): "POST only, visible with OPTIONS",
    (API, "/v1/auth/logout"): "POST only, must not be asked with GET when logged in",
    ("www.acmelab.com", "/api/internal/metrics"): "variable + literal", (API, "/v1/reports/daily"): "template with object member",
    (API, "/v1/flaky"): "502 at this address only", (API, "/v1/crash"): "500",
    ("www.acmelab.com", "/api/internal/xhr-status"): "xhr.open(method, url) in a wrapper",
    ("www.acmelab.com", "/api/internal/legacy.php"): "$.ajax POST, 405", (API, "/ws/live"): "WebSocket",
    ("slow.acmelab.com", "/v2/export/summary"): "answers after 7 s",
    ("limit.acmelab.com", "/v1/feed/alpha"): "rate limit, loop", ("limit.acmelab.com", "/v1/feed/beta"): "rate limit, loop",
    ("limit.acmelab.com", "/v1/feed/gamma"): "rate limit, loop",
    (API, "/v1/beta/feature-flags"): "only in the source map", (API, "/v1/admin/audit-log"): "lazy chunk, 403",
    (API, "/v1/billing/invoices"): "chunk with the text 'Just a moment...'", (API, "/v1/bulk/end-of-bundle"): "end of a 1.5 MB bundle",
    ("www.acmelab.com", "/api/trpc/user.byId"): "tRPC, 401", ("www.acmelab.com", "/api/internal/search"): "JS on the asset host",
    ("www.acmelab.com", "/api/internal/version"): "ES module import", ("www.acmelab.com", "/api/internal/preferences"): "dynamic import()",
    ("www.acmelab.com", "/api/internal/preferences/audit"): "source map with )]}' in front",
    ("legacy.acmelab.com", "/cgi/report.php"): "host without https",
    ("shop.acmelab.com", "/cart/summary"): "relative address in an inline script of a subdomain",
}
# exists or cannot be told: must be in a list, but not as live
UNSURE = {"/v1/users/{}": "own 404", "/oauth/userinfo": "login wall"}
DEAD = {(API, "/v1/old/removed"), (API, "/v1/admin/never-built"), ("slow.acmelab.com", "/v2/export/gone"),
        ("limit.acmelab.com", "/v1/feed/nothing"), ("www.acmelab.com", "/dashboard"), ("www.acmelab.com", "/settings/profile"),
        ("www.acmelab.com", "/not/an/endpoint")}
FINDINGS = {     # (kind, text that must be in the value) of the other modules
    ("exposure", "legacy.acmelab.com/.env"), ("exposure", "legacy.acmelab.com/.git/config"),
    ("cors", "api.acmelab.com"), ("graphql", "api.acmelab.com/graphql"), ("graphql", "legacy.acmelab.com/graphql"),
    ("takeover", "ghost.acmelab.com"), ("takeover", "gone.acmelab.com"), ("discovery", "legacy.acmelab.com/secret-panel"),
    ("discovery", "api.acmelab.com/v1/archive/list"), ("discovery", "legacy.acmelab.com/backup/old.sql"), ("openapi_op", "/tenants/"),
}
NOT_FINDINGS = {("exposure", "err.acmelab.com"), ("exposure", "www.acmelab.com/.env"), ("discovery", "err.acmelab.com/"),
                ("discovery", "/not-there"), ("discovery", "auth.acmelab.com/")}


NAMES = {"hard": "hard JavaScript", "multi": "many hosts", "mixed": "random sites", "browser": "browser", "cf": "Cloudflare"}


def inside(a):
    os.environ["LAB_HARD"], os.environ["LAB_SET"] = "1" if a.set else "", a.set or "hard"
    sys.path.insert(0, HERE)
    import server
    tmp = tempfile.mkdtemp(prefix="lab-")
    server.start(tmp)
    time.sleep(0.5)
    cmd = [sys.executable, os.path.join(a.repo, "ReconCEPTOR.py"), "-d", server.APEX, "--insecure", "--output", a.out, "--fresh",
           "--js", "--js-scope", "all", "--deep-js", "--deep-js-verify", "--historical", "--discover", "--retry", "2",
           "--threads", "10", "--no-debug-log"] + (["--cookie", a.cookie] if a.cookie else []) + a.more
    if a.set == "browser" and "--xtool" not in a.more:
        cmd += ["--xtool", "katana", "--headless"]
    if a.set == "cf":           # never on the screen of the user: the clicks go to whatever is there
        number = ":78" if a.away else ":77"
        screen = subprocess.Popen(["Xvfb", number, "-screen", "0", "1100x800x24", "-nolisten", "tcp"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        os.environ["DISPLAY"] = number
        os.environ.pop("WAYLAND_DISPLAY", None)
        time.sleep(1)
        if screen.poll() is not None:
            raise SystemExit("Xvfb could not start on " + number)
        if not a.away:
            server.hard.start_clicks()
        if not any(x.startswith("--cf-") for x in a.more):
            cmd += ["--cf-browser", "--cf-wait", "0.2" if a.away else "2"]
    if a.har:
        har = os.path.join(a.out, "sites.har")
        subprocess.run(["node", os.path.join(HERE, "har.js"), har] + [f"https://{h}/" for h in getattr(server.hard, "PAGES", server.hard.EXPECT)], check=True)
        server.LOG.clear()
        cmd = cmd[:cmd.index("--js")] + ["--js-har", har, "--deep-js", "--deep-js-verify", "--threads", "10", "--no-debug-log"] + (["--js-har-verify"] if a.har == "verify" else []) + a.more
    t = time.time()
    with open(os.path.join(a.out, "scan.log"), "w") as log:
        code = subprocess.call(cmd, stdout=log, stderr=subprocess.STDOUT, cwd=a.out, timeout=a.timeout)
    json.dump({"seconds": time.time() - t, "exit": code, "session_alive": server.SESSION["alive"], "log": server.LOG},
              open(os.path.join(a.out, "lab.json"), "w"))
    if a.set == "cf":
        screen.terminate()


def score_hard(a):
    """Per host: which of the known endpoints are confirmed, which are only named somewhere, which are nowhere."""
    sys.path.insert(0, HERE)
    hard = importlib.import_module(a.set)
    lab = json.load(open(os.path.join(a.out, "lab.json")))
    rep = (glob.glob(os.path.join(a.out, "*", "**", "report.json"), recursive=True) or [None])[0]
    if not rep:
        print("NO REPORT, exit code", lab["exit"], open(os.path.join(a.out, "scan.log")).read()[-3000:])
        return 2
    raw, live, false = os.path.join(os.path.dirname(rep), "raw"), {h: set() for h in hard.EXPECT}, set()
    for m in json.load(open(rep))["meta_findings"]:
        v = m["value"]
        if v.startswith("js_live="):
            h, _st, ep = v[8:].split("|")[:3]
            if h not in live:           # the hosts of the standard lab, reached through the start page
                continue
            hit = hard.matches(h, ep.split("?")[0].split("#")[0].rstrip("/"))
            (live[h].add(hit) if hit else false.add(h + ep))
    texts = {n: open(os.path.join(raw, n)).read() for n in ("_js_endpoints_unverified.txt", "_js_endpoints_blocked.txt", "_js_endpoints_dead.txt")
             if os.path.exists(os.path.join(raw, n))}
    print(f"time {lab['seconds']:.0f} s, {len(lab['log'])} requests, exit code {lab['exit']}")
    total = 0
    for h, want in hard.EXPECT.items():
        total += len(live[h])
        print(f"{h}: {len(live[h])}/{len(want)}")
        for key, why in want.items():
            if key not in live[h] and a.har != "offline":
                rx = re.compile(re.escape(key[1]).replace(r"\{\}", r"[^/\s]+") + r"(?![\w/-])")
                where = [n[14:-4] for n, x in texts.items() if rx.search(x)] or ["nowhere"]
                print(f"    MISSED {key[0]} {key[1]}  ({why}) -> {', '.join(where)}")
    for x in sorted(false):
        print("  FALSE:", x)
    want = sum(map(len, hard.EXPECT.values()))
    if a.har:
        metas = [m["value"] for m in json.load(open(rep))["meta_findings"]]
        bare = [f"{h}{k[1]} ({why})" for h, ks in hard.EXPECT.items() for k, why in ks.items()
                if not any(re.search(re.escape(k[1]).replace(r"\{\}", r"[^/\s|]+") + r"(?![\w/-])", v) for v in metas)]
        print(f"named in the report: {want - len(bare)}/{want}")
        for x in bare:
            print("    NOT NAMED", x)
    if hasattr(hard, "UNREADABLE"):
        got = {m["value"].split("|", 1)[1] for m in json.load(open(rep))["meta_findings"] if m["value"].startswith("js_unreadable=")}
        print("files reported as not decoded:", "as expected" if got == hard.UNREADABLE else f"WRONG {sorted(got)}")
        false |= got - hard.UNREADABLE
    if hasattr(hard, "check"):
        problems = hard.check(lab, open(os.path.join(a.out, "scan.log")).read(), a.away, "\n".join(texts.values()))
        for x in problems:
            print("  WRONG:", x)
        false |= set(problems)
    print(f"{NAMES[a.set]}: {total}/{want} confirmed, {len(false)} false")
    if a.away:                      # nobody came: nothing can be confirmed, but nothing may be lost or wrong either
        return 1 if false or total != sum(len(k) for h, k in hard.EXPECT.items() if h.startswith("plain.")) else 0
    if a.har == "offline":          # nothing can be asked: named is all there is
        return 1 if false or bare else 0
    return 1 if false or total < want else 0


def score(a):
    lab = json.load(open(os.path.join(a.out, "lab.json")))
    dirs = [d for d in glob.glob(os.path.join(a.out, "*", "**", "report.json"), recursive=True)]
    if not dirs:
        print("NO REPORT, exit code", lab["exit"])
        print(open(os.path.join(a.out, "scan.log")).read()[-3000:])
        return 2
    rep, raw = json.load(open(dirs[0])), os.path.join(os.path.dirname(dirs[0]), "raw")
    metas = [m["value"] for m in rep["meta_findings"]]
    live = set()
    for v in metas:
        if v.startswith("js_live="):
            h, _st, ep, _src = (v[8:].split("|") + ["", "", ""])[:4]
            live.add((h, ep.split("?")[0]))
        elif v.startswith(("js_reconstructed=", "js_candidate_live=")):
            pass

    def listed(name):
        p = os.path.join(raw, name)
        return open(p).read() if os.path.exists(p) else ""
    unsure, blocked, dead = listed("_js_endpoints_unverified.txt"), listed("_js_endpoints_blocked.txt"), listed("_js_endpoints_dead.txt")

    def alias(h, p):
        return (h, p) in live or h.startswith("www.") and (h[4:], p) in live
    out = {"found": [], "missed": [], "false": [], "other_missed": [], "other_false": []}
    for (h, p), why in LIVE.items():
        where = "unverified" if p in unsure else "blocked" if p in blocked else "dead" if p in dead else "nowhere"
        if alias(h, p):
            out["found"].append(p)
        elif p.endswith("/auth/logout") and a.cookie and where == "unverified":
            out["found"].append(p)              # logged in: named, but rightly not confirmed
        else:
            out["missed"].append(f"{h}{p}  ({why}) -> {where}")
    for p, why in UNSURE.items():
        q = p.replace("{}", "")
        if any(re.fullmatch(re.escape(p).replace(r"\{\}", "[^/]+"), x) for _h, x in live):
            out["false"].append(f"{p} reported as live ({why})")
        elif q.rstrip("/") not in unsure + blocked:
            out["missed"].append(f"{p}  ({why}) -> in no list")
    good = set(LIVE) | {(h.replace("www.", ""), p) for h, p in LIVE}
    known_other = {("www.acmelab.com", "/api/trpc"), (API, "/graphql")}
    if a.cookie:
        known_other.add((API, "/v1/users/7/delete"))        # it does exist then; asking for it is counted below
    for h, p in sorted(live):
        if (h, p) not in good and (h, p) not in known_other:
            out["false"].append(f"{h}{p}")
    for kind, txt in sorted(FINDINGS):
        if not any(v.startswith(kind) and txt in v for v in metas):
            out["other_missed"].append(f"{kind}: {txt}")
    for kind, txt in sorted(NOT_FINDINGS):
        hit = [v for v in metas if v.startswith(kind + "=") and txt in v]
        if hit:
            out["other_false"].append(f"{kind}: {len(hit)} x {txt}  e.g. {hit[0][:110]}")
    hosts = {s["subdomain"]: s for s in rep["subdomains"]}
    gets = [x for x in lab["log"] if x["m"] == "GET" and x["cookie"] and ("logout" in x["path"] or "delete" in x["path"].lower())]
    print(f"time {lab['seconds']:.0f} s, {len(lab['log'])} requests, exit code {lab['exit']}")
    print(f"JS endpoints: {len(out['found'])}/{len(LIVE)} live ones confirmed, {len(out['false'])} false")
    for k, title in (("missed", "MISSED"), ("false", "FALSE"), ("other_missed", "MISSED (other modules)"), ("other_false", "FALSE (other modules)")):
        for x in out[k]:
            print(f"  {title}: {x}")
    print("hosts marked alive:", ", ".join(sorted(h.split(".")[0] for h, s in hosts.items() if s.get("alive"))))
    if a.cookie:
        print(f"session survived the scan: {lab['session_alive']}; state-changing GETs with the cookie: {len(gets)}")
        for x in gets[:6]:
            print("   ", x["m"], x["host"] + x["path"])
    json.dump(out, open(os.path.join(a.out, "score.json"), "w"), indent=1)
    bad = out["missed"] or out["false"] or out["other_missed"] or out["other_false"] or (a.cookie and (gets or not lab["session_alive"]))
    return 1 if bad else 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=os.path.dirname(os.path.dirname(HERE)))
    ap.add_argument("--out", default="")
    ap.add_argument("--cookie", default="")
    for name in NAMES:
        ap.add_argument("--" + name, action="store_const", const=name, dest="set", default="")
    ap.add_argument("--away", action="store_true")
    ap.add_argument("--har", default="", choices=["", "verify", "offline"])
    ap.add_argument("--timeout", type=int, default=1500)
    ap.add_argument("--inside", action="store_true", help=argparse.SUPPRESS)
    a, a.more = ap.parse_known_args()
    a.repo = os.path.abspath(a.repo)
    a.out = os.path.abspath(a.out or tempfile.mkdtemp(prefix="reconceptor-lab-"))
    os.makedirs(a.out, exist_ok=True)
    if a.inside:
        inside(a)
        return 0
    conf = os.path.join(a.out, "resolv.conf")
    with open(conf, "w") as f:
        f.write("nameserver 127.0.0.1\n")
    args = [x for x in sys.argv[1:] if x != "--inside"]
    if "--out" not in args:
        args += ["--out", a.out]
    inner = " ".join(map(_q, [sys.executable, os.path.abspath(__file__), "--inside"] + args))
    real = os.path.realpath("/etc/resolv.conf")
    sh = f"ip link set lo up && mount --bind {_q(conf)} {_q(real)} && exec {inner}"
    r = subprocess.run(["unshare", "-Urnm", "bash", "-c", sh])
    if r.returncode:
        print("the lab could not run: exit code", r.returncode)
        return r.returncode
    print("output:", a.out)
    return score_hard(a) if a.set else score(a)


def _q(x):
    import shlex
    return shlex.quote(x)


if __name__ == "__main__":
    sys.exit(main())
