#!/usr/bin/env python3
"""Which servers behind a CDN does the origin module find, and which wrong ones does it report?

    python3 tests/lab/origin.py                  # in a private network namespace: no root, no internet
    python3 tests/lab/origin.py --repo /other/copy -v
    python3 tests/lab/origin.py --full           # the whole script with --origin, scored from its report

The CDN adds its own script and headers, the pages carry a new nonce every time, and one site shows a browser check.
Without --full only check_origin() runs, with the names and addresses that a scan would already know.
"""
import argparse
import http.client
import json
import os
import re
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))
A = "acmelab.com"
H = lambda n: f"{n}.{A}"
EDGE, WORLD = "104.16.10.10", "127.0.0.20"
# host behind the CDN -> (address of its server, how it can be found)
ORIGIN = {
    "www." + A: ("45.77.10.20", "DNS history of the main domain"),
    H("app"): ("159.65.30.40", "DNS history of this name only"),
    H("api"): ("45.77.10.21", "next to another origin; JSON, 404 at the start page"),
    H("shop"): ("88.99.5.5", "small network in the SPF record; the CDN shows a browser check"),
    H("blog"): ("139.59.7.7", "another name without CDN; certificate without the name"),
    H("pay"): ("150.109.20.20", "DNS history; server at a cloud provider that also has a CDN"),
    H("gw"): ("45.77.10.22", "next to another origin; empty start page, one address known from the scan"),
    H("hr"): ("167.99.21.30", "port 8443 only, the start page leads to /login"),
    H("crm"): ("167.99.21.31", "refuses everybody but the CDN with a 403"),
    H("forum"): ("139.59.9.9", "one site for every name, wildcard certificate"),
}
PLAIN = {H("files"): "nginx 403", H("new"): "Apache default page"}      # behind the CDN, but nothing to recognise: must not match every empty server
LOCKED = (H("locked"), "5.9.1.1")          # answers the CDN only: can be named, not confirmed
DIRECT = {H("mail"): "195.201.8.8", H("dev"): "195.201.8.9", H("direct"): "195.201.8.10", H("old-blog"): "139.59.7.7",
          H("tenants"): "195.201.8.11", H("www-2019"): "195.201.8.12", H("pay-old"): "150.109.20.20"}
DECOY = {"195.201.8.8": "webmail with the wildcard certificate", "195.201.8.9": "another application with the wildcard certificate",
         "185.199.50.50": "old address, now another customer", "198.54.7.7": "parked page", "45.153.129.53": "proxy that forwards to the CDN",
         "195.201.8.10": "a host that has no CDN",
         "195.201.8.11": "shows one page for every name of the domain", "185.199.50.51": "empty nginx", "185.199.50.52": "Apache default page"}
OLD_COPY = "195.201.8.12"              # an old version of www: may be named as likely, not as confirmed
HISTORY = {A: ["45.77.10.20", "185.199.50.50", "198.54.7.7", EDGE], H("app"): ["159.65.30.40"], H("pay"): ["150.109.20.20"], LOCKED[0]: [LOCKED[1]],
           H("hr"): ["167.99.21.30"], H("crm"): ["167.99.21.31"], H("forum"): ["139.59.9.9"], H("files"): ["185.199.50.51"], H("new"): ["185.199.50.52"],
           "www." + A: [f"5.9.{i}.{j}" for i in (20, 21) for j in range(1, 60)]}                   # silent addresses: each costs a timeout
FORBIDDEN = (403, "text/html", "<html><head><title>403 Forbidden</title></head><body><center><h1>403 Forbidden</h1></center><hr><center>nginx</center></body></html>")
APACHE = (200, "text/html", "<html><head><title>Apache2 Ubuntu Default Page: It works</title></head><body>" + "".join(f"<div class='section{i}'>Part {chr(97 + i)} of the manual</div>" for i in range(26)) + "</body></html>")
SERVICES = ("api.mnemonic.no", "freeapi.robtex.com", "api.hackertarget.com", "rapiddns.io", "app.netlas.io", "viewdns.info", "dnshistory.org",
            "sitereport.netcraft.com", "otx.alienvault.com", "crt.sh", "ip-ranges.amazonaws.com", "internetdb.shodan.io")
LOG = []


def page(title, words, extra=""):
    parts = "".join(f'<section class="{w}"><h2>{w}</h2><img src="/img/{w}.png"><p>All about {w} at our company.</p></section>' for w in words.split())
    return (200, "text/html", f'<!doctype html><html lang="en"><head><title>{title}</title><meta name="csrf-token" content="{secrets.token_hex(16)}">'
            f'<link rel="stylesheet" href="/css/{words.split()[0]}.css"><script nonce="{secrets.token_hex(8)}" src="/js/{words.split()[-1]}.js"></script>{extra}'
            f'</head><body>{parts}<footer>Rendered at {time.time()}</footer></body></html>')


def site(host, path):
    """What the real server of a host behind the CDN answers; None = no such site here."""
    if path == "/robots.txt" and host != H("api"):
        return 200, "text/plain", f"User-agent: *\nDisallow: /{host.split('.')[0]}/admin\nDisallow: /cart\nSitemap: https://{host}/sitemap.xml\n"
    if host == A:
        return 301, "text/html", "", f"https://www.{A}{path}"
    if host == H("gw"):
        return (200, "application/json", json.dumps({"openapi": "3.0.1", "info": {"title": "Acme Gateway"}, "paths": {f"/v2/{w}": {"get": {"summary": f"List {w}"}} for w in "devices sensors alarms sites meters".split()}})) if path == "/v2/openapi.json" else DEFAULT
    if host in PLAIN:
        return FORBIDDEN if host == H("files") else APACHE
    if host == H("hr"):
        return page("Acme People - Sign in", "username password remember forgot") if path == "/login" else (302, "text/html", "", "/login")
    if path != "/" and host in ORIGIN and host != H("api"):
        return 404, "text/html", f"<html><title>Page missing - {host.split('.')[0]}</title><body>Nothing at this address</body></html>"
    return {"www." + A: lambda: page("Acme Lab - Instruments", "microscopes balances ovens pumps mixers contact"),
            H("app"): lambda: page("Acme Workspace", "projects tasks calendar reports"),
            H("api"): lambda: (404, "application/json", '{"error":"route_not_found","service":"acme-api","docs":"https://docs.acmelab.com"}'),
            H("shop"): lambda: page("Acme Shop", "cart checkout products reviews"),
            H("blog"): lambda: page("Acme Blog", "articles authors archive tags"),
            H("pay"): lambda: page("Acme Payments", "invoices cards payouts refunds"),
            H("crm"): lambda: page("Acme Customers", "leads deals pipeline contacts"),
            H("forum"): lambda: page("Acme Community", "threads boards members badges"),
            LOCKED[0]: lambda: page("Acme Vault", "secrets keys audit")}.get(host, lambda: None)()


DEFAULT = (404, "text/html", "<html><head><title>404 Not Found</title></head><body><center><h1>404 Not Found</h1></center><hr><center>nginx</center></body></html>")
HOSTED = {"45.77.10.20": (A, "www." + A), "159.65.30.40": (H("app"),), "45.77.10.21": (H("api"),), "88.99.5.5": (H("shop"),), "139.59.7.7": (H("blog"), H("old-blog")),
          "150.109.20.20": (H("pay"),), "45.77.10.22": (H("gw"),), "167.99.21.30": (H("hr"),)}


def answer(ip, host, path, q):
    """(status, type, body[, location])"""
    if ip == WORLD:
        return world(host, path, q)
    if ip in (EDGE, "45.153.129.53"):
        if host == H("shop"):
            return 403, "text/html", "<html><head><title>Just a moment...</title></head><body><script src=\"/cdn-cgi/challenge-platform/x.js\"></script>Enable JavaScript and cookies to continue</body></html>"
        r = site(host, path)
        if not r:
            return 409, "text/html", "error code: 1001"
        if r[1] == "text/html" and r[0] == 200:
            r = (*r[:2], r[2].replace("</body>", f"<script>(function(){{window.__CF$cv$params={{r:'{secrets.token_hex(8)}'}}}})();</script></body>"))
        return r
    if ip in HOSTED:
        r = site(host if host != H("old-blog") else H("blog"), path) if host in HOSTED[ip] else None
        return r or DEFAULT
    if ip == "195.201.8.8":
        return 200, "text/html", f"<html><head><title>Webmail :: Welcome to Webmail</title></head><body><form>Login to mail.{A}</form>{'mail ' * 300}</body></html>"
    if ip == "195.201.8.9":
        return 200, "text/html", f"<html><head><title>Dashboard [Jenkins]</title></head><body>{'build ' * 300} https://dev.{A}/</body></html>"
    if ip == "195.201.8.10":
        return page("Acme Direct", "status uptime incidents") if host == H("direct") else DEFAULT
    if ip == "139.59.9.9":
        return site(H("forum"), path)
    if ip in ("167.99.21.31", "185.199.50.51"):
        return FORBIDDEN if host == H("crm") or ip == "185.199.50.51" else DEFAULT
    if ip == "185.199.50.52":
        return APACHE
    if ip == "195.201.8.11":
        return page("Acme Tenants", "workspace unknown create support") if host.endswith(A) else DEFAULT
    if ip == OLD_COPY:
        return page("Acme Lab - Instruments", "thermometers scales flasks fax") if host == "www." + A else DEFAULT
    if ip == "185.199.50.50":
        return 200, "text/html", f"<html><head><title>Pizza Roma</title></head><body>{'pizza ' * 300}</body></html>"
    return 200, "text/html", f"<html><head><title>{host}</title></head><body>{host} - this domain is for sale. Buy this domain</body></html>"


def world(host, path, q):
    name = (q.get("domain") or q.get("q") or [path.rstrip("/").rsplit("/", 1)[-1]])[0]
    js = lambda o, st=200: (st, "application/json", json.dumps(o))
    ms = lambda y: int(time.mktime((y, 1, 1, 0, 0, 0, 0, 0, 0))) * 1000
    if host == "crt.sh":
        return js([{"name_value": h, "common_name": h, "issuer_name": "x", "id": i} for i, h in enumerate([A, *ORIGIN, *PLAIN, LOCKED[0], *DIRECT])])
    if host == "api.mnemonic.no":
        return js({"responseCode": 200, "count": 1, "data": [{"rrtype": "a", "query": name, "answer": ip, "firstSeenTimestamp": ms(2019), "lastSeenTimestamp": ms(2023), "times": 9}
                                                             for ip in HISTORY.get(name, [])] + [{"rrtype": "ns", "query": name, "answer": "ns1.x.net"}]})
    if host == "freeapi.robtex.com":
        return 200, "text/plain", "\r\n".join(json.dumps({"rrname": name, "rrdata": ip, "rrtype": "A", "time_first": ms(2019) // 1000, "time_last": ms(2023) // 1000, "count": 3})
                                              for ip in HISTORY.get(name, [])[:1])
    if host == "api.hackertarget.com":
        return 200, "text/plain", "\n".join(f"{h},{ip}" for h, ip in [("www." + A, EDGE)] + list(DIRECT.items()))
    if host == "app.netlas.io":
        return js({"items": [{"data": {"ip": "45.153.129.53", "host": "45.153.129.53", "certificate": {"names": [A]}}}] if A in name else []})
    if host == "ip-ranges.amazonaws.com":
        return js({"prefixes": [{"ip_prefix": "99.83.0.0/16", "service": "GLOBALACCELERATOR"}]})
    if host == "rapiddns.io":
        return 200, "text/html", "<html><title>RapidDNS</title><table></table></html>"
    return 403, "text/html", "<html><title>Just a moment...</title></html>"           # as viewdns, OTX and others answer today


class Handler(BaseHTTPRequestHandler):
    protocol_version, server_version, sys_version = "HTTP/1.1", "nginx", ""

    def log_message(self, *a):
        pass

    def do_GET(self):
        ip, host, u = self.server.server_address[0], (self.headers.get("Host") or "").split(":")[0].lower(), urlsplit(self.path)
        LOG.append((ip, host, self.path))
        st, kind, body, *to = answer(ip, host, u.path, parse_qs(u.query))
        raw = body.encode()
        self.send_response(st)
        for k, v in ([("CF-RAY", secrets.token_hex(8) + "-IST"), ("CF-Cache-Status", "DYNAMIC")] if ip in (EDGE, "45.153.129.53") else []) + [("Location", x) for x in to]:
            self.send_header(k, v)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class Server(ThreadingHTTPServer):
    daemon_threads, request_queue_size = True, 256

    def handle_error(self, *a):
        pass


def cert(tmp, name, *sans):
    c, k = os.path.join(tmp, name + ".crt"), os.path.join(tmp, name + ".key")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", k, "-out", c, "-days", "2",
                    "-subj", f"/CN={sans[0]}", "-addext", "subjectAltName=" + ",".join("DNS:" + s for s in sans)], check=True, capture_output=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(c, k)
    return ctx


def dns_server():
    import dns.flags
    import dns.message
    import dns.rcode
    import dns.rdatatype as T
    import dns.rrset
    names = {A: EDGE, **{h: EDGE for h in [*ORIGIN, *PLAIN]}, LOCKED[0]: EDGE, **DIRECT, **{s: WORLD for s in SERVICES}}
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 53))
    while True:
        data, addr = s.recvfrom(4096)
        try:
            q = dns.message.from_wire(data)
            r = dns.message.make_response(q)
            r.flags |= dns.flags.RA
            n, kind = q.question[0].name.to_text().rstrip(".").lower(), q.question[0].rdtype
            add = lambda t, v: r.answer.append(dns.rrset.from_text(n + ".", 60, "IN", t, v))
            if n in names:
                if kind == T.A:
                    add("A", names[n])
                if n == A and kind == T.MX:
                    add("MX", f"10 mail.{A}.")
                if n == A and kind == T.TXT:
                    add("TXT", '"v=spf1 mx ip4:88.99.5.0/29 include:_spf.google.com -all"')
            else:
                r.set_rcode(dns.rcode.NXDOMAIN)
            s.sendto(r.to_wire(), addr)
        except Exception as e:
            print("dns:", repr(e), file=sys.stderr)


def inside(a):
    tmp = tempfile.mkdtemp(prefix="lab-origin-")
    wild, own = cert(tmp, "wild", f"*.{A}", A), cert(tmp, "own", A, "www." + A)
    ctxs = {EDGE: cert(tmp, "edge", A, f"*.{A}"), WORLD: cert(tmp, "world", *SERVICES), "45.77.10.20": own, "159.65.30.40": cert(tmp, "app", H("app")),
            "45.77.10.21": cert(tmp, "api", H("api")), "88.99.5.5": cert(tmp, "shop", H("shop")), "139.59.7.7": cert(tmp, "blog", "localhost.localdomain"),
            "150.109.20.20": cert(tmp, "pay", H("pay")), "195.201.8.8": wild, "195.201.8.9": wild, "195.201.8.10": wild, "195.201.8.11": wild, OLD_COPY: wild, "139.59.9.9": wild, "45.77.10.22": wild,
            "167.99.21.30": cert(tmp, "hr", H("hr")), "167.99.21.31": cert(tmp, "crm", H("crm")), "185.199.50.51": cert(tmp, "e1", "host1.example"), "185.199.50.52": cert(tmp, "e2", "host2.example"),
            "185.199.50.50": cert(tmp, "pizza", "pizzaroma.example"), "198.54.7.7": cert(tmp, "park", "parking.example"), "45.153.129.53": None}
    ctxs["45.153.129.53"] = ctxs[EDGE]
    # everything else is silent, like most old addresses: packets leave and nothing comes back
    for c in ("ip link add quiet type dummy", "ip addr add 10.99.0.1/32 dev quiet", "ip link set quiet up", "ip route add default dev quiet src 10.99.0.1"):
        subprocess.run(c.split(), check=True)
    for ip, ctx in ctxs.items():
        subprocess.run(["ip", "addr", "add", ip + "/32", "dev", "lo"], capture_output=True)
        for port in ((8443,) if ip == "167.99.21.30" else (443, 80)):
            srv = Server((ip, port), Handler)
            if port != 80:
                srv.socket = ctx.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=False)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
    threading.Thread(target=dns_server, daemon=True).start()
    time.sleep(0.3)
    os.environ["HOME"] = tmp
    if a.full:
        t = time.time()
        r = subprocess.run([sys.executable, os.path.join(a.repo, "ReconCEPTOR.py"), "-d", A, "--insecure", "--output", tmp, "--fresh", "--threads", "10", "--origin", "-ov",
                            "--no-debug-log", "--no-takeover", "--no-dnsintel", "--no-expose", "--no-cors", "--no-graphql", "--no-apispec"], capture_output=True, text=True, stdin=subprocess.DEVNULL)
        text = re.sub(r"\x1b\[[0-9;]*m", "", r.stdout)
        if a.v:
            print(text[-9000:], r.stderr[-2000:])
        found = [json.loads(x) for d, _, fs in os.walk(tmp) for f in fs if f.endswith(".jsonl") for x in open(os.path.join(d, f), errors="replace") if '"origin_' in x]
        rows = {(f["score"], f["verdict"], f["ip"], f["signals"]) for f in found if f.get("type") == "origin_verified" and f.get("ip")}
        return score(sorted(rows), time.time() - t, [f.get("value") for f in found if f.get("type") == "origin_unverified"])
    sys.path.insert(0, a.repo)
    os.chdir(tmp)
    from core.ssl_context import set_insecure
    set_insecure(True)                  # the certificates of the lab are self-signed
    from core.datastore import DataStore
    from modules.active.origin import check_origin
    ds = DataStore(os.path.join(tmp, "t.db"))
    ds.add("url", f"https://{H('gw')}/v2/openapi.json", "lab")
    for h, ip in {A: EDGE, **{h: EDGE for h in [*ORIGIN, *PLAIN]}, LOCKED[0]: EDGE, **DIRECT}.items():
        ds.add("subdomain", h, "lab")
        ds.add("ip", ip, "lab")

    class Say:
        def __getattr__(self, name):
            return lambda *x, **k: print("   ", *x) if a.v else None
    t = time.time()
    res = check_origin(A, ds, Say(), threads=10, verbose=a.v)
    sec = time.time() - t
    rows = [v[len("origin_ip="):].split("|") for v in ds.get_values("meta") if v.startswith("origin_ip=")]
    score(rows, sec, res)


def score(rows, sec, res):
    said = {}
    for r in rows:
        m = re.search(r"HOST=([\w.;-]+)", "|".join(r))
        said.setdefault(r[2], []).append((r[1], m.group(1) if m else ""))
    right = 0
    for host, (ip, why) in ORIGIN.items():
        got = said.get(ip, [])
        ok = [x for x in got if not x[1] or {host, host.replace("www.", "")} & set(x[1].split(";"))]
        right += bool(ok)
        print(f"{'found ' if ok else 'MISSED'} {host} -> {ip}  ({why}) {ok or ''}")
    wrong = [(ip, x) for ip in said for x in said[ip] if ip in DECOY or ip == EDGE]
    for ip, x in sorted(set(wrong)):
        print(f"WRONG  {ip} reported as {x[0]} {x[1]}  ({DECOY.get(ip, 'the CDN')})")
    n = len({ip for ip, _ in wrong}) + any(x[0] == "confirmed" for x in said.get(OLD_COPY, []))
    print("old copy of the site:", said.get(OLD_COPY, "not named"))
    print("firewalled origin named:", LOCKED[1] in json.dumps(res, default=str) or LOCKED[1] in said)
    if os.environ.get("LAB_LOG"):
        json.dump(LOG, open(os.environ["LAB_LOG"], "w"))
    print(f"origin: {right}/{len(ORIGIN)} found, {n} wrong, {sec:.0f} s, {len(LOG)} requests")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--repo", default=os.path.dirname(os.path.dirname(HERE)))
    p.add_argument("-v", action="store_true")
    p.add_argument("--full", action="store_true")
    p.add_argument("--inside", action="store_true", help=argparse.SUPPRESS)
    a = p.parse_args()
    a.repo = os.path.abspath(a.repo)
    if a.inside:
        inside(a)
        sys.stdout.flush()
        os._exit(0)
    conf = tempfile.NamedTemporaryFile("w", suffix=".conf")
    conf.write("nameserver 127.0.0.1\n")
    conf.flush()
    q = lambda s: "'" + s.replace("'", "'\\''") + "'"
    real = os.path.realpath("/etc/resolv.conf")
    inner = " ".join(map(q, [sys.executable, os.path.abspath(__file__), "--inside", "--repo", a.repo] + (["-v"] if a.v else []) + (["--full"] if a.full else [])))
    sys.exit(subprocess.call(["unshare", "-Urnm", "bash", "-c", f"ip link set lo up && mount --bind {q(conf.name)} {q(real)} && exec {inner}"]))
