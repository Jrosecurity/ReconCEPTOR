"""score.py REPO SITES [--show N]: endpoints that the JS analysis reports against the requests the site really makes. No network."""
import sys, os, json, re, collections, threading, glob
R, D = sys.argv[1:3]; SHOW = int(sys.argv[sys.argv.index("--show") + 1]) if "--show" in sys.argv else 12
sys.path[:0] = [R]
def norm(e, host):
    e = re.sub(r"^wss?:", "https:", e)
    e = re.sub(r"^(?:https?:)?//" + re.escape(host), "", e) or "/"
    e = e.split("?")[0].split("#")[0]
    e = "/".join("{}" if re.fullmatch(r":\w+|\{[\w\-]*\}|\$\{.*\}|\[\w+\]", x) else x for x in e.split("/"))
    return e.rstrip("/") or "/"
def one(d):
    from modules.active import jsanalyzer as J
    site = json.load(open(d + "/site.json")); host = f"r{site['seed']}.rndlab.com"
    if not os.path.exists(d + "/answers.json"): return None
    F = collections.defaultdict(list); F.update(bases=set(), base_hints={}, open_paths={}, base_refs=set(), base_names={}, files=set(), hashes={}, ext_infra=set(), pages={}, moved=set(), given={}, needs={}, link_size=0, unreadable={}, echoes={})
    L = threading.Lock()
    for f in sorted(glob.glob(d + "/dist/**/*.js", recursive=True)): J._analyze(open(f, encoding="utf-8").read(), f"https://{host}/assets/{os.path.basename(f)}", F, L)
    if site["page"] and "--nopage" not in sys.argv: J._analyze("window.__CFG__ = " + json.dumps(site["page"]) + ";", f"https://{host}/ (inline)", F, L)
    J._link_files(F, L)
    raw = {(x[0], x[1]) for k in ("endpoint", "param_endpoint") for x in F[k]}
    found = {norm(e, host): r for e, r in sorted(raw)}
    ans = json.load(open(d + "/answers.json")); want = {a["path"]: a for a in ans}; res, used = [], set()
    for p, a in want.items():
        if p in found: res.append((a["kind"], "full", p)); continue
        base = next((b.rstrip("/") for b in site["page"].values() if p.startswith(b)), None)
        rest = p[len(base):] if base else None
        if rest and rest in found or rest and "/{}" + rest in found: res.append((a["kind"], "page", p)); continue
        part = next((e for e in found if len(e) > 2 and p.endswith(e) and e != "/{}"), None)
        res.append((a["kind"], "nobase" if part else "MISSED", p))
    extra = []
    for e, r in found.items():
        if e in want or any(p.endswith(e) or p.startswith(e + "/") or p.startswith(e) and e.endswith("/") for p in want) or e in ("/", "/{}"): continue
        if any(e == x or e.startswith(x + "/") for x in site["routes"]): continue
        if e.startswith("/{}/") and any(p.endswith(e[3:]) for p in want): continue
        extra.append((e, r))
    return site["seed"], site["build"], res, extra
if __name__ == "__main__":
    import multiprocessing as mp
    ds = sorted(glob.glob(D + "/*/"), key=lambda x: int(x.strip("/").split("/")[-1])); by, miss, fp, bb = collections.defaultdict(collections.Counter), [], collections.Counter(), collections.defaultdict(collections.Counter); ex = {}
    with mp.get_context("fork").Pool(int(os.environ.get("P","4")), maxtasksperchild=10) as p:
        for d, r in zip(ds, p.imap(one, [x.rstrip("/") for x in ds])):
            if not r: continue
            seed, build, res, extra = r
            for k, how, path in res:
                k = k.split("|")[0].split(":")[0] if not k.startswith("oneoff") else k; by[k][how] += 1; bb[build][how] += 1
                if how in ("MISSED", "nobase"): miss.append((how, seed, build, k, path))
            for e, req in extra: fp[re.sub(r"[\w\-.]+", "w", e) if False else e] += 1; ex[e] = (seed, build, req)
    t = collections.Counter()
    for k in sorted(by): t += by[k]; print(f"  {k:26}", dict(by[k])) if set(by[k]) - {"full", "page"} else None
    print("builds", {b: dict(c) for b, c in bb.items() if set(c) - {"full", "page"}}); print("TOTAL", dict(t), "of", sum(t.values()), "| not requested but reported:", len(fp), "kinds,", sum(fp.values()), "times")
    for x in miss[:SHOW]: print("  ", *x)
    for e, n in fp.most_common(SHOW): print("  extra", n, e, ex[e])
