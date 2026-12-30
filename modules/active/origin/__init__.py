"""--origin: find the servers behind the CDN of the target and prove that they are.

Hosts behind a CDN -> what the CDN shows for them -> addresses from DNS history, certificates and records -> comparison.
"""
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

from core.i18n import t
from core.runner import reset_skip, skip_requested
from modules.active.origin import asnscan as _asn
from modules.active.origin import candidates as _cand
from modules.active.origin import cdnfilter as _cdn
from modules.active.origin import dorks as _dorks
from modules.active.origin import fingerprint as _fp
from modules.active.origin import verify as _ver

_MAX_CANDIDATES = 300
_BUDGET = 240               # seconds for asking addresses


def _by_host(refs, linked, limit, done):
    """The order in which the hosts are tried on one address: those that had this address, those in its certificate, the rest.

    `limit` keeps the number of requests low on servers that show no relation to the target; `done`: hosts already found."""
    def pick(names):
        if any(_ver._covers(r["host"], {"cn": "", "sans": names}) for r in refs):
            return sorted(refs, key=lambda r: (r["host"] not in linked, _ver._covers(r["host"], {"cn": "", "sans": names}) != "exact", r["host"] in done))
        first = [r for r in refs if r["host"] in linked]
        rest = sorted((r for r in refs if r not in first), key=lambda r: r["host"] in done)
        return (first + rest)[:max(limit, len(first))]
    return pick


def check_origin(domain, datastore, progress, threads=10, timeout=8, verbose=False, asn_scan=True, known=None, max_hosts=_fp.MAX_TARGETS):
    result = {"confirmed": [], "likely": [], "cdn_filtered": 0, "tested": 0, "unverified": [], "hosts_behind_cdn": 0, "sources": {}}
    reset_skip()

    def say(fn, msg):
        try:
            getattr(progress, fn)(msg)
        except Exception:
            pass
    _v = lambda msg: say("info", f"[origin] {msg}") if verbose else None

    # 1. which hosts are behind a CDN
    behind, direct = _fp.survey(domain, datastore, known=known, threads=threads)
    result["hosts_behind_cdn"] = len(behind)
    guess = not behind
    if guess:
        here = direct.get(domain) or direct.get("www." + domain) or []
        say("info", t(f"Origin: bilinen bir CDN görülmedi; {domain} zaten doğrudan {', '.join(here[:3]) or '—'} adresinde. Tanınmayan bir WAF olabilir diye yine de aranıyor.",
                      f"Origin: no known CDN seen; {domain} is directly at {', '.join(here[:3]) or '—'}. Searching anyway, in case an unknown WAF is in front."))
        behind = {h: (direct[h], "") for h in (domain, "www." + domain) if h in direct}
        if not behind:
            say("warn", t("origin: hedef DNS'te yok", "origin: the target is not in DNS"))
            return result
    cdns = {_cdn._cdn_by_cidr(ip)[1] for ips, _ in behind.values() for ip in ips} | {name for _, name in behind.values()}
    front = {ip for ips, _ in behind.values() for ip in ips}
    _v(t(f"1/4 CDN arkasında {len(behind)} host, doğrudan erişilen {len(direct)} host", f"1/4 {len(behind)} hosts behind a CDN, {len(direct)} hosts without"))

    # 2. what the CDN shows for them
    refs = _fp.references(domain, datastore, behind, timeout=timeout, threads=threads, limit=max(1, max_hosts))
    if len(behind) > len(refs):
        left = [h for h in behind if h not in {r["host"] for r in refs}]
        say("warn", t(f"origin: CDN arkasında {len(behind)} host var, {len(refs)} tanesi aranıyor; kalan {len(left)} için --origin-hosts {len(behind)} ({', '.join(left[:3])}…)",
                      f"origin: {len(behind)} hosts are behind a CDN, {len(refs)} of them are searched; for the other {len(left)} use --origin-hosts {len(behind)} ({', '.join(left[:3])}…)"))
    usable = [r for r in refs if r["sig"]]
    _v(t(f"2/4 {len(usable)}/{len(refs)} host'un sayfası karşılaştırma için alındı", f"2/4 page of {len(usable)}/{len(refs)} hosts taken for comparison"))
    for r in refs:
        if not r["sig"]:
            _v(f"      {r['host']}: " + t(f"karşılaştırılamıyor ({r['why']})", f"cannot be compared ({r['why']})"))

    # 3. addresses
    cand, report = _cand.collect(domain, datastore, [r["host"] for r in refs], direct)
    result["sources"] = report
    gave = [f"{n} {c}" for n, c in report.items() if isinstance(c, int) and c]
    failed = [f"{n}: {c}" for n, c in report.items() if isinstance(c, str)]
    say("info", t("Origin kaynakları → ", "Origin sources → ") + (" · ".join(gave) or t("adres yok", "no addresses")))
    if failed:
        say("info", t("Origin, cevap vermeyen kaynaklar → ", "Origin, sources without an answer → ") + " · ".join(failed))
    others, cdn_ips = _cdn.filter_cdn_ips([ip for ip in cand if ip not in front], cdns)
    result["cdn_filtered"] = len(cdn_ips) + len([ip for ip in cand if ip in front])
    for ip, prov in cdn_ips:
        datastore.add("meta", f"origin_cdn={ip}|{prov or 'CDN'}", "origin")
        _v(f"      ✗ {ip} → CDN ({prov})")
    targets = {r["host"] for r in refs}
    spf_only = [ip for ip in others if cand[ip]["src"] == {"spf-ip4"}]
    rank = lambda ip: (-len(cand[ip]["hosts"] & targets), -(cand[ip]["seen"][1] or 0), -len(cand[ip]["src"]), ip)
    first = sorted((ip for ip in others if ip not in set(spf_only)), key=rank)
    first, late = first[:_MAX_CANDIDATES], first[_MAX_CANDIDATES:]
    late += spf_only
    end = time.time() + _BUDGET

    def wave(ips, limit, label=""):
        """Ask these addresses; returns the ones that are servers of the target."""
        hits, ips = [], [ip for ip in ips if ip not in asked]
        asked.update(ips)
        if not ips or skip_requested():
            return hits
        ports = _ver.open_ports(ips) if not label else _ver.open_ports(ips, ports=(443, 80), batch=300)
        done = {h[0] for k in ("confirmed", "likely") for r in result[k] for h in r["hosts"]}
        for ip in ips:
            if ip not in ports:
                silent.append(ip)
        stop = lambda: skip_requested() or time.time() > end
        pool = ThreadPoolExecutor(max(2, min(max(threads, 10), 20)))
        jobs = {pool.submit(_ver.examine, ip, _by_host(refs, (cand.get(ip) or {}).get("hosts", set()), limit, done), ports[ip], timeout, stop): ip for ip in ips if ip in ports}
        try:
            for job in as_completed(jobs):
                try:
                    r = job.result()
                except Exception:
                    continue
                result["tested"] += 1
                if r["verdict"] in ("confirmed", "likely"):
                    result[r["verdict"]].append(r)
                    hits.append(r["ip"])
                    _v(f"    {'✓✓' if r['verdict'] == 'confirmed' else '✓'} {r['ip']} → {r['verdict'].upper()} {', '.join(h[0] for h in r['hosts'][:4])}{label}: {','.join(r['details'])}")
                elif r["verdict"] == "other-content":
                    result["unverified"].append({"ip": r["ip"], "host": r["hosts"][0][0], "why": "other-content"})
                elif verbose and not label:
                    _v(f"    · {r['ip']} → " + (t("CDN'e ileten sunucu", "hands on to the CDN") if r["verdict"] == "edge" else t("hedefin sayfası değil", "not the page of the target")))
        finally:
            pool.shutdown(wait=True, cancel_futures=True)
        return hits

    # 4. compare
    asked, silent = set(), []
    _v(t(f"4/4 {len(first)} adres soruluyor", f"4/4 asking {len(first)} addresses"))
    seeds = wave(first, 12)
    if asn_scan:
        late += [ip for ip in _asn.asn_prefix_ips(datastore) if ip not in cand]
    if late:
        more, _ = _cdn.filter_cdn_ips(list(dict.fromkeys(late)), cdns)
        _v(t(f"    ağ taraması: {len(more)} adres (SPF/ASN)", f"    networks: {len(more)} addresses (SPF/ASN)"))
        seeds += wave(more, 6, t(" [ağ]", " [network]"))
    if asn_scan and seeds and not skip_requested():
        near, _ = _cdn.filter_cdn_ips([ip for ip in _asn.neighbor_ips(seeds) if ip not in asked], cdns)
        _v(t(f"    komşu taraması: {len(near)} adres", f"    neighbours: {len(near)} addresses"))
        wave(near, 6, t(" [komşu]", " [neighbour]"))
    if time.time() > end:
        say("warn", t(f"origin: süre sınırı ({_BUDGET} sn) doldu, kalan adresler sorulmadı", f"origin: time limit ({_BUDGET} s) reached, the remaining addresses were not asked"))

    # An address that only a CDN-fronted host had and that lets nobody in: it cannot be proven from here, but it is worth knowing.
    shown = {}
    found = {h[0] for r in result["confirmed"] for h in r["hosts"]}
    for ip in sorted((ip for ip in silent if ip in cand), key=lambda ip: (-(cand[ip]["seen"][1] or 0), ip)):
        for host in sorted(cand[ip]["hosts"] & targets - found)[:1]:
            shown[host] = shown.get(host, 0) + 1
            if shown[host] <= 2:                # the last two addresses of a name are enough
                result["unverified"].append({"ip": ip, "host": host, "why": "no-connection", "seen": cand[ip]["seen"]})
    result["unverified"] = result["unverified"][:15]
    if guess:           # without a CDN the address of the site itself is no discovery
        rest = [r for r in result["confirmed"] + result["likely"] if r["ip"] not in front]
        for r in rest:
            r.update(verdict="likely", score=min(r["score"], 60), details=r["details"] + ["NO-KNOWN-CDN"])
        result["confirmed"], result["likely"] = [], rest
    order = {r["host"]: i for i, r in enumerate(refs)}
    for k in ("confirmed", "likely"):
        result[k].sort(key=lambda r: (min(order.get(h[0], 99) for h in r["hosts"]), -r["score"]))       # the main site first
        for r in result[k]:
            c = cand.get(r["ip"]) or {"src": {"neighbor-scan"}, "seen": (None, None)}
            det = ["HOST=" + ";".join(h[0] for h in r["hosts"][:6])] + r["details"] + ([f"SEEN={c['seen'][0] or '?'}-{c['seen'][1] or '?'}"] if any(c["seen"]) else [])
            datastore.add("meta", f"origin_ip={r['score']}|{r['verdict']}|{r['ip']}|{','.join(det)}|{','.join(sorted(c['src']))}", "origin")
    for u in result["unverified"]:
        first_, last_ = u.get("seen") or (None, None)
        datastore.add("meta", f"origin_unverified={u['ip']}|{u['host']}|{u['why']}|{first_ or ''}-{last_ or ''}", "origin")

    n, m = len(result["confirmed"]), len(result["likely"])
    say("info", t(f"Origin: {n} DOĞRULANMIŞ + {m} olası ({len(cand)} aday, {result['cdn_filtered']} CDN elendi, {result['tested']} sunucu cevap verdi)",
                  f"Origin: {n} VERIFIED + {m} likely ({len(cand)} candidates, {result['cdn_filtered']} CDN filtered, {result['tested']} servers answered)"))
    for r in [r for r in result["confirmed"] if not any(d.startswith("PORT-") for d in r["details"])][:3]:
        say("info", t("  Origin üzerinden tara: ", "  Scan through the origin: ") + f"--resolve {r['hosts'][0][0]}:{r['ip']} --insecure")
    for u in [u for u in result["unverified"] if u["why"] == "no-connection"][:5]:
        seen = f" ({u['seen'][0] or '?'}–{u['seen'][1] or '?'})" if any(u["seen"]) else ""
        say("info", t(f"  Doğrulanamadı: {u['host']} eskiden {u['ip']}{seen} adresindeydi; bize cevap vermiyor (kapalı ya da yalnız CDN'e açık)",
                      f"  Not verifiable: {u['host']} used to be at {u['ip']}{seen}; it does not answer us (gone, or open to the CDN only)"))
    if not n and not _cand._keyed.with_keys():
        say("info", t("  ℹ En çok işe yarayan ek kaynaklar: SecurityTrails (DNS geçmişi) ve Shodan/FOFA (sertifika) anahtarı → origin_keys.conf",
                      "  ℹ The most useful additional sources: a key for SecurityTrails (DNS history) and Shodan/FOFA (certificates) → origin_keys.conf"))
    main = next((r for r in refs if r["title"]), {"title": ""})
    _dorks.print_dorks(domain, {"domain": domain, "title": main["title"], "cert_cn": _fp.cert_cn(domain)}, progress, timeout=timeout)
    return result
