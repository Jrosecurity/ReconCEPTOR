
import contextlib
import os
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

from utils.dns_utils import (dns_resolve_all, detect_cdn, http_probe,
                             detect_wildcard)
from urllib.parse import urlparse, urljoin
import ipaddress
from core.ssl_context import make_ssl_context
from core import cf_gate
import http.client
from core.normalizer import safe_urlparse, safe_host, safe_netloc, origin_of, page_origins, source_file
from core.url_constructor import (FILL_ID, fill_placeholders, is_cdn_or_static_host, changes_state, destructive,
                                  hands_off, options_only)
from core.js_refs import CHALLENGE_JS, scripts_of_page
from core.runner import skip_requested, reset_skip
from core.i18n import t
from core.logger import log_exception
from modules.active.live_judge import SLOW_FROM, Judge, host_state, hosts_of, body_keys

SCORE_WEIGHTS = {
    "server_old": 3, "has_login": 2, "admin_keyword": 2, "api_keyword": 2,
    "staging_keyword": 2, "diff_server": 2, "single_source": -2,
    "multi_source": 1, "cdn_detected": -3, "wildcard_sub": -5,
}

OLD_SERVER_PATTERNS = [
    r"apache/1\.", r"apache/2\.[01]\.", r"nginx/0\.", r"nginx/1\.[0-9]\.",
    r"iis/[1-6]\.", r"iis/7\.", r"php/[1-6]\.", r"php/7\.[01]\.",
    r"openssl/0\.", r"openssl/1\.0\.",
]

LOGIN_PATTERNS = [
    r'<input[^>]+type=["\']?password',
    r'name=["\']?password["\']?',
    r'<input[^>]+name=["\']?(username|email|user)["\'][^>]*>(?=[\s\S]{0,400}password)',
]

ADMIN_PATTERN   = re.compile(r"(?:^|[.\-])(admin|panel|dashboard|manage|backend|cms|portal)(?:[.\-]|$)", re.I)
API_PATTERN     = re.compile(r"(?:^|[.\-])(api|graphql|rest|swagger|gateway)(?:[.\-]|$)", re.I)
API_VERSION_PATTERN = re.compile(r"(?:^|[.\-])v\d+(?:[.\-]|$)", re.I)
STAGING_PATTERN = re.compile(
    r"(?:^|[.\-])(staging|stage|dev|development|uat|qa|sandbox|beta|demo|preview|preprod|test)(?:[.\-]|$)", re.I)

def run_permutation_phase(datastore, domain, progress, wildcard, wildcard_ips, perm_max=0, threads=20):
    progress.section("Permutation Engine")
    new_count = 0
    try:
        from modules.active.permutation import generate_permutations, resolve_permutations, _rank_bases

        if wildcard and not wildcard_ips:
            progress.warn(t("Wildcard tespit edildi ama IP alınamadı — permutation FP riski, atlanıyor. "
                          "Manuel `dig any *.rastgele.HEDEF` ile IP topla, sonra tekrar dene.",
                          "Wildcard detected but IPs unavailable — permutation FP risk, skipping. "
                          "Collect IPs manually with `dig any *.random.TARGET`, then retry."))
            return 0
        existing = datastore.get_values("subdomain")
        _perm_cap = perm_max if (perm_max and perm_max > 0) else None

        live_bases = None
        try:
            from utils.dns_utils import dns_resolve_all as _dra
            import concurrent.futures as _cf
            _suf = "." + domain
            _all = sorted({s[:-len(_suf)] for s in existing if s.endswith(_suf)})

            _chk = _rank_bases(_all, 300, live_bases=None)
            _wset = set(wildcard_ips or [])
            if _chk:
                live_bases = set()
                def _is_live(b):
                    if skip_requested():
                        return None
                    try:
                        _ips = _dra(f"{b}.{domain}", timeout=3.0)

                        if _ips and not (_wset and set(_ips).issubset(_wset)):
                            return b.lower()
                    except Exception:
                        return None
                    return None
                with _cf.ThreadPoolExecutor(max_workers=max(2, threads)) as _pool:
                    for _r in _pool.map(_is_live, _chk):
                        if _r:
                            live_bases.add(_r)
        except Exception:
            live_bases = None
        candidates = generate_permutations(existing, domain, max_results=_perm_cap, live_bases=live_bases)
        candidates = [c for c in candidates if datastore._host_in_scope(c)]
        _cap_info = f"cap={_perm_cap}" if _perm_cap else t("cap=adaptif", "cap=adaptive")
        progress.info(t(f"{len(candidates)} permütasyon üretildi ({_cap_info})", f"{len(candidates)} permutations generated ({_cap_info})"))
        if candidates:

            _flood_cap = max(50, int(len(candidates) * 0.25)) if wildcard else None
            for entry in resolve_permutations(candidates, domain, progress,
                                              max_workers=threads,
                                              wildcard_ips=wildcard_ips):
                if datastore.add("subdomain", entry["value"], "permutation"):
                    new_count += 1
                    if _flood_cap is not None and new_count > _flood_cap:
                        progress.warn(t(f"Wildcard-flood koruması: {new_count} permütasyon-sub eklendi (eşik {_flood_cap}) — "
                                        "rotating-CDN wildcard şüphesi, kalan adaylar ATLANDI (FP + crawl/JS bütçe koruması).",
                                        f"Wildcard-flood guard: {new_count} permutation subs added (threshold {_flood_cap}) — "
                                        "rotating-CDN wildcard suspected, remaining candidates SKIPPED (FP + crawl/JS budget guard)."))
                        break
            progress.info(t(f"Permutation: {new_count} yeni subdomain datastore'a eklendi", f"Permutation: {new_count} new subdomains added to datastore"))
    except Exception as e:
        progress.warn(t(f"Permutation hatası: {e}", f"Permutation error: {e}"))
    finally:

        try:
            reset_skip()
        except Exception:
            pass
    return new_count

def analyze(domain: str, datastore, progress, threads: int = 20, raw_dir=None,
            verify_secrets_flag=False, js_verify_max=800, js_verify_delay=0.0, js_verify_max_delay=2.0,
            run_takeover=True, run_exposure=True, run_cors=True, run_graphql=True,
            run_apispec=True,
            run_oob=False, oob_server=None, run_discover=False, run_cloud=False, run_bypass=False,
            run_origin=False, origin_verbose=False, origin_asn_scan=True, origin_hosts=30,
            perm_max=0, wildcard=None, wildcard_ips=None, run_perm=True,
            deep_js_verify_done=False, max_hosts=200, js_verify_limited=10.0, read_pages=None) -> dict:
    progress.section(t("Analiz & Skor", "Analysis & Score"))

    try:
        from core.http_client import cache_only_active as _coa0, verify_suppressed as _vsup0
        _offline = bool(_coa0())
        _no_probe = _offline or bool(_vsup0())
    except Exception:
        _offline = False
        _no_probe = False
    _mode_lbl = "offline (--js-har)" if _offline else "--js-har-fetch"

    progress.start("wildcard_check")
    if wildcard is None:
        wildcard, wildcard_ips = (False, []) if _no_probe else detect_wildcard(domain)
    if wildcard_ips is None:
        wildcard_ips = []
    progress.finish("wildcard_check", "ok",
                    (t(f"{_mode_lbl}: DNS atlandı", f"{_mode_lbl}: DNS skipped") if _no_probe
                     else (f"⚠️ Wildcard ({len(wildcard_ips)} IP)" if wildcard else t("Wildcard yok", "No wildcard"))))

    progress.start("main_domain_probe")

    if _no_probe:
        main_info = {}
        progress.finish("main_domain_probe", "skipped",
                        t(f"{_mode_lbl}: ağ probe atlandı", f"{_mode_lbl}: network probe skipped"))
    elif datastore._host_in_scope(domain):
        main_info = http_probe(domain)
        progress.finish("main_domain_probe", "ok",
                        f"server={main_info.get('server','?')} status={main_info.get('status','?')}")
    else:
        main_info = {}
        progress.finish("main_domain_probe", "skipped",
                        t(f"⚠ apex ({domain}) --scope ile hariç → probe atlandı (yetki ihlali önleme)",
                          f"⚠ apex ({domain}) excluded by --scope → probe skipped (authz-violation guard)"))

    try:
        _srv = (main_info.get("server") or "").strip()
        if _srv and _srv != "?":
            datastore.add("meta", f"server={_srv}", "analyzer")
    except Exception:
        pass

    import os as _os
    http_catchall = None
    if not _no_probe:
        try:
            _rnd = f"zz9{_os.urandom(8).hex()}.{domain}"
            _bp = http_probe(_rnd, timeout=6.0)
            if _bp.get("content"):
                http_catchall = {"status": _bp.get("status"),
                                 "title": _bp.get("title"),
                                 "len": _bp.get("body_len", 0)}
        except Exception:
            http_catchall = None

    if run_perm:
        run_permutation_phase(datastore, domain, progress, wildcard, wildcard_ips, perm_max, threads)

    subs_raw = datastore.get_all("subdomain")
    total = len(subs_raw)
    progress.info(t(f"Toplam unique subdomain: {total} — probe başlıyor ({threads} thread)", f"Total unique subdomains: {total} — probing starts ({threads} threads)"))

    analyzed, lock = [], threading.Lock()

    def _one(entry):
        if skip_requested():
            return None
        sub, sources, scount = entry["value"], entry["sources"], entry["source_count"]
        ips = dns_resolve_all(sub, timeout=5.0)
        if not ips:
            return _make_entry(sub, sources, 0, "dead", [t("DNS çözümlenemedi", "DNS resolution failed")], [])

        if wildcard and wildcard_ips and set(ips).issubset(set(wildcard_ips)):
            return _make_entry(sub, sources, SCORE_WEIGHTS["wildcard_sub"], "wildcard",
                               [t("Wildcard catch-all — gerçek host değil", "Wildcard catch-all — not a real host")], [], ip=ips[0])
        ip = ips[0]
        probe = http_probe(sub, timeout=8.0)
        is_cdn, cdn_name, _ = detect_cdn(sub, ip, headers=probe.get("first_headers") or {})

        if probe.get("content") and http_catchall and _matches_catchall(probe, http_catchall):
            return _make_entry(sub, sources, SCORE_WEIGHTS["wildcard_sub"], "wildcard",
                               [t("HTTP catch-all — baseline ile aynı yanıt, gerçek host değil", "HTTP catch-all — same response as baseline, not a real host")],
                               [], ip=ip, cdn=cdn_name)
        score, signals, findings = _score(sub, probe, scount, main_info, is_cdn, cdn_name)
        return _make_entry(sub, sources, score, _priority(score, signals),
                           findings, signals, ip=ip, probe=probe, cdn=cdn_name)

    reset_skip()
    if _no_probe:
        progress.info(t(f"{_mode_lbl}: subdomain canlı-probe atlandı (DNS/HTTP yok)",
                        f"{_mode_lbl}: subdomain liveness probe skipped (no DNS/HTTP)"))

        for _e in subs_raw:
            analyzed.append(_make_entry(_e["value"], _e["sources"], 0, "low",
                                        [t(f"{_mode_lbl} — canlı-probe edilmedi (HAR'dan keşfedildi)",
                                           f"{_mode_lbl} — not liveness-probed (discovered from HAR)")], []))
    else:
        with ThreadPoolExecutor(max_workers=max(2, threads)) as pool:
            futures = {pool.submit(_one, e): e for e in subs_raw}
            done = 0
            for fut in as_completed(futures):
                try:
                    res = fut.result()
                    if res:
                        with lock:
                            analyzed.append(res)
                except Exception:
                    log_exception(f"analyze: {futures[fut].get('value')} could not be checked")
                done += 1
                if done % 25 == 0 or done == total:
                    progress.info(f"Probe: {done}/{total}")

    datastore.host_bases = {s["subdomain"]: s["base"] for s in analyzed if s.get("base")}

    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "dead": 4, "wildcard": 5}
    analyzed.sort(key=lambda x: (order.get(x["priority"], 6), -x["score"]))

    _vals = datastore.get_values("meta")
    _has_eps = any(v.startswith(("js_endpoint=", "js_candidate=", "browser_request=")) for v in _vals)
    try:
        from core.http_client import cache_only_active as _coa, verify_suppressed as _vsup
        _js_offline = _coa() or _vsup()
    except Exception:
        _js_offline = False
    if _has_eps and _js_offline:

        _nep = sum(1 for v in _vals if v.startswith(("js_endpoint=", "js_candidate=")))
        try:
            if _vsup() and not _coa():
                progress.info(t(
                    f"🔎 --js-har-fetch: {_nep}+ endpoint ÇIKARILDI (aday) — online doğrulama ATLANDI "
                    "(nested JS ağdan çekildi). Doğrulamak için: --js-har-verify.",
                    f"🔎 --js-har-fetch: {_nep}+ endpoints EXTRACTED (candidates) — online verification SKIPPED "
                    "(nested JS fetched). To verify: --js-har-verify."))
            else:
                progress.info(t(
                    f"🔎 --js-har offline: {_nep}+ endpoint ÇIKARILDI (aday) — online doğrulama ATLANDI "
                    "(ağa çıkılmaz → sahte 'bloklu' üretilmez). Doğrulamak için: --js-har-verify / normal tarama.",
                    f"🔎 --js-har offline: {_nep}+ endpoints EXTRACTED (candidates) — online verification SKIPPED "
                    "(no network → no fake 'blocked'). To verify: --js-har-verify / a normal scan."))
        except Exception:
            pass
    elif _has_eps:
        progress.section(t("JS Endpoint Doğrulama", "JS Endpoint Verification"))
        progress.start("js_endpoint_verify")
        vr = _verify_js_endpoints(datastore, domain, threads, raw_dir,
                                  verify_max=js_verify_max, delay=js_verify_delay,
                                  max_adaptive_delay=js_verify_max_delay,
                                  deep_js_verify_done=deep_js_verify_done, limited_minutes=js_verify_limited)
        _blk = vr.get("blocked", 0)
        _cbroken = vr.get("circuit_broken", 0)
        _blk_probed = max(0, _blk - _cbroken)
        _blktxt = (t(f" · {_blk_probed} yanıt alınamadı/engellendi (ölü DEĞİL)", f" · {_blk_probed} no answer/blocked (NOT dead)")) if _blk_probed else ""
        _cbtxt = (t(f" · {_cbroken} devre-kesici ile atlandı (throttled)", f" · {_cbroken} skipped by circuit-breaker (throttled)")) if _cbroken else ""
        progress.finish("js_endpoint_verify", "ok" if vr["live"] else "empty",
                        t(f"{vr['live']} canlı endpoint doğrulandı, {vr['dead']} ölü/soft-404 elendi",
                          f"{vr['live']} live endpoints verified, {vr['dead']} dead/soft-404 filtered") + _blktxt + _cbtxt)

        rl = vr.get("rate_limited", 0)
        _notes = []
        if vr.get("unverified"):
            _notes.append(t(
                f"{vr['unverified']} endpoint JS'te bulundu ama doğrulanamadı (ID/host bilinmiyor, giriş duvarı, yalnız POST veya sınır; nedeni satır başında) → "
                "raw/_js_endpoints_unverified.txt",
                f"{vr['unverified']} endpoints found in JS but not confirmed (unknown ID/host, login wall, POST only, or the limit; the line says why) → "
                "raw/_js_endpoints_unverified.txt"))
        if vr.get("same_answer"):
            _notes.append(t(f"{vr['same_answer']} tanesi canlı sayılmadı: sunucu o dizindeki uydurma adlara da aynı yanıtı veriyor",
                            f"{vr['same_answer']} of them not counted as live: the server gives made-up names in that directory the same answer"))
        if vr.get("over_limit"):
            _notes.append(t(f"{vr['over_limit']} endpoint --js-verify-max sınırı yüzünden hiç denenmedi",
                            f"{vr['over_limit']} endpoints were not tried at all because of --js-verify-max"))
        if _cbroken:
            _notes.append(t(
                f"{_cbroken} endpoint denenemedi: hostları yavaşlatmaya ve beklemeye rağmen art arda yalnız engel yanıtı verdi → raw/_js_endpoints_blocked.txt",
                f"{_cbroken} endpoints were not tried: their hosts gave only refusals in a row, even at a slow rate and after a pause → raw/_js_endpoints_blocked.txt"))
        if vr.get("similar"):
            _notes.append(t(
                f"{vr['similar']} benzer sayfa (aynı türden örnekleri denendi: /en/skin/a, /de/skin/b …) hız sınırı yüzünden tek tek denenmedi "
                f"→ raw/_js_endpoints_similar.txt (süreyi artırmak için --js-verify-limited DK, 0 = sınırsız)",
                f"{vr['similar']} similar pages (others of their kind were tried: /en/skin/a, /de/skin/b …) were not tried one by one because of the rate limit "
                f"→ raw/_js_endpoints_similar.txt (for more time: --js-verify-limited MIN, 0 = no limit)"))
        if _blk_probed >= 5:
            _notes.append(t(
                f"{_blk_probed} endpoint için ikinci denemede de yanıt yok/engel var → raw/_js_endpoints_blocked.txt",
                f"{_blk_probed} endpoints gave no answer or a refusal twice → raw/_js_endpoints_blocked.txt"))
        if rl >= 10:
            _notes.append(t(
                f"{rl} istek yavaşlatıp yinelemeye rağmen 429 (hız sınırı) aldı",
                f"{rl} requests still got 429 (rate limit) after slowing down and repeating"))
        if _notes:
            try:
                progress.warn_group(
                    t("⚠ Doğrulama eksik olabilir — aşağıdaki endpoint'ler ÖLÜ DEĞİL, yalnız kesinleşmedi:",
                      "⚠ Verification may be incomplete — the endpoints below are NOT dead, only not settled:"),
                    _notes,
                    t("Çözüm: hız sınırı geçince `--resume <klasör>` ile tekrar dene; sürerse `--js-verify-delay 1 --threads 3`",
                      "Fix: try again with `--resume <folder>` when the rate limit is over; if it stays: `--js-verify-delay 1 --threads 3`"))
            except Exception:
                pass

    def _late_pages():
        """JS -> verified page -> its own JS -> ... `read_pages` reads what the checks have met and returns None if nothing is new."""
        for _ in range(3):
            if read_pages is None or _no_probe or skip_requested():
                return
            before = set(datastore.get_values("meta"))
            with _adding_to(raw_dir, _JS_LISTS):
                got = read_pages()
                if got is None:
                    return
                new = _verify_js_endpoints(datastore, domain, threads, raw_dir, verify_max=js_verify_max, delay=js_verify_delay,
                                           max_adaptive_delay=js_verify_max_delay, limited_minutes=js_verify_limited, before=before)
            progress.finish("js:late_pages", "ok" if got["files"] or new["live"] else "empty",
                            t(f"{len(got['files'])} yeni JS dosyası okundu → {new['live']} yeni canlı endpoint",
                              f"{len(got['files'])} new JS files read → {new['live']} new live endpoints"))

    try:
        _late_pages()
    except Exception:
        log_exception("js: pages met by the verification")

    if verify_secrets_flag and _no_probe:
        progress.info(t(f"--verify-secrets → {_mode_lbl} tier'da atlandı (vendor API ağ gerektirir; --js-har-verify)",
                        f"--verify-secrets → skipped in {_mode_lbl} tier (vendor API needs network; --js-har-verify)"))
    elif verify_secrets_flag:
        pairs = []
        for s in datastore.get_values("secret"):
            label, _, val = s.partition(" = ")
            pairs.append((label, val or s))
        for v in datastore.get_values("meta"):
            if v.startswith("js_secret="):
                p = v.split("=", 1)[1].split("|", 2)
                if len(p) == 3 and not p[0].startswith("PUBLIC["):
                    pairs.append((p[0], p[2]))
        if pairs:
            from modules.active.secret_verifier import verify_secrets
            for r in verify_secrets(pairs, progress, threads):
                _info = str(r['info']).replace("|", "¦")
                datastore.add("meta", f"secret_verified={r['provider']}|{r['status']}|"
                                      f"{_info}|{r['key_masked']}", "secret_verify")

    if run_takeover:
        try:
            from modules.active.takeover import check_takeovers
            check_takeovers(datastore, progress, threads=threads)
        except Exception:
            pass

    live_urls = live_bases(domain, datastore, analyzed, threads, probe=not _no_probe)

    _INTERESTING = ("admin", "api", "dev", "staging", "stage", "test", "internal", "intranet",
                    "portal", "dashboard", "git", "gitlab", "jenkins", "jira", "vpn", "mail",
                    "dashboard", "console", "manage", "backend", "beta", "uat", "qa", "secure")
    def _host_rank(u):
        h = u.split("://", 1)[-1].lower()
        if h in (domain, f"www.{domain}"):
            return 0
        if any(k in h.split(".")[0] for k in _INTERESTING):
            return 1
        return 2
    live_urls.sort(key=_host_rank)
    if max_hosts and len(live_urls) > max_hosts:
        progress.warn(t(f"{len(live_urls)} canlı hosttan {max_hosts} tanesi exposure/CORS/GraphQL/API-spec testine girecek "
                        f"(--check-hosts ile artır, 0 = hepsi)",
                        f"{max_hosts} of {len(live_urls)} live hosts will be tested for exposure/CORS/GraphQL/API specs "
                        f"(raise with --check-hosts, 0 = all)"))
        live_urls = live_urls[:max_hosts]
    if live_urls and run_exposure:
        try:
            from modules.active.exposure import check_exposures
            check_exposures(live_urls, datastore, progress, threads=threads)
        except Exception as e:
            try:
                progress.warn(t(f"exposure hata: {type(e).__name__}: {e}", f"exposure error: {type(e).__name__}: {e}"))
            except Exception:
                pass

    if live_urls and run_cors:
        try:
            from modules.active.cors import check_cors
            check_cors(live_urls, datastore, progress, threads=threads)
        except Exception:
            pass

    if live_urls and run_graphql:
        try:
            from modules.active.graphql import check_graphql
            check_graphql(live_urls, datastore, progress, threads=threads)
        except Exception as e:
            try:
                progress.warn(t(f"graphql hata: {type(e).__name__}: {e}", f"graphql error: {type(e).__name__}: {e}"))
            except Exception:
                pass

    if live_urls and run_apispec:
        try:
            from modules.active.apispec import check_apispec
            check_apispec(live_urls, datastore, progress, threads=threads, domain=domain)
        except Exception as e:
            try:
                progress.warn(t(f"apispec hata: {type(e).__name__}: {e}", f"apispec error: {type(e).__name__}: {e}"))
            except Exception:
                pass

    if run_oob:
        try:
            progress.section("OOB / Blind SSRF")
            progress.start("oob:ssrf")
            from modules.active.oob import check_oob
            check_oob(datastore, progress, threads=threads, server=oob_server, domain=domain)
        except Exception:
            try:
                progress.finish("oob:ssrf", "error", t("OOB atlandı", "OOB skipped"))
            except Exception:
                pass

    if run_discover:
        try:
            progress.section(t("İçerik Keşfi (discovery)", "Content Discovery"))
            progress.start("discover")
            from modules.active.discovery import check_discovery
            check_discovery(datastore, domain, progress, threads=threads)
        except Exception:
            try:
                progress.finish("discover", "error", t("discovery atlandı", "discovery skipped"))
            except Exception:
                pass
        try:
            _late_pages()
        except Exception:
            log_exception("js: pages met by the content discovery")

    if run_bypass:
        try:
            progress.start("bypass")
            from modules.active.bypass import check_bypass
            check_bypass(datastore, progress, threads=threads, domain=domain)
        except Exception as e:
            try:
                progress.warn(t(f"bypass hata: {type(e).__name__}: {e}", f"bypass error: {type(e).__name__}: {e}"))
            except Exception:
                pass

    if run_cloud:
        try:
            progress.section(t("Cloud Bucket Taraması", "Cloud Bucket Scan"))
            progress.start("cloud")
            from modules.active.cloud import check_cloud_buckets
            check_cloud_buckets(datastore, domain, progress, threads=threads)
        except Exception:
            try:
                progress.finish("cloud", "error", t("cloud bucket taraması atlandı", "cloud bucket scan skipped"))
            except Exception:
                pass

    if run_origin:

        try:
            progress.section(t("Origin IP Keşfi (CDN-bypass)", "Origin IP Discovery (CDN-bypass)"))
            progress.start("origin")
            from modules.active.origin import check_origin
            ores = check_origin(domain, datastore, progress, threads=threads,
                                verbose=origin_verbose, asn_scan=origin_asn_scan, known=analyzed, max_hosts=origin_hosts)
            nconf = len(ores.get("confirmed", []))
            nlik = len(ores.get("likely", []))
            if nconf:
                progress.finish("origin", "ok",
                                t(f"{nconf} origin IP DOGRULANDI, {nlik} olası ({ores.get('cdn_filtered',0)} CDN elendi)",
                                  f"{nconf} origin IPs VERIFIED, {nlik} likely ({ores.get('cdn_filtered',0)} CDN filtered)"))
            elif nlik:
                progress.finish("origin", "ok",
                                t(f"0 kesin, {nlik} olası origin ({ores.get('tested',0)} aday test edildi)",
                                  f"0 confirmed, {nlik} likely origins ({ores.get('tested',0)} candidates tested)"))
            else:
                progress.finish("origin", "empty",
                                t(f"origin IP bulunamadı ({ores.get('tested',0)} aday, {ores.get('cdn_filtered',0)} CDN)",
                                  f"no origin IP found ({ores.get('tested',0)} candidates, {ores.get('cdn_filtered',0)} CDN)"))
        except Exception as e:
            try:
                progress.warn(t(f"origin hata: {type(e).__name__}: {e}", f"origin error: {type(e).__name__}: {e}"))
            except Exception:
                pass

    result = {
        "domain": domain, "wildcard": wildcard,
        "wildcard_ips": sorted(wildcard_ips), "main_info": main_info,
        "subdomains": analyzed,
        "ports": _analyze_ports(datastore),
        "urls": _analyze_urls(datastore, threads, raw_dir, offline=_no_probe),
        "technologies": _analyze_technologies(datastore),
        "parameters": _analyze_parameters(datastore),
        "secrets": _passthrough(datastore, "secret"),
        "ips": _passthrough(datastore, "ip"),
        "emails": _passthrough(datastore, "email"),
        "meta_findings": _analyze_meta(datastore),
        "stats": datastore.summary(),
    }
    try:
        from modules.active.brain import build_attack_surface
        result["attack_surface"] = build_attack_surface(domain, result, datastore)
    except Exception:
        result["attack_surface"] = {"hosts": [], "features": []}
    return result

def live_bases(domain, datastore, analyzed, threads=20, probe=True):
    """Addresses the host checks start from: "https://h", or "http://h" for a host without https.
    Hosts known only from URLs are asked first; they are often old names of the archives."""
    bases = {s["subdomain"]: s.get("base") or f"https://{s['subdomain']}" for s in analyzed if s.get("alive") and s.get("subdomain")}
    asked = {s["subdomain"] for s in analyzed if s.get("ip") and s.get("priority") != "wildcard"}
    more = {}
    for u in datastore.get_values("url"):
        h = _url_host(u) if u.startswith("http") else ""
        if h and h not in bases and h not in asked and datastore._host_in_scope(h):
            more.setdefault(h, f"https://{h}")
    for h in (domain, f"www.{domain}"):
        if h not in bases and datastore._host_in_scope(h):
            more.setdefault(h, f"https://{h}")
    if probe and more:
        with ThreadPoolExecutor(max_workers=max(2, threads)) as pool:
            for h, r in zip(list(more), pool.map(lambda h: http_probe(h, timeout=8.0), list(more))):
                if r.get("alive"):
                    bases[h] = r["base"]
    else:
        bases.update(more)
    datastore.host_bases = {**getattr(datastore, "host_bases", {}), **bases}
    return list(bases.values())

def _score(sub, probe, scount, main_info, is_cdn, cdn_name):
    score, signals, findings = 0, set(), []

    if is_cdn:
        score += SCORE_WEIGHTS["cdn_detected"]
        signals.add("cdn")
        findings.append(t(f"CDN arkasında ({cdn_name}) — port tarama anlamsız", f"Behind CDN ({cdn_name}) — port scan pointless"))

    if scount == 1:
        score += SCORE_WEIGHTS["single_source"]; signals.add("single_source")
    elif scount >= 3:
        score += SCORE_WEIGHTS["multi_source"]; signals.add("multi_source")

    if ADMIN_PATTERN.search(sub):
        score += SCORE_WEIGHTS["admin_keyword"]; signals.add("access")
        findings.append(t("Admin/panel segmenti", "Admin/panel segment"))
    if API_PATTERN.search(sub) or API_VERSION_PATTERN.search(sub):
        score += SCORE_WEIGHTS["api_keyword"]; signals.add("access")
        findings.append(t("API segmenti", "API segment"))
    sm = STAGING_PATTERN.search(sub)
    if sm:
        score += SCORE_WEIGHTS["staging_keyword"]; signals.add("access")
        findings.append(t(f"Staging/test ortamı: '{sm.group(1)}'", f"Staging/test environment: '{sm.group(1)}'"))

    if probe.get("alive"):
        server = (probe.get("server") or "").lower()
        body = (probe.get("body") or "")
        for pat in OLD_SERVER_PATTERNS:
            if re.search(pat, server, re.I):
                score += SCORE_WEIGHTS["server_old"]; signals.add("age")
                findings.append(t(f"Eski server: {probe['server']}", f"Old server: {probe['server']}"))
                break
        main_server = (main_info.get("server") or "").lower()
        if main_server and server and main_server != server:
            score += SCORE_WEIGHTS["diff_server"]; signals.add("inconsistency")
            findings.append(t(f"Server farklı: {probe['server']} / ana={main_info.get('server')}", f"Server differs: {probe['server']} / main={main_info.get('server')}"))

        for pat in LOGIN_PATTERNS:
            if re.search(pat, body, re.I):
                score += SCORE_WEIGHTS["has_login"]; signals.add("access")
                findings.append(t("Login/auth sayfası tespit edildi", "Login/auth page detected"))
                break
        if not probe.get("content"):
            findings.append(t(f"HTTP yanıt veriyor (durum {probe.get('status')}) ama ana sayfa boş ya da hata — API olabilir",
                              f"Answers HTTP (status {probe.get('status')}), but the start page is empty or an error — may be an API"))
    else:
        findings.append(t("DNS aktif ama HTTP cevap vermiyor", "DNS is active, but no HTTP answer"))

    return score, signals, findings

def _priority(score, signals):
    cats = sum(1 for c in ("age", "access", "inconsistency") if c in signals)
    if score >= 8 and cats >= 3:
        return "critical"
    if score >= 5 and cats >= 2:
        return "high"
    if score >= 3:
        return "medium"
    return "low"

INTERESTING_PORTS = {
    "21": ("FTP — cleartext", "FTP — cleartext"), "22": ("SSH", "SSH"),
    "23": ("Telnet — cleartext", "Telnet — cleartext"), "25": ("SMTP", "SMTP"),
    "445": ("SMB — kritik", "SMB — critical"), "3306": ("MySQL", "MySQL"),
    "5432": ("PostgreSQL", "PostgreSQL"),
    "6379": ("Redis — auth olmayabilir", "Redis — auth may be missing"),
    "8080": ("HTTP-alt — staging?", "HTTP-alt — staging?"),
    "8443": ("HTTPS-alt", "HTTPS-alt"), "8888": ("Admin panel?", "Admin panel?"),
    "9200": ("Elasticsearch — auth?", "Elasticsearch — auth?"),
    "27017": ("MongoDB — auth?", "MongoDB — auth?"), "5601": ("Kibana", "Kibana"),
    "15672": ("RabbitMQ UI", "RabbitMQ UI"),
}

def _analyze_ports(datastore):
    out = []
    for e in datastore.get_all("port"):
        _note_pair = INTERESTING_PORTS.get(e["value"])
        note = t(*_note_pair) if _note_pair else ""
        out.append({"port": e["value"], "sources": e["sources"],
                    "note": note, "flag": bool(note)})
    out.sort(key=lambda x: (not x["flag"], int(x["port"]) if x["port"].isdigit() else 99999))
    return out

_WORTH_STATUS = {200, 201, 202, 203, 204, 206,
                 301, 302, 303, 307, 308,
                 400, 401, 403, 405, 409, 415, 422,
                 500, 502, 503, 504}

_EXISTS_BUT_ERROR = {400, 401, 403, 405, 409, 415, 422, 500, 502, 503, 504}

_DEAD_STATUS = {404, 410}

_GENERIC_REDIRECT = re.compile(
    r"/(login|log-in|signin|sign-in|logout|sign-out|home|index|error|errors|"
    r"404|not-found|notfound|account|accounts|dashboard|auth|authenticate|sso|"
    r"welcome|start|default|maintenance|unavailable|denied|forbidden)(?:\b|/|\.|$)",
    re.I)

_CF_CHALLENGE = re.compile(r"just a moment|attention required|checking your browser|"
                           r"cf-browser-verification|cf[_-]chl|challenge-platform|_cf_chl_opt|"
                           r"enable javascript and cookies to continue|"
                           r"sorry, you have been blocked|"

                           r"used cloudflare to restrict access|error code:\s*10(?:10|12|13|15|20)|cf-error-details", re.I)

_WAF_BLOCK = re.compile(
    r"incapsula incident|_incapsula_resource|"
    r"akamaighost|"
    r"mod[_ ]?security|"
    r"the requested url was rejected|"
    r"sucuri website firewall|access denied - sucuri|"
    r"generated by cloudfront",
    re.I)

_SOFT_BLOCK = re.compile(
    r"(?is)^\s*(?:"
    r"blocked\b|access\s+denied|request\s+(?:blocked|denied|rejected|was\s+rejected)|"
    r"bad[\s_\-]?path|malicious|security\s+(?:violation|block)|"
    r"your\s+request\s+(?:has\s+been\s+|was\s+)?(?:blocked|denied)"
    r")")

def _is_json_text(body):
    """A challenge is a page; the same words in the JSON of an API are data."""
    return (body or "").lstrip("\ufeff \t\r\n")[:1] in ("{", "[")

def _is_soft_block(body):
    b = (body or "").strip()
    return 0 < len(b) <= 256 and bool(_SOFT_BLOCK.match(b))

_BODY_404 = re.compile(r"\b404\b|not\s*found|sayfa bulunamad|page not found|"
                       r"does not exist|geçersiz", re.I)

_BODY_404_STRONG = re.compile(r"\b404\b|page not found|sayfa bulunamad[ıi]|not found", re.I)

_API_ERROR = re.compile(
    r'"success"\s*:\s*false'
    r'|"status"\s*:\s*"?(?:error|fail(?:ed)?)"?'
    r'|"(?:error|errors)"\s*:\s*(?:true|"|\[)'
    r'|"(?:message|msg|detail)"\s*:\s*"[^"]*'
    r'(?:not\s*found|bulunamad|yetkisiz|unauthorized|forbidden|'
    r'geçersiz|invalid|denied|erişim reddedildi|no\s+route|does not exist)',
    re.I)

_APP_BASE = re.compile(r"(/.+?)/_(?:next/static|nuxt)/")       # folder of a Next.js or Nuxt application in the address of its files

_STATIC_ASSET = re.compile(
    r"\.(?:webm|wav|mp3|mp4|m4a|aac|ogg|oga|flac|mov|avi|mkv|opus|mp2|3gp|wmv|flv|"
    r"png|jpe?g|gif|svg|webp|ico|bmp|avif|tiff?|"
    r"woff2?|ttf|eot|otf|"
    r"css|scss|less|map|"
    r"pdf|zip|gz|tar|rar|7z|"
    r"wasm)(?:[?#]|$)", re.I)

_JUNK_SEQ_ALPHA = re.compile(r"abcdefghijklmnop|ABCDEFGHIJKLMNOP")
_JUNK_B64_MEDIA = re.compile(r"^/(?:9j/|iVBOR|R0lGOD|PHN2Z|data:)", re.I)
_JUNK_PURE_NUM  = re.compile(r"^/\d{12,}$")

_JUNK_HASH_BLOB = re.compile(r"^/[A-Za-z0-9+=_-]{64,}$")

_JUNK_INFRA_MARKUP = re.compile(r"(?:^|/)_incapsula_resource|(?:^|/)node_modules(?:/|$)|%3[ce]|</[a-z]", re.I)

_JUNK_COMMENT = re.compile(r"^/\*(?:!|.*\*/$)")                          # "/*!sc*/": a comment in a style sheet
_JUNK_ITSELF = re.compile(r"^(/[^?#]+)\?(?:[^#]*[=&])?\1\?")            # /login?to=/login?to=1: the code read twice over

_JUNK_REDACT = re.compile(r"\[(?:Filtered|FILTERED|Redacted|REDACTED)\]")

def _is_junk_endpoint(ep):
    if not ep or not isinstance(ep, str):
        return False
    if _JUNK_COMMENT.search(ep) or _JUNK_ITSELF.search(ep):
        return True
    e = ep.split("?", 1)[0].split("#", 1)[0]
    if _JUNK_SEQ_ALPHA.search(e):
        return True
    if _JUNK_B64_MEDIA.search(e):
        return True
    if _JUNK_PURE_NUM.match(e):
        return True
    if _JUNK_HASH_BLOB.match(e):
        return True
    if _JUNK_INFRA_MARKUP.search(e):
        return True
    if _JUNK_REDACT.search(e):
        return True
    return False

_HTML_BODY_RE = re.compile(
    r"^[﻿\s]*(?:<!doctype\s+html(?![\w-])|<html(?=[\s>])|<\?xml[^>]*>\s*<!doctype\s+html(?![\w-]))", re.I)

_PROBE_READ_BYTES = 65536

def _probe_once(url, timeout=6.0, want_body=False, _retry_429=True, method="GET", echo=""):
    while True:
        since = cf_gate.mark()
        out = _probe_now(url, timeout, want_body, method, echo)
        if not (out and out.pop("challenge", False) and cf_gate.passed(url, since)):
            return out

def _probe_now(url, timeout, want_body, method, echo):

    try:
        from core.http_client import cache_only_active as _coa
        if _coa():
            return None
    except Exception:
        pass

    try:
        if _is_ssrf_meta_host(_url_host(url)):
            return None
    except Exception:
        pass

    try:
        from core.http_client import impersonation_active as _imp_active, get_response as _get_resp
    except Exception:
        _imp_active = lambda: False
    if _imp_active() and method == "GET":
        try:

            _r = _get_resp(url, timeout=timeout, retries=1, follow_redirects=False)
        except Exception:
            _r = None
        if _r is None:
            return None
        _st = _r.get("status"); _hd = _r.get("headers", {}); _bd = (_r.get("body") or "")
        _tm = re.search(r"<title[^>]*>(.*?)</title>", _bd, re.I | re.S)
        _title = (_tm.group(1).strip()[:120] if _tm else "")
        _clen = str(_hd.get("content-length", "") or "").strip()
        _has_cl = _clen.isdigit()
        _out = {"status": _st, "length": int(_clen) if _has_cl else len(_bd), "title": _title, "keys": body_keys(_bd[:_PROBE_READ_BYTES], url, echo),

                "truncated": (not _has_cl) and len(_bd.encode("utf-8", "ignore")) >= 262000,
                "location": _hd.get("location", ""),

                "retry_after": _hd.get("retry-after", "") or "",
                "allow": _hd.get("allow", "") or "", "acam": _hd.get("access-control-allow-methods", "") or "",
                "body404": bool(_BODY_404.search(_title)) or bool(_BODY_404.search(_bd[:400])),
                "body404_strong": bool(_BODY_404_STRONG.search(_title)) or bool(_BODY_404_STRONG.search(_bd[:400])),
                "api_error": bool(_API_ERROR.search(_bd[:500])),

                "blocked": bool(not _is_json_text(_bd) and _CF_CHALLENGE.search(_title + _bd[:2000]))
                           or bool(_WAF_BLOCK.search(_title + _bd[:1000]))
                           or _is_soft_block(_bd)
                           or ("challenge" in str(_hd.get("cf-mitigated", "")).lower()),
                "is_html": bool(_HTML_BODY_RE.match(_bd[:300]))}
        if want_body:
            _out["body"] = _bd
        if _out["is_html"] and not _out["blocked"]:
            _out["scripts"] = scripts_of_page(_bd, url)
        return _out
    conn = None
    try:
        from core.normalizer import safe_host_port
        p = urlparse(url)
        scheme = p.scheme or "https"
        host, port = safe_host_port(url, scheme)
        path = (p.path or "/") + (f"?{p.query}" if p.query else "")
        try:
            from urllib.parse import quote as _urlquote
            path = _urlquote(path, safe="/?&=:%#+,;@!()$*~'[]")
        except Exception:
            pass
        if scheme == "https":
            conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=make_ssl_context())
        else:
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
        _probe_hdrs = {"User-Agent": globals().get("PROBE_UA", "Mozilla/5.0"),
                       "Accept": "text/html,application/json,*/*"}
        try:
            from core.http_client import auth_headers_for as _ah4
            _probe_hdrs.update(_ah4(host))
        except Exception:
            pass
        conn.request(method, path, headers=_probe_hdrs)
        resp = conn.getresponse()

        # An event stream never ends: its status and headers are the answer.
        _stream = re.search(r"event-stream|x-ndjson", resp.getheader("Content-Type") or "", re.I)
        _raw = b"" if _stream else resp.read(_PROBE_READ_BYTES)
        body = _raw.decode("utf-8", "replace")
        loc = resp.getheader("Location") or ""
        tm = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
        title = (tm.group(1).strip()[:120] if tm else "")

        blocked = bool(not _is_json_text(body) and _CF_CHALLENGE.search(title + body[:2000])) \
                  or bool(_WAF_BLOCK.search(title + body[:1000])) \
                  or _is_soft_block(body) \
                  or ("challenge" in (resp.getheader("cf-mitigated") or "").lower())
        body404 = bool(_BODY_404.search(title)) or bool(_BODY_404.search(body[:400]))
        body404_strong = bool(_BODY_404_STRONG.search(title)) or bool(_BODY_404_STRONG.search(body[:400]))
        api_error = bool(_API_ERROR.search(body[:500]))

        _clen = resp.getheader("Content-Length") or ""
        _has_cl = _clen.strip().isdigit()
        _length = int(_clen) if _has_cl else len(body)

        _truncated = (not _has_cl) and (len(_raw) >= _PROBE_READ_BYTES)
        out = {"status": resp.status, "length": _length, "title": title, "truncated": _truncated, "keys": body_keys(body, url, echo),
               "location": loc, "body404": body404, "body404_strong": body404_strong,
               "api_error": api_error, "blocked": blocked,

               "retry_after": resp.getheader("Retry-After") or "",
               "allow": resp.getheader("Allow") or "", "acam": resp.getheader("Access-Control-Allow-Methods") or "",
               "is_html": bool(_HTML_BODY_RE.match(body[:300]))}
        if want_body:
            out["body"] = body
        if out["is_html"] and not blocked:
            out["scripts"], out["cut"] = scripts_of_page(body, url), len(_raw) >= _PROBE_READ_BYTES
        if cf_gate.on() and cf_gate.is_challenge(resp.status, resp.headers, body):
            out["challenge"] = True
        return out
    except Exception:
        return None
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

SLOW_TIMEOUT = 15.0

def answers(base, datastore):
    """0: no answer, 1: answers, 2: needs seconds for every answer (few requests, side by side, with SLOW_TIMEOUT)"""
    host = host_state(datastore, base)
    if host.slow:
        return 2
    for timeout in (6.0, SLOW_TIMEOUT):
        began = cf_gate.clock()
        if _probe_once(base, timeout=timeout):
            return 2 if cf_gate.clock() - began > SLOW_FROM and host.is_slow(base, _probe_once) else 1
        if cf_gate.clock() - began < 5.0:          # refused or closed: a longer timeout changes nothing
            break
    return 0

def _probe_sig(url, timeout=6.0, max_hops=4, allow_host=None):
    seen = set()
    cur = url
    orig_path = safe_urlparse(url).path or "/"
    more = {"orig_status": None, "redirected": False, "redirect_generic": False, "redirect_offsite": False,
            "first_loc": "", "first_url": url}
    sig = None
    for _ in range(max_hops + 1):
        sig = _probe_once(cur, timeout=timeout, **({"echo": orig_path} if cur != url else {}))
        if sig is None:
            return None

        sig["final_url"] = cur
        if more["orig_status"] is None:
            more["orig_status"] = sig["status"]
        if sig["status"] not in (301, 302, 303, 307, 308) or not sig.get("location"):
            break
        more["redirected"] = True
        try:
            nxt = urljoin(cur, sig["location"])
            lp = safe_urlparse(nxt).path or "/"
        except Exception:
            break
        more["first_loc"] = more["first_loc"] or nxt
        if _GENERIC_REDIRECT.search(lp) or lp in ("/", ""):
            more["redirect_generic"] = True

        nsch = safe_urlparse(nxt).scheme.lower()
        _same = _same_host(cur, nxt)

        _follow_scope = False
        if not _same and allow_host is not None and nsch in ("http", "https"):
            try:
                _nnet = safe_urlparse(nxt).netloc
                _nhost = _url_host(nxt)

                _follow_scope = ("@" not in _nnet) and bool(_nhost) and bool(allow_host(_nhost)) and not _is_ssrf_host(_nhost)
            except Exception:
                _follow_scope = False

        if nsch in ("http", "https") and not _same and not _follow_scope:
            more["redirect_offsite"] = True

        if nxt in seen or nsch not in ("http", "https") or not (_same or _follow_scope) \
                or (lp in ("/", "") and orig_path not in ("/", "")):
            break
        seen.add(nxt)
        cur = nxt

    sig.update(more)
    return sig

def _same_host(u1, u2):
    try:

        h1 = _url_host(u1)
        h2 = _url_host(u2)
        return h1 == h2 and bool(h1)
    except Exception:
        return False

def _url_host(u):
    try:
        return (safe_urlparse(u).hostname or "").lower().rstrip(".")
    except Exception:
        return ""

def _is_ssrf_meta_host(h):
    h = (h or "").lower().strip().strip("[]").rstrip(".")
    if not h:
        return False
    if h in ("metadata.google.internal", "metadata", "metadata.goog"):
        return True
    cand = h
    try:
        if re.fullmatch(r"\d{8,10}", h):
            cand = str(ipaddress.ip_address(int(h)))
        elif re.fullmatch(r"0x[0-9a-f]+", h):
            cand = str(ipaddress.ip_address(int(h, 16)))
    except Exception:
        return False
    try:
        ip = ipaddress.ip_address(cand.split("%")[0])
        return bool(ip.is_link_local or ip.is_unspecified)
    except ValueError:
        return False

def _is_ssrf_host(h):
    h = (h or "").lower().strip().strip("[]").rstrip(".")
    if not h:
        return True
    if h in ("localhost", "0.0.0.0", "::1", "::") or h.endswith(".localhost"):
        return True
    if h in ("metadata.google.internal", "metadata", "metadata.goog"):
        return True
    cand = h
    try:
        if re.fullmatch(r"\d{8,10}", h):
            cand = str(ipaddress.ip_address(int(h)))
        elif re.fullmatch(r"0x[0-9a-f]+", h):
            cand = str(ipaddress.ip_address(int(h, 16)))
    except Exception:
        return True
    try:
        ipaddress.ip_address(cand.split("%")[0])
        return True
    except ValueError:
        return False

def _matches_catchall(probe, base):
    if not base:
        return False
    if probe.get("status") != base.get("status"):
        return False
    if (probe.get("title") or "") != (base.get("title") or ""):
        return False
    pl = probe.get("body_len", 0) or 0
    bl = base.get("len", 0) or 0
    return abs(pl - bl) <= max(80, int(bl * 0.05))

def _is_live_ep(sig, baseline, home_anchor=None):
    if sig is None or sig["blocked"]:
        return False

    st = sig["status"]

    if st in _DEAD_STATUS:
        return False

    if st in (502, 503, 504):
        return False

    exists_err = st in _EXISTS_BUT_ERROR

    if not exists_err:

        if sig.get("body404_strong") or sig["body404"] or sig.get("api_error"):
            _bst = baseline.get("status") if baseline else None
            if baseline and _bst is not None and 200 <= _bst < 300 \
                    and (baseline.get("api_error") or baseline.get("body404") or baseline.get("body404_strong")):
                return False

        if sig.get("redirect_offsite"):
            return False

        if sig.get("redirect_generic") and baseline and baseline.get("redirect_generic"):
            return False

        if st in (301, 302, 303, 307, 308):
            loc = sig.get("location") or ""
            if loc and not safe_urlparse(loc).netloc:
                try:
                    loc = urljoin(sig.get("final_url") or "", loc)
                except Exception:
                    pass
            lp = safe_urlparse(loc).path or "/"
            if lp in ("/", ""):
                return False
            if baseline and baseline.get("status") in (301, 302, 303, 307, 308):
                bloc = baseline.get("location") or ""
                if bloc and not safe_urlparse(bloc).netloc:
                    try:
                        bloc = urljoin(baseline.get("final_url") or "", bloc)
                    except Exception:
                        pass
                blp = safe_urlparse(bloc).path or "/"
                if blp == lp:
                    return False

            if _GENERIC_REDIRECT.search(lp) and baseline and baseline.get("redirect_generic"):
                return False
            return True

    if baseline and st == baseline["status"] and sig["title"] == baseline["title"] \
            and not (sig.get("truncated") or baseline.get("truncated")) \
            and abs(sig["length"] - baseline["length"]) <= max(60, int(baseline["length"] * 0.05)):
        return False

    if home_anchor and 200 <= st < 300 and sig.get("is_html") \
            and 200 <= (home_anchor.get("status") or 0) < 300 and home_anchor.get("is_html") \
            and (sig.get("title") or "") == (home_anchor.get("title") or ""):
        _hl = home_anchor.get("length", 0) or 0
        _cl = sig.get("length", 0) or 0

        if _hl and not (sig.get("truncated") or home_anchor.get("truncated")) \
                and abs(_cl - _hl) <= max(256, int(_hl * 0.10)):
            return False
    return st in _WORTH_STATUS

def _canon_target(sig, probe_host, probe_path):
    def _san(s):
        return str(s or "").replace("|", "%7C").replace("\n", "").replace("\r", "")
    fu = (sig.get("final_url") or "") if sig else ""
    fhost, fpath = probe_host, None
    if fu:
        try:
            p = safe_urlparse(fu)

            fhost = (safe_netloc(fu) or probe_host).lower()
            fpath = (p.path or "/") + (("?" + p.query) if p.query else "")
        except Exception:
            fhost, fpath = probe_host, None
    st = (sig.get("status") if sig else None)
    if sig and sig.get("redirect_generic"):

        return ((sig.get("orig_status") or st), _san(probe_host + probe_path))
    if fpath is not None:
        return (st, _san(fhost + fpath))
    return (st, _san(probe_host + probe_path))

_API_SHAPE_RE = re.compile(

    r"(?:^|[/-])(?:api|apis|rest|graphql|rpc|webhooks?|oauth2?|sso|"
    r"auth|authenticate|authenticated|authentication|authenticator|authorize|authorization|authorized|"
    r"callback|token|"
    r"query|mutation|subscribe)(?:/|\?|$|-)"
    r"|/v\d+/"
    r"|/_next/data/"
    r"|\.(?:json|xml|pb)(?:\?|$)",
    re.IGNORECASE
)

def _is_api_shape_path(path):
    if not path:
        return False
    return bool(_API_SHAPE_RE.search(path))

_DEEPJS_VERIFY_PATTERNS = frozenset({"http_call", "concat_path", "var_concat", "template_literal"})

RETRY_PAUSE = 5.0
RETRY_LATE = 60.0           # a second pause, only for what a host has refused: many limits last a minute

_LANG_DIR = re.compile(r"/([a-z]{2}(?:[-_][A-Za-z]{2,4})?)(?=/|$)")
_PAGE_DATA = re.compile(r" \((?:inline|json)\)$")

def _similar_pages(paths, never, alone=(), least=20, samples=3):
    """{index: 1..3} of the pages that can wait because others of their kind are asked first: 1 the samples of a large
    group (/en/skin/a, /de/skin/b, ...), 2 the rest of it, 3 the same page in one more language. paths: [(path, host)];
    never: indexes that do not wait; alone: those that belong to no group, only their other languages wait."""
    langs, split = {}, {}
    for i, (path, host) in enumerate(paths):
        p = path.partition("?")[0].partition("#")[0].rstrip("/")
        m = _LANG_DIR.match(p)
        split[i] = (host, m.group(1) if m else "", p[m.end():] if m else p)
        if m and p[m.end():]:           # /en, /ws, /me alone say nothing
            langs.setdefault((host, p[m.end():]), set()).add(m.group(1))
    known = {}          # host -> its languages: directories below which the same names appear again
    for (host, _rest), found in langs.items():
        if len(found) >= 3:
            known.setdefault(host, set()).update(found)
    groups, wait = {}, {}
    for i, (host, lang, rest) in split.items():
        if lang and lang not in known.get(host, ()):
            lang, rest = "", "/" + lang + rest
        folder, _, name = rest.rpartition("/")
        groups.setdefault((host, folder), {}).setdefault(name, []).append((bool(lang), lang != "en", lang, i))
    for (_host, folder), names in groups.items():
        for same in names.values():
            same.sort()
            seen = set()
            for _p, _en, lang, i in same:       # one address with several queries is asked with each of them
                if lang in seen or not seen - {""}:         # without a language, and in one language
                    seen.add(lang)
                else:
                    wait[i] = 3
        if not folder or len(names) < least:        # /login, /cart, ...: no group
            continue
        order = sorted(names)
        chosen = {order[k * (len(order) - 1) // max(1, samples - 1)] for k in range(samples)}
        for name in order:
            for *_x, i in names[name]:
                if i not in wait and i not in alone:
                    wait[i] = 1 if name in chosen else 2
    return {i: n for i, n in wait.items() if i not in never}

def _spread(jobs, workers, fn):
    """fn(job) for every (host, job). A free worker takes the next one of the host with the fewest running, so that a
    host that makes us wait does not hold up the others."""
    from collections import deque
    queues, running, lock = {}, {}, threading.Lock()
    for host, job in jobs:
        queues.setdefault(host, deque()).append(job)

    def work():
        while True:
            with lock:
                host = min((h for h in queues if queues[h]), key=lambda h: running.get(h, 0), default=None)
                if host is None:
                    return
                job = queues[host].popleft()
                running[host] = running.get(host, 0) + 1
            try:
                fn(job)
            finally:
                with lock:
                    running[host] -= 1
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for f in [pool.submit(work) for _ in range(min(workers, len(jobs)))]:
            f.result()

def _each_host(items, most, host):
    """(the first `most` items of every host, the others): many hosts must not share one limit. 0 = no limit"""
    kept, over, count = [], [], {}
    for x in items:
        h = host(x)
        count[h] = count.get(h, 0) + 1
        (kept if not most or most < 0 or count[h] <= most else over).append(x)
    return kept, over

_JS_LISTS = ("_js_files.txt", "_js_endpoints.txt", "_js_files_short.txt", "_js_out_of_scope.txt", "_js_tokens_same_kind.txt", "_js_files_blocked.txt",
             "_js_endpoints_dead.txt", "_js_endpoints_unverified.txt", "_js_endpoints_blocked.txt", "_js_endpoints_similar.txt")

@contextlib.contextmanager
def _adding_to(raw_dir, names):
    """Lists that are written anew meanwhile keep what they held before."""
    def read(name):
        try:
            with open(os.path.join(raw_dir, name), encoding="utf-8") as f:
                return f.read()
        except OSError:
            return ""
    old = {n: read(n) for n in names} if raw_dir else {}
    try:
        yield
    finally:
        for name, text in old.items():
            now = read(name)
            if not text or now == text:
                continue
            if name == "_js_files_blocked.txt":         # in groups
                now = text.rstrip("\n") + "\n\n" + now
            else:
                now = "\n".join(sorted({x for x in (text + "\n" + now).split("\n") if x})) + "\n"
            with open(os.path.join(raw_dir, name), "w", encoding="utf-8") as f:
                f.write(now)

def _verify_js_endpoints(datastore, domain, threads, raw_dir=None, verify_max=800, delay=0.0,
                         max_adaptive_delay=2.0, deep_js_verify_done=False, limited_minutes=10.0, before=None):
    """before: the notes ("meta") of which everything was verified already; only what came later is asked."""
    reset_skip()
    subs = set(datastore.get_values("subdomain"))
    api_host = f"api.{domain}" if f"api.{domain}" in subs else None
    www_host = f"www.{domain}" if f"www.{domain}" in subs else None

    apex_in_scope = datastore._host_in_scope(domain)

    _API_KWS = ("api", "gateway", "backend", "graphql", "rpc", "svc", "service", "srv", "gw", "bff")

    _NON_API_HINT_KWS = ("mail", "smtp", "imap", "pop3", "webmail", "mx0", "mx1", "mx2",
                         "ns1", "ns2", "ns3", "dns", "blog", "docs", "wiki", "help",
                         "support", "faq", "cdn", "static", "assets", "img", "images",
                         "media", "files", "download", "video", "vod")

    _api_pool_all = []
    _generic_pool = []
    _seen_api = set()
    _seen_gen = set()

    def _apex_of(host):
        try:
            spec = getattr(datastore, "_scope_spec", None)
        except Exception:
            spec = None
        cands = []
        if isinstance(spec, list):
            for e in spec:
                b = (e[2:] if e.startswith("*.") else e).lower().rstrip(".")
                if b and (host == b or host.endswith("." + b)):
                    cands.append(b)
        if host == domain or host.endswith("." + domain):
            cands.append(domain)
        return max(cands, key=len) if cands else domain

    for s in sorted(subs):
        sl = s.lower()

        _s_apex = _apex_of(sl)
        if not (sl == _s_apex or sl.endswith("." + _s_apex)):
            continue
        stem = sl[:-len("." + _s_apex)] if sl != _s_apex else ""

        if not stem or stem == "www":
            continue

        _stem_labels = re.split(r"[.\-]", stem)
        has_api_kw = any(
            (lbl == kw or lbl.startswith(kw) or lbl.endswith(kw))
            for lbl in _stem_labels for kw in _API_KWS)

        is_non_api = any(
            re.fullmatch(re.escape(kw) + r"\d*", lbl)
            for lbl in _stem_labels for kw in _NON_API_HINT_KWS)
        if has_api_kw:
            if s not in _seen_api:
                _api_pool_all.append(s)
                _seen_api.add(s)
        elif not is_non_api:
            if s not in _seen_gen:
                _generic_pool.append(s)
                _seen_gen.add(s)

    _generic_pool.sort(key=lambda h: (len(h.split(".", 1)[0]), h))

    def _related_api_hosts(src_host):
        if not src_host:
            return []
        apex = _apex_of(src_host)
        if not (src_host == apex or src_host.endswith("." + apex)):
            return []
        src_stem = src_host[:-len("." + apex)] if src_host != apex else ""
        if not src_stem:
            return []

        base_stem = src_stem
        for suf in ("-staging", "-stage", "-test", "-dev", "-prod",
                    "staging", "stage", "test", "dev", "prod"):
            if base_stem.endswith(suf) and len(base_stem) > len(suf):
                base_stem = base_stem[:-len(suf)]
                break
        cands = set()

        for suf in ("", "test", "dev", "staging", "prod"):
            cands.add(f"{base_stem}{suf}.{apex}")

        for stem in (src_stem, base_stem):
            for pat in (f"{stem}api", f"api{stem}", f"{stem}-api", f"api-{stem}",
                        f"api.{stem}", f"gateway.{stem}", f"{stem}gateway"):
                cands.add(f"{pat}.{apex}")

        for swap in (("admin", "api"), ("app", "api"), ("web", "api"), ("front", "back")):
            if swap[0] in base_stem:
                cands.add(f"{base_stem.replace(swap[0], swap[1])}.{apex}")
                for suf in ("test", "dev"):
                    cands.add(f"{base_stem.replace(swap[0], swap[1])}{suf}.{apex}")

        return [c for c in cands if c in subs and c != src_host]

    eps, seen = [], set()
    templates, unverified = {}, []      # filled-in endpoint -> how the JS wrote it; never confirmed
    own_host_only, _ep_hosts = set(), {}
    _pages = page_origins(datastore.get_values("meta"))
    _file_hosts = {}        # host of a page -> hosts of the JS files it loads
    for _pf, _pos in _pages.items():
        for _po in _pos:
            _file_hosts.setdefault(_host_of(_po), set()).add(_host_of(_pf))
    from urllib.parse import urlparse as _up

    def _generated(ep):         # /invoices/{}.pdf is made per object, not a static file
        return FILL_ID in ep and bool(re.search(r"\.(?:pdf|csv|xlsx?|docx?|zip|xml)(?:$|\?)", ep, re.I))

    def _is_file(ep):           # a picture is not an endpoint, /api/v1/export.pdf is
        return bool(_STATIC_ASSET.search(ep)) and not _generated(ep) and not re.search(
            r"(?i)/(?:api|rest)/|\.(?:pdf|zip|gz|tar|rar|7z)(?:[?#]|$)", ep)        # jsanalyzer lists only documents that are asked for

    methods = {}                # endpoint -> HTTP method with which the JS calls it, when that is not GET
    in_code = set()             # written in a script file or sent by a page; the rest are links in the data of pages

    def _add_verify(ep, src_url, interesting):

        if re.match(r"wss?://", ep, re.I):      # a WebSocket address also answers a plain request (400, 426)
            ep = "http" + ep[2:]
        if ep.startswith("//") and not ep.startswith("///"):
            ep = "https:" + ep
        if CHALLENGE_JS.match(source_file(src_url)):            # from a scan with an older version
            return
        ep = re.sub(r"(?<=.)#(?:/schema/|(?![/!])).*$", "", ep, flags=re.S)      # /faq#webpage is /faq; #/users is a route
        _tpl = ep
        ep = fill_placeholders(ep)
        if not ep:
            unverified.append((_tpl, src_url))
            return

        try:
            _jp = ep if ep.startswith("/") else (_up(ep).path if ep.startswith("http") else ep)
        except Exception:
            _jp = ep
        if _is_junk_endpoint(_jp):
            return
        if not _PAGE_DATA.search(src_url):
            in_code.add(ep if ep.startswith("/") else "/" + ep.split("://", 1)[-1].partition("/")[2])
        if ep != _tpl:
            templates[ep if ep.startswith("/") else "/" + ep.split("://", 1)[-1].partition("/")[2]] = _tpl
        if ep.startswith("/"):
            if _is_file(ep):
                return
            _hosts = _ep_hosts.setdefault(ep, [])
            for _so in _pages.get(source_file(src_url)) or [origin_of(source_file(src_url))]:
                if _so in _hosts or len(_hosts) >= 5:
                    continue
                _hosts.append(_so)
                _sh = _host_of(_so)
                if ep in seen:      # the same path for another site: that host is asked too, but only it
                    own_host_only.add((ep, _sh))
                seen.add(ep)
                eps.append((ep, _sh, interesting, src_url, None, _so if _so != "https://" + _sh and _so else None))
        elif ep.startswith("http"):
            try:
                pr = _up(ep)
            except Exception:
                return
            ah = (pr.hostname or "").rstrip(".")
            apath = (pr.path or "/") + (f"?{pr.query}" if pr.query else "")
            if not ah or _is_file(apath):
                return

            try:
                _spec = getattr(datastore, "_scope_spec", None)
                if _spec is None and not (ah == domain or ah.endswith("." + domain)):
                    return
                if not datastore._host_in_scope(ah):
                    return
            except Exception:
                return
            _auth = None
            try:
                _port = pr.port
            except Exception:
                _port = None
            if pr.scheme in ("http", "https") and (pr.scheme != "https" or _port not in (None, 443)):
                _auth = f"{pr.scheme}://{ah}" + (f":{_port}" if _port else "")
            key = f"{_auth or ah}{apath}"
            if key in seen:
                return
            seen.add(key)
            eps.append((apath, ah, interesting, src_url, ah, _auth))

    _trpc_bases = {m.group(1) for v in datastore.get_values("meta") if v.startswith(("js_endpoint=", "js_candidate="))
                   for m in re.finditer(r"\|(/[\w\-./]*trpc)(?=/|\||$)", v)} or {"/api/trpc"}
    _deep_live = set()
    for v in datastore.get_values("meta") if deep_js_verify_done else ():
        if v.startswith("js_candidate_live="):
            _p = v.split("=", 1)[1].split("|", 3)
            if len(_p) >= 3:
                _deep_live.add((safe_urlparse(_p[1]).path.rstrip("/"), safe_host(_p[2])))

    _sent = {}                  # --headless: (address without values, method) -> address and page
    _told = {}                  # (host, path) -> how the server answered the POST of the page (JSON)
    for v in datastore.get_values("meta"):
        if v.startswith("browser_request="):
            m, u, on, st = (v.split("=", 1)[1].split("|") + [""])[:4]
            base, _, q = u.partition("?")
            _sent.setdefault((base, tuple(sorted(x.split("=")[0] for x in q.split("&"))), m), (u.replace("%7C", "|"), on))
            if m not in ("GET", "HEAD") and st in ("200", "201", "202", "204", "400", "409", "422"):
                _told[(safe_host(u), safe_urlparse(u).path)] = int(st)
    _metas = datastore.get_values("meta")
    if before is not None:
        _metas = [v for v in _metas if v in before] + [None] + [v for v in _metas if v not in before]
    for (base, _q, m), (u, on) in _sent.items():        # the page itself sent these; whether they answer is still checked
        if m not in ("GET", "HEAD") and not any(k[0] == base and k[2] == "GET" for k in _sent):
            methods[safe_urlparse(u).path or "/"] = m
        _add_verify(u, on, True)

    for v in _metas:

        if v is None:           # done in the first run
            eps.clear()
            unverified.clear()
            continue

        if v.startswith("js_endpoint="):
            p = v.split("=", 1)[1].split("|", 2)
            if len(p) != 3:
                continue
            _add_verify(p[2], p[1], p[0] == "1")
            continue

        if v.startswith("js_param_endpoint="):       # /api/users/:id/notes; page routes are not requests
            p = v.split("=", 1)[1].split("|", 2)
            if len(p) == 3 and _is_api_shape_path(p[2]) and fill_placeholders(p[2]) != p[2]:
                _add_verify(p[2], p[1], p[0] == "1")
            continue

        if v.startswith("js_candidate="):
            p = v.split("=", 1)[1].split("|", 4)
            if len(p) < 5:
                continue
            conf, pattern, src_js, url_or_path, _hint = p
            # Skip only what deep_js_verify really confirmed: it may have stopped early or asked one host only.
            if deep_js_verify_done and pattern in _DEEPJS_VERIFY_PATTERNS and "{}" not in url_or_path \
                    and (safe_urlparse(url_or_path).path.rstrip("/"), safe_host(src_js)) in _deep_live:
                continue

            interesting = conf in ("high", "medium")
            if url_or_path.startswith("[trpc] "):
                for _tb in sorted(_trpc_bases)[:3]:
                    _add_verify(_tb + "/" + url_or_path.rsplit("/", 1)[-1], src_js, interesting)
                continue

            if not url_or_path.startswith(("http", "/", "ws://", "wss://")):
                continue

            _mt = re.search(r"method=(POST|PUT|PATCH|DELETE)\b|^(?:[\w$]+\.)?(post|put|patch|delete):", _hint)
            if _mt:
                _mp = fill_placeholders(url_or_path)
                methods[re.sub(r"^(?:\w+:)?//[^/]*", "", _mp)] = (_mt.group(1) or _mt.group(2)).upper()
            _add_verify(url_or_path, src_js, interesting)
    if not eps and not unverified:
        return {"live": 0, "dead": 0, "rate_limited": 0}
    eps.sort(key=lambda x: ((x[0], x[1]) in own_host_only, not x[2], x[0]))
    _paths = [(x[0], x[4] or x[1] or "") for x in eps]
    _wait = _similar_pages(_paths, {i for i, x in enumerate(eps) if x[0] in in_code or x[0] in methods or _is_api_shape_path(x[0])},
                           {i for i, x in enumerate(eps) if x[2]})
    _rank = {(*_paths[i], eps[i][3]): n for i, n in _wait.items()}
    eps.sort(key=lambda x: _rank.get((x[0], x[4] or x[1] or "", x[3]), 0))      # the sort above stays within each rank
    eps, _over = _each_host(eps, verify_max, lambda x: x[4] or x[1] or "")
    unverified.extend((templates.get(x[0], x[0]), x[3]) for x in _over)

    import os as _os
    judge = make_judge(datastore)
    earlier = [r["value"] for r in datastore.get_all("meta") if r["value"].startswith(("js_live=", "js_blocked_endpoint="))
               and set(r.get("sources") or ()) == {"js_verify"}] if before is None else []

    _host_bases = getattr(datastore, "host_bases", {})     # "http://h" for a host without https
    live, dead, blocked, lock = [], [], [], threading.Lock()
    same_answer = []            # (endpoint, status, source): exists or not, the server answers the same
    later = []                  # no usable answer from the endpoint's own host: asked once more at the end
    _done = set()               # (endpoint, source) found live
    rl_count = [0]

    _base_delay = max(0.0, float(delay))
    _cb, _cb_start = {}, {"bsl": 0, "tripped": False, "adelay": _base_delay, "limit": 60}
    _CB_RAMP_EVERY = 8
    _CB_RAMP_STEP = 0.3
    _cb_skipped = [0]

    def _breaker(h):            # one for each host: a host that refuses must not stop the others
        with lock:
            return _cb.setdefault(h, dict(_cb_start))

    # On a host that limits requests, similar pages and guesses get this much time after the endpoints themselves.
    _extra_since, similar_left, _cut = {}, [], set()

    def _no_time(h, base):
        if limited_minutes <= 0 or not judge.limits(base):
            return False
        now = time.monotonic()
        with lock:
            return now - _extra_since.setdefault(h, now) > limited_minutes * 60

    _COMMON_API_PREFIXES = ("", "/api", "/api/v1", "/v1")

    # Base URLs: JS file or page -> [(origin or "" for its own host, path prefix)], and the same per host.
    _bases_src, _bases_host, _apibase_prefixes = {}, {}, []

    for _m in datastore.get_values("meta"):
        if not _m.startswith("js_apibase="):
            continue
        _b, _, _bs = _m[len("js_apibase="):].partition("|")
        _b, _bo = _b.strip(), ""
        if "://" in _b:
            _bo, _pp = origin_of(_b), (safe_urlparse(_b).path or "").rstrip("/")
            if not _bo or not datastore._host_in_scope(safe_host(_bo)):
                continue
        elif _b.startswith("/"):
            _pp = _b.rstrip("/")
        else:
            continue
        for _d, _k in ((_bases_src, source_file(_bs)), (_bases_host, _host_of(source_file(_bs)))):
            if (_bo or _pp) and (_bo, _pp) not in _d.setdefault(_k, []):
                _d[_k].append((_bo, _pp))
        if _pp and _pp not in _apibase_prefixes:
            _apibase_prefixes.append(_pp)
    _apibase_prefixes = tuple(_apibase_prefixes[:6])

    def _own_bases(src_url, src_host):
        """(origin, prefix, given in the same file)"""
        _own = list(_bases_src.get(source_file(src_url), []))
        # /shop/_next/static/x.js: the application itself lives below /shop
        _app = _APP_BASE.match(safe_urlparse(source_file(src_url)).path or "")
        if _app and _host_of(source_file(src_url)) == src_host and ("", _app[1]) not in _own:
            _own.insert(0, ("", _app[1]))
        _near = dict.fromkeys(b for h in (src_host, _host_of(source_file(src_url))) for b in _bases_host.get(h, []) if b not in _own)
        return [(o, p, True) for o, p in _own][:20] + [(*b, False) for b in _near][:20]

    # A guess (another host, a base URL of another file) that never worked for a site's paths is dropped after a while;
    # otherwise 500 paths x 12 hosts x 10 prefixes are 60,000 requests for nothing.
    # Hosts that look like an API get more patience: one gateway may serve a small part of the paths.
    _misses, _slow_guesses = {}, {}
    _patient_hosts = {*_api_pool_all, api_host, www_host, domain}

    def _looks_bare_action(_ep):
        if not _ep.startswith("/") or "?" in _ep or "." in _ep:
            return False
        _seg = _ep.strip("/")
        if not _seg or "/" in _seg:
            return False
        return (4 <= len(_seg) <= 40 and _seg[0].isalpha()
                and any(c.isupper() for c in _seg)
                and _seg.replace("_", "").isalnum())

    _pref_freq = {}
    for _e0, _s0, _i0, _u0, _f0, _a0 in eps:
        if not _e0.startswith("/") or "?" in _e0:
            continue
        _parts = _e0.strip("/").split("/")
        if len(_parts) < 2 or (len(_parts) - 1) > 4:
            continue
        _parent = "/" + "/".join(_parts[:-1])
        if (_parent in _COMMON_API_PREFIXES or _STATIC_ASSET.search(_parent)
                or not _is_api_shape_path(_parent)):
            continue
        _pref_freq[_parent] = _pref_freq.get(_parent, 0) + 1

    _disc_prefixes = tuple(p for p, _ in sorted(_pref_freq.items(),
                                                key=lambda x: (-x[1], x[0]))[:6])

    _api_hosts = {*_api_pool_all, api_host}
    _not_asked, _late_pool = [], 2
    _refused = []               # (entry in `blocked`, arguments) of the last round
    lost, undecided = [], []    # no host knows the path: the JS may hide the base URL; undecided: in no list yet

    def _verify(ep, src_host, interesting, src_url, fixed_host, fixed_auth=None, last=False, second=False, own_only=False, state=None):
        """A live endpoint is recorded; any other ends up in exactly one list, with the reason. own_only: asks only where
        the JS says and returns what is known so far if guesses are left; they are made later, with it as `state`."""
        if skip_requested() and not second:
            with lock:
                unverified.append((t("[atlandı] ", "[skipped] ") + templates.get(ep, ep), src_url or ""))
            return
        own = fixed_host or src_host or ""
        args, similar = (ep, src_host, interesting, src_url, fixed_host, fixed_auth), _rank.get((ep, own, src_url), 0) > 1
        brk = _breaker(own)
        if not second and similar and (brk["tripped"] or _no_time(own, fixed_auth or _host_bases.get(own) or f"https://{own}")):
            with lock:
                similar_left.append((ep, own, src_url or ""))
            return
        if brk["tripped"] and not second and not state:
            with lock:
                if last:
                    blocked.append((ep, own, src_url or ""))
                    _refused.append((blocked[-1], args))
                    _cb_skipped[0] += 1
                else:
                    _not_asked.append(args)
            return
        _opt_hosts, _probed, own_kinds, other_kinds, _busy, _wall = state or (set(), set(), set(), set(), set(), False)
        _OPT_HOST_CAP = 6
        _ep_malformed = bool(set(ep) & {" ", "{", "}", "<", ">", "`", "|", "^", "\\"})

        is_api_shape = _is_api_shape_path(ep)
        if fixed_host:
            tried = [fixed_host]
        elif (ep, src_host) in own_host_only:
            tried = [src_host]
        else:
            candidates = [src_host] if src_host else []
            _jh = _host_of(source_file(src_url))
            if _jh not in ("?", src_host) and not is_cdn_or_static_host(_jh):
                candidates.append(_jh)

            for h in _related_api_hosts(src_host):
                if h not in candidates:
                    candidates.append(h)

            _src_apex = _apex_of(src_host) if src_host else domain

            for h in [x for x in _api_pool_all if _apex_of(x) == _src_apex][:5]:
                if h not in candidates:
                    candidates.append(h)

            _gen_cap = 12 if is_api_shape else 3
            for h in [x for x in _generic_pool if _apex_of(x) == _src_apex][:_gen_cap]:
                if h not in candidates:
                    candidates.append(h)

            for h in (api_host, www_host, domain if apex_in_scope else None):
                if h and h not in candidates:
                    candidates.append(h)

            tried = candidates[:(20 if is_api_shape else 10)]
            if last and src_host and not is_cdn_or_static_host(src_host):
                tried = [src_host]          # the other hosts have answered already

        def _found(status, sig, base, path):
            if sig is None:
                h, p = base.split("://", 1)[1], path
            else:
                status, chp = _canon_target(sig, base.split("://", 1)[1], path)
                h, _, p = chp.partition("/")
                p = "/" + p
            with lock:
                live.append((p, h, status, interesting, src_url))
                _done.add((ep, src_url or ""))

        def _ask_options(h, base, path):
            if h not in _opt_hosts and len(_opt_hosts) >= _OPT_HOST_CAP:
                return False
            _opt_hosts.add(h)
            st = judge.options(base, path)
            if st:
                _found(st, None, base, path)
            return bool(st)

        if second:              # everything was asked; only the reason is still to be written down
            tried, own_kinds = [], {"dead"}
        guesses_left = False
        for h in tried:
            if skip_requested() or "busy" in own_kinds:
                break
            if _wall and h != own and h not in _api_hosts:      # a login wall hides everything: only an API host can tell more
                continue

            _own_base = (fixed_auth if h == own else None) or _host_bases.get(h) or f"https://{h}"
            # Stated: the address the JS itself gives, the host of the file with no prefix or its own base URL.
            places = [(_own_base, "", h == own, None)]
            if not fixed_host:
                if h == src_host:
                    places += [(o or _own_base, p, True, None if same_file else (src_host, o, p))
                               for o, p, same_file in _own_bases(src_url, src_host)]
                    _guesses = ()
                else:
                    # "/api/v2/x" needs no guessed "/api/v1" in front of it
                    _guesses = () if re.match(r"/(?:api|rest|v\d+)/", ep) else _COMMON_API_PREFIXES[1:]
                    _guesses += tuple(p for o, p in _bases_host.get(h, []) + _bases_src.get(source_file(src_url), [])
                                      if not o or safe_host(o) == h)
                _guesses += _apibase_prefixes
                if _disc_prefixes and _looks_bare_action(ep) and h in (src_host, api_host, www_host):
                    _guesses += _disc_prefixes
                places += [(_own_base, p, False, (src_host, h, p)) for p in _guesses]
            for base, prefix, stated, _guess in places:

                path = ep if (prefix and (ep == prefix or ep.startswith(prefix + "/"))) else (prefix + ep)
                if (base, path) in _probed or base in _busy:
                    continue
                if own_only and not stated:
                    guesses_left = True
                    continue
                if _misses.get(_guess, 0) >= (200 if h in _patient_hosts and not judge.limits(base) else 40):
                    continue
                if not stated and _no_time(h, base):
                    _cut.add((ep, src_url or ""))
                    continue
                if not stated and judge.slow(base):         # seconds per request: a few guesses, not hundreds
                    with lock:
                        _slow_guesses[base] = _slow_guesses.get(base, 0) + 1
                        if _slow_guesses[base] > 20:
                            continue
                _probed.add((base, path))
                pace = _breaker(h)
                if pace["adelay"] > 0:
                    time.sleep(pace["adelay"])
                if options_only(ep) or hands_off(ep):
                    # The name says it changes something (cancel, delete, ...): never GET, only ask OPTIONS.
                    if _ask_options(h, base, path):
                        return
                    continue

                sig = judge.ask(base, path, patient=stated)
                kind = judge.verdict(base, path, sig)
                with lock:
                    if sig and sig.get("status") == 429:
                        rl_count[0] += 1
                    if kind in ("live", "dead", "same"):        # this host does answer
                        pace.update(bsl=0, adelay=max(_base_delay, pace["adelay"] * 0.5))
                if kind == "live" and sig.get("status") == 400 and _ep_malformed:
                    kind = "dead"
                if kind == "live":
                    _found(0, sig, base, path)
                    _misses.pop(_guess, None)       # it does lead somewhere
                    return
                if _guess and kind == "dead":
                    _misses[_guess] = _misses.get(_guess, 0) + 1
                (own_kinds if stated else other_kinds).add(kind)
                if kind == "busy":
                    _busy.add(base)
                    continue
                if kind in ("dead", "same") and (stated or (is_api_shape and kind == "dead" and not judge.slow(base))) \
                        and _ask_options(h, base, path):
                    _misses.pop(_guess, None)
                    return
                if stated and kind == "same":
                    with lock:
                        same_answer.append((prefix + templates.get(ep, ep) if path != ep else templates.get(ep, ep),
                                            sig.get("orig_status") or sig.get("status"), src_url or "", ep))
                    _wall = _wall or sig.get("status") in (401, 403)
                if stated and kind == "dead" and judge.own_404(base, path, sig):
                    own_kinds.add("maybe")

        if guesses_left and "busy" not in own_kinds and not skip_requested():
            return _opt_hosts, _probed, own_kinds, other_kinds, _busy, _wall

        no_answer = own_kinds & {"busy", "none", "blocked", "unknown"}
        if not no_answer and (not own_kinds - {"dead"}) and (not own_kinds or is_cdn_or_static_host(own)):
            no_answer = other_kinds & {"busy", "blocked"} or (other_kinds if other_kinds == {"none"} else set())
        with lock:
            if no_answer and not last:
                later.append(args)
            if own_kinds & {"busy", "blocked"}:
                brk["bsl"] += 1
                _cap = max(max_adaptive_delay, _base_delay)
                _ramp = _base_delay + (brk["bsl"] // _CB_RAMP_EVERY) * _CB_RAMP_STEP
                brk["adelay"] = min(_cap, _ramp)
                if brk["bsl"] >= brk["limit"] and (last or brk["adelay"] >= _cap):
                    brk["tripped"] = True
            if no_answer:
                if last:
                    blocked.append((ep, own or (tried[0] if tried else ""), src_url or ""))
                    if own_kinds & {"busy", "blocked"}:
                        _refused.append((blocked[-1], args))
            elif hands_off(ep):
                unverified.append((t("[login açık: oturumu bitirebilir/silebilir, GET atılmadı] ",
                                     "[logged in: may end the session or delete, no GET was sent] ")
                                   + templates.get(ep, ep), src_url or ""))
            elif "same" in own_kinds:       # in same_answer already
                if not fixed_host and src_host:
                    lost.append((ep, src_host, interesting, src_url, fixed_host, fixed_auth))
            elif "maybe" in own_kinds:
                unverified.append((t("[muhtemelen var: kendi 404 yanıtı] ", "[probably exists: a 404 of its own] ")
                                   + templates.get(ep, ep), src_url or ""))
            elif not fixed_host and ep.startswith("/") and src_host and not second:
                lost.append((ep, src_host, interesting, src_url, fixed_host, fixed_auth))
                undecided.append(lost[-1])
            elif FILL_ID in ep:     # a 404 may only mean "no such ID"
                unverified.append((templates.get(ep, ep), src_url or ""))
            elif methods.get(ep) and (own, ep.partition("?")[0]) in _told:      # GET is a 404 like any other name, the POST was not
                live.append((ep, own, _told[(own, ep.partition("?")[0])], interesting, src_url))
                _done.add((ep, src_url or ""))
            elif methods.get(ep):   # GET cannot show a POST-only endpoint, and POST may change something
                unverified.append((t(f"[JS'te {methods[ep]} ile çağrılıyor, GET ile görünmüyor] ",
                                     f"[called with {methods[ep]} in the JS, not visible with GET] ")
                                   + templates.get(ep, ep), src_url or ""))
            elif (ep, src_url or "") in _cut and not similar:
                unverified.append((t("[kendi hostunda yok; hız sınırı yüzünden diğer hostlarda denenmedi] ",
                                     "[not on its own host; not tried on the others because of the rate limit] ")
                                   + templates.get(ep, ep), src_url or ""))
            else:
                dead.append(ep)

    workers = max(1, threads) if delay > 0 else max(4, threads)

    def _go(jobs, n=workers, **how):
        """jobs: (arguments of _verify, state). Returns those with guesses left."""
        more = []

        def one(job):
            a, state = job
            try:
                state = _verify(*a, state=state, **how)
                if state:
                    more.append((a, state))
            except Exception:
                log_exception(f"js_verify: {a[0]}")
                with lock:
                    blocked.append((a[0], a[4] or a[1] or "", a[3] or ""))
        _spread([(a[4] or a[1] or "", (a, state)) for a, state in jobs], n, one)
        return more

    # First what the JS states for every endpoint, then the guesses (other hosts, other base URLs), then the similar pages.
    _by_rank = {}
    for a in eps:
        _by_rank.setdefault(_rank.get((a[0], a[4] or a[1] or "", a[3]), 0), []).append((a, None))
    _left = [_go(_by_rank.get(n, []), own_only=True) for n in (0, 1)]
    for jobs in (*_left, _by_rank.get(2, []), _by_rank.get(3, [])):
        _go(jobs)

    _late_pool, _pause = 2, RETRY_PAUSE
    if (later or _not_asked) and not skip_requested() and cf_gate.last_chance():
        _late_pool = workers
    while (later or _not_asked) and not skip_requested():
        _again = later + _not_asked
        later, _not_asked, _refused = [], [], []
        for _ in range(int(_pause)):
            if not skip_requested():
                time.sleep(1.0)
        judge.new_round()
        _cb_skipped[0] = 0
        _cb.clear()
        _cb_start.update(adelay=max(_base_delay, 0.3), limit=15)
        _go([(a, None) for a in _again], _late_pool, last=True)
        _refused = [(x, a) for x, a in _refused if judge.limits(a[5] or _host_bases.get(x[1]) or f"https://{x[1]}")]
        if _pause == RETRY_LATE or not _refused:
            break
        _pause = RETRY_LATE
        _gone = {id(x) for x, _a in _refused}
        blocked[:] = [x for x in blocked if id(x) not in _gone]
        later = [a for _x, a in _refused]
    for a in later + _not_asked:            # Ctrl+K
        blocked.append((a[0], a[4] or a[1] or "", a[3] or ""))

    def _hidden_bases():
        """The base URL can be hidden (behind a function, in a class of another file). Short addresses in the JS of the
        site are tried as base URL with a few of its lost paths; one that works is used for all of them."""
        called, opened, hints, by_host, budget = set(), {}, {}, {}, [2000]
        served = {}
        for ph, fhs in _file_hosts.items():
            for fh in fhs:
                served.setdefault(fh, {fh}).add(ph)
        for v in datastore.get_values("meta"):
            if v.startswith("js_basehint="):
                rank, b, h = v.split("=", 1)[1].split("|", 2)
                for h in served.get(h, (h,)):
                    hints.setdefault(h, []).append((rank, b.rstrip("/")))
            elif v.startswith("js_candidate=") and "|jsluice_stringLiteral|" not in v:
                called.add("/" + v.split("|", 4)[3].lstrip("/"))
            elif v.startswith("js_openpath="):
                n, p = v.split("=", 1)[1].split("|", 1)
                p, h = p.rsplit("|", 1)
                for h in served.get(h, (h,)):
                    opened[(p, h)] = int(n)
        for x in lost:
            by_host.setdefault(x[1], []).append(x)

        def _live_at(base, b, x):
            if b and (x[0] == b or x[0].startswith(b + "/")):
                return False
            with lock:
                budget[0] -= 1
            sig = judge.ask(base, b + x[0])
            if judge.verdict(base, b + x[0], sig) != "live":
                return False
            status, chp = _canon_target(sig, base.split("://", 1)[1], b + x[0])
            with lock:
                live.append(("/" + chp.partition("/")[2], chp.partition("/")[0], status, x[2], x[3]))
                _done.add((x[0], x[3] or ""))
            return True

        def _try(host, base, b):
            for x in samples[host][0 if base in full else 1][:2 if judge.slow(base) else None]:
                if budget[0] <= 0 or _breaker(host)["tripped"] or _no_time(safe_host(base), base) or skip_requested():
                    return None
                if _live_at(base, b, x):
                    return base, b, x
            return None
        samples, full = {}, {b.split("/", 3)[0] + "//" + b.split("/", 3)[2] for h in hints.values() for _r, b in h if "://" in b}
        for host, xs in by_host.items():
            ok = [x for x in xs if FILL_ID not in x[0] and "?" not in x[0] and x[0] not in methods and not changes_state(x[0])]
            ok.sort(key=lambda x: (opened.get((x[0], host), 99), x[0] not in called, not x[2], x[0]))
            samples[host] = ok[:24], ok[:max(3, min(12, 60 // max(1, len(set(hints.get(host, ()))))))]
        tasks = []
        for host in sorted(by_host, key=lambda h: -len(by_host[h])):
            known = {p for _o, p in _bases_host.get(host, ())}
            at = [_host_bases.get(h) or f"https://{h}" for h in dict.fromkeys((www_host, domain, api_host))
                  if h and datastore._host_in_scope(h)] if is_cdn_or_static_host(host) \
                else [next((x[5] for x in by_host[host] if x[5]), None) or _host_bases.get(host) or f"https://{host}"]
            short = sorted(x for x in set(hints.get(host, ())) if "://" not in x[1])
            tasks += [(n, host, base, b) for base in at for n, (_r, b) in enumerate(short) if b and b not in known and not changes_state(b)]
            for n, (_r, b) in enumerate(sorted(x for x in set(hints.get(host, ())) if "://" in x[1])):     # written out: new Client("https://...")
                o, _, b = b.partition("://")[2].partition("/")
                if not datastore._host_in_scope(o.split(":")[0]):
                    continue
                o, b = f"https://{o}", b and "/" + b
                if (o, b) not in _bases_host.get(host, ()) and (b or o != f"https://{host}") and not changes_state(b):
                    tasks.append((n - 100, host, o, b))
        tasks = [a[1:] for a in sorted(tasks, key=lambda a: a[0])]          # the likely ones of every host first
        with ThreadPoolExecutor(max_workers=workers) as pool:
            hits = [r for r in pool.map(lambda a: (a[0], _try(*a)), tasks) if r[1]]
            more = [(base, b, x) for host, (base, b, first) in hits[:200] for x in by_host[host]
                    if x is not first and not options_only(x[0]) and not hands_off(x[0])]
            budget[0] = max(budget[0], len(more))
            list(pool.map(lambda a: _live_at(*a), more))

    if lost and not skip_requested():
        try:
            _hidden_bases()
        except Exception:
            log_exception("js_verify: search for hidden base URLs")
    # What the step before (deep_js_reconstruct) has proven with the same comparison belongs in the same list, and the short
    # form of such an address is no open question any more.
    _have, _proven = {(h, p.split("?")[0].rstrip("/")) for p, h, *_x in live}, set()
    _by_src = {}
    for a in eps:
        _by_src.setdefault(source_file(a[3]), []).append(a)
    for _m in datastore.get_values("meta") if before is None else ():
        _r = _m[len("js_reconstructed="):].split("|") if _m.startswith("js_reconstructed=") else []
        _st = re.match(r"✅(?:OPTIONS-)?(\d{3})", _r[4]) if len(_r) == 5 else None
        if not _st or not origin_of(_r[1]):
            continue
        _u, _src = safe_urlparse(_r[1].replace("%7C", "|")), _r[2].replace("%7C", "|")
        _h, _p = origin_of(_r[1]).split("://", 1)[1], (_u.path or "/") + (f"?{_u.query}" if _u.query else "")
        if earlier and (_h, _u.path.rstrip("/")) not in _have \
                and judge.refutes(origin_of(_r[1]), _p, careful=options_only(_p) or hands_off(_p)):     # --resume: proven in the earlier run
            continue
        for a in _by_src.get(source_file(_src), ()):
            if a[0].startswith("/") and len(a[0]) > 1 and (_p == a[0] or _p.endswith(a[0])) and (a[4] or a[1] or "") in ("", _h):
                _done.add((a[0], a[3] or ""))
                _proven.add((templates.get(a[0], a[0]), a[3] or ""))
        if (_h, _u.path.rstrip("/")) not in _have:
            _have.add((_h, _u.path.rstrip("/")))
            live.append((_p, _h, int(_st[1]), False, _src))
    unverified[:] = [x for x in unverified if (re.sub(r"^\[[^\]]*\] ", "", x[0]), x[1]) not in _proven]

    for _a in undecided:
        if (_a[0], _a[3] or "") not in _done:
            _verify(*_a, last=True, second=True)

    same_answer = [x[:3] for x in dict.fromkeys(same_answer) if (x[3], x[2]) not in _done]
    unverified.extend((f"[{st}: " + t("uydurma ada da aynı yanıt", "same answer for a made-up name") + "] " + e, su)
                      for e, st, su in same_answer)

    def _san(x):
        return str(x if x is not None else "").replace("|", "%7C").replace("\n", "").replace("\r", "")

    # --resume verifies again: the refusals of the earlier run are replaced, and what it called live is removed
    # if the site clearly says that it does not exist.
    if earlier and not skip_requested():
        now_live, refuted = {(_san(h), _san(ep)) for ep, h, *_x in live}, []

        def _still(v):
            h, _st, ep = v.split("=", 1)[1].split("|")[:3]
            base, ep = _host_bases.get(h) or f"https://{h}", ep.replace("%7C", "|")
            if judge.refutes(base, ep, careful=options_only(ep) or hands_off(ep)):
                refuted.append(v)
        _spread([(v.split("=", 1)[1].split("|")[0], v) for v in earlier if v.startswith("js_live=")
                 and tuple(v.split("=", 1)[1].split("|")[:3:2]) not in now_live], workers, _still)
        datastore.discard("meta", refuted + [v for v in earlier if v.startswith("js_blocked_endpoint=")])
    for ep, h, st, interesting, su in live:

        datastore.add("meta", f"js_live={_san(h)}|{st}|{_san(ep)}|{_san(su)}", "js_verify")
    for _bep, _bh, _bsrc in blocked:

        datastore.add("meta", f"js_blocked_endpoint={_san(_bep)}|{_san(_bh)}|{_san(_bsrc)}", "js_verify")
    if raw_dir:
        try:
            with open(_os.path.join(raw_dir, "_js_endpoints_dead.txt"), "w", encoding="utf-8") as f:
                f.write("\n".join(sorted(dead)) + "\n")
            for _name, _rows in (("unverified", unverified), ("blocked", blocked), ("similar", similar_left)):      # --resume: a list of the earlier run
                if not _rows and _os.path.exists(_os.path.join(raw_dir, f"_js_endpoints_{_name}.txt")):
                    _os.remove(_os.path.join(raw_dir, f"_js_endpoints_{_name}.txt"))
            if unverified:
                with open(_os.path.join(raw_dir, "_js_endpoints_unverified.txt"), "w", encoding="utf-8") as f:
                    f.write("\n".join(sorted({f"{_san(_e)}  <= {_san(_u)}" for _e, _u in unverified})) + "\n")
            if blocked:
                with open(_os.path.join(raw_dir, "_js_endpoints_blocked.txt"), "w", encoding="utf-8") as f:
                    f.write("\n".join(sorted(f"{_e}  <= {_h}" for _e, _h, _ in blocked)) + "\n")
            if similar_left:
                with open(_os.path.join(raw_dir, "_js_endpoints_similar.txt"), "w", encoding="utf-8") as f:
                    f.write("\n".join(sorted({f"{_e}  <= {_h}" for _e, _h, _ in similar_left})) + "\n")
        except Exception:
            log_exception("js_verify: the endpoint lists could not be written")

    return {"live": len(live), "dead": len(dead), "blocked": len(blocked),
            "rate_limited": rl_count[0], "circuit_broken": _cb_skipped[0],
            "unverified": len(set(unverified)), "over_limit": len(_over), "same_answer": len(same_answer), "similar": len(similar_left)}

def _host_of(url):
    return (safe_host(url) if "//" in (url or "") else "") or "?"

def make_judge(datastore):
    return Judge(lambda u, **k: _probe_sig(u, allow_host=datastore._host_in_scope, **k),
                 lambda u, **k: _probe_once(u, **k), hosts_of(datastore))

def _judge_url(judge, url):
    """Kind of answer (see Judge.verdict) of a full URL: "live" only if made-up names next to it are answered differently."""
    base, p = origin_of(url), safe_urlparse(url)
    path = (p.path or "/") + (f"?{p.query}" if p.query else "")
    sig = judge.ask(base, path)
    kind = judge.verdict(base, path, sig)
    return {"kind": kind, "status": (sig or {}).get("status"), "title": (sig or {}).get("title")}

INTERESTING_URL_PATTERNS = [
    (r"\.env(\?|$)", ("Ortam değişkeni dosyası", "Environment variable file"), 3),
    (r"\.git/", ("Git deposu", "Git repository"), 3),
    (r"backup|\.bak(\?|$)", ("Yedek dosya", "Backup file"), 3),
    (r"\.sql(\?|$)", ("SQL dosyası", "SQL file"), 3),
    (r"/admin", "Admin panel", 3),
    (r"/phpmyadmin", "phpMyAdmin", 3),
    (r"/wp-admin", "WordPress admin", 3),
    (r"/debug", "Debug endpoint", 3),
    (r"/actuator", "Spring Actuator", 3),
    (r"swagger|openapi", ("API dokümantasyonu", "API documentation"), 2),
    (r"/graphql", "GraphQL", 2),
    (r"/config", ("Konfigürasyon", "Configuration"), 2),
    (r"/api/", "API endpoint", 1),
    (r"token=|key=|secret=|password=|access_?token=", ("Hassas parametre URL'de", "Sensitive parameter in URL"), 2),
]

def _analyze_urls(datastore, threads, raw_dir=None, offline=False):
    urls = datastore.get_values("url")

    hist_urls = set()
    for row in datastore.get_all("url"):
        srcs = row.get("sources") or []
        if any("historical" in str(s).lower() or "wayback" in str(s).lower() for s in srcs):
            hist_urls.add(row.get("value"))

    candidates, seen = [], set()
    for u in urls:
        for pat, desc, score in INTERESTING_URL_PATTERNS:
            if re.search(pat, u, re.I):
                if u not in seen:
                    seen.add(u)
                    candidates.append({"url": u, "reason": (t(*desc) if isinstance(desc, tuple) else desc),
                                       "score": score, "historical": u in hist_urls})
                break

    candidates.sort(key=lambda c: (-c["score"], not c["historical"], c["url"]))
    # the first 300 of all, and the first 50 of every host: one host with many addresses must not take the place of the others
    more, _left = _each_host(candidates, 50, lambda c: _host_of(c["url"]))
    more = {c["url"] for c in more}
    asked = [c for i, c in enumerate(candidates) if i < 300 or c["url"] in more]
    not_asked = [c for i, c in enumerate(candidates) if i >= 300 and c["url"] not in more]

    alive_list, dead_list, blocked_list, unprobed_list = [], [], [], []
    alock = threading.Lock()

    judge = Judge(lambda u, **k: _probe_sig(u, allow_host=datastore._host_in_scope, **k),
                  lambda u, **k: _probe_once(u, **k), hosts_of(datastore))
    same_list = []

    def _check(c):
        if destructive(c["url"]):           # ?action=delete&id=5 may still work: named in the report, never requested
            c["status"], c["unprobed"] = None, True
            with alock:
                unprobed_list.append(c)
            return
        pr = _judge_url(judge, c["url"])
        c["status"], c["title"] = pr["status"], pr["title"]
        to = {"live": alive_list, "dead": dead_list, "none": dead_list, "same": same_list}.get(pr["kind"], blocked_list)
        with alock:
            to.append(c)

    if offline:
        for c in asked:
            c["status"] = None
            c["unprobed"] = True
            unprobed_list.append(c)
    else:
        with ThreadPoolExecutor(max_workers=max(2, threads)) as pool:
            for _f in as_completed([pool.submit(_check, c) for c in asked]):
                if _f.exception():
                    log_exception(f"url check: {_f.exception()!r}")
        for c in not_asked:
            unprobed_list.append({**c, "status": None, "unprobed": True})

    alive_list.sort(key=lambda c: (-c["score"], c["url"]))

    historical_live = [c for c in alive_list if c.get("historical")]

    if raw_dir:
        import os

        def _dump(fname, lst):
            try:
                with open(os.path.join(raw_dir, fname), "w", encoding="utf-8") as f:
                    for c in lst:
                        f.write(f"[{c.get('status') or t('yanıt yok', 'no response')}] {c['url']}  # {c['reason']}\n")
            except Exception:
                pass
        _dump("_urls_live.txt", alive_list)
        _dump("_urls_dead.txt", dead_list)
        _dump("_urls_blocked.txt", blocked_list)
        if same_list:               # login wall or application shell: the server answers made-up names the same way
            _dump("_urls_same_answer.txt", same_list)
        _dump("_urls_historical_live.txt", historical_live)
        if unprobed_list:
            _dump("_urls_unprobed.txt", unprobed_list)

    return {"total": len(urls), "interesting": alive_list,
            "historical_live": historical_live,
            "dead_count": len(dead_list), "blocked_count": len(blocked_list), "same_answer_count": len(same_list),
            "over_limit": len(not_asked),
            "unprobed_count": len(unprobed_list),
            "probed": 0 if offline else len(asked)}

VULN_HINT_MAP = {
    "open_redirect": ("🔴", ("Open Redirect olabilir", "Possible Open Redirect")),
    "idor": ("🔴", ("IDOR olabilir", "Possible IDOR")),
    "lfi": ("🔴", ("LFI/Path Traversal olabilir", "Possible LFI/Path Traversal")),
    "sqli": ("🟡", ("SQLi olabilir", "Possible SQLi")),
    "ssrf": ("🔴", ("SSRF olabilir", "Possible SSRF")),
    "rce": ("🔴", ("RCE olabilir", "Possible RCE")),
    "auth_bypass": ("🟡", ("Token/auth sızıntısı olabilir", "Possible token/auth leak")),
}

_WAF_JUNK_PARAM_NAMES = frozenset({
    "cwudnsai", "swudnsai", "__cf_chl_jschl_tk__", "__cf_chl_captcha_tk__",
    "__cf_chl_f_tk", "__cf_chl_rt_tk", "cf_chl_prog", "cf_chl_rt_tk",
    "cf_ob_info", "cf_use_ob", "sucuri_cloudproxy_js", "awswafcookie",
})
_WAF_JUNK_URL_RE = re.compile(
    r"(?i)(?:_Incapsula_Resource|/cdn-cgi/(?:challenge|chl|bm/)|__cf_chl|"
    r"/_sec/cp_challenge|/akamai/sec|/_Incapsula|x-iinfo)")


def _is_waf_junk_param(name, src_url=""):
    if name in _WAF_JUNK_PARAM_NAMES:
        return True
    if src_url and _WAF_JUNK_URL_RE.search(src_url):
        return True
    return False


def _analyze_parameters(datastore):
    params = datastore.get_all("parameter")
    hints = {}
    param_urls = {}
    for val in datastore.get_values("meta"):
        if val.startswith("param_hint="):
            parts = val[len("param_hint="):].split(":", 2)
            if len(parts) >= 2:
                hints.setdefault(parts[0], []).append(
                    {"vuln": parts[1], "url": parts[2] if len(parts) > 2 else ""})
        elif val.startswith("param_url="):
            parts = val[len("param_url="):].split(":", 1)
            if len(parts) == 2 and parts[1]:
                param_urls.setdefault(parts[0], set()).add(parts[1])

    from urllib.parse import urlparse, parse_qs
    _VULN_HINTS = {
        "redirect": "open_redirect", "redirect_url": "open_redirect", "redirect_uri": "open_redirect",
        "next": "open_redirect", "url": "open_redirect", "return": "open_redirect",
        "returnurl": "open_redirect", "goto": "open_redirect", "dest": "open_redirect",
        "continue": "open_redirect", "callback": "open_redirect",
        "id": "idor", "user_id": "idor", "uid": "idor", "userid": "idor", "account": "idor",
        "file": "lfi", "filename": "lfi", "path": "lfi", "page": "lfi", "template": "lfi",
        "include": "lfi", "doc": "lfi", "document": "lfi", "download": "lfi",
        "q": "sqli", "search": "sqli", "query": "sqli",
        "cmd": "rce", "exec": "rce", "command": "rce",
        "host": "ssrf", "domain": "ssrf", "target": "ssrf", "fetch": "ssrf", "proxy": "ssrf",
        "ip": "ssrf", "port": "ssrf",
    }
    known = {e["value"] for e in params}
    url_derived = {}
    seen_urls = 0
    for u in datastore.get_values("url"):
        if "?" not in u or seen_urls > 300000:
            continue
        seen_urls += 1
        if _WAF_JUNK_URL_RE.search(u):
            continue
        try:
            qs = parse_qs(urlparse(u).query)
        except Exception:
            continue
        for p in qs:
            pl = p.lower().strip()
            if not pl or len(pl) > 64:
                continue
            if _is_waf_junk_param(pl, u):
                continue

            s = param_urls.setdefault(pl, set())
            if len(s) < 12:
                s.add(u)

            vh = _VULN_HINTS.get(pl)
            if vh:
                hints.setdefault(pl, [])
                if not any(h["vuln"] == vh for h in hints[pl]):
                    hints[pl].append({"vuln": vh, "url": u})
            if pl not in known:
                url_derived[pl] = url_derived.get(pl, 0) + 1

    for pl in url_derived:
        params.append({"value": pl, "sources": ["url"]})

    out_all, out_int = [], []
    for e in params:
        p = e["value"]
        if _is_waf_junk_param(p):
            continue
        by_vuln = {}
        for h in hints.get(p, []):
            by_vuln.setdefault(h["vuln"], set())
            if h.get("url"):
                by_vuln[h["vuln"]].add(h["url"])
        vinfo, urls = [], set(param_urls.get(p, set()))
        for vuln, us in by_vuln.items():
            icon, _dpair = VULN_HINT_MAP.get(vuln, ("🟡", (vuln, vuln)))
            desc = t(*_dpair) if isinstance(_dpair, tuple) else _dpair
            vinfo.append({"icon": icon, "desc": desc, "count": len(us)})
            urls |= us
        rec = {"param": p, "sources": e["sources"], "vulns": vinfo,
               "urls": sorted(urls)[:12], "flagged": bool(vinfo)}
        out_all.append(rec)
        if vinfo:
            out_int.append(rec)
    out_all.sort(key=lambda x: not x["flagged"])
    out_int.sort(key=lambda x: x["param"])
    return {"total": len(out_all), "all": out_all, "interesting": out_int}

def _analyze_technologies(datastore):
    NOTABLE = ["wordpress", "drupal", "joomla", "laravel", "django", "rails",
               "spring", "struts", "coldfusion", "weblogic", "jenkins", "gitlab",
               "jira", "confluence", "php", "asp.net", "java", "tomcat", "waf"]

    tech_hosts = {}
    for e in datastore.get_all("meta"):
        v = e["value"]
        if v.startswith("tech_host="):
            body = v.split("=", 1)[1]
            if "|" in body:
                tech, host = body.split("|", 1)
                tech_hosts.setdefault(tech.strip().lower(), set()).add(host.strip())
    out = []
    for e in datastore.get_all("technology"):
        t = e["value"].lower()
        out.append({"technology": e["value"], "sources": e["sources"],
                    "notable": any(n in t for n in NOTABLE),
                    "hosts": sorted(tech_hosts.get(t, []))[:25]})
    out.sort(key=lambda x: not x["notable"])
    return out

def _passthrough(datastore, dtype):
    return [{"value": e["value"], "sources": e["sources"]}
            for e in datastore.get_all(dtype)]

def _analyze_meta(datastore):
    out = []
    for e in datastore.get_all("meta"):
        v = e["value"]
        if v.startswith("param_hint="):
            continue
        if v.startswith("param_url="):
            continue
        if v.startswith("tech_host="):
            continue
        if v.startswith("js_hash="):
            continue
        if v.startswith(("js_apibase=", "js_basehint=", "js_openpath=", "js_joined=", "js_page=", "browser_request=")):
            continue
        if v.startswith(("status=", "favicon_size=", "favicon_md5=")):
            continue
        if v.startswith("blocked403="):
            continue

        if v.startswith(("origin_cdn=", "origin_candidate=")):
            continue

        kind = "meta"
        if v.startswith("nuclei="):
            kind = "nuclei"
        elif v.startswith("fuzz_catchall="):
            kind = "fuzz_catchall"
        elif v.startswith("fuzz="):
            kind = "fuzz"
        elif v.startswith("js_live="):
            kind = "js_live"
        elif v.startswith("js_secret="):
            kind = "js_secret"
        elif v.startswith("js_endpoint="):
            kind = "js_endpoint"
        elif v.startswith("js_external="):
            kind = "js_external"
        elif v.startswith("js_finding="):
            kind = "js_finding"
        elif v.startswith("js_file="):
            kind = "js_file"
        elif v.startswith("js_blocked_host="):
            kind = "js_blocked_host"
        elif v.startswith("js_blocked_endpoint="):
            kind = "js_blocked_endpoint"
        elif v.startswith("js_unreadable="):
            kind = "js_unreadable"
        elif v.startswith("js_library="):
            kind = "js_library"
        elif v.startswith("js_sourcemap="):
            kind = "js_sourcemap"
        elif v.startswith("js_candidate_live="):
            kind = "js_candidate_live"
        elif v.startswith("js_candidate="):
            kind = "js_candidate"
        elif v.startswith("js_reconstructed="):
            kind = "js_reconstructed"
        elif v.startswith("js_route="):
            kind = "js_route"
        elif v.startswith("takeover="):
            kind = "takeover"
        elif v.startswith("exposure_info="):
            kind = "exposure_info"
        elif v.startswith("exposure="):
            kind = "exposure"
        elif v.startswith("bypass="):
            kind = "bypass"
        elif v.startswith("cors="):
            kind = "cors"
        elif v.startswith("oob_ssrf="):
            kind = "oob_ssrf"
        elif v.startswith("discovery="):
            kind = "discovery"
        elif v.startswith("openapi_op="):
            kind = "openapi_op"
        elif v.startswith("auth_surface="):
            kind = "auth_surface"
        elif v.startswith("supplychain="):
            kind = "supplychain"
        elif v.startswith("dnsintel="):
            kind = "dnsintel"
        elif v.startswith("cachedeception="):
            kind = "cachedeception"
        elif v.startswith("cachepoisoning="):
            kind = "cachepoisoning"
        elif v.startswith("cloud_bucket="):
            kind = "cloud"
        elif v.startswith("origin_ip="):
            kind = "origin_verified"
        elif v.startswith("origin_unverified="):
            kind = "origin_unverified"
        elif v.startswith("js_param_endpoint="):
            kind = "js_param_endpoint"
        elif v.startswith("dalfox="):
            kind = "dalfox"
        elif v.startswith("favicon_origin="):
            kind = "favicon_origin"
        elif v.startswith("graphql="):
            kind = "graphql"
        elif v.startswith("secret_verified="):
            kind = "secret_verified"
        elif v.startswith("param_src="):
            kind = "param_src"
        elif v.startswith("param_hint="):
            kind = "param_hint"
        elif v.startswith("github_leak="):
            kind = "github_leak"
        elif v.startswith("asn="):
            kind = "asn"
        elif v.startswith("asn_prefix="):
            kind = "asn_prefix"
        elif v.startswith("org="):
            kind = "org"
        elif v.startswith("favicon_hash="):
            kind = "favicon"
        elif v.startswith("shodan_favicon_query="):
            kind = "favicon_query"
        out.append({"kind": kind, "value": v, "sources": e["sources"]})
    return out

def _make_entry(sub, sources, score, priority, findings, signals,
                ip=None, probe=None, cdn=None):
    return {
        "subdomain": sub, "sources": sources, "source_count": len(sources),
        "score": score, "priority": priority, "findings": findings,
        "signals": list(signals), "ip": ip,
        "status": probe.get("status") if probe else None,
        "title": probe.get("title") if probe else None,
        "server": probe.get("server") if probe else None,
        "cdn": cdn, "alive": probe.get("alive", False) if probe else False,
        "base": probe.get("base") if probe else None,
    }
