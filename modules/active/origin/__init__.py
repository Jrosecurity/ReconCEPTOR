
from concurrent.futures import ThreadPoolExecutor, as_completed
from core.runner import skip_requested, reset_skip
from core.i18n import t
from modules.active.origin import fingerprint as _fp
from modules.active.origin import candidates as _cand
from modules.active.origin import cdnfilter as _cdn
from modules.active.origin import verify as _ver
from modules.active.origin import asnscan as _asn
from modules.active.origin import dorks as _dorks

_MAX_CANDIDATES = 200

def check_origin(domain, datastore, progress, threads=10, timeout=8, verbose=False,
                 asn_scan=True):
    result = {"confirmed": [], "likely": [], "cdn_filtered": 0, "tested": 0}

    reset_skip()

    def _warn(msg):
        try:
            progress.warn(msg)
        except Exception:
            pass

    def _v(msg):
        if verbose:
            try:
                progress.info(f"[origin] {msg}")
            except Exception:
                pass

    _v(t(f"Origin IP keşfi başladı → hedef: {domain}", f"Origin IP discovery started → target: {domain}"))

    _v(t("1/4 Hedef fingerprint toplanıyor (title/body/favicon/cert/robots)...", "1/4 Collecting target fingerprint (title/body/favicon/cert/robots)..."))
    try:
        fp = _fp.build_fingerprint(domain, datastore, timeout=timeout)
    except Exception as e:
        _warn(f"origin: fingerprint toplanamadi: {e}")
        return result
    if verbose:
        got = [k for k in ("title", "body_hash", "favicon_md5", "cert_cn", "robots_hash", "server")
               if fp.get(k)]
        _v(t(f"    fingerprint hazır → toplanan sinyaller: {', '.join(got) if got else 'YOK (site erişilemez?)'}", f"    fingerprint ready → collected signals: {', '.join(got) if got else 'NONE (site unreachable?)'}"))
        if fp.get("title"):
            _v(f"    title: \"{fp['title'][:60]}\"")
        if fp.get("cert_cn"):
            _v(f"    cert CN: {fp['cert_cn']}")
    if not (fp.get("title") or fp.get("body_hash") or fp.get("favicon_md5") or fp.get("cert_cn")):
        _warn(t("origin: hedef fingerprint'i bos (site erisilemez?) — dogrulama zayif olabilir",
                "origin: target fingerprint is empty (site unreachable?) — verification may be weak"))

    _v(t("2/4 Aday IP'ler toplanıyor (ücretsiz kaynaklar + key'li kaynaklar + ReconCEPTOR verisi)...", "2/4 Collecting candidate IPs (free sources + keyed sources + ReconCEPTOR data)..."))
    cand_map = _cand.collect_candidates(domain, datastore, progress if verbose else None)

    if asn_scan:
        try:
            asn_ips = _asn.asn_prefix_ips(datastore)
            if asn_ips:
                new = 0
                for ip in asn_ips:
                    if ip not in cand_map:
                        new += 1
                    cand_map.setdefault(ip, set()).add("asn-prefix")
                _v(t(f"    ASN bloğu taraması: {len(asn_ips)} IP eklendi ({new} yeni) — org'un kendi IP bloğu", f"    ASN block scan: {len(asn_ips)} IPs added ({new} new) — org's own IP block"))
        except Exception:
            pass

    if not cand_map:
        _warn(t("origin: aday IP yok (once subdomain/favicon tarama gerekli)",
                "origin: no candidate IPs (run subdomain/favicon scan first)"))
        return result
    if verbose:
        _v(t(f"    toplam {len(cand_map)} benzersiz aday IP bulundu",
             f"    {len(cand_map)} unique candidate IPs found in total"))

        by_src = {}
        for ip, srcs in cand_map.items():
            for s in srcs:
                by_src[s] = by_src.get(s, 0) + 1
        for s, n in sorted(by_src.items(), key=lambda x: -x[1]):
            _v(f"      • {s}: {n} IP")

    _v(t("3/4 CDN/WAF IP'leri eleniyor (origin olamaz)...",
         "3/4 Filtering out CDN/WAF IPs (cannot be origin)..."))
    all_ips = list(cand_map.keys())
    origin_ips, cdn_ips = _cdn.filter_cdn_ips(all_ips)
    result["cdn_filtered"] = len(cdn_ips)
    for ip, prov in cdn_ips:
        datastore.add("meta", f"origin_cdn={ip}|{prov or 'CDN'}", "origin")
        _v(t(f"    ✗ {ip} → CDN ({prov}) — elendi", f"    ✗ {ip} → CDN ({prov}) — filtered out"))

    origin_ips.sort(key=lambda ip: -len(cand_map.get(ip, set())))
    if len(origin_ips) > _MAX_CANDIDATES:
        _v(t(f"    {len(origin_ips)} aday → en çok kaynaktan gelen ilk {_MAX_CANDIDATES} doğrulanacak", f"    {len(origin_ips)} candidates → top {_MAX_CANDIDATES} from most sources will be verified"))
    origin_ips = origin_ips[:_MAX_CANDIDATES]
    _v(t(f"    {len(cdn_ips)} CDN IP elendi, {len(origin_ips)} origin adayı doğrulanacak", f"    {len(cdn_ips)} CDN IPs filtered, {len(origin_ips)} origin candidates to verify"))

    if not origin_ips:
        _warn(t(f"origin: tum adaylar ({len(cdn_ips)}) CDN'e ait — dogrudan origin adayi yok",
                f"origin: all candidates ({len(cdn_ips)}) belong to a CDN — no direct origin candidate"))

        keyed = any(s in ("securitytrails", "shodan-ssl", "shodan-host", "censys",
                          "zoomeye", "fofa", "virustotal", "netlas", "leakix", "whoisxml")
                    for srcs in cand_map.values() for s in srcs)
        if not keyed:
            try:
                progress.info(t("  ℹ Tüm adaylar CDN — API key eklersen (Shodan/SecurityTrails/Censys) "
                              "CDN arkasındaki gerçek origin bulunabilir. config.yaml veya origin_keys.conf",
                              "  ℹ All candidates are CDN — adding an API key (Shodan/SecurityTrails/Censys) "
                              "can reveal the real origin behind the CDN. config.yaml or origin_keys.conf"))
            except Exception:
                pass

        _dorks.print_dorks(domain, fp, progress, timeout=timeout)
        return result

    _v(t(f"4/4 {len(origin_ips)} aday, hedef Host header'ıyla probe edilip fingerprint'le karşılaştırılıyor...", f"4/4 probing {len(origin_ips)} candidates with target Host header, comparing fingerprints..."))

    def _verify_batch(ips, cmap, wave="", show_misses=True):
        found = []
        if not ips:
            return found

        def _do(ip):
            if skip_requested():
                return None
            sc = len(cmap.get(ip, set()))
            try:
                return _ver.verify_candidate(ip, fp, source_count=sc, timeout=timeout)
            except Exception:
                return None

        with ThreadPoolExecutor(max_workers=max(2, min(threads, len(ips)))) as pool:
            futs = {pool.submit(_do, ip): ip for ip in ips}
            for fut in as_completed(futs):
                if skip_requested():
                    break
                r = fut.result()
                if not r:
                    continue
                result["tested"] += 1
                if r["verdict"] == "confirmed":
                    result["confirmed"].append(r)
                    found.append(r["ip"])
                    _v(f"    ✓✓ {r['ip']} → CONFIRMED (skor {r['score']}){wave}: {','.join(r['details'][:6])}")
                elif r["verdict"] == "likely":
                    result["likely"].append(r)
                    found.append(r["ip"])
                    _v(f"    ✓ {r['ip']} → LIKELY (skor {r['score']}){wave}: {','.join(r['details'][:6])}")
                elif verbose and show_misses:
                    _v(t(f"    · {r['ip']} → değil (skor {r['score']}){wave}", f"    · {r['ip']} → no (score {r['score']}){wave}"))
        return found

    seeds = _verify_batch(origin_ips, cand_map)

    if asn_scan and not skip_requested() and seeds:
        try:

            org_prefixes = [v[len("asn_prefix="):].strip()
                            for v in datastore.get_values("meta") if v.startswith("asn_prefix=")]
            neigh = _asn.neighbor_ips(seeds, org_prefixes=org_prefixes)

            already = set(origin_ips) | set(seeds)
            neigh = [ip for ip in neigh if ip not in already]
            if neigh:

                neigh_origin, neigh_cdn = _cdn.filter_cdn_ips(neigh)
                result["cdn_filtered"] += len(neigh_cdn)
                for ip, prov in neigh_cdn:
                    datastore.add("meta", f"origin_cdn={ip}|{prov or 'CDN'}", "origin")
                _v(t(f"    KOMŞU TARAMASI: {len(seeds)} origin'in /24 komşuları → "
                     f"{len(neigh_origin)} IP taranıyor ({len(neigh_cdn)} CDN elendi)",
                     f"    NEIGHBOR SCAN: /24 neighbors of {len(seeds)} origins → "
                     f"scanning {len(neigh_origin)} IPs ({len(neigh_cdn)} CDN filtered)"))
                neigh_map = {ip: {"neighbor-scan"} for ip in neigh_origin}
                cand_map.update(neigh_map)
                before = len(result["confirmed"]) + len(result["likely"])
                _verify_batch(neigh_origin, neigh_map, wave=t(" [komşu]", " [neighbor]"), show_misses=False)
                hits = (len(result["confirmed"]) + len(result["likely"])) - before
                _v(t(f"    komşu taraması bitti: {len(neigh_origin)} IP tarandı, {hits} yeni origin bulundu", f"    neighbor scan done: {len(neigh_origin)} IPs scanned, {hits} new origins found"))
        except Exception:
            pass

    result["confirmed"].sort(key=lambda x: -x["score"])
    result["likely"].sort(key=lambda x: -x["score"])
    for r in result["confirmed"] + result["likely"]:
        det = ",".join(r["details"])
        srcs = ",".join(sorted(cand_map.get(r["ip"], set())))
        datastore.add("meta",
                      f"origin_ip={r['score']}|{r['verdict']}|{r['ip']}|{det}|{srcs}",
                      "origin")

    _conf_ips = [r["ip"] for r in result["confirmed"]]
    if len(_conf_ips) >= 20:
        from collections import Counter
        _s16 = Counter(".".join(ip.split(".")[:2]) for ip in _conf_ips if ip.count(".") == 3)
        _top16, _topn = (_s16.most_common(1)[0] if _s16 else ("", 0))
        if _topn >= max(20, int(len(_conf_ips) * 0.6)):
            result["shared_edge_warning"] = {"subnet": f"{_top16}.0.0/16", "count": _topn,
                                             "total": len(_conf_ips)}
            _v(t(f"    ⚠ {_topn}/{len(_conf_ips)} 'confirmed' IP {_top16}.0.0/16 aralığında toplanmış — "
                 "bu ÇOĞUNLUKLA bilinmeyen bir CDN/PaaS/anycast sağlayıcısıdır (gerçek origin değil). "
                 "Bu aralığı WHOIS/Shodan ile doğrula; cdnfilter'a eklemek gerekebilir.",
                 f"    ⚠ {_topn}/{len(_conf_ips)} 'confirmed' IPs cluster in {_top16}.0.0/16 — "
                 "this is MOSTLY an unknown CDN/PaaS/anycast provider (not the real origin). "
                 "Verify this range via WHOIS/Shodan; may need adding to cdnfilter."))

    if verbose:
        _v(t(f"BİTTİ → {len(result['confirmed'])} CONFIRMED, {len(result['likely'])} LIKELY origin ({result['tested']} aday test edildi, {result['cdn_filtered']} CDN elendi)", f"DONE → {len(result['confirmed'])} CONFIRMED, {len(result['likely'])} LIKELY origin ({result['tested']} candidates tested, {result['cdn_filtered']} CDN filtered)"))

    try:
        n_conf = len(result["confirmed"])
        n_like = len(result["likely"])
        if n_conf or n_like:
            progress.info(t(f"Origin: {n_conf} DOĞRULANMIŞ + {n_like} olası origin bulundu "
                          f"({result['tested']} aday test edildi, {result['cdn_filtered']} CDN elendi)",
                          f"Origin: {n_conf} VERIFIED + {n_like} likely origins found "
                          f"({result['tested']} candidates tested, {result['cdn_filtered']} CDN filtered)"))
        else:

            keyed = any(s in ("securitytrails", "shodan-ssl", "shodan-host", "censys",
                              "zoomeye", "fofa", "virustotal", "netlas", "leakix", "whoisxml")
                        for srcs in cand_map.values() for s in srcs)
            if result["tested"] == 0 and result["cdn_filtered"] > 0:
                progress.info(t(f"Origin: {result['cdn_filtered']} aday IP'nin HEPSİ CDN çıktı, "
                              f"origin adayı kalmadı (hedef tümüyle CDN arkasında)",
                              f"Origin: ALL {result['cdn_filtered']} candidate IPs turned out to be CDN, "
                              f"no origin candidates left (target fully behind CDN)"))
            elif result["tested"] > 0:
                progress.info(t(f"Origin: {result['tested']} aday test edildi ama hiçbiri hedefle "
                              f"eşleşmedi (fingerprint uyuşmadı) · {result['cdn_filtered']} CDN elendi",
                              f"Origin: {result['tested']} candidates tested but none matched the target "
                              f"(fingerprint mismatch) · {result['cdn_filtered']} CDN filtered"))
            else:
                progress.info(t("Origin: doğrulanmış origin bulunamadı", "Origin: no verified origin found"))
            if not keyed:
                progress.info(t("  ℹ Daha fazla origin adayı için API key ekle "
                              "(Shodan/SecurityTrails/Censys) → config.yaml veya origin_keys.conf. "
                              "Şu an sadece ücretsiz kaynaklar kullanıldı.",
                              "  ℹ Add an API key for more origin candidates "
                              "(Shodan/SecurityTrails/Censys) → config.yaml or origin_keys.conf. "
                              "Only free sources were used this time."))
    except Exception:
        pass

    _dorks.print_dorks(domain, fp, progress, timeout=timeout)

    return result
