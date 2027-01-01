#!/usr/bin/env python3

import sys
import os
import re
import time
import argparse
import threading

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core.version import VERSION
from core.datastore import DataStore
from core.progress import Progress
from core.parser import split_typed
from core.i18n import t
from core.reporter import (print_report, save_json, save_markdown, save_html,
                           save_dirty_log, save_findings_jsonl)
from core.output_manager import create_output_dir, reuse_output_dir
from core.runner import tool_exists
from core.config import load_config, active_keys, CONFIG_FILE
from core.http_client import configure as http_configure
from core.ssl_context import set_insecure
from modules.passive.sources import PASSIVE_MODULES

from modules.passive.postman import module_postman as _module_postman
PASSIVE_MODULES.setdefault("postman", _module_postman)
from modules.passive.api_sources import API_MODULES
from modules.xtool.runner import XToolRunner, ALLOWED_XTOOLS
from modules.active.analyzer import analyze, run_permutation_phase
from utils.dns_utils import detect_wildcard as _detect_wildcard

_STORE_TYPES = ("subdomain", "url", "port", "ip", "technology",
                "secret", "parameter", "email", "meta")

def print_intro_banner():
    C, W, B, RS = "\033[96m", "\033[97m", "\033[1m", "\033[0m"
    print(f"""{C}{B}
 ██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗ ██████╗███████╗██████╗ ████████╗ ██████╗ ██████╗
 ██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗  ██║██╔════╝██╔════╝██╔══██╗╚══██╔══╝██╔═══██╗██╔══██╗
 ██████╔╝█████╗  ██║     ██║   ██║██╔██╗ ██║██║     █████╗  ██████╔╝   ██║   ██║   ██║██████╔╝
 ██╔══██╗██╔══╝  ██║     ██║   ██║██║╚██╗██║██║     ██╔══╝  ██╔═══╝    ██║   ██║   ██║██╔══██╗
 ██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚████║╚██████╗███████╗██║        ██║   ╚██████╔╝██║  ██║
 ╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝ ╚═════╝╚══════╝╚═╝        ╚═╝    ╚═════╝ ╚═╝  ╚═╝{RS}
{W}{B}                                 Created By JRosecurity{RS}
""")

def print_banner(available_xtools):
    W, R, C, G, B, RS = ("\033[97m", "\033[91m", "\033[96m",
                         "\033[90m", "\033[1m", "\033[0m")
    print(f"""
{W}{B}
██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗ ██████╗███████╗██████╗ ████████╗ ██████╗ ██████╗
██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗  ██║██╔════╝██╔════╝██╔══██╗╚══██╔══╝██╔═══██╗██╔══██╗
██████╔╝█████╗  ██║     ██║   ██║██╔██╗ ██║██║     █████╗  ██████╔╝   ██║   ██║   ██║██████╔╝
██╔══██╗██╔══╝  ██║     ██║   ██║██║╚██╗██║██║     ██╔══╝  ██╔═══╝    ██║   ██║   ██║██╔══██╗
██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚████║╚██████╗███████╗██║        ██║   ╚██████╔╝██║  ██║
╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝ ╚═════╝╚══════╝╚═╝        ╚═╝    ╚═════╝ ╚═╝  ╚═╝
{RS}{W}                                                                           v{VERSION}{RS}
{G}                                    Created By {RS}{W}JRosecurity{RS}
""")
    all_tools = sorted(ALLOWED_XTOOLS)
    print(f"  {C}" + t("Desteklenen --xtool'lar:","Supported --xtool values:") + f"{RS}")
    line = ""
    for tool in all_tools:
        avail = tool in available_xtools
        entry = f"{(W if avail else G)}{tool}{RS}{'✓' if avail else '✗'}  "
        if len(line) + len(tool) + 4 > 80:
            print(f"    {line}"); line = entry
        else:
            line += entry
    if line:
        print(f"    {line}")
    print(f"\n  {C}" + t("Örnekler:","Examples:") + f"{RS}")
    print(f"    {G}-d example.com --mode deep --parallel{RS}")
    print(f"    {G}-d example.com --xtool subfinder,dnsx,httpx,katana,gau,naabu{RS}")
    print(f"    {G}-d example.com --xtool subfinder,httpx,nuclei,gowitness --js  " + t("(aktif)","(active)") + f"{RS}")
    print(f"    {G}-d example.com --xtool all --exclude masscan,bbot{RS}")
    print(f"    {G}" + t("--help  ile tüm örnekler, seçenek grupları ve çıktı rehberi","--help  for all examples, option groups and output guide") + f"{RS}")
    print(f"\n  {R}" + t("⚠ Yalnızca YETKİLİ sistemlerde kullanın (izinli scope / sahibi olduğunuz hedefler).","⚠ Use ONLY on AUTHORIZED systems (in-scope / targets you own).") + f"{RS}")
    print(f"  {G}    " + t("İzinsiz tarama yasa dışıdır; sorumluluk kullanıcıya aittir.","Unauthorized scanning is illegal; responsibility lies with the user.") + f"{RS}\n")

EPILOG = r"""
═══════════════════════════════════════════════════════════════════════════════
 ÖRNEK KULLANIMLAR
═══════════════════════════════════════════════════════════════════════════════
  En basit — sadece ücretsiz pasif kaynaklar (hiç araç kurulumu gerekmez):
      python3 ReconCEPTOR.py -d hedef.com

  Önerilen ilk tarama — pasif + temel araçlar, paralel:
      python3 ReconCEPTOR.py -d hedef.com --mode deep --parallel \
          --xtool subfinder,dnsx,httpx,katana,gau,naabu

  + ekran görüntüsü + JS analizi:
      python3 ReconCEPTOR.py -d hedef.com --parallel \
          --xtool subfinder,httpx,katana,gau,gowitness --js

  Aktif zafiyet taraması (nuclei, sadece canlı hostlara):
      python3 ReconCEPTOR.py -d hedef.com --parallel \
          --xtool subfinder,httpx,nuclei --nuclei-severity high,critical

  Kurulu tüm araçlar, ağır/gürültülü olanlar hariç:
      python3 ReconCEPTOR.py -d hedef.com --xtool all --exclude masscan,bbot

  Çok subdomain'li büyük hedef — bellek dostu, süre sınırlı crawl:
      python3 ReconCEPTOR.py -d hedef.com --xtool all \
          --crawl-batch 25 --crawl-timeout 180

═══════════════════════════════════════════════════════════════════════════════
 ÇIKTILAR   →   outputs/<domain>_<tarih>/
═══════════════════════════════════════════════════════════════════════════════
  report.html      Modern, ARANABİLİR web raporu (tarayıcıda aç) ⭐
  report.md        Okunabilir Markdown rapor (özet + tüm bulgular)
  report.json      Tam yapısal sonuç (programatik kullanım)
  findings.jsonl   Her bulgu = 1 satır JSON
  raw/             Her aracın ham çıktısı + _subdomains.txt + _live.txt + screenshots/

═══════════════════════════════════════════════════════════════════════════════
  ⚠  YASAL UYARI
  Bu araç YALNIZCA yetkili sistemlerde kullanılmalıdır: sahibi olduğun, yazılı
  izin aldığın ya da kapsam (scope) içindeki bug bounty hedeflerinde. İzinsiz
  tarama yasa dışıdır ve tüm sorumluluk kullanıcıya aittir.
═══════════════════════════════════════════════════════════════════════════════
"""

EPILOG_EN = r"""
═══════════════════════════════════════════════════════════════════════════════
 EXAMPLE USAGE
═══════════════════════════════════════════════════════════════════════════════
  Simplest — free passive sources only (no tool install needed):
      python3 ReconCEPTOR.py -d target.com

  Recommended first scan — passive + core tools, parallel:
      python3 ReconCEPTOR.py -d target.com --mode deep --parallel \
          --xtool subfinder,dnsx,httpx,katana,gau,naabu

  + screenshots + JS analysis:
      python3 ReconCEPTOR.py -d target.com --parallel \
          --xtool subfinder,httpx,katana,gau,gowitness --js

  Active vulnerability scan (nuclei, live hosts only):
      python3 ReconCEPTOR.py -d target.com --parallel \
          --xtool subfinder,httpx,nuclei --nuclei-severity high,critical

  All installed tools, excluding heavy/noisy ones:
      python3 ReconCEPTOR.py -d target.com --xtool all --exclude masscan,bbot

  Large, subdomain-heavy target — memory-friendly, time-bounded crawl:
      python3 ReconCEPTOR.py -d target.com --xtool all \
          --crawl-batch 25 --crawl-timeout 180

═══════════════════════════════════════════════════════════════════════════════
 OUTPUT   →   outputs/<domain>_<date>/
═══════════════════════════════════════════════════════════════════════════════
  report.html      Modern, SEARCHABLE web report (open in a browser) ⭐
  report.md        Readable Markdown report (summary + all findings)
  report.json      Full structured result (programmatic use)
  findings.jsonl   One JSON object per finding
  raw/             Each tool's raw output + _subdomains.txt + _live.txt + screenshots/

═══════════════════════════════════════════════════════════════════════════════
  ⚠  LEGAL NOTICE
  This tool must be used ONLY on authorized systems: ones you own, have written
  permission for, or in-scope bug bounty targets. Unauthorized scanning is
  illegal and all responsibility lies with the user.
═══════════════════════════════════════════════════════════════════════════════
"""


class _AlignedHelpFormatter(argparse.RawDescriptionHelpFormatter):
    def __init__(self, prog):
        super().__init__(prog, max_help_position=36, width=110)

def build_parser():
    p = argparse.ArgumentParser(
        prog="ReconCEPTOR",
        description=t(f"ReconCEPTOR v{VERSION} — Recon & OSINT Motoru (created by JRosecurity)\n"
                      "Pasif kaynaklar + dış araç zinciri + JS analizi → aranabilir web raporu.",
                      f"ReconCEPTOR v{VERSION} — Recon & OSINT Engine (created by JRosecurity)\n"
                      "Passive sources + external tool chain + JS analysis → a searchable web report."),
        epilog=t(EPILOG, EPILOG_EN),
        formatter_class=_AlignedHelpFormatter,
        add_help=True)

    g_target = p.add_argument_group(t("HEDEF", "TARGET"))
    g_target.add_argument("-d", "--domain", required=True, metavar="DOMAIN",
                          help=t("Taranacak hedef domain (ör. hedef.com). ZORUNLU.",
                                 "Target domain to scan (e.g. target.com). REQUIRED."))
    g_target.add_argument("--lang", choices=["tr", "en"], default="en",
                          help=t("Çıktı dili / Output language: en (varsayılan) veya tr. "
                                 "Rapor ve mesajları Türkçe göstermek için: --lang tr",
                                 "Output language: en (default) or tr. "
                                 "Use --lang tr to show reports and messages in Turkish."))
    g_target.add_argument("--no-debug-log", action="store_true",
                          help=t("Merkezi hata günlüğünü KAPAT. Varsayılan: açık → logs/reconceptor_debug.log'a "
                                 "her hata/uyarı/çökme yazılır (modülleri etkilemez, sessiz). Sorun yaşarsan "
                                 "bu dosyayı geliştiriciye ver, tam traceback'le düzeltilsin",
                                 "Turn OFF the central error log. Default: on → every error/warning/crash is "
                                 "written to logs/reconceptor_debug.log (does not affect modules, silent). If you "
                                 "hit issues, give this file to the developer for a full-traceback fix"))
    g_target.add_argument("--fresh", action="store_true",
                          help=t("Otomatik baseline'ı KAPAT → outputs'ta önceki tarama olsa bile "
                                 "bu taramayı sıfırdan (ilk tarama) çalıştır, diff yapma.",
                                 "Turn OFF the automatic baseline → run this scan from scratch (first scan) "
                                 "even if a previous scan exists in outputs, no diff."))
    g_target.add_argument("--resume", nargs="?", const="__AUTO__", default=None, metavar=t("DİZİN", "DIR"),
                          help=t("Yarıda kalan (elektrik kesintisi/çökme) taramayı KALDIĞI FAZDAN sürdür. "
                                 "'--resume' (değersiz) → bu domain'in en son yarım taramasını OTOMATİK bulur; "
                                 "'--resume outputs/hedef_...' → o dizinden devam. Biten fazlar atlanır, "
                                 "kaydedilen DB (dedup) tekrar kullanılır, yarım kalan faz baştan çalışır. "
                                 "Her normal tarama zaten checkpoint yazar → ayrıca bir şey yapmana gerek yok.",
                                 "Resume an interrupted (power cut/crash) scan FROM THE PHASE IT STOPPED. "
                                 "'--resume' (no value) → AUTO-finds this domain's latest half-finished scan; "
                                 "'--resume outputs/target_...' → resume from that directory. Finished phases are "
                                 "skipped, the saved DB (dedup) is reused, the unfinished phase re-runs. "
                                 "Every normal scan already writes checkpoints → you need to do nothing extra."))
    g_target.add_argument("--import-baseline", metavar="report.json", default=None,
                          help=t("Eski bir report.json'u baseline olarak içeri al → bu tarama "
                                 "DİFF modunda çalışır (eski analize göre yeni bulgular). "
                                 "Tek komutta: normal argümanlarla birlikte ver.",
                                 "Import an old report.json as baseline → this scan runs in "
                                 "DIFF mode (new findings vs the old analysis). "
                                 "In a single command: pass it together with the normal arguments."))
    g_target.add_argument("--scope", metavar=t("KAPSAM", "SCOPE"), default=None,
                          help=t("Kapsam filtresi (scope). Vars: tüm subdomainler. "
                                 "'apex' = ana domain (+www). "
                                 "'hedef.com' (yıldızsız) = SADECE o host/apex; '*.ent.hedef.com' (leading wildcard) = TÜM subtree. "
                                 "ORTADA wildcard destekli (fnmatch): 'api.*.hedef.com', 'v?.internal.hedef.com'. "
                                 "SON SEGMENT wildcard OLAMAZ ('example.*' REDDEDILIR — apex kaybı+güvensiz match). "
                                 "Virgülle çoklu: --scope \"hedef.com,*.api.hedef.com\" (apex+subtree birlikte). "
                                 "Scope dışı host'lar probe/analiz/rapor EDİLMEZ (kural ihlali olmaz).",
                                 "Scope filter. Default: all subdomains. "
                                 "'apex' = main domain (+www). "
                                 "'target.com' (no wildcard) = ONLY that host/apex; '*.ent.target.com' (leading wildcard) = WHOLE subtree. "
                                 "Mid-wildcard supported (fnmatch): 'api.*.target.com', 'v?.internal.target.com'. "
                                 "LAST SEGMENT cannot be a wildcard ('example.*' is REJECTED — apex loss + unsafe match). "
                                 "Comma for multiple: --scope \"target.com,*.api.target.com\" (apex+subtree together). "
                                 "Out-of-scope hosts are NOT probed/analyzed/reported (no rule violation)."))
    g_target.add_argument("--resolve", metavar="HOST:IP", action="append", default=None,
                          help=t("DNS'i sabitle: HOST'u IP'ye pinle (CDN bypass — origin IP'yi bulduysan). "
                                 "Tüm Python HTTP katmanı (JS fetch/verify/discovery/exposure/origin) CF yerine "
                                 "o IP'ye gider; SNI+Host korunur. Tekrarlanabilir: --resolve hedef.com:1.2.3.4 "
                                 "--resolve www.hedef.com:1.2.3.4. NOT: harici crawler (katana/httpx) bu katmandan "
                                 "geçmez → onlar için /etc/hosts kullan.",
                                 "Pin DNS: pin HOST to an IP (CDN bypass — if you found the origin IP). "
                                 "The whole Python HTTP layer (JS fetch/verify/discovery/exposure/origin) goes to "
                                 "that IP instead of CF; SNI+Host preserved. Repeatable: --resolve target.com:1.2.3.4 "
                                 "--resolve www.target.com:1.2.3.4. NOTE: external crawlers (katana/httpx) do not "
                                 "pass through this layer → use /etc/hosts for them."))

    g_scan = p.add_argument_group(t("TARAMA MODU","SCAN MODE"))
    g_scan.add_argument("--mode", choices=["fast", "deep"], default="fast",
                        help=t("fast: 5 temel pasif kaynak · deep: tüm pasif kaynaklar (+anubisdb,commoncrawl,asn). API kaynakları (chaos/github vb.) key varsa HER İKİ modda da çalışır. Vars: fast",
                               "fast: 5 core passive sources · deep: all passive sources (+anubisdb,commoncrawl,asn). API sources (chaos/github etc.) run in BOTH modes if a key is set. Default: fast"))
    g_scan.add_argument("--parallel", action="store_true",
                        help=t("Pasif modülleri ve aynı fazdaki araçları paralel çalıştır (hızlı)",
                               "Run passive modules and same-phase tools in parallel (faster)"))
    g_scan.add_argument("--xtool", default="", metavar=t("LİSTE", "LIST"),
                        help=t("Çalıştırılacak dış araçlar: 'all' ya da virgülle liste "
                               "(ör. subfinder,httpx,katana). Boş = sadece pasif kaynaklar",
                               "External tools to run: 'all' or a comma-separated list "
                               "(e.g. subfinder,httpx,katana). Empty = passive sources only"))
    g_scan.add_argument("--exclude", default="", metavar=t("LİSTE", "LIST"),
                        help=t("'--xtool all' ile birlikte hariç tutulacak araçlar (virgülle)",
                               "Tools to exclude together with '--xtool all' (comma-separated)"))

    g_crawl = p.add_argument_group(t("CRAWLER AYARLARI","CRAWLER SETTINGS"))
    g_crawl.add_argument("--crawl-scope", choices=["apex", "live", "all"], default="live",
                         help=t("apex: sadece ana domain (en hızlı) · live: tüm canlı hostlar "
                                "(vars) · all: bulunan tüm subdomain'ler (en kapsamlı)",
                                "apex: main domain only (fastest) · live: all live hosts "
                                "(default) · all: every discovered subdomain (most thorough)"))
    g_crawl.add_argument("--crawl-depth", type=int, default=0, metavar="N",
                         help=t("Crawl derinliği. 0=otomatik (apex→3, çok host→2). "
                                "Düşürmek hızlandırır (ör. 1)",
                                "Crawl depth. 0=auto (apex→3, many hosts→2). "
                                "Lowering it speeds up (e.g. 1)"))
    g_crawl.add_argument("--crawl-batch", type=int, default=25, metavar="N",
                         help=t("Host listesini N'lik PARÇALARLA tara → aracın belleği "
                                "sınırlı kalır, OOM/killed olmaz. Vars: 25. Bol RAM'de 50-100",
                                "Crawl the host list in BATCHES of N → keeps the tool's memory "
                                "bounded, no OOM/killed. Default: 25. 50-100 with ample RAM"))
    g_crawl.add_argument("--crawl-max", type=int, default=1000, metavar="N",
                         help=t("Crawl edilecek toplam host üst sınırı (parçalara bölünür). "
                                "Vars: 1000",
                                "Upper limit on total hosts to crawl (split into batches). "
                                "Default: 1000"))
    g_crawl.add_argument("--crawl-timeout", type=int, default=0, metavar=t("SN", "SEC"),
                         help=t("Parti başına AZAMİ crawl süresi (saniye). 0=sınırsız. "
                                "Ör. 180 → her parti en fazla 3 dk, bulduğunu kaydeder",
                                "MAX crawl time per batch (seconds). 0=unlimited. "
                                "E.g. 180 → each batch at most 3 min, saves what it found"))
    g_crawl.add_argument("--crawl-mrs-mb", type=int, default=4, metavar="MB",
                         help=t("katana'nın her yanıttan okuyacağı azami boyut (MB). Vars: 4 "
                                "(katana'nın kendi varsayılanı; belleği sınırlar). Dev JS'li "
                                "hedeflerde daha fazla endpoint için 8-16 yap; 0=sınırsız (daha "
                                "çok RAM)",
                                "Max size katana reads per response (MB). Default: 4 "
                                "(katana's own default; bounds memory). On targets with heavy JS "
                                "raise to 8-16 for more endpoints; 0=unlimited (more RAM)"))
    g_crawl.add_argument("--headless", action="store_true",
                         help=t("Sayfaları gerçek Chrome'da aç (host başına en fazla 4) ve gönderdikleri istekleri kaydet: "
                                "yalnızca çalışırken oluşan adresler, sonradan yüklenen JS, POST'lar. Hepsi ayrıca doğrulanır. "
                                "Hiçbir şeye tıklanmaz. GEREKSİNİM: Chrome/Chromium. En fazla ~7 dk ekler.",
                                "Open the pages in real Chrome (at most 4 per host) and record the requests they send: "
                                "addresses that exist only at run time, JS loaded later, POSTs. All are verified as well. "
                                "Nothing is clicked. REQUIRES Chrome/Chromium. Adds at most ~7 min."))
    g_crawl.add_argument("--js-browser-dl", action="store_true",
                         help=t("(--headless GEREKTİRİR) katana headless Chrome crawl'ında JS içeriğini "
                                "diske kaydet (-sr -srd); jsanalyzer/deep_js curl_cffi'nin çekemediği "
                                "(WAF-challenge/rate-limit) JS'i BROWSER-indirmesinden okur → 'çekilemedi' "
                                "~sıfırlanır. Additive: kapalıyken davranış birebir aynı.",
                                "(REQUIRES --headless) store JS content from katana headless crawl "
                                "(-sr -srd); jsanalyzer/deep_js read WAF-blocked JS from the browser "
                                "download instead of curl_cffi → recovers 'unfetchable' JS. Additive."))
    g_crawl.add_argument("--katana-rate", type=int, default=None, metavar="N",
                         help=t("Katana istek hızı (-rl, saniyede istek). Varsayılan 120. WAF/rate-limit "
                                "yiyorsan düşür (ör. --katana-rate 20).",
                                "Katana request rate (-rl, req/sec). Default 120. Lower it if you hit "
                                "WAF/rate-limit (e.g. --katana-rate 20)."))

    g_js = p.add_argument_group(t("JS ANALİZİ","JS ANALYSIS"))
    g_js.add_argument("--js", action="store_true",
                      help=t("JS dosyalarını (webpack/Next chunk dahil) çekip endpoint, secret, "
                             "tehlikeli kod (DOM XSS), yetki mantığı ve gizli mesaj çıkarır",
                             "Fetch JS files (incl. webpack/Next chunks) and extract endpoints, secrets, "
                             "dangerous code (DOM XSS), authorization logic and hidden messages"))
    g_js.add_argument("--js-scope", choices=["apex", "all"], default="apex",
                      help=t("apex: sadece ana domain (vars) · all: ana domain + tüm subdomain'ler",
                             "apex: main domain only (default) · all: main domain + all subdomains"))
    g_js.add_argument("--no-map-guess", action="store_true",
                      help=t("JS URL'sine .map ekleyip GİZLİ source map arama tekniğini KAPAT. "
                             "Varsayılan: açık (bildirilen map her zaman çekilir; bu sadece guess'i "
                             "kapatır). Kapatmak → JS başına 1 istek azalır (çok-JS'li/rate-limitli hedef)",
                             "Turn OFF the technique of appending .map to a JS URL to look for HIDDEN source "
                             "maps. Default: on (a declared map is always fetched; this only disables the "
                             "guess). Turning it off → 1 fewer request per JS (many-JS / rate-limited targets)"))
    g_js.add_argument("--js-max", type=int, default=500, metavar="N",
                      help=t("Analiz edilecek AZAMİ JS dosyası (TÜM derinliklerde geçerli). Vars: 500. "
                             "Daha çok endpoint için yükselt (ör. 3000); 0 = SINIRSIZ (tüm JS'ler + "
                             "nested/webpack chunk'lar dahil, daha uzun sürer)",
                             "MAX JS files to analyze (applies at ALL depths). Default: 500. "
                             "Raise for more endpoints (e.g. 3000); 0 = UNLIMITED (all JS + "
                             "nested/webpack chunks, takes longer)"))
    g_js.add_argument("--js-html-max", type=int, default=100, metavar="N",
                      help=t("Yeni JS keşfi için taranacak AZAMİ HTML sayfası/subdomain. Vars: 100. "
                             "--js-scope all'da kaç subdomain ana sayfasının taranacağını belirler. "
                             "'Hiçbir subdomain kalmasın' için yükselt (ör. 1000) veya 0 = SINIRSIZ",
                             "MAX HTML pages/subdomains to scan for new JS discovery. Default: 100. "
                             "In --js-scope all it decides how many subdomain home pages are scanned. "
                             "Raise for 'leave no subdomain behind' (e.g. 1000) or 0 = UNLIMITED"))
    g_js.add_argument("--check-hosts", type=int, default=200, metavar="N",
                      help=t("Exposure/CORS/GraphQL/API-spec kontrollerinin yapılacağı azami canlı host sayısı. "
                             "Vars: 200 (en öncelikliler önce). 0 = SINIRSIZ",
                             "MAX live hosts for the exposure/CORS/GraphQL/API-spec checks. "
                             "Default: 200 (highest priority first). 0 = UNLIMITED"))
    g_js.add_argument("--js-verify-max", type=int, default=800, metavar="N",
                      help=t("Canlılık için HOST BAŞINA doğrulanacak azami JS endpoint sayısı. Vars: 800. "
                             "Modern SPA'lar 500-2000 endpoint çıkarabilir → 400 default eskiden "
                             "kaçırıyordu. 0 = SINIRSIZ (hepsini doğrula; CDN'li hedefte rate-limit riski). "
                             "Rapor'da 'js_endpoint' var ama 'js_live' yoksa: bu sınırı artır (ör. 2000)",
                             "MAX JS endpoints of EACH HOST to VERIFY for liveness. Default: 800. "
                             "Modern SPAs can yield 500-2000 endpoints → the old 400 default used to miss. "
                             "0 = UNLIMITED (verify all; rate-limit risk on CDN targets). "
                             "If the report has 'js_endpoint' but no 'js_live': raise this (e.g. 2000)"))
    g_js.add_argument("--js-verify-delay", type=float, default=0.0, metavar=t("SN", "SEC"),
                      help=t("JS endpoint doğrulamasında istek başına gecikme (saniye). Vars: 0. "
                             "Rate-limit yememek için 0.2-1.0 dene (--threads ile hızı ayarlar)",
                             "Per-request delay in JS endpoint verification (seconds). Default: 0. "
                             "Try 0.2-1.0 to avoid rate-limits (tune speed with --threads)"))
    g_js.add_argument("--js-verify-limited", type=float, default=10.0, metavar=t("DK", "MIN"),
                      help=t("Hız sınırı (429) koyan hostta önce JS'in açıkça verdiği endpoint'ler doğrulanır; benzer sayfalara "
                             "(/en/skin/a, /de/skin/b …) ve tahminlere (başka host, başka base URL) en çok bu kadar dakika ayrılır. "
                             "Kalan sayfalar raw/_js_endpoints_similar.txt'e yazılır. Vars: 10. 0 = SINIRSIZ. Sınır koymayan hostta hepsi denenir",
                             "On a host that limits requests (429) the endpoints stated in the JS are verified first; similar pages "
                             "(/en/skin/a, /de/skin/b ...) and guesses (other hosts, other base URLs) get this many minutes at most. "
                             "Pages left over go to raw/_js_endpoints_similar.txt. Default: 10. 0 = NO LIMIT. Hosts without a limit are tried completely"))
    g_js.add_argument("--js-verify-max-delay", type=float, default=2.0, metavar=t("SN", "SEC"),
                      help=t("Adaptif slow-down TAVANI (saniye). Vars: 2.0. Throttle sezilince (ardışık WAF/429) "
                             "verify delay'i KADEMELİ artar bu tavana kadar, canlı gelince DÜŞER — body'le durmaz, "
                             "akıllı yavaşlar. 0 = adaptif kapalı (eski hard-stop davranışı). Yükseği = daha nazik.",
                             "Adaptive slow-down CEILING (seconds). Default: 2.0. When throttling is sensed "
                             "(consecutive WAF/429) the verify delay rises GRADUALLY up to this ceiling and DROPS "
                             "when live — no hard stop, smart slowdown. 0 = adaptive off (old hard-stop). Higher = gentler."))
    g_js.add_argument("--js-fetch-throttle", type=float, default=0.0, metavar=t("SN", "SEC"),
                      help=t("JS İÇERİĞİ çekerken ADAPTİF per-host throttle max gecikme (saniye). Vars: 0 "
                             "(kapalı). Host rate-limit'e takılınca (boş/429) o host'a gecikme AIMD ile "
                             "artar (fail→×2, success→ramp), cap=bu değer → saatlerce beklemez. Volume-"
                             "rate-limit hedeflerde (curl_cffi bloklanınca) tüm JS'i çekmek için 0.5-1.0 dene.",
                             "ADAPTIVE per-host throttle max delay when fetching JS CONTENT (seconds). Default: 0 "
                             "(off). When a host hits rate-limits (empty/429) its delay grows via AIMD "
                             "(fail→×2, success→ramp), cap=this value → never waits for hours. On volume-"
                             "rate-limit targets (when curl_cffi is blocked) try 0.5-1.0 to fetch all JS."))
    g_js.add_argument("--js-max-mb", type=int, default=16, metavar="MB",
                      help=t("JS başına AZAMİ okuma boyutu (açılmış içerik, MB). Vars: 16. "
                             "Cap decompressed boyuta uygulanır (brotli/gzip açılınca 3-4x büyür). "
                             "ÖNERİ: 16 (default) → %%95 hedef, 8-16GB RAM güvenli · "
                             "32 → %%98 hedef, 16GB+ RAM (büyük SPA/webpack monolit) · "
                             "64 → %%99+ hedef, 32GB+ RAM (legacy tek-bundle uygulama) · "
                             "128 → deneysel (tek büyük dosya odaklı, --threads 4-8 düşür). "
                             "TETIKLE: raporda 'js_finding=warning|truncated' görünürse artır. "
                             "BELLEK RISKI: RAM ~ cap x 3x x --threads. Ör. 32MB x 3 x 20 = ~2GB spike. "
                             "0 = default (16MB) kullan.",
                             "MAX read size per JS (decompressed content, MB). Default: 16. "
                             "Cap applies to decompressed size (brotli/gzip expand 3-4x). "
                             "GUIDE: 16 (default) → %%95 of targets, 8-16GB RAM safe · "
                             "32 → %%98 of targets, 16GB+ RAM (large SPA/webpack monolith) · "
                             "64 → %%99+ of targets, 32GB+ RAM (legacy single-bundle app) · "
                             "128 → experimental (single huge file, lower --threads to 4-8). "
                             "TRIGGER: raise if the report shows 'js_finding=warning|truncated'. "
                             "MEMORY RISK: RAM ~ cap x 3x x --threads. E.g. 32MB x 3 x 20 = ~2GB spike. "
                             "0 = use default (16MB)."))
    g_js.add_argument("--perm-max", type=int, default=0, metavar="N",
                      help=t("Permutation engine AZAMİ aday sayısı. Vars: 0 = otomatik "
                             "(<20 sub=1500, <100=2500, <300=4000, 300+=5000). "
                             "Manuel override: 500-5000 aralığında. Yüksek = daha çok DNS istek, "
                             "daha çok kapsama; --threads ile DNS rate ayarla. "
                             "0=otomatik önerilir (hedef boyutuna göre dengeli)",
                             "MAX candidates for the permutation engine. Default: 0 = auto "
                             "(<20 sub=1500, <100=2500, <300=4000, 300+=5000). "
                             "Manual override: 500-5000. Higher = more DNS requests, "
                             "more coverage; tune DNS rate with --threads. "
                             "0=auto recommended (balanced by target size)"))
    g_js.add_argument("--deep-js", action="store_true",
                      help=t("Deep JS endpoint discovery: jsanalyzer'in regex ile YAKALAYAMADIGI "
                             "framework-specific pattern'leri tespit et (Vue store convention, "
                             "template literal, variable concat, PascalCase route). Kullanici "
                             "manuel review yapar — high/medium/low confidence. "
                             "Onkosul: --js (JS analizi once calismali). "
                             "Ipucu: --xtool jsluice ile birlikte kullan (karma cikti: AST + heuristic)",
                             "Deep JS endpoint discovery: detect framework-specific patterns that "
                             "jsanalyzer's regex CANNOT catch (Vue store convention, "
                             "template literal, variable concat, PascalCase route). The user "
                             "reviews manually — high/medium/low confidence. "
                             "Prerequisite: --js (JS analysis must run first). "
                             "Tip: use with --xtool jsluice (hybrid output: AST + heuristic)"))
    g_js.add_argument("--deep-js-max", type=int, default=0, metavar="N",
                      help=t("Deep JS discovery azami aday sayisi (0 = sinirsiz). "
                             "Rapor kalabaligini onlemek icin cap: 200-500 yeterli. Vars: 0",
                             "Max candidates for deep JS discovery (0 = unlimited). "
                             "Cap to avoid report clutter: 200-500 is enough. Default: 0"))
    g_js.add_argument("--deep-js-verify", action="store_true",
                      help=t("Deep JS CANLI-DOGRULAMA: deep_js/jsluice'in bulduğu baseURL gerektiren "
                             "belirsiz endpoint'leri (pascal_route, relative_base) JS'ten cikarilan "
                             "GERCEK baseURL'lerle (/api/proxy) birlestirip canli-dogrular. Ana "
                             "verifier naive prefix (/api,/v1) kacirir; bu modul dogru prefix'i kullanir "
                             "(FP/FN yok, baseline korumali). Onkosul: --deep-js. Ekstra probe uretir (opt-in).",
                             "Deep JS LIVE-VERIFICATION: combine the ambiguous baseURL-dependent endpoints "
                             "(pascal_route, relative_base) found by deep_js/jsluice with the REAL baseURLs "
                             "extracted from JS (/api/proxy) and live-verify them. The main verifier misses "
                             "naive prefixes (/api,/v1); this module uses the correct prefix "
                             "(no FP/FN, baseline-protected). Prerequisite: --deep-js. Produces extra probes (opt-in)."))
    g_js.add_argument("--deep-js-verify-max", type=int, default=2000, metavar="N",
                      help=t("Deep JS verify azami toplam probe sayisi (volume korumasi). "
                             "Vars: 2000. 0 = SINIRSIZ (rate-limit riski). deep_js_verify ve reconstruct icin ayri ayri gecerli.",
                             "Max total probes for deep JS verify (volume guard). "
                             "Default: 2000. 0 = UNLIMITED (rate-limit risk). Applies to deep_js_verify and reconstruct separately."))
    g_js.add_argument("--js-only", action="store_true",
                      help=t("SADECE JS analizi modu: normal akış çalışır (pasif kaynaklar + subdomain "
                             "enum + crawler'lar katana/hakrawler/gau + historical) ama YALNIZCA JS'le "
                             "ilgili fazlar. Zafiyet/ağır modüller ATLANIR (OOB/discovery/CORS/GraphQL/"
                             "cloud/bypass/origin/takeover/exposure/cachetest/supplychain/dnsintel). "
                             "--js otomatik açılır. JS analizi + endpoint doğrulama aynen çalışır.",
                             "JS-ONLY analysis mode: the normal flow runs (passive sources + subdomain "
                             "enum + crawlers katana/hakrawler/gau + historical) but ONLY the JS-related "
                             "phases. Vuln/heavy modules are SKIPPED (OOB/discovery/CORS/GraphQL/"
                             "cloud/bypass/origin/takeover/exposure/cachetest/supplychain/dnsintel). "
                             "--js is auto-enabled. JS analysis + endpoint verification work as usual."))
    g_js.add_argument("--js-urls", metavar="FILE", default=None,
                      help=t("JS URL listesi dosyası (her satır bir URL — ör. tool'un _js_files.txt "
                             "çıktısı) → crawl/pasif/xtool ATLANIR, verilen JS URL'leri doğrudan "
                             "datastore'a beslenip analiz + doğrulanır. --js-only ima eder. NOT: URL'ler "
                             "hedef domain (-d) veya subdomain'i olmalı (jsanalyzer host filtresi); "
                             "farklı domain'lerin JS'i için o domain'i -d ver. js-scope otomatik 'all'.",
                             "JS URL list file (one URL per line — e.g. the tool's _js_files.txt "
                             "output) → crawl/passive/xtool are SKIPPED, the given JS URLs are fed "
                             "directly into the datastore and analyzed + verified. Implies --js-only. NOTE: URLs "
                             "must be the target domain (-d) or its subdomain (jsanalyzer host filter); "
                             "for another domain's JS pass that domain as -d. js-scope auto 'all'."))
    g_js.add_argument("--js-har", metavar="FILE", default=None,
                      help=t("Tarayıcı HAR dosyası (DevTools 'Save all as HAR with content' / Burp / ZAP / "
                             "mitmproxy) → CF/WAF-korumalı hedefte tarayıcıda yakalanmış (challenge-geçkin) "
                             "JS GÖVDELERİ offline analiz edilir (AĞA ÇIKMAZ → CF blok yok). --js-urls'ten "
                             "üstün: URL değil İÇERİK beslenir. Sadece scope-içi GET+200 JS alınır "
                             "(base64/HTML-zehir/boş-gövde reddi). crawl/pasif/xtool/map-guess KAPALI, "
                             "source-map/lazy-chunk miss'te ağa çıkılmaz. --js-only ima eder. "
                             "DAHA FAZLA kapsam için: --js-har-fetch (nested JS ağdan) / --js-har-verify (doğrula).",
                             "Browser HAR file (DevTools 'Save all as HAR with content' / Burp / ZAP / "
                             "mitmproxy) → on a CF/WAF-protected target the JS BODIES captured in the browser "
                             "(challenge-passed) are analyzed offline (NO NETWORK → no CF block). Better than "
                             "--js-urls: CONTENT is fed, not URLs. Only in-scope GET+200 JS is taken "
                             "(base64/HTML-poison/empty-body rejected). crawl/passive/xtool/map-guess OFF, "
                             "no network on source-map/lazy-chunk miss. Implies --js-only. "
                             "For MORE coverage: --js-har-fetch (nested JS from network) / --js-har-verify (verify)."))
    g_js.add_argument("--js-har-fetch", action="store_true", default=False,
                      help=t("--js-har ile: HAR'daki JS'lerin REFERANS verdiği nested/lazy-chunk JS'leri AĞDAN "
                             "çek (statik JS genelde CF-challenge'sız) → iç-içe zincir tüm JS ağacını açar. "
                             "HAR'daki CF-bloklu JS'ler yine offline (store'dan) okunur. Güvenlik: HTML/SPA-fallback "
                             "reddi + derinlik=4 + kısa-timeout + HTML crawl YOK. Endpoint VERIFY YAPILMAZ "
                             "(sadece aday) — doğrulamak için +--js-har-verify.",
                             "With --js-har: fetch the nested/lazy-chunk JS REFERENCED by the HAR's JS FROM THE "
                             "NETWORK (static JS is usually CF-challenge-free) → unfolds the whole nested JS tree. "
                             "CF-blocked JS in the HAR is still read offline (from store). Safety: HTML/SPA-fallback "
                             "rejection + depth=4 + short-timeout + NO HTML crawl. Endpoints are NOT VERIFIED "
                             "(candidates only) — to verify add --js-har-verify."))
    g_js.add_argument("--js-har-verify", action="store_true", default=False,
                      help=t("--js-har-fetch üstüne: çıkarılan endpoint'leri de AĞDAN canlı-doğrula (normal "
                             "akışın birebir aynısı; erişilebilir host'larda 200/401/403 bulunur, CF-bloklu'lar "
                             "'WAF-bloklu' listesinde). --js-har-fetch'i otomatik açar.",
                             "On top of --js-har-fetch: also live-verify the extracted endpoints FROM THE NETWORK "
                             "(identical to the normal flow; 200/401/403 found on reachable hosts, CF-blocked ones "
                             "in the 'WAF-blocked' list). Auto-enables --js-har-fetch."))

    g_active = p.add_argument_group(t("AKTİF / ZAFİYET","ACTIVE / VULN"))
    g_active.add_argument("--no-takeover", action="store_true",
                          help=t("Subdomain takeover kontrolünü ATLA. Varsayılan: açık "
                                 "(CNAME + parmak izi, FP'siz; dead sublardan takeover adayı bulur)",
                                 "SKIP the subdomain takeover check. Default: on "
                                 "(CNAME + fingerprint, FP-free; finds takeover candidates from dead subs)"))
    g_active.add_argument("--no-dnsintel", action="store_true",
                          help=t("DNS TXT/SPF/DMARC istihbaratını ATLA. Varsayılan: açık "
                                 "(SaaS parmak izi + takeover yüzeyi + spoofing; pasif, FP-güvenli)",
                                 "SKIP DNS TXT/SPF/DMARC intelligence. Default: on "
                                 "(SaaS fingerprint + takeover surface + spoofing; passive, FP-safe)"))
    g_active.add_argument("--no-expose", action="store_true",
                          help=t("Hassas dosya ifşası kontrolünü ATLA (.git/.env/.aws vb.). "
                                 "Varsayılan: açık (içerik-doğrulamalı, FP'siz; canlı hostlarda çalışır)",
                                 "SKIP the sensitive-file exposure check (.git/.env/.aws etc.). "
                                 "Default: on (content-verified, FP-free; runs on live hosts)"))
    g_active.add_argument("--no-cors", action="store_true",
                          help=t("CORS yanlış yapılandırma kontrolünü ATLA. Varsayılan: açık "
                                 "(yansıtmalı Origin testi, FP'siz; canlı hostlarda çalışır)",
                                 "SKIP the CORS misconfiguration check. Default: on "
                                 "(reflective Origin test, FP-free; runs on live hosts)"))
    g_active.add_argument("--oob", action="store_true",
                          help=t("Blind SSRF (OOB) tespiti: SSRF-eğilimli parametrelere interactsh "
                                 "callback host'u enjekte eder. Callback gelirse = KESİN kanıt (FP yok). "
                                 "OAST sunucusuna ağ + ~25sn bekleme gerektirir. Varsayılan: kapalı.",
                                 "Blind SSRF (OOB) detection: injects an interactsh callback host into "
                                 "SSRF-prone parameters. A callback = DEFINITIVE proof (no FP). "
                                 "Requires network to the OAST server + ~25s wait. Default: off."))
    g_active.add_argument("--discover", action="store_true",
                          help=t("Akıllı içerik keşfi: efektif-teknoloji (cookie/JS/header) + JS-prefix "
                                 "bazlı wordlist, soft-404 baseline ile FP'siz. Varsayılan: kapalı.",
                                 "Smart content discovery: effective-technology (cookie/JS/header) + JS-prefix "
                                 "based wordlist, FP-free with a soft-404 baseline. Default: off."))
    g_active.add_argument("--bypass", action="store_true",
                          help=t("403/401 Bypass: discovery'de erişimi engellenen HASSAS dosyalarda "
                                 "(.env/.git/config vb.) path+header hileleri dener. SIFIR-FP: içerik-imza "
                                 "+ kalibrasyon çift doğrulama. --discover gerektirir. Varsayılan: kapalı.",
                                 "403/401 Bypass: on SENSITIVE files blocked during discovery "
                                 "(.env/.git/config etc.) tries path+header tricks. ZERO-FP: content-signature "
                                 "+ calibration double-check. Requires --discover. Default: off."))
    g_active.add_argument("--cloud", action="store_true",
                          help=t("Cloud bucket keşfi (S3/GCS/Azure): hedef adından bucket adayları "
                                 "üretip KANIT-TABANLI kontrol eder (public listing / AccessDenied). "
                                 "Salt-okuma, FP'siz. Varsayılan: kapalı.",
                                 "Cloud bucket discovery (S3/GCS/Azure): generates bucket candidates "
                                 "from the target name and checks them EVIDENCE-BASED (public listing / "
                                 "AccessDenied). Read-only, FP-free. Default: off."))
    g_active.add_argument("--origin", action="store_true",
                          help=t("Origin IP keşfi (CDN/WAF bypass): CDN arkasındaki HER host'un (en çok 30) gerçek "
                                 "sunucusunu arar. Adaylar: DNS geçmişi (anahtarsız: mnemonic, robtex), sertifika "
                                 "taramaları, MX/SPF, CDN'siz subdomain'ler, bulunan sunucuların komşuları; "
                                 "anahtarla: SecurityTrails, Shodan, Censys, FOFA... Sunucu, CDN'in gösterdiği "
                                 "sayfanın aynısını veriyorsa DOĞRULANDI. Yalnız CDN'e açık sunucu buradan "
                                 "kanıtlanamaz, eski adresi ayrıca yazılır. Anahtarlar: origin_keys.conf. Varsayılan: kapalı.",
                                 "Origin IP discovery (CDN/WAF bypass): looks for the real server of EVERY host behind "
                                 "a CDN (up to 30). Candidates: DNS history (no key: mnemonic, robtex), certificate "
                                 "scans, MX/SPF, subdomains without CDN, neighbours of found servers; with a key: "
                                 "SecurityTrails, Shodan, Censys, FOFA... CONFIRMED means that the server sends the same "
                                 "page as the CDN. A server that is open to the CDN only cannot be proven from here; its "
                                 "old address is listed separately. Keys: origin_keys.conf. Default: off."))
    g_active.add_argument("-ov", "--origin-verbose", action="store_true",
                          help=t("Origin keşfini ADIM ADIM göster (gidişat): fingerprint, her kaynak, "
                                 "her aday IP ve skoru, CDN elemesi. --origin'i otomatik açar.",
                                 "Show origin discovery STEP BY STEP (progress): fingerprint, each "
                                 "source, each candidate IP and its score, CDN filtering. Auto-enables "
                                 "--origin."))
    g_active.add_argument("--origin-hosts", type=int, default=30, metavar="N",
                          help=t("Origin'i aranacak, CDN arkasındaki en fazla host sayısı (apex ve www önce, sonra canlı "
                                 "subdomain'ler). Varsayılan: 30.",
                                 "Largest number of hosts behind a CDN whose origin is searched (apex and www first, then "
                                 "living subdomains). Default: 30."))
    g_active.add_argument("--no-asn-scan", action="store_true",
                          help=t("Origin keşfinde ASN/komşu /24 taramasını KAPAT. Varsayılan: açık "
                                 "(org'un IP bloğunu + bulunan origin'lerin /24 komşularını tarar — "
                                 "DNS'te görünmeyen origin'i bulur, ama daha çok istek atar).",
                                 "Disable ASN/neighbor /24 scanning in origin discovery. Default: on "
                                 "(scans the org's IP block + /24 neighbors of found origins — finds "
                                 "origins not visible in DNS, but sends more requests)."))
    g_active.add_argument("--oob-server", metavar="DOMAIN", default=None,
                          help=t("Self-host OAST/interactsh sunucu domain'i (gizlilik/güvenlik için). "
                                 "Belirtilmezse public interactsh (oast.fun vb.) kullanılır.",
                                 "Self-hosted OAST/interactsh server domain (for privacy/security). "
                                 "If omitted, public interactsh (oast.fun etc.) is used."))
    g_active.add_argument("--no-graphql", action="store_true",
                          help=t("GraphQL introspection kontrolünü ATLA. Varsayılan: açık "
                                 "(şema doğrulamalı, FP'siz; canlı hostlarda çalışır)",
                                 "SKIP the GraphQL introspection check. Default: on "
                                 "(schema-verified, FP-free; runs on live hosts)"))
    g_active.add_argument("--no-apispec", action="store_true",
                          help=t("OpenAPI/Swagger spec + OIDC/.well-known parse'ını ATLA. Varsayılan: açık "
                                 "(spec'ten dokümante endpoint + OIDC kimlik yüzeyi; içerik-doğrulamalı, FP'siz)",
                                 "SKIP OpenAPI/Swagger spec + OIDC/.well-known parsing. Default: on "
                                 "(documented endpoints from the spec + OIDC identity surface; content-verified, FP-free)"))
    g_active.add_argument("--nuclei-severity", default="medium,high,critical", metavar=t("LİSTE", "LIST"),
                          help=t("nuclei severity filtresi (ör. low,medium,high,critical). "
                                 "Vars: medium,high,critical",
                                 "nuclei severity filter (e.g. low,medium,high,critical). "
                                 "Default: medium,high,critical"))
    g_active.add_argument("--supplychain", action="store_true",
                          help=t("Supply Chain (tedarik zinciri) analizi: JS bundle'larından TÜM "
                                 "bağımlılıkları (npm paketleri, harici script'ler, CDN'ler) çıkarır "
                                 "ve risk sınıflandırır → 🔴 sahipsiz paket (dependency confusion/RCE), "
                                 "🟡 SRI eksik / typosquat, 🟢 güvenli. npm registry'de doğrular (sıfır-FP). "
                                 "JS analiziyle (--js) birlikte kullanılması önerilir. Varsayılan: kapalı.",
                                 "Supply Chain analysis: extracts ALL dependencies (npm packages, "
                                 "external scripts, CDNs) from JS bundles and classifies risk → 🔴 unclaimed "
                                 "package (dependency confusion/RCE), 🟡 missing SRI / typosquat, 🟢 safe. "
                                 "Verifies against npm registry (zero-FP). Best used with --js. Default: off."))
    g_active.add_argument("--no-supplychain-network", action="store_true",
                          help=t("Supply chain'de ağ doğrulamasını KAPAT (sadece bağımlılık envanteri "
                                 "çıkar, npm/CDN sorgusu yapma).",
                                 "Disable network verification in supply chain (inventory only, no "
                                 "npm/CDN queries)."))
    g_active.add_argument("--cachetest", action="store_true",
                          help=t("Web Cache Deception + Cache Poisoning tespiti (niş, yüksek etki): "
                                 "keşfedilen dinamik URL'lere path-confusion varyantları (.css/;/%%0A) "
                                 "dener → 🔴 kişisel yanıt cache'leniyor (WCD), 🟡 unkeyed header yansıması "
                                 "(poisoning). GÜVENLİ: sadece GET + cache-buster (prod cache zehirlenmez). "
                                 "--js/crawl ile URL toplandıktan sonra önerilir. Varsayılan: kapalı.",
                                 "Web Cache Deception + Cache Poisoning detection (niche, high impact): "
                                 "probes discovered dynamic URLs with path-confusion variants (.css/;/%%0A) "
                                 "→ 🔴 personal response cached (WCD), 🟡 unkeyed header reflection "
                                 "(poisoning). SAFE: GET + cache-buster only (never poisons prod cache). "
                                 "Best after --js/crawl. Default: off."))
    g_active.add_argument("--historical", action="store_true",
                          help=t("Historical URL Mining: Wayback/OTX/urlscan arşivlerinden domainin "
                                 "GEÇMİŞ URL'lerini çeker → unutulmuş endpoint'leri ve eski parametreleri "
                                 "bulur (bug bounty'de en verimli saldırı yüzeyi). Parametreleri+URL'leri "
                                 "analize besler, ilginç endpoint'lerin HÂLÂ CANLI olup olmadığını "
                                 "kontrol eder. Ücretsiz (key gerekmez). Varsayılan: kapalı.",
                                 "Historical URL Mining: pulls the domain's PAST URLs from Wayback/OTX/"
                                 "urlscan archives → finds forgotten endpoints and old parameters (the "
                                 "richest attack surface in bug bounty). Feeds parameters+URLs into "
                                 "analysis, checks whether interesting endpoints are STILL ALIVE. Free "
                                 "(no key). Default: off."))
    g_active.add_argument("--no-historical-live", action="store_true",
                          help=t("Historical mining'de canlılık kontrolünü KAPAT (sadece pasif toplama, "
                                 "istek atma).",
                                 "Disable liveness checking in historical mining (passive collection "
                                 "only, no requests)."))
    g_active.add_argument("-vak", "--verify-api-keys", action="store_true",
                          help=t("Tarama başında API key'lerinin GEÇERLİ olup olmadığını kontrol et "
                                 "(Shodan/SecurityTrails/GitHub/Chaos/Censys). Geçersiz/süresi dolmuş/"
                                 "kotası bitmiş key'leri gösterir → yenilemen gerekenleri hemen görürsün.",
                                 "Check whether API keys are VALID at scan start (Shodan/SecurityTrails/"
                                 "GitHub/Chaos/Censys). Shows invalid/expired/quota-exceeded keys → you "
                                 "immediately see which ones need renewal."))
    g_active.add_argument("--verify-secrets", action="store_true",
                          help=t("Bulunan API key/token'ları read-only doğrular (canlı mı?). "
                                 "Key'i provider'a gönderir — SADECE yetkili scope'ta kullan",
                                 "Read-only verification of found API keys/tokens (are they live?). "
                                 "Sends the key to the provider — use ONLY within authorized scope"))

    g_perf = p.add_argument_group(t("ZAMAN / BELLEK / GÜVENİLİRLİK","TIME / MEMORY / RELIABILITY"))
    g_perf.add_argument("--patient", action="store_true",
                        help=t("Sabırlı mod: tüm araç timeout'larını 4x uzatır (çok subdomain'li "
                               "hedeflerde timeout yememek için kısayol)",
                               "Patient mode: extends all tool timeouts 4x (a shortcut to avoid "
                               "timeouts on targets with many subdomains)"))
    g_perf.add_argument("--tool-timeout-mult", type=float, default=1.0, metavar=t("KAT", "MULT"),
                        help=t("Araç timeout'larını bu kat uzat (ör. 3 = 3 kat). Vars: 1.0",
                               "Extend tool timeouts by this factor (e.g. 3 = 3x). Default: 1.0"))
    g_perf.add_argument("--no-tool-timeout", action="store_true",
                        help=t("Araçlara süre sınırı KOYMA — bitene kadar çalışsınlar "
                               "(hiçbir şey yarıda kesilmez, ama uzun sürebilir)",
                               "Do NOT set a time limit on tools — let them run to completion "
                               "(nothing is cut off, but it may take long)"))
    g_perf.add_argument("--tool-max-output-mb", type=int, default=0, metavar="MB",
                        help=t("Araç başına SERT çıktı kesme sınırı (MB). 0=KAPALI (vars). "
                               "RAM zaten diske-akıtma ile sabit; sadece kontrolden çıkan "
                               "aracı durdurmak istersen ver (ör. 512)",
                               "HARD output cut-off limit per tool (MB). 0=OFF (default). "
                               "RAM is already bounded by disk-streaming; set this only if you want "
                               "to stop a runaway tool (e.g. 512)"))
    g_perf.add_argument("--timeout-read", type=int, default=45, metavar=t("SN", "SEC"),
                        help=t("Pasif kaynak/HTTP okuma timeout'u (saniye). Vars: 45",
                               "Passive source/HTTP read timeout (seconds). Default: 45"))
    g_perf.add_argument("--retry", type=int, default=4, metavar="N",
                        help=t("Pasif kaynak retry sayısı. Vars: 4",
                               "Passive source retry count. Default: 4"))
    g_perf.add_argument("--threads", type=int, default=20, metavar="N",
                        help=t("Probe/analiz thread sayısı. Vars: 20",
                               "Probe/analysis thread count. Default: 20"))

    g_net = p.add_argument_group(t("AĞ / GÜVENLİK","NETWORK / SECURITY"))
    g_net.add_argument("--insecure", action="store_true",
                       help=t("SSL sertifika doğrulamasını kapat (self-signed hedefler için)",
                              "Disable SSL certificate verification (for self-signed targets)"))
    g_net.add_argument("--random-agent", action="store_true",
                       help=t("Rastgele gerçekçi tarayıcı User-Agent kullan (bot UA yerine). "
                              "Çalıştırma başında bir kez seçilir, tutarlı kalır → analiz bozulmaz. "
                              "WAF/CF engellerini azaltmaya yardımcı olur.",
                              "Use a random realistic browser User-Agent (instead of a bot UA). "
                              "Picked once at startup and kept consistent → analysis stays intact. "
                              "Helps reduce WAF/CF blocks."))
    g_net.add_argument("-H", "--header", action="append", default=[], metavar=t("'Ad: Değer'", "'Name: Value'"),
                       help=t("Authenticated-scan header'ı (tekrarlanabilir). Oturum token'ı ile "
                              "login-arkası saldırı yüzeyi taranır (dashboard/rol-bazlı JS/iç API'ler). "
                              "GÜVENLİK: yalnızca hedef apex + subdomain'lerine gönderilir (3.parti "
                              "host'lara ASLA → token sızmaz). Örn: -H 'Authorization: Bearer eyJ...'",
                              "Authenticated-scan header (repeatable). With a session token it scans the "
                              "post-login attack surface (dashboards/role-based JS/internal APIs). "
                              "SECURITY: sent ONLY to the target apex + subdomains (NEVER to third-party "
                              "hosts → token does not leak). E.g. -H 'Authorization: Bearer eyJ...'"))
    g_net.add_argument("--cookie", default=None, metavar=t("ÇEREZ", "COOKIE"),
                       help=t("Authenticated-scan çerezi (Cookie header kısayolu). Örn: "
                              "--cookie 'session=abc; token=xyz'. -H gibi yalnızca hedef "
                              "apex+subdomain'lerine gider (scope-kapılı, 3.partiye sızmaz).",
                              "Authenticated-scan cookie (Cookie header shortcut). E.g. "
                              "--cookie 'session=abc; token=xyz'. Like -H, sent only to the target "
                              "apex+subdomains (scope-gated, does not leak to third parties)."))
    g_net.add_argument("--cf-browser", action="store_true",
                       help=t("Cloudflare onay kutusu çıkaran sitelerde: görünür bir Chrome penceresi açılır, kutuyu SEN işaretlersin, tarama "
                              "o oturumun çereziyle (yalnızca cf_clearance) devam eder. Çerez ortada biterse pencere yeniden açılır ve bekleyen "
                              "istekler tekrar gönderilir. Kutuyu script çözmez. Masaüstü ve Chrome/Chromium gerekir.",
                              "For sites where Cloudflare asks to tick a box: a visible Chrome window opens, YOU tick the box, the scan goes on "
                              "with the cookie of that visit (cf_clearance only). When it ends, the window opens again and the waiting requests "
                              "are repeated. The script does not solve anything. Needs a desktop and Chrome/Chromium."))
    g_net.add_argument("--cf-wait", type=float, default=None, metavar=t("DAKİKA", "MINUTES"),
                       help=t("--cf-browser: kutuyu işaretlemen için en fazla kaç dakika beklensin (varsayılan 5; 0.5 = 30 sn; 0 = sınırsız). "
                              "Süre dolarsa tarama devam eder, pencere açık kalır. Tek başına verilirse --cf-browser'ı da açar.",
                              "--cf-browser: how many minutes to wait for you at most (default 5; 0.5 = 30 s; 0 = no limit). After that the scan "
                              "goes on and the window stays open. Given alone it switches --cf-browser on."))
    g_net.add_argument("--headers-file", metavar=t("DOSYA", "FILE"), default=None,
                       help=t("Authenticated-scan header'larını DOSYADAN oku (çok header için pratik: "
                              "IP/API-key/özel header'lar). Her satır 'Ad: Değer' (curl/Burp formatı); "
                              "boş satır ve # ile başlayan yorumlar atlanır. -H / --cookie ile birleşir "
                              "(çakışırsa -H/--cookie kazanır). Scope-kapılı (3.partiye sızmaz).",
                              "Read authenticated-scan headers FROM A FILE (handy for many headers: "
                              "IP/API-key/custom headers). Each line 'Name: Value' (curl/Burp format); "
                              "blank lines and # comments are skipped. Merges with -H / --cookie "
                              "(on conflict -H/--cookie wins). Scope-gated (does not leak to third parties)."))

    g_api = p.add_argument_group(t("API ANAHTARLARI (opsiyonel)","API KEYS (optional)"))
    g_api.add_argument("--api-shodan", default=None, metavar="KEY", help="Shodan API key")
    g_api.add_argument("--api-st", default=None, metavar="KEY", help="SecurityTrails API key")
    g_api.add_argument("--api-chaos", default=None, metavar="KEY",
                       help="Chaos (ProjectDiscovery) API key")
    g_api.add_argument("--api-github", default=None, metavar="TOKEN", help="GitHub token")

    g_out = p.add_argument_group(t("ÇIKTI","OUTPUT"))
    g_out.add_argument("--output", default=None, metavar=t("DİZİN", "DIR"),
                       help=t("Çıktı klasörü. Vars: ./outputs/",
                              "Output folder. Default: ./outputs/"))
    return p

def _xlat_src_err(err):
    return {
        "ulaşılamadı": t("ulaşılamadı", "unreachable"),
        "ulaşılamadı veya geçersiz key": t("ulaşılamadı / geçersiz key", "unreachable / invalid key"),
        "hata": t("hata", "error"),
        "API key yok": t("API key yok", "no API key"),
    }.get(err, err)


def run_passive_module(name, fn, domain, ds, progress, delay):
    progress.start(f"passive:{name}")
    try:
        result = fn(domain)
    except Exception as e:
        progress.finish(f"passive:{name}", "error", str(e))
        return
    status = result.get("status", "error")
    values = list(result.get("values", []))
    unsure = [h for h in result.get("unsure", []) if ds._host_in_scope(h)]
    if unsure:          # names from expired certificates: keep the ones that still exist in DNS
        from utils.dns_utils import existing_names
        progress.info(t(f"crt.sh: süresi dolmuş sertifikalardan {len(unsure)} ek ad DNS'te aranıyor",
                        f"crt.sh: checking {len(unsure)} extra names from expired certificates in DNS"))
        alive = existing_names(unsure, domain)
        values += alive
        _n = t(f"eski sertifika: {len(alive)}/{len(unsure)} tutuldu", f"expired certs: kept {len(alive)}/{len(unsure)}")
        result["note"] = ", ".join(x for x in (result.get("note"), _n) if x)
    if status == "error":

        err = result.get("error", "hata")
        soft = err in ("ulaşılamadı", "ulaşılamadı veya geçersiz key", "timeout",
                       "rate-limit", "rate-limited (429)")
        errd = _xlat_src_err(err)
        progress.finish(f"passive:{name}", "skipped" if soft else "error",
                        (t("atlandı", "skipped") + f" ({errd})") if soft else errd)
        return
    if status == "skipped":
        progress.finish(f"passive:{name}", "skipped", result.get("reason", ""))
        return
    if status == "empty" or not values:
        progress.finish(f"passive:{name}", "empty", t("sonuç yok", "no results"))
        return
    typed = split_typed(values)
    total = 0
    for dtype, vals in typed.items():
        if dtype in _STORE_TYPES:
            for v in vals:
                ds.add(dtype, v, name)
                total += 1
    note = result.get("note", "")
    progress.finish(f"passive:{name}", "ok",
                    f"{total} " + t("veri", "items") + (f" ({note})" if note else ""))
    if delay:
        import time; time.sleep(delay)

FAST_MODULES = ["crtsh", "hackertarget", "alienvault", "urlscan", "wayback"]
DEEP_MODULES = list(PASSIVE_MODULES.keys())

def main():
    import sys as _sys
    _t0 = time.time()
    _pre = "en"
    for _i, _a in enumerate(_sys.argv):
        if _a == "--lang" and _i + 1 < len(_sys.argv):
            _pre = _sys.argv[_i + 1]
        elif _a.startswith("--lang="):
            _pre = _a.split("=", 1)[1]
    from core.i18n import set_lang, t
    set_lang(_pre)

    if "-h" not in _sys.argv and "--help" not in _sys.argv:
        try:
            print_intro_banner()
        except Exception:
            pass

    if "--no-debug-log" not in _sys.argv:
        try:
            from core.logger import init_logging
            init_logging()
        except Exception:
            pass

    args = build_parser().parse_args()
    set_lang(args.lang)

    try:
        args.threads = max(1, min(int(args.threads), 200))
    except (TypeError, ValueError):
        args.threads = 20

    if args.bypass and not args.discover:
        args.discover = True
        print("\033[93m[i] " + t("--bypass, 403 hedeflerini bulmak icin --discover gerektirir → discovery otomatik acildi.",
                                  "--bypass needs --discover to find 403 targets → discovery auto-enabled.") + "\033[0m")
    if args.origin_verbose and not args.origin:
        args.origin = True
        print("\033[93m[i] " + t("-ov (origin verbose) → --origin otomatik acildi.",
                                  "-ov (origin verbose) → --origin auto-enabled.") + "\033[0m")
    if args.patient:
        args.tool_timeout_mult = max(args.tool_timeout_mult, 4.0)
    if args.no_tool_timeout:
        args.tool_timeout_mult = 0.0

    _js_har_mode = bool(args.js_har)

    _js_har_verify = bool(args.js_har_verify and _js_har_mode)
    _js_har_fetch = bool((args.js_har_fetch or _js_har_verify) and _js_har_mode)
    _js_urls_mode = bool(args.js_urls or _js_har_mode)
    _js_only_mode = bool(args.js_only or _js_urls_mode)

    if (args.js_har_fetch or args.js_har_verify) and not _js_har_mode:
        print("\033[93m" + t("[!] --js-har-fetch/--js-har-verify yoksayıldı — bunlar yalnız --js-har FILE ile çalışır.", "[!] --js-har-fetch/--js-har-verify ignored — these only work with --js-har FILE.") + "\033[0m")
    if args.js_har and args.js_urls:
        print("\033[93m" + t("[!] --js-har + --js-urls birlikte verildi — --js-har (gövdeli HAR) önceliklidir; "
              "--js-urls dosyası YOKSAYILIR. URL listesini ayrı çalıştır ya da sadece --js-har kullan.",
              "[!] --js-har + --js-urls given together — --js-har (HAR with bodies) takes precedence; "
              "the --js-urls file is IGNORED. Run the URL list separately or use only --js-har.") + "\033[0m")
    if _js_only_mode:
        args.js = True

        args.no_takeover = args.no_expose = args.no_cors = True
        args.no_graphql = args.no_dnsintel = args.no_apispec = True
        args.oob = args.discover = args.cloud = args.bypass = args.origin = False
        args.supplychain = args.cachetest = False

        _js_scope_explicit = any(_a == "--js-scope" or _a.startswith("--js-scope=")
                                 for _a in sys.argv[1:])
        if not _js_scope_explicit and args.js_scope == "apex":
            args.js_scope = "all"
        if _js_urls_mode:
            args.historical = False
        _mode_lbl = "--js-har" if _js_har_mode else ("--js-urls" if args.js_urls else "--js-only")
        print("\033[96m[i] " + _mode_lbl + ": " + t(
              "SADECE JS analizi modu — zafiyet modülleri atlanacak "
              "(OOB/discovery/CORS/GraphQL/cloud/bypass/origin/takeover/exposure/cachetest/"
              "supplychain/dnsintel). JS analizi + endpoint doğrulama normal çalışır.",
              "JS-ONLY analysis mode — vulnerability modules are skipped "
              "(OOB/discovery/CORS/GraphQL/cloud/bypass/origin/takeover/exposure/cachetest/"
              "supplychain/dnsintel). JS analysis + endpoint verification run normally.")
              + ("" if not _js_urls_mode else t(
                 " Pasif/subdomain/crawler fazları da atlanacak (JS URL'leri dosyadan).",
                 " Passive/subdomain/crawler phases are also skipped (JS URLs from file)."))
              + "\033[0m")

    domain = re.sub(r"^https?://", "", args.domain.strip())
    domain = domain.split("/")[0].strip().lower().rstrip(".")
    if not re.match(r"^[a-z0-9]([a-z0-9\-\.]*[a-z0-9])?$", domain) or "." not in domain:
        print("\033[91m[!] " + t(f"Geçersiz domain: {domain!r}", f"Invalid domain: {domain!r}") + "\033[0m")
        sys.exit(1)

    if args.insecure:
        set_insecure(True)
    if args.random_agent:
        from core.http_client import set_random_agent
        import utils.dns_utils as _du
        import modules.active.analyzer as _an
        ua = set_random_agent(True)
        _du.PROBE_UA = ua
        _an.PROBE_UA = ua

    http_configure(timeout=args.timeout_read, retries=args.retry,
                   min_host_interval=0.5 if args.parallel else 0.0)

    if args.resolve:
        from core.http_client import set_resolve_override as _sro
        import ipaddress as _ipa
        _rn = 0
        for _spec in args.resolve:
            if not _spec or ":" not in _spec:
                print("\033[93m[!] " + t(f"--resolve '{_spec}' geçersiz (HOST:IP beklenir) → atlandı", f"--resolve '{_spec}' invalid (expected HOST:IP) → skipped") + "\033[0m")
                continue
            _rh, _rip = _spec.rsplit(":", 1)
            _rh = _rh.strip(); _rip = _rip.strip()
            try:
                _ipa.ip_address(_rip)
            except ValueError:
                print("\033[93m[!] " + t(f"--resolve '{_spec}': '{_rip}' geçerli IP değil → atlandı (IPv4 bekleniyor)",
                      f"--resolve '{_spec}': '{_rip}' is not a valid IP → skipped (IPv4 expected)") + "\033[0m")
                continue
            if _sro(_rh, _rip):
                _rn += 1
                print("\033[96m[+] " + t(f"--resolve: {_rh} → {_rip} (origin'e pinlendi)", f"--resolve: {_rh} → {_rip} (pinned to origin)") + "\033[0m")
        if _rn:
            print("\033[96m[+] " + t(f"{_rn} host origin IP'ye pinlendi — Python HTTP katmanı CF yerine origin'e gidecek. (Harici crawler katana/httpx için /etc/hosts gerekir.)",
                  f"{_rn} host(s) pinned to origin IP — the Python HTTP layer will reach the origin instead of CF. (External crawlers katana/httpx need /etc/hosts.)") + "\033[0m")
            if not args.insecure:
                print("\033[93m[!] " + t(
                      "--resolve kullanıyorsun ama --insecure YOK: origin cert'i genelde public "
                      "doğrulanmaz (CF Origin CA / eşleşmeyen cert) → TLS doğrulaması takılır, içerik "
                      "ÇEKİLEMEZ. Origin'e doğrudan bağlanırken '--insecure' EKLE.",
                      "you are using --resolve but NOT --insecure: the origin cert is usually not publicly "
                      "trusted (CF Origin CA / mismatched cert) → TLS verification fails and content "
                      "CANNOT be fetched. Add '--insecure' when connecting directly to the origin.") + "\033[0m")

    exclude = {t.strip() for t in args.exclude.split(",") if t.strip()}
    if args.xtool.strip().lower() == "all":
        xtools_req = sorted(ALLOWED_XTOOLS - exclude)
    elif not args.xtool.strip():
        xtools_req = []
    else:
        xtools_req = [t.strip() for t in args.xtool.split(",") if t.strip()]
    available_xtools = [t for t in xtools_req if tool_exists(t)]

    if args.js_only and not _js_urls_mode and not available_xtools:
        print("\033[93m[i] " + t(
              "--js-only: hiç dış crawler yok (--xtool boş) → JS keşfi yalnızca pasif "
              "kaynaklar + ana sayfa taramasıyla sınırlı. Subdomain/SPA JS'i için: "
              "--xtool all (veya katana,hakrawler,gau,subfinder,httpx).",
              "--js-only: no external crawler (--xtool empty) → JS discovery is limited to passive "
              "sources + homepage scan only. For subdomain/SPA JS use: "
              "--xtool all (or katana,hakrawler,gau,subfinder,httpx).") + "\033[0m")

    from core import checkpoint as _ckpt_mod
    def _gf(_n):
        return getattr(args, _n, False)

    _resume_flags = {_k: _gf(_k) for _k in (
        "mode", "xtool", "exclude", "scope", "js", "js_scope", "js_urls", "js_har", "js_only",
        "js_har_fetch", "js_har_verify",

        "supplychain", "cachetest", "oob", "discover", "cloud", "bypass", "origin",
        "no_takeover", "no_expose", "no_cors", "no_graphql", "no_dnsintel", "no_apispec", "historical",

        "deep_js", "deep_js_verify", "js_max", "js_max_mb", "no_map_guess",
        "deep_js_verify_max",
        "deep_js_max", "js_html_max", "perm_max",

        "headless", "crawl_scope", "crawl_depth", "crawl_max", "katana_rate",
        "js_browser_dl", "crawl_mrs_mb",

        "nuclei_severity", "no_supplychain_network", "no_historical_live",
        "js_verify_max", "check_hosts", "verify_secrets", "crawl_batch")}
    # Whether there is a login or a key, not its value: a scan may go on with a new cookie after the old one expired.
    _resume_flags.update({_k: bool(_gf(_k)) for _k in (
        "cookie", "header", "headers_file", "api_shodan", "api_st", "api_chaos", "api_github")})
    _args_sig = _ckpt_mod.args_signature(domain, _resume_flags)
    _base_out = args.output or os.path.join(os.getcwd(), "outputs")
    _resume_dir = None
    if args.resume is not None:
        if args.resume == "__AUTO__":

            _resume_dir = _ckpt_mod.find_resumable(_base_out, domain, _args_sig)
            if not _resume_dir:
                print("\033[93m[i] " + t(
                    f"--resume: '{domain}' için AYNI argümanlarla yarım tarama yok → yeni (tam) tarama başlıyor. "
                    f"(Argümanları değiştirdiysen bu normaldir: yeni argümanlar sıfırdan tam çalışır.)",
                    f"--resume: no incomplete scan for '{domain}' with the SAME args → starting a new (full) scan. "
                    f"(If you changed arguments this is expected: new args run fully from scratch.)") + "\033[0m")
        else:
            if os.path.isdir(args.resume) and os.path.isfile(os.path.join(args.resume, "reconceptor.db")):
                _resume_dir = args.resume
            else:
                print("\033[91m[!] " + t(
                    f"--resume dizini geçersiz (dizin yok ya da reconceptor.db yok): {args.resume}",
                    f"--resume directory invalid (missing dir or reconceptor.db): {args.resume}") + "\033[0m")
                sys.exit(1)
    if _resume_dir:
        paths = reuse_output_dir(_resume_dir, domain)
    else:
        paths = create_output_dir(domain, args.output)
    prog = Progress()
    prog._start_time = _t0
    prog.info(t(f"Hedef  : {domain}", f"Target : {domain}"))
    prog.info(f"Mod    : {args.mode}" + (" + paralel" if args.parallel else ""))
    prog.info(t(f"Çıktı  : {paths['root']}", f"Output : {paths['root']}"))

    try:
        from core.http_client import (has_curl_cffi as _hcc, set_impersonate as _si,
                                       impersonation_active as _ia, get_default_headers as _gdh,
                                       parse_header_line as _phl)
        if _hcc() and not _ia():

            _user_ua = None
            try:
                for _h in (getattr(args, "header", None) or []):
                    _p = _phl(_h)
                    if _p and _p[0].lower() == "user-agent":
                        _user_ua = _p[1]
                if not _user_ua and getattr(args, "headers_file", None):
                    with open(args.headers_file, "r", encoding="utf-8", errors="replace") as _fh:
                        for _ln in _fh:
                            _ln = _ln.strip()
                            if _ln and not _ln.startswith("#"):
                                _p = _phl(_ln)
                                if _p and _p[0].lower() == "user-agent":
                                    _user_ua = _p[1]
            except Exception:
                _user_ua = None
            _ual = (_user_ua or _gdh().get("User-Agent", "") or "").lower()
            _tgt = ("firefox" if "firefox" in _ual else
                    "edge" if "edg" in _ual else
                    "safari" if ("safari" in _ual and "chrome" not in _ual) else "chrome")
            if _si(_tgt):
                prog.info(t(f"🎭 curl_cffi TLS impersonation AÇIK ({_tgt}, cookie'siz) → CF/WAF TLS katmanı "
                            "geçilir; JA3+UA'yı curl_cffi güncel+tutarlı yönetir, JS/endpoint içeriği daha çok çekilir",
                            f"🎭 curl_cffi TLS impersonation ON ({_tgt}, cookieless) → passes CF/WAF TLS layer; "
                            "curl_cffi manages current+consistent JA3+UA, fetches more JS/endpoint content"))
        elif not _hcc():
            prog.info(t("💡 curl_cffi kurulu değil → CF/WAF TLS-parmakizi bypass YOK (Python JA3 bot tanınır). "
                        "Daha çok JS/endpoint çekmek için: pip install curl_cffi",
                        "💡 curl_cffi not installed → no CF/WAF TLS-fingerprint bypass (Python JA3 flagged). "
                        "For more JS/endpoint content: pip install curl_cffi"))
    except Exception:
        pass

    try:
        from core.http_client import set_auth_headers as _sah, parse_header_line as _phl
        _auth_pairs = []

        if getattr(args, "headers_file", None):
            try:
                with open(args.headers_file, "r", encoding="utf-8", errors="replace") as _fh:
                    for _ln in _fh:
                        _ln = _ln.strip()
                        if not _ln or _ln.startswith("#"):
                            continue
                        _pf = _phl(_ln)
                        if _pf:
                            _auth_pairs.append(_pf)
                        else:
                            prog.info(t("⚠ headers-file geçersiz satır atlandı (biçim 'Ad: Değer')",
                                        "⚠ headers-file invalid line skipped (format 'Name: Value')"))
            except Exception as _e:
                prog.info(t(f"⚠ headers-file okunamadı ({args.headers_file}): {_e}",
                            f"⚠ headers-file unreadable ({args.headers_file}): {_e}"))
        for _h in (args.header or []):
            _pp = _phl(_h)
            if _pp:
                _auth_pairs.append(_pp)
            else:
                prog.info(t(f"⚠ Geçersiz -H atlandı (biçim 'Ad: Değer'): {_h!r}",
                            f"⚠ Invalid -H skipped (format 'Name: Value'): {_h!r}"))
        if args.cookie and args.cookie.strip():
            _auth_pairs.append(("Cookie", args.cookie.strip()))
        if _auth_pairs:
            _na = _sah(_auth_pairs, domain)
            if _na:
                prog.info(t(f"🔐 Authenticated-scan AÇIK ({_na} header) → yalnızca {domain} + subdomain'lerine "
                            "gönderilir (3.parti host'lara SIZMAZ). Login-arkası yüzey taranır → daha çok bulgu.",
                            f"🔐 Authenticated scan ON ({_na} header) → sent only to {domain} + its subdomains "
                            "(NEVER leaks to 3rd-party hosts). Post-login surface scanned → more findings."))
                prog.info(t("⚠ UYARI: authed probe'lar GET'tir; nadiren GET ile durum-değiştiren "
                            "(sil/güncelle) endpoint'ler tetiklenebilir. Yalnızca YETKİLİ testte kullan.",
                            "⚠ WARNING: authed probes are GET; rarely a state-changing (delete/update) "
                            "endpoint may trigger on GET. Use only in AUTHORIZED testing."))
    except Exception:
        pass

    if _js_har_mode and not _js_har_verify:
        prog.info(t("whois/RDAP → --js-har offline/fetch tier'da atlandı (ağ gerektirir; --js-har-verify)",
                    "whois/RDAP → skipped in --js-har offline/fetch tier (needs network; --js-har-verify)"))
    else:
        try:
            prog.section(t("Domain Bilgisi (whois/RDAP)", "Domain Info (whois/RDAP)"))
            from core.domain_info import get_domain_info, format_domain_info
            _lang = "en" if getattr(args, "lang", "tr") == "en" else "tr"
            _di = get_domain_info(domain)
            print(format_domain_info(_di, _lang), flush=True)
        except Exception as _e:
            prog.info(t(f"whois/RDAP alınamadı: {type(_e).__name__}",
                        f"whois/RDAP unavailable: {type(_e).__name__}"))

    from core.monitor import load_baseline

    if args.import_baseline:
        import os as _os
        from core.monitor import import_from_report, save_baseline
        if not _os.path.exists(args.import_baseline):
            prog.warn(t(f"⚠ --import-baseline: dosya yok ({args.import_baseline}) — atlanıyor",
                        f"⚠ --import-baseline: file not found ({args.import_baseline}) — skipping"))
        else:
            _imp = import_from_report(args.import_baseline)
            if _imp:
                save_baseline(paths["baseline"], _imp)
                _cats = [(len(_imp.get("subdomains", [])), "subdomain"),
                         (len(_imp.get("urls", [])), "URL"),
                         (len(_imp.get("parameters", [])), t("param", "param")),
                         (len(_imp.get("secrets", [])), "secret"),
                         (len(_imp.get("technologies", [])), t("teknoloji", "tech")),
                         (len(_imp.get("js_endpoints", [])), "JS-endpoint"),
                         (len(_imp.get("js_live", [])), t("JS-canlı", "JS-live")),
                         (len(_imp.get("takeovers", [])), "takeover"),
                         (len(_imp.get("sourcemaps", [])), "sourcemap")]
                _bd = ", ".join(f"{n} {lbl}" for n, lbl in _cats if n > 0)
                prog.info(t(f"\033[96m📥 BASELINE İÇE ALINDI: {args.import_baseline}\n"
                          f"      ({_bd}) → bu tarama DİFF modunda çalışacak.\033[0m",
                          f"\033[96m📥 BASELINE IMPORTED: {args.import_baseline}\n"
                          f"      ({_bd}) → this scan will run in DIFF mode.\033[0m"))
            else:
                prog.warn(t("⚠ --import-baseline: report.json okunamadı/bozuk — atlanıyor (normal tarama)",
                            "⚠ --import-baseline: could not read report.json — skipping (normal scan)"))

    baseline = None if args.fresh else load_baseline(paths["baseline"])

    if not baseline and not args.import_baseline and not args.fresh:
        from core.monitor import find_previous_report, import_from_report as _ifr, save_baseline as _sb
        _base_dir = os.path.dirname(paths["baseline"])
        _safe = domain.replace(".", "_").replace("/", "_")
        _prev = find_previous_report(_base_dir, _safe, exclude_dir=paths["root"])
        if _prev:
            _auto = _ifr(_prev)
            if _auto:
                _sb(paths["baseline"], _auto)
                prog.info(t(f"\033[96m🔁 Otomatik baseline: önceki tarama bulundu "
                          f"({os.path.basename(os.path.dirname(_prev))}) → diff modu.\033[0m",
                          f"\033[96m🔁 Auto baseline: previous scan found "
                          f"({os.path.basename(os.path.dirname(_prev))}) → diff mode.\033[0m"))
                baseline = load_baseline(paths["baseline"])
    if baseline:
        prog.info(t(f"\033[96m🔄 DİFF MODU: '{domain}' daha önce taranmış "
                  f"({baseline.get('timestamp', '?')}). Tam tarama yapılacak; "
                  f"bitince SADECE YENİ bulgular öne çıkarılacak.\033[0m",
                  f"\033[96m🔄 DIFF MODE: '{domain}' was scanned before "
                  f"({baseline.get('timestamp', '?')}). A full scan will run; "
                  f"at the end ONLY NEW findings are highlighted.\033[0m"))
    else:
        prog.info(t(f"\033[92m🆕 İLK TARAMA: '{domain}' için önceki kayıt yok — "
                  f"sıfırdan tam analiz. (Sonuç kaydedilecek; sonraki taramada diff yapılır.)\033[0m",
                  f"\033[92m🆕 FIRST SCAN: no prior record for '{domain}' — "
                  f"full analysis from scratch. (Baseline saved; next scan will diff.)\033[0m"))

    api_config = load_config(cli_overrides={
        "shodan": args.api_shodan, "securitytrails": args.api_st,
        "chaos": args.api_chaos, "github": args.api_github})

    try:
        from modules.passive import sources as _psrc
        _psrc.set_otx_key(api_config.get("otx"))
    except Exception:
        pass
    active = active_keys(api_config)
    if active:
        prog.info(t(f"Aktif API key'ler: {', '.join(active)}", f"Active API keys: {', '.join(active)}"))
    else:
        prog.info(t("API key yok → sadece ücretsiz kaynaklar", "No API keys → free sources only"))
        prog.info(t(f"Key eklemek için: {CONFIG_FILE}", f"To add keys: {CONFIG_FILE}"))

    if getattr(args, "verify_api_keys", False) and not (_js_har_mode and not _js_har_fetch):
        try:
            from core.keycheck import check_all_keys, format_key_check
            _lang2 = "en" if getattr(args, "lang", "tr") == "en" else "tr"
            print("\n" + t("  🔑 API Anahtarı Geçerlilik Kontrolü:", "  🔑 API Key Validity Check:"))
            _ok = None
            try:
                from modules.active.origin import keys as _origin_keys
                _ok = _origin_keys.load_keys()
            except Exception:
                _ok = None
            _kr = check_all_keys(config=api_config, origin_keys=_ok)
            print(format_key_check(_kr, _lang2))
            print()
        except Exception as _e:
            prog.warn(t(f"API key kontrolü atlandı: {_e}", f"API key check skipped: {_e}"))

    db_path = os.path.join(paths["root"], "reconceptor.db")
    _is_resume = bool(_resume_dir)
    if _is_resume and not _ckpt_mod.db_integrity_ok(db_path):
        prog.warn(t(
            "⚠ RESUME: kaydedilen DB bozuk/okunamaz (sert kesinti) → resume İPTAL, sıfırdan taranıyor.",
            "⚠ RESUME: saved DB is corrupt/unreadable (hard crash) → resume CANCELLED, scanning fresh."))
        _is_resume = False
        _resume_dir = None

        paths = create_output_dir(domain, args.output)
        db_path = os.path.join(paths["root"], "reconceptor.db")
    ds = DataStore(db_path=db_path)
    if not _is_resume:
        ds.reset()

    ckpt = _ckpt_mod.Checkpoint(paths["root"], domain, _args_sig, enabled=True).load()
    if _is_resume and not ckpt.sig_matches():
        if ckpt.stored_sig() is None:

            prog.error(t(
                "⛔ RESUME İPTAL: dizinde reconceptor.db var ama checkpoint.json yok/bozuk → hangi fazların "
                "tamamlandığı bilinmiyor (güvenli devam imkânsız). ÇÖZÜM: --fresh ile sıfırdan tara.",
                "⛔ RESUME ABORTED: directory has reconceptor.db but checkpoint.json is missing/corrupt → "
                "cannot tell which phases completed (safe resume impossible). FIX: rescan with --fresh."))
            sys.exit(1)

        prog.error(t(
            "⛔ RESUME İPTAL: bu çalıştırmanın argümanları kaydedilen taramadan FARKLI "
            "(ör. --xtool / --exclude / --scope ya da bir modül bayrağı değişmiş). Resume faz atladığı için, "
            "değiştirdiğin argümanın gerektirdiği YENİ iş çalışmaz = sessiz eksik olurdu. "
            "ÇÖZÜM: ya AYNI argümanlarla --resume ver, ya da yeni argümanlar için --fresh ile sıfırdan tara.",
            "⛔ RESUME ABORTED: this run's arguments DIFFER from the saved scan "
            "(e.g. --xtool / --exclude / --scope or a module flag changed). Since resume skips phases, "
            "the NEW work your changed args require would NOT run (silent gap). "
            "FIX: either --resume with the SAME args, or --fresh for a full new scan with the new args."))
        sys.exit(1)
    if _is_resume:
        _done = sorted(ckpt.done_phases())
        prog.info(t(f"↻ RESUME: {paths['root']} — biten fazlar: {_done or '(yok)'}",
                    f"↻ RESUME: {paths['root']} — completed phases: {_done or '(none)'}"))
    else:
        ckpt.reset_fresh().start()

    prog.info(t(f"Veri deposu: {db_path}  (SQLite/disk — RAM değil)", f"Datastore: {db_path}  (SQLite/disk — not RAM)"))

    scope_spec = None
    scope_is_default = False
    if args.scope:
        s = args.scope.strip()
        if s.lower() == "apex":
            scope_spec = "apex"
        elif s == "*":
            scope_spec = None
        else:
            scope_spec = []
            for p in s.split(","):
                p = p.strip().lower()
                if not p:
                    continue
                if p.startswith("*."):
                    scope_spec.append("*." + p[2:])
                elif p.startswith("."):
                    scope_spec.append("*." + p[1:])
                else:
                    scope_spec.append(p)

    if scope_spec == []:
        prog.info(t("\033[93m⚠ --scope boş/geçersiz parse edildi → varsayılan (apex + *.domain) kullanılıyor. "
                    "Her şeyi tarayacaksan --scope \"*\" ver.\033[0m",
                    "\033[93m⚠ --scope parsed as empty/invalid → falling back to default (apex + *.domain). "
                    "For 'everything', use --scope \"*\".\033[0m"))
        scope_spec = None
    if scope_spec is None and not (args.scope and args.scope.strip() == "*"):

        scope_spec = ["*." + domain]
        scope_is_default = True
    ds.set_scope(scope_spec, domain)
    if scope_spec == "apex":
        prog.info(t(f"\033[95m🎯 SCOPE: SADECE ana domain ({domain} + www) — "
                  f"subdomainler kapsam dışı, taranmayacak/raporlanmayacak.\033[0m",
                  f"\033[95m🎯 SCOPE: MAIN domain only ({domain} + www) — "
                  f"subdomains are out of scope, not scanned/reported.\033[0m"))
    elif scope_is_default:
        prog.info(t(f"\033[95m🎯 SCOPE (varsayılan): {domain} + tüm subdomainleri. "
                  f"İlgisiz domainler (crawl/kaynak kaynaklı) kapsam dışı — probe/analiz/rapor EDİLMEZ. "
                  f"Genişletmek için --scope \"*\" (her şey) veya daraltmak için --scope apex.\033[0m",
                  f"\033[95m🎯 SCOPE (default): {domain} + all its subdomains. "
                  f"Unrelated domains (from crawl/sources) are out of scope — NOT probed/analyzed/reported. "
                  f"Widen with --scope \"*\" (everything) or narrow with --scope apex.\033[0m"))
    elif scope_spec:
        prog.info(t(f"\033[95m🎯 SCOPE: sadece  {', '.join(scope_spec)}  "
                  f"— dışındaki host'lar kapsam dışı (probe/analiz/rapor edilmez).\033[0m",
                  f"\033[95m🎯 SCOPE: only  {', '.join(scope_spec)}  "
                  f"— other hosts are out of scope (not probed/analyzed/reported).\033[0m"))

        if not ds._host_in_scope(domain):

            suggest = f"{domain},{','.join(scope_spec)}" if isinstance(scope_spec, list) else f"{domain},{scope_spec}"
            prog.warn(t(
                f"⚠ APEX SCOPE-DIŞI: hedef '-d {domain}' verdin ama '--scope {args.scope}' apex'i "
                f"KAPSAMIYOR. Apex host ('{domain}') taranmayacak, apex'teki bulgular (secret/takeover/"
                f"config) KAYBEDILECEK. Bu kasıtsızsa şu şekilde ver: --scope \"{suggest}\"  "
                f"(apex+subtree). Kasıtlıysa (sadece derin subtree'yi istiyorsan) yok sayabilirsin.",
                f"⚠ APEX OUT-OF-SCOPE: you gave '-d {domain}' but '--scope {args.scope}' does NOT "
                f"cover the apex. Apex host ('{domain}') will NOT be scanned; findings there "
                f"(secret/takeover/config) will be LOST. If unintended, use: --scope \"{suggest}\"  "
                f"(apex+subtree). If intentional (only deep subtree), ignore this warning."))

        if isinstance(scope_spec, list):
            for p in scope_spec:
                if p in ("apex",) or not ("*" in p or "?" in p):
                    continue
                last = p.rsplit(".", 1)[-1]
                if "*" in last or "?" in last:
                    prog.warn(t(
                        f"⚠ SCOPE PATTERN GÜVENSİZ: '{p}' — pattern'in son segmenti wildcard "
                        f"('{last}'). Bu, apex domain kaybına + istenmeyen match'e yol açar. "
                        f"Örn: 'example.*' → 'example.co'/'example.io' de match olabilirdi. Reddediliyor "
                        f"(hiç host'a uymayacak). Doğrusu: '*.example.com' (leading wildcard).",
                        f"⚠ UNSAFE SCOPE PATTERN: '{p}' — the last segment is a wildcard "
                        f"('{last}'). This risks apex loss + unintended matches. E.g. 'example.*' "
                        f"could match 'example.co'/'example.io'. Rejected (no host will match). "
                        f"Correct form: '*.example.com' (leading wildcard)."))

    if args.cf_browser or args.cf_wait is not None:
        if _js_har_mode and not _js_har_fetch:
            prog.info(t("--cf-browser → --js-har offline modunda gerek yok (ağa istek atılmıyor)",
                        "--cf-browser → not needed with --js-har offline (nothing is requested)"))
        else:
            from core import cf_gate
            from core.runner import start_skip_listener as _listen, stop_skip_listener as _unlisten, reset_skip as _rs
            if args.cf_wait is not None and not 0 <= args.cf_wait < 1e6:
                prog.warn(t(f"--cf-wait {args.cf_wait:g} geçersiz → 5 dk kullanılıyor", f"--cf-wait {args.cf_wait:g} is not valid → using 5 minutes"))
                args.cf_wait = None
            if cf_gate.enable(5.0 if args.cf_wait is None else args.cf_wait, prog,
                              lambda h: ds._host_in_scope(h) and (getattr(ds, "_scope_spec", None) is not None or h == domain or h.endswith("." + domain))):
                _rs()
                _listen(prog)
                try:
                    cf_gate.fresh(domain)       # the user has just started the scan and is still there
                finally:
                    _unlisten()
                    _rs()

    _har_store = None
    if _js_har_mode:

        try:
            from core.js_store import JsResponseStore, _canon as _jscanon
            from core.http_client import (set_js_cache_dir as _sjc, _js_cache_path as _jcp,
                                          _js_cache_write as _jcw)
            from core.normalizer import normalize as _nz
        except Exception as _e:
            prog.error(t(f"--js-har altyapısı yüklenemedi: {_e}", f"--js-har infra load failed: {_e}"))
            sys.exit(1)
        if not os.path.isfile(args.js_har):
            prog.error(t(f"--js-har dosyası yok: {args.js_har}", f"--js-har file not found: {args.js_har}"))
            sys.exit(1)
        _har_store = JsResponseStore()
        try:
            _hs = _har_store.load_har(args.js_har, domain, scope_check=ds._host_in_scope)
        except Exception as _e:
            prog.error(t(f"--js-har okunamadı/parse edilemedi: {_e}", f"--js-har parse failed: {_e}"))
            sys.exit(1)
        try:
            _sjc(os.path.join(paths["raw"], ".js_cache"))
        except Exception:
            pass
        _seeded = _skip = 0
        for _u in _har_store._mem_urls:
            _body = _har_store._mem.get(_jscanon(_u))
            _r = ds.add("url", _u, "js_har_file")
            if _r is None:
                _skip += 1; continue
            _seeded += 1
            if _body:
                try:
                    _cp = _jcp(_nz("url", _u))
                    if _cp:
                        _jcw(_cp, _body)
                except Exception:
                    pass
        from core.js_store import har_pages as _hpages
        for _u, _po in _hpages(args.js_har, ds._host_in_scope):
            ds.add("meta", f"js_page={_u.replace('|', '%7C')}|{_po}", "js_har_file")
        _html_seeded = 0
        for _hu in getattr(_har_store, "_html_urls", []):
            if ds.add("url", _hu, "js_har_html") is not None:
                _html_seeded += 1
        if _html_seeded:
            prog.info(t(
                f"📄 --js-har: {_html_seeded} HTML sayfası offline analiz için beslendi "
                f"(__NEXT_DATA__/__NUXT__/window.__ENV__/inline-script → baseURL/endpoint)",
                f"📄 --js-har: {_html_seeded} HTML pages fed for offline analysis "
                f"(__NEXT_DATA__/__NUXT__/window.__ENV__/inline-script → baseURL/endpoint)"))
        prog.info(t(
            f"📦 --js-har: {_hs['ok']} JS gövdesi offline beslendi ({_seeded} seed, "
            + ("nested ağdan çekilecek + verify" if _js_har_verify else
               ("nested ağdan çekilecek" if _js_har_fetch else "ağa çıkılmaz")) + ")"
            + (f", {_hs['non_200']} non-200 elendi" if _hs['non_200'] else "")
            + (f", {_hs['html_poison']} HTML/challenge-zehir elendi" if _hs['html_poison'] else "")
            + (f", {_hs['out_of_scope']} scope-dışı elendi" if _hs['out_of_scope'] else "")
            + (f", {_hs['non_js']} JS-değil elendi" if _hs['non_js'] else "")
            + (f", {_hs.get('binary_corrupt', 0)} çözülemeyen/ikili elendi" if _hs.get('binary_corrupt') else "")
            + (f", {_hs['dup_conflict']} dup-çakışma (büyük tutuldu)" if _hs['dup_conflict'] else ""),
            f"📦 --js-har: {_hs['ok']} JS bodies fed offline ({_seeded} seeded, "
            + ("nested fetched + verify" if _js_har_verify else
               ("nested fetched from network" if _js_har_fetch else "no network")) + ")"
            + (f", {_hs['non_200']} non-200 dropped" if _hs['non_200'] else "")
            + (f", {_hs['html_poison']} HTML/challenge dropped" if _hs['html_poison'] else "")
            + (f", {_hs['out_of_scope']} out-of-scope dropped" if _hs['out_of_scope'] else "")
            + (f", {_hs['non_js']} non-JS dropped" if _hs['non_js'] else "")
            + (f", {_hs.get('binary_corrupt', 0)} undecodable/binary dropped" if _hs.get('binary_corrupt') else "")
            + (f", {_hs['dup_conflict']} dup-conflict (kept larger)" if _hs['dup_conflict'] else "")))
        if _hs['missing_body']:
            prog.warn(t(
                f"⚠ --js-har: {_hs['missing_body']} JS gövdesiz (status var, içerik yok) → DevTools'ta "
                "'Disable cache' + 'Preserve log' açıp HAR'ı YENİDEN dışa aktar ('Save all as HAR with content').",
                f"⚠ --js-har: {_hs['missing_body']} JS without body (status present, no content) → enable "
                "'Disable cache' + 'Preserve log' in DevTools and re-export HAR ('Save all as HAR with content')."))
        if _hs['oos_top']:
            prog.info(t(
                "  ℹ scope-dışı elenen en sık JS host (in-scope CDN sessizce kaçmasın diye): "
                + ", ".join(f"{_h}({_n})" for _h, _n in _hs['oos_top'])
                + " — gerçekten hedefinse --scope ile ekle.",
                "  ℹ top out-of-scope JS hosts dropped (so an in-scope CDN isn't silently missed): "
                + ", ".join(f"{_h}({_n})" for _h, _n in _hs['oos_top'])
                + " — if truly in-scope, add via --scope."))
        if _hs['ok'] == 0:
            prog.warn(t(
                "⚠ HAR'dan hiç scope-içi JS gövdesi alınamadı → analiz boş dönecek. Gerekli: "
                "'Save all as HAR with content', scope-içi host (-d), GET+200 JS yanıtları.",
                "⚠ No in-scope JS bodies from HAR → analysis will be empty. Need: "
                "'Save all as HAR with content', in-scope host (-d), GET+200 JS responses."))
        try:
            from modules.active.har_analyzer import analyze_har_file as _ahf
            _hwild = getattr(ds, "_scope_spec", None) is None
            _hctx = _ahf(args.js_har, domain, ds, ds._host_in_scope, _hwild, verify=_js_har_verify)
            if _hctx and _hctx.get("stats"):
                _hst = _hctx["stats"]
                if _hst.get("live_eps") or _hst.get("blocked_eps") or _hst.get("params"):
                    prog.info(t(
                        f"🔎 --js-har offline-verify: {_hst['live_eps']} canlı API gözlemi (HAR'da "
                        f"tarayıcının aldığı method/status), {_hst['blocked_eps']} bloklu, "
                        f"{_hst['params']} parametre, {_hst['subdomains']} subdomain "
                        f"(ağa çıkılmadan — CF arkası endpoint doğrulama)",
                        f"🔎 --js-har offline-verify: {_hst['live_eps']} live API observations "
                        f"(method/status the browser already got in the HAR), {_hst['blocked_eps']} "
                        f"blocked, {_hst['params']} params, {_hst['subdomains']} subdomains "
                        f"(no network — endpoint verification behind CF)"))
                if _hst.get("same_answer"):
                    prog.info(t(f"🔎 --js-har-verify: {_hst['same_answer']} gözlem canlı sayılmadı (sunucu uydurma adlara da aynı yanıtı veriyor)",
                                f"🔎 --js-har-verify: {_hst['same_answer']} observations not counted as live (the server gives made-up names the same answer)"))
        except Exception as _he:
            prog.warn(t(f"⚠ --js-har offline-verify atlandı: {_he}",
                        f"⚠ --js-har offline-verify skipped: {_he}"))
    elif args.js_urls:
        _seeded = _dup = _skip = _bad = 0
        try:
            with open(args.js_urls, "r", errors="replace") as _jf:
                for _line in _jf:
                    _u = _line.strip()
                    if not _u or _u.startswith("#"):
                        continue
                    if not re.match(r"^https?://", _u, re.I):
                        if "." in _u.split("/")[0]:
                            _u = "https://" + _u
                        else:
                            _bad += 1; continue
                    _r = ds.add("url", _u, "js_urls_file")
                    if _r is True:
                        _seeded += 1
                    elif _r is False:
                        _dup += 1
                    else:
                        _skip += 1
        except OSError as _e:
            prog.error(t(f"--js-urls dosyası okunamadı: {_e}", f"--js-urls file unreadable: {_e}"))
            sys.exit(1)
        prog.info(t(
            f"📄 --js-urls: {_seeded} JS URL beslendi"
            + (f", {_dup} zaten mevcut" if _dup else "")
            + (f", {_bad} geçersiz format" if _bad else "")
            + (f", {_skip} scope-dışı/atıldı (URL'ler -d '{domain}' veya subdomain'i olmalı)" if _skip else ""),
            f"📄 --js-urls: seeded {_seeded} JS URLs"
            + (f", {_dup} already present" if _dup else "")
            + (f", {_bad} invalid format" if _bad else "")
            + (f", {_skip} out-of-scope/dropped (URLs must be -d '{domain}' or its subdomain)" if _skip else "")))
        if (_seeded + _dup) == 0:
            prog.warn(t(
                "⚠ Hiç geçerli/scope-içi JS URL beslenemedi → JS analizi boş dönecek. "
                f"URL'ler '{domain}' veya subdomain'i olmalı; farklı hedef için o domain'i -d ver.",
                "⚠ No valid/in-scope JS URLs seeded → JS analysis will be empty. "
                f"URLs must be '{domain}' or its subdomain; for a different target pass it as -d."))

    if not _js_urls_mode:

        names = FAST_MODULES if args.mode == "fast" else DEEP_MODULES
        _excl = {x.strip().lower() for x in (args.exclude or "").split(",") if x.strip()}
        mods = [(n, PASSIVE_MODULES[n]) for n in names if n in PASSIVE_MODULES and n not in _excl]
        prog.section(t("Pasif Kaynak Taraması", "Passive Source Scan"), total=len(mods))

        if args.parallel:
            sem = threading.Semaphore(args.threads)

            def _w(n, fn):
                with sem:
                    run_passive_module(n, fn, domain, ds, prog, 0)
            threads = [threading.Thread(target=_w, args=(n, fn), daemon=True) for n, fn in mods]
            for _th in threads:
                _th.start()
            for _th in threads:
                _th.join()
        else:
            for n, fn in mods:
                run_passive_module(n, fn, domain, ds, prog, 0.3)

        prog.section(t("API Kaynak Taraması", "API Source Scan"), total=4)

        def _api(name, fn, *fn_args):
            prog.start(f"api:{name}")
            try:
                result = fn(domain, *fn_args)
            except Exception as e:
                prog.finish(f"api:{name}", "error", str(e)); return
            status = result.get("status", "error")
            values = result.get("values", [])
            if status == "skipped":
                prog.finish(f"api:{name}", "skipped", _xlat_src_err(result.get("reason", t("key yok", "no key")))); return
            if status == "error":
                prog.finish(f"api:{name}", "error", _xlat_src_err(result.get("error", ""))); return
            if status == "empty" or not values:
                prog.finish(f"api:{name}", "empty", t("sonuç yok", "no results")); return
            typed = split_typed(values)
            total = 0
            for dtype, vals in typed.items():
                if dtype in _STORE_TYPES:
                    for v in vals:
                        ds.add(dtype, v, f"api:{name}")
                        total += 1
            prog.finish(f"api:{name}", "ok", f"{total} " + t("veri", "items"))

        _api("chaos", API_MODULES["chaos"], api_config.get("chaos"))
        _api("shodan", API_MODULES["shodan"], api_config.get("shodan"))
        _api("securitytrails", API_MODULES["securitytrails"], api_config.get("securitytrails"))
        _api("github", API_MODULES["github"], api_config.get("github"))

        prog.section("Favicon Hash")
        prog.start("favicon:hash")
        try:
            from modules.passive.favicon import module_favicon
            if not ds._host_in_scope(domain):
                prog.finish("favicon:hash", "skipped", t("apex kapsam dışı","apex out of scope"))
                fav = None
            else:
                fav = module_favicon(domain, shodan_key=api_config.get("shodan"))
            if fav and fav["status"] == "ok":
                for v in fav.get("values", []):

                    _mv = v[5:] if v.startswith("meta:") else v
                    ds.add("meta", _mv, "favicon")
                _oips = fav.get("origin_ips", [])
                _msg = f"hash={fav['favicon_hash']}"
                if _oips:
                    _msg += t(f" → 🎯 {len(_oips)} ORIGIN IP (CDN-bypass): {', '.join(_oips[:5])}",
                              f" → 🎯 {len(_oips)} ORIGIN IP (CDN-bypass): {', '.join(_oips[:5])}")
                else:
                    _msg += f" → Shodan: {fav.get('shodan_query','')}"
                prog.finish("favicon:hash", "ok", _msg)
            elif fav:

                prog.finish("favicon:hash", "empty", fav.get("error", "favicon yok"))
        except Exception as e:
            prog.finish("favicon:hash", "error", str(e))

    from core.runner import start_skip_listener, stop_skip_listener, reset_skip
    reset_skip()
    start_skip_listener(prog)
    try:
        prog.info(t("💡 Bir adım (tool / SSRF / discovery / JS) çok uzarsa Ctrl+K'ye bas → "
                    "o adım atlanır, kısmi bulguları korunur ve beslemeye eklenir",
                    "💡 If any step (tool / SSRF / discovery / JS) takes too long, press Ctrl+K → "
                    "it is skipped, its partial findings are kept and fed to the pipeline"))

        _ct = {"done": False}
        def _ct_recursive():
            """Before httpx/katana, so that they see the new names too."""
            if _ct["done"]:
                return
            _ct["done"] = True
            reset_skip()
            try:
                from modules.passive.sources import module_crtsh_recursive
                _known_subs = ds.get_values("subdomain")
                if not _known_subs:
                    return
                prog.start("passive:crtsh-recursive")
                _rec = module_crtsh_recursive(domain, _known_subs, cap=25)
                _rvals = _rec.get("values", []) if isinstance(_rec, dict) else []
                _radded = sum(1 for _v in _rvals if ds.add("subdomain", _v, "crtsh_recursive"))
                prog.finish("passive:crtsh-recursive", "ok" if _radded else "empty",
                            t(f"{_radded} yeni sub ({_rec.get('note','')})",
                              f"{_radded} new subs ({_rec.get('note','')})"))
            except Exception as _e:
                try:
                    prog.finish("passive:crtsh-recursive", "error", str(_e))
                except Exception:
                    pass

        _perm = {"done": False, "wc": None, "wcips": None}
        def _perm_hook():
            _ct_recursive()
            try:
                _wc, _wcips = _detect_wildcard(domain)
            except Exception:
                _wc, _wcips = False, []
            _perm["wc"], _perm["wcips"] = _wc, (_wcips or [])
            try:
                run_permutation_phase(ds, domain, prog, _wc, _perm["wcips"],
                                      perm_max=args.perm_max, threads=args.threads)
            except Exception:
                pass
            _perm["done"] = True

            try:
                prog.section(t("Dış Tool Entegrasyonu (probe + crawl)", "External Tooling (probe + crawl)"))
            except Exception:
                pass

        if available_xtools and not _js_urls_mode and not ckpt.is_done("xtool"):
            prog.section(t("Dış Tool Entegrasyonu", "External Tool Integration"))
            if args.headless and args.js_browser_dl and "katana" in available_xtools:
                prog.info(t("🌐 HEADLESS mod açık: katana gerçek Chrome ile crawl edecek "
                            "(dinamik JS/SPA yakalar, daha yavaş). Chrome kurulu değilse katana "
                            "hata verir ama tarama çökmez — diğer araçlar normal çalışır.",
                            "🌐 HEADLESS mode on: katana will crawl with real Chrome "
                            "(captures dynamic JS/SPA, slower). If Chrome isn't installed katana "
                            "errors out but the scan won't crash — other tools run normally."))
            XToolRunner(domain=domain, raw_dir=paths["raw"], datastore=ds,
                        progress=prog,
                        config={"timeout_read": args.timeout_read, "deep": args.mode == "deep",
                                "nuclei_severity": args.nuclei_severity,
                                "tool_timeout_mult": args.tool_timeout_mult,
                                "tool_max_output_mb": args.tool_max_output_mb,
                                "crawl_batch": args.crawl_batch,
                                "crawl_max": args.crawl_max,
                                "crawl_scope": args.crawl_scope,
                                "crawl_depth": args.crawl_depth,
                                "crawl_timeout": args.crawl_timeout,
                                "crawl_mrs_mb": args.crawl_mrs_mb,
                                "random_agent": args.random_agent,
                                "headless": args.headless,
                                "js_browser_dl": args.js_browser_dl and args.headless,
                                "js_resp_dir": os.path.join(paths["root"], "katana_responses"),
                                "katana_rate": args.katana_rate,

                                "api_keys": {k: v for k, v in api_config.items() if v}}
                        ).run(available_xtools, parallel=args.parallel, after_enum_hook=_perm_hook)

        if not _js_urls_mode and not ckpt.is_done("xtool"):
            reset_skip()
            _ct_recursive()         # no external tool ran: nothing has called it yet

        ckpt.mark_done("xtool", ds)

        if args.historical and not ckpt.is_done("historical"):
            try:
                prog.section(t("Historical URL Mining (geçmiş URL madenciliği)",
                               "Historical URL Mining"))
                from modules.passive.historical import mine_historical
                mine_historical(domain, ds, prog, scope_check=ds._host_in_scope,
                                do_liveness=not args.no_historical_live, threads=args.threads)
            except Exception as e:
                prog.error(t(f"Historical URL mining hatası: {e}", f"Historical URL mining error: {e}"))

        _js_store = None
        if getattr(args, "js_browser_dl", False):
            if not args.headless:
                prog.warn(t("--js-browser-dl için --headless gerekli (gerçek Chrome challenge'ı geçer) → atlandı",
                            "--js-browser-dl requires --headless (real Chrome passes challenge) → skipped"))
            else:
                try:
                    from core.js_store import JsResponseStore
                    _js_store = JsResponseStore()
                    _njs = _js_store.load_katana_dir(os.path.join(paths["root"], "katana_responses"))
                    prog.info(t(f"🌐 Browser-indirme store: {_njs} JS katana headless'tan yüklendi (challenge-geçkin) "
                                f"→ curl_cffi çekemezse buradan okunur",
                                f"🌐 Browser-download store: {_njs} JS loaded from katana headless (challenge-passed) "
                                f"→ used when curl_cffi is blocked"))
                    if _njs == 0:
                        _js_store = None
                except Exception as _e:
                    _js_store = None

        ckpt.mark_done("historical", ds)

        if args.headless and not _js_urls_mode and not ckpt.is_done("browser"):
            try:
                from core.http_client import set_js_cache_dir as _sjc
                _sjc(os.path.join(paths["raw"], ".js_cache"))
                from modules.active.browser_pages import collect as _browser_collect
                _browser_collect(domain, ds, prog, threads=args.threads)
            except Exception as e:
                prog.error(t(f"Tarayıcı adımı hatası: {e}", f"Browser step error: {e}"))
        ckpt.mark_done("browser", ds)

        _js_done = ckpt.is_done("js_analysis")

        if _js_har_mode:

            try:
                from core.http_client import (set_cache_only as _sco,
                                              set_verify_suppress as _svs)
                _sco(not _js_har_fetch)
                _svs(_js_har_fetch and not _js_har_verify)
            except Exception:
                pass
            if _har_store is not None and (_har_store.size() > 0 or _har_store.html_size() > 0):
                _js_store = _har_store

        _js_ok = True

        if args.js and not _js_done:
            try:

                try:
                    from core.http_client import set_js_cache_dir as _sjc
                    _sjc(os.path.join(paths["raw"], ".js_cache"))
                except Exception:
                    pass
                from modules.active.jsanalyzer import run_js_analysis
                run_js_analysis(domain, ds, prog, threads=args.threads,
                                scope=args.js_scope, raw_dir=paths["raw"], js_max=args.js_max,
                                map_guess=(not args.no_map_guess), html_max=args.js_html_max,
                                js_max_mb=args.js_max_mb, js_store=_js_store,

                                har_fetch=_js_har_fetch,
                                max_depth=(4 if _js_har_fetch else None),
                                fetch_throttle=(args.js_fetch_throttle or (0.3 if _js_har_fetch else 0.0)))
            except Exception as e:
                prog.error(t(f"JS analizi hatası: {e}", f"JS analysis error: {e}"))
                _js_ok = False

        if args.deep_js and not _js_done:
            if not args.js:
                prog.warn(t("--deep-js için --js gerekli (js_file meta yok, atlanıyor)",
                            "--deep-js requires --js (no js_file meta, skipping)"))
            else:
                try:
                    from modules.active.deep_js import analyze_deep_js
                    analyze_deep_js(ds, prog, threads=args.threads,
                                    verify_max=(args.deep_js_max if args.deep_js_max > 0 else None),
                                    js_store=_js_store, fetch_throttle=args.js_fetch_throttle)
                except Exception as e:
                    prog.error(t(f"Deep JS hatası: {e}", f"Deep JS error: {e}"))
                    _js_ok = False

        _jsluice_offline = _js_har_mode
        if "jsluice" in available_xtools and args.js and not _js_done and not _jsluice_offline:
            try:
                from modules.xtool.runner import run_jsluice_from_meta
                run_jsluice_from_meta(ds, prog, domain, timeout_sec=300, js_store=_js_store)
            except Exception as e:
                prog.error(t(f"jsluice post-JS hatası: {e}", f"jsluice post-JS error: {e}"))
                _js_ok = False
        elif "jsluice" in available_xtools and args.js and not _js_done and _jsluice_offline:
            prog.info(t("jsluice → --js-har modunda atlandı (kendi Go-fetch'i HAR-seed'leri CF'ye tekrar çeker; "
                        "gövdeler zaten jsanalyzer+deep_js ile işlendi)",
                        "jsluice → skipped in --js-har mode (its Go fetcher re-hits HAR seeds at CF; "
                        "bodies already processed by jsanalyzer+deep_js)"))

        _deep_verify_ran = False
        _skip_deepverify = _js_har_mode and not _js_har_verify
        if args.deep_js_verify and not _js_done and not _skip_deepverify:
            if not args.deep_js:
                prog.warn(t("--deep-js-verify için --deep-js gerekli (baseURL/route yok, atlanıyor)",
                            "--deep-js-verify requires --deep-js (no baseURL/routes, skipping)"))
            else:
                try:
                    from modules.active.deep_js_verify import verify_deep_js_candidates
                    verify_deep_js_candidates(ds, prog, domain, threads=args.threads,
                                              max_probes=args.deep_js_verify_max,
                                              delay=args.js_verify_delay)
                    _deep_verify_ran = True
                except Exception as e:
                    prog.error(t(f"Deep JS verify hatası: {e}", f"Deep JS verify error: {e}"))
                    _js_ok = False
        elif args.deep_js_verify and _skip_deepverify and not _js_done:
            _tier_lbl = ("--js-har-fetch (verify-kapalı)" if _js_har_fetch else "--js-har offline")
            prog.info(t(
                f"--deep-js-verify → {_tier_lbl} tier'da atlandı (ağ gerektirir); reconstruct offline "
                "aday üretir. Doğrulamak için: --js-har-verify veya normal tarama",
                f"--deep-js-verify → skipped in {_tier_lbl} tier (needs network); reconstruct emits "
                "offline candidates. To verify: --js-har-verify or a normal scan"))

        if args.deep_js and not _js_done:
            try:
                from modules.active.deep_js_reconstruct import reconstruct_endpoints

                reconstruct_endpoints(ds, prog, domain, threads=args.threads,
                                      delay=args.js_verify_delay,

                                      cross_verify=(args.deep_js_verify and not _skip_deepverify),
                                      max_probes=args.deep_js_verify_max,
                                      js_store=_js_store)
            except Exception as e:
                prog.error(t(f"Endpoint reconstruct hatası: {e}", f"Endpoint reconstruct error: {e}"))
                _js_ok = False

        if _js_ok:
            ckpt.mark_done("js_analysis", ds)

        _sc_ok = True
        if args.supplychain and not ckpt.is_done("supplychain"):
            try:
                prog.section(t("Supply Chain (tedarik zinciri) analizi",
                               "Supply Chain Analysis"))
                from modules.active.supplychain import analyze_supply_chain
                analyze_supply_chain(domain, ds, prog, scope_check=ds._host_in_scope,
                                     do_network=not args.no_supplychain_network,
                                     threads=args.threads)
            except Exception as e:
                prog.error(t(f"Supply chain analizi hatası: {e}", f"Supply chain analysis error: {e}"))
                _sc_ok = False

        if _sc_ok:
            ckpt.mark_done("supplychain", ds)

        _ct_ok = True
        if args.cachetest and not ckpt.is_done("cachetest"):
            try:
                prog.section(t("Web Cache Deception + Cache Poisoning tespiti",
                               "Web Cache Deception + Cache Poisoning detection"))
                from modules.active.cachedeceptor import analyze_cache
                analyze_cache(domain, ds, prog, scope_check=ds._host_in_scope,
                              threads=args.threads)
            except Exception as e:
                prog.error(t(f"Cache testi hatası: {e}", f"Cache test error: {e}"))
                _ct_ok = False

        if _ct_ok:
            ckpt.mark_done("cachetest", ds)

        prog.section(t("Toplanan Ham Veri Özeti", "Collected Raw Data Summary"))
        for dtype, c in ds.summary().items():
            if c > 0:
                prog.info(f"{dtype:<20}: {c} unique")
        dirty = ds.get_dirty_log()
        if dirty:
            prog.warn(t(f"{len(dirty)} kirli kayıt → dirty.log", f"{len(dirty)} dirty records → dirty.log"))

        if not args.no_dnsintel:
            try:
                prog.section(t("DNS İstihbaratı (TXT/SPF/DMARC)", "DNS Intel (TXT/SPF/DMARC)"))
                from modules.active.dnsintel import analyze_dns_intel
                analyze_dns_intel(domain, ds, prog, scope_check=ds._host_in_scope)
            except Exception as e:
                prog.error(t(f"DNS intel hatası: {e}", f"DNS intel error: {e}"))

        def _read_late_pages():
            from modules.active.jsanalyzer import run_js_analysis, unread_pages
            _late = unread_pages(ds, domain, args.js_scope, prog)
            return run_js_analysis(domain, ds, prog, threads=args.threads, scope=args.js_scope, raw_dir=paths["raw"], js_max=args.js_max,
                                   map_guess=(not args.no_map_guess), js_max_mb=args.js_max_mb, js_store=_js_store,
                                   fetch_throttle=args.js_fetch_throttle, only_pages=_late) if _late else None

        analysis = analyze(domain, ds, prog, threads=args.threads, raw_dir=paths["raw"],
                           read_pages=_read_late_pages if args.js and not _js_har_mode else None,
                           deep_js_verify_done=_deep_verify_ran,
                           verify_secrets_flag=args.verify_secrets,
                           js_verify_max=args.js_verify_max, max_hosts=args.check_hosts,
                           js_verify_delay=args.js_verify_delay,
                           js_verify_max_delay=args.js_verify_max_delay, js_verify_limited=args.js_verify_limited,
                           run_takeover=not args.no_takeover,
                           run_exposure=not args.no_expose,
                           run_cors=not args.no_cors,
                           run_graphql=not args.no_graphql,
                           run_apispec=not args.no_apispec,
                           run_oob=args.oob, oob_server=args.oob_server, run_discover=args.discover,
                           run_cloud=args.cloud, run_bypass=args.bypass,
                           run_origin=args.origin, origin_verbose=args.origin_verbose,
                           origin_asn_scan=not args.no_asn_scan, origin_hosts=args.origin_hosts,
                           perm_max=args.perm_max,

                           wildcard=_perm["wc"], wildcard_ips=_perm["wcips"],

                           run_perm=((not _perm["done"]) and not _js_har_mode
                                     and not (ckpt.is_done("xtool") and bool(available_xtools))))
    finally:
        stop_skip_listener()
        from core import cf_gate as _cfg
        _cfg.disable()

        try:
            from core.http_client import set_cache_only as _sco_f, set_verify_suppress as _svs_f
            _sco_f(False); _svs_f(False)
        except Exception:
            pass

    from core.monitor import snapshot, compute_diff, save_baseline
    _snap = snapshot(analysis, ds)
    if baseline:
        _diff = compute_diff(_snap, baseline)
        analysis["new_findings"] = _diff
        analysis["baseline_time"] = baseline.get("timestamp", "?")
        _total_new = sum(len(v) for v in _diff.values())

        _baseline_total = sum(len(baseline.get(k, [])) for k, _t, _e in
                              __import__("core.monitor", fromlist=["CATEGORIES"]).CATEGORIES)
        _current_total = sum(len(_snap.get(k, [])) for k, _t, _e in
                             __import__("core.monitor", fromlist=["CATEGORIES"]).CATEGORIES)
        if _baseline_total < 5 and _current_total > 20:
            prog.warn(t(f"⚠ BASELINE ANLAMSIZ ({_baseline_total} bulgu) — muhtemelen bozuk/eski format. "
                        f"Bu taramadaki {_total_new} 'yeni' bulgu ASLINDA yeni olmayabilir "
                        f"(baseline'da yoktu çünkü baseline eksikti). Doğru diff için --fresh ile "
                        f"temiz bir baseline oluştur, sonraki tarama gerçek diff verir.",
                        f"⚠ BASELINE MEANINGLESS ({_baseline_total} findings) — probably corrupt/old format. "
                        f"The {_total_new} 'new' findings this scan may NOT actually be new "
                        f"(baseline was empty). For real diff, use --fresh to build a clean baseline, "
                        f"next scan gives true diff."))

        _new_subs = len(_diff.get("subdomains", []))
        _base_subs = len(baseline.get("subdomains", []))
        if _base_subs >= 3 and _new_subs > _base_subs * 2:
            prog.warn(t(f"⚠ {_new_subs} 'yeni subdomain' — baseline'da sadece {_base_subs} vardı. "
                        f"Bu gerçek keşif olabilir AMA scope'u genişlettiysen (--scope değişti) "
                        f"bunlar sadece 'önce bakılmamış' — sahte 'yeni'.",
                        f"⚠ {_new_subs} 'new subdomains' — baseline had only {_base_subs}. "
                        f"May be real discovery BUT if you widened --scope, these are just "
                        f"'not looked at before' — fake 'new'."))
        if _total_new:
            prog.info(t(f"\033[93m✨ {_total_new} YENİ bulgu (önceki taramaya göre) — rapora eklendi.\033[0m", f"\033[93m✨ {_total_new} NEW findings (vs last scan) — added to report.\033[0m"))
        else:
            prog.info(t("\033[90mÖnceki taramaya göre yeni bulgu yok.\033[0m", "\033[90mNo new findings vs the last scan.\033[0m"))

    prog.section("Raporlar Kaydediliyor")

    try:
        from core.output_manager import dump_all_findings
        _dumped = dump_all_findings(ds, paths["raw"])
        if _dumped:
            prog.finish(t("rapor:raw-döküm", "report:raw-dump"), "ok",
                        t(f"{len(_dumped)} bulgu tipi raw/ altına ayrı dosyalandı",
                          f"{len(_dumped)} finding types dumped to raw/"))
    except Exception as _e:
        prog.finish(t("rapor:raw-döküm", "report:raw-dump"), "empty", str(_e))
    save_json(analysis, paths["json"]); prog.finish(t("rapor:json", "report:json"), "ok", paths["json"])
    save_markdown(analysis, paths["markdown"]); prog.finish(t("rapor:markdown", "report:markdown"), "ok", paths["markdown"])
    _html_path = os.path.join(paths["root"], "report.html")
    try:
        save_html(analysis, _html_path)
        prog.finish(t("rapor:html", "report:html"), "ok", _html_path + t("  ← tarayıcıda aç", "  ← open in browser"))
    except Exception as e:
        prog.finish(t("rapor:html", "report:html"), "error", str(e))
    save_findings_jsonl(analysis, paths["findings"]); prog.finish(t("rapor:findings", "report:findings"), "ok", paths["findings"])
    if dirty:
        save_dirty_log(dirty, paths["dirty_log"]); prog.finish(t("rapor:dirty_log", "report:dirty_log"), "ok", t(f"{len(dirty)} kayıt", f"{len(dirty)} records"))

    try:
        from core.http_client import (clear_js_cache as _cjc, set_cache_only as _sco,
                                      set_verify_suppress as _svs)
        _cjc()
        _sco(False)
        _svs(False)
    except Exception:
        pass
    prog.stop()
    print_report(analysis)

    save_baseline(paths["baseline"], _snap)
    ckpt.mark_complete(ds)

    _elapsed = time.time() - _t0
    _h, _r = divmod(int(_elapsed), 3600)
    _m, _s = divmod(_r, 60)
    if _h:
        _dur = t(f"{_h} saat {_m} dakika {_s} saniye", f"{_h}h {_m}m {_s}s")
    elif _m:
        _dur = t(f"{_m} dakika {_s} saniye", f"{_m}m {_s}s")
    else:
        _dur = t(f"{_s} saniye", f"{_s}s")
    print("\n\033[92m✓ " + t("Tarama tamamlandı", "Scan complete") + f" → {paths['root']}\033[0m")
    print("\033[95m⏱ " + t("Toplam çalışma süresi", "Total runtime") + f": {_dur}  "
          f"({_elapsed:.1f}s)\033[0m — {t('bu kadar çalıştı', 'total runtime')}\n")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\033[91m[!] " + t("Kullanıcı tarafından durduruldu.", "Interrupted by user.") + "\033[0m\n")
        sys.exit(0)
    except Exception as e:
        print("\n\033[91m[!] " + t(f"Beklenmedik hata: {e}", f"Unexpected error: {e}") + "\033[0m\n")
        import traceback; traceback.print_exc()
        sys.exit(1)
