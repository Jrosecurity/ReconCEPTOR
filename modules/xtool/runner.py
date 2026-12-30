
import atexit
import itertools
import os
import re
import json
import glob
import hashlib
import tempfile
import threading
import time
from urllib.parse import urlparse as urlparse_module
from core.runner import run_tool, RunResult, tool_exists
from core import cf_gate
from core.i18n import t
from core.i18n import t as _t
from core.normalizer import safe_host
from core.version import VERSION
from core.parser import parse_output, split_typed

_JSLUICE_STATIC_ASSET = re.compile(
    r"\.(css|scss|less|png|jpe?g|gif|svg|webp|avif|bmp|ico|"
    r"woff2?|ttf|eot|otf|map|js|"
    r"mp4|webm|wav|mp3|aac|ogg)(\?|#|$)",
    re.I
)

_JSLUICE_API_SHAPE = re.compile(
    r"(?:^|/)(?:api|apis|rest|graphql|rpc|webhooks?|oauth2?|"
    r"v\d+|_next|admin|internal|auth|token)(?:/|\?|$|-)",
    re.I
)

_JSLUICE_VITE_DEV_FILE = re.compile(
    r"""
    (?:^|/)                                     # baslangic
    (?:
        src/[A-Za-z0-9_\-./]+\.(?:vue|jsx?|tsx?|scss|css|less|s[ac]ss)(?:[?#]|$)
        | src/(?:locales|i18n|lang|assets)/[A-Za-z0-9_\-./]+\.(?:json|ya?ml|toml)(?:[?#]|$)
        | @vite/                                # /@vite/client vs.
        | @id/                                  # /@id/xxx virtual
        | \.vite/                               # /.vite/ cache
        | node_modules/\.vite/                  # deep vite cache
        | \.vue\?vue&type=                     # Vite Vue plugin query
        | \.[jt]sx?\?type=                      # Vite TS plugin query
    )
    """,
    re.VERBOSE | re.I
)

_JSLUICE_ROUTER_PLACEHOLDER = re.compile(
    r"""
    /:[a-zA-Z_$][\w$]{0,30}                     # /:id, /:userId
    |
    /\*[a-zA-Z_$]                                # /*pathMatch (Vue3 catch-all)
    """,
    re.VERBOSE
)

_JSLUICE_CDN_INTERNAL = re.compile(
    r"""
    (?:^|/)
    (?:
        cdn-cgi/                                 # Cloudflare internal
        | __cf_/                                 # Cloudflare workers
    )
    """,
    re.VERBOSE
)

_JSLUICE_DOC_INTERNAL = re.compile(
    r"(?:^|/)(?:xl/|word/|ppt/|docProps/|customXml/|_rels/|META-INF/|"
    r"\[Content_Types\]\.xml|persons/person\.xml|theme/theme\d*\.xml)"

    r"|^/?(?:content|styles|meta|workbook|sharedStrings|calcChain|"
    r"objectdata|comments\d*|drawing\d*|sheet\d+)\.xml$"
    r"|^\.xml$|\.rels$",
    re.I
)

_JSLUICE_OOXML_NS = re.compile(
    r"^https?://(?:"
    r"schemas\.(?:microsoft|xmlsoap|openxmlformats|google)\.(?:com|org)|"
    r"[a-z0-9]+\.openxmlformats\.org|purl\.(?:org|oclc\.org)|"
    r"www\.w3\.org|xml\.apache\.org|[a-z0-9.\-]*\.oasis-open\.org)/",
    re.I
)

_JSLUICE_URL_LIMIT_PER_BATCH = 50
_JSLUICE_MAX_TOTAL_JS = 5000

def _jsluice_confidence_score(js_type, is_absolute, has_api_shape):

    active_call = (js_type in ("fetch", "xhr.open", "WebSocket")
                   or js_type.startswith("axios.")
                   or (("." in js_type)
                       and js_type.rsplit(".", 1)[-1] in ("get", "post", "put", "delete", "patch")))
    dynamic = js_type in ("template-literal", "concatenation", "function-call")
    if active_call and (is_absolute or has_api_shape):
        return "high"
    if is_absolute and has_api_shape:
        return "high"

    if active_call or is_absolute or (dynamic and has_api_shape):
        return "medium"
    return "low"

TOOL_TIMEOUTS = {
    "subfinder": 300, "amass": 180, "assetfinder": 60, "findomain": 60, "bbot": 300,
    "puredns": 240, "shuffledns": 240,
    "dnsx": 120, "httpx": 180, "gowitness": 240,
    "gau": 120, "urlfinder": 150, "katana": 180, "gospider": 120, "hakrawler": 120, "paramspider": 90,
    "nmap": 300, "naabu": 120, "masscan": 60,
    "wafw00f": 60, "whatweb": 90, "testssl": 180,
    "arjun": 150, "ffuf": 240, "feroxbuster": 240, "trufflehog": 120, "gitleaks": 60,
    "dalfox": 300,
    "nuclei": 900,
    "jsluice": 300,
}

ALLOWED_XTOOLS = {
    "subfinder", "amass", "assetfinder", "findomain", "bbot",
    "puredns", "shuffledns", "dnsx", "httpx", "gowitness",
    "gau", "urlfinder", "katana", "gospider", "hakrawler", "paramspider",
    "nmap", "naabu", "wafw00f", "whatweb",
    "arjun", "ffuf", "dalfox", "nuclei",
    "jsluice",

}

TOOL_PHASE = {
    "subfinder": 0, "amass": 0, "assetfinder": 0, "findomain": 0, "bbot": 0,
    "puredns": 0, "shuffledns": 0,
    "dnsx": 1, "httpx": 1,
    "gowitness": 2, "gau": 2, "urlfinder": 2, "katana": 2, "gospider": 2, "hakrawler": 2, "paramspider": 2,
    "naabu": 3, "nmap": 3, "masscan": 3,
    "wafw00f": 4, "whatweb": 4, "testssl": 4,
    "arjun": 5, "ffuf": 5, "feroxbuster": 5, "trufflehog": 5, "gitleaks": 5,
    "nuclei": 6, "dalfox": 6,
    "jsluice": 5,
}

WARN_TOOLS = {
    "gitleaks": ("git repo/secret aracı; raw/ klasörünü tarar. trufflehog ile örtüşür → --exclude gitleaks",
                 "git repo/secret tool; scans the raw/ folder. Overlaps with trufflehog → --exclude gitleaks"),
    "trufflehog": ("Canlı siteyi taramaz; toplanan ham çıktıları (raw/) secret için tarar",
                   "Does not scan the live site; scans collected raw output (raw/) for secrets"),
    "bbot": ("Kocaman framework, çok yavaş; subfinder+amass ile aynı işi yapar → --exclude bbot önerilir",
             "Huge framework, very slow; does the same job as subfinder+amass → --exclude bbot recommended"),
    "masscan": ("Root (sudo) gerektirir + çok yavaş (65535 port); naabu yeterli → --exclude masscan önerilir",
                "Requires root (sudo) + very slow (65535 ports); naabu is enough → --exclude masscan recommended"),
    "amass": ("subfinder ile örtüşür; v4'te yavaş/DB-tabanlı olabilir → gerekmezse --exclude amass",
              "Overlaps with subfinder; v4 can be slow/DB-based → --exclude amass if not needed"),
    "nuclei": ("Aktif tarama (payload gönderir). Sadece CANLI hostlara, en son çalışır",
               "Active scan (sends payloads). Only on LIVE hosts, runs last"),

}

LINE_SAFE_TOOLS = {
    "subfinder", "assetfinder", "findomain", "puredns", "shuffledns", "amass",
    "dnsx", "httpx", "gau", "urlfinder", "waybackurls", "katana", "hakrawler", "gospider",
    "naabu", "bbot", "trufflehog",
}

BATCHED_CRAWLERS = {"katana", "gospider", "hakrawler"}

FFUF_WORDLISTS = [
    "/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt",
    "/usr/share/seclists/Discovery/Web-Content/common.txt",
    "/usr/share/wordlists/dirb/common.txt",
]

_BUNDLED_DNS_WL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dns_fallback.txt")
_SECLISTS_DNS = ("/usr/share/seclists/Discovery/DNS/", "/usr/share/wordlists/seclists/Discovery/DNS/")
_OWN_DNS_WL = os.path.expanduser("~/.config/reconceptor/dns_wordlist.txt")      # the user's own list comes first
DNS_WORDLISTS = [_OWN_DNS_WL] + [
    d + f for f in ("subdomains-top1million-20000.txt", "subdomains-top1million-5000.txt",
                    "bitquark-subdomains-top100000.txt") for d in _SECLISTS_DNS] + [
    "/usr/share/dnsrecon/subdomains-top1mil.txt",
    "/usr/share/amass/wordlists/subdomains-top1mil-5000.txt",
    _BUNDLED_DNS_WL,
]
PUBLIC_RESOLVERS = ["1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9",
                    "149.112.112.112", "208.67.222.222", "208.67.220.220",
                    "64.6.64.6", "76.76.2.0"]

def _free_memory():
    """MB that programs can still get, 0 if unknown."""
    try:
        with open("/proc/meminfo") as f:
            return next(int(x.split()[1]) for x in f if x.startswith("MemAvailable:")) // 1024
    except (OSError, StopIteration, ValueError):
        return 0

def _go_memory_limit(share=0.6):
    """Environment that makes a Go program clean up its memory before the computer runs out of it."""
    free = _free_memory()
    return {"GOMEMLIMIT": f"{max(512, int(free * share))}MiB"} if free and not os.environ.get("GOMEMLIMIT") else {}

def _read_capped(path, cap=50 * 1024 * 1024):

    with open(path, encoding="utf-8", errors="replace") as _fh:
        return _fh.read(cap).strip()

class XToolRunner:
    def __init__(self, domain, raw_dir, datastore, progress, config):
        self.domain = domain
        self.raw_dir = raw_dir
        self.ds = datastore
        self.progress = progress
        self.config = config
        self._subs_file = None
        self._live_file = None
        self._resolvers = None
        self._random_agent = bool(config.get("random_agent", False))
        self._brute_done = False
        self._headless = bool(config.get("headless", False))
        self._katana_xhr = None         # does the installed katana know -xhr?

        self._js_browser_dl = bool(config.get("js_browser_dl", False))
        self._js_resp_dir = config.get("js_resp_dir", None)
        self._gentle_pace = config.get("gentle_pace", None)

        _krate = config.get("katana_rate", None)
        if _krate and int(_krate) > 0:
            self._katana_rl = int(_krate)
        elif self._gentle_pace:
            self._katana_rl = max(2, round(1.0 / self._gentle_pace))
        else:
            self._katana_rl = 120
        try:
            m = float(config.get("tool_timeout_mult", 1.0))

            self._tmult = 0.0 if m == 0 else max(1.0, m)
        except (TypeError, ValueError):
            self._tmult = 1.0
        try:
            mb = int(config.get("tool_max_output_mb", 0))

            self._max_out = max(0, mb) * 1024 * 1024
        except (TypeError, ValueError):
            self._max_out = 0
        try:

            self._crawl_batch = max(1, int(config.get("crawl_batch", 25)))
        except (TypeError, ValueError):
            self._crawl_batch = 25
        try:
            self._crawl_max = max(self._crawl_batch, int(config.get("crawl_max", 1000)))
        except (TypeError, ValueError):
            self._crawl_max = 1000

        self._crawl_scope = str(config.get("crawl_scope", "live")).lower()
        if self._crawl_scope not in ("apex", "live", "all"):
            self._crawl_scope = "live"
        try:
            self._crawl_depth = max(0, int(config.get("crawl_depth", 0)))
        except (TypeError, ValueError):
            self._crawl_depth = 0
        try:
            self._crawl_timeout = max(0, int(config.get("crawl_timeout", 0)))
        except (TypeError, ValueError):
            self._crawl_timeout = 0
        try:

            self._crawl_mrs = max(0, int(config.get("crawl_mrs_mb", 4))) * 1024 * 1024
        except (TypeError, ValueError):
            self._crawl_mrs = 4 * 1024 * 1024

        self._api_keys = {k: v for k, v in (config.get("api_keys") or {}).items() if v}
        self._subfinder_pc = None

    def _to(self, tool):
        if self._tmult == 0:
            return None
        return int(TOOL_TIMEOUTS.get(tool, 120) * self._tmult)

    def run(self, tool_names, parallel=False, after_enum_hook=None):
        safe = [t for t in tool_names if t in ALLOWED_XTOOLS]
        self.progress.set_total(len(tool_names))
        for r in [t for t in tool_names if t not in ALLOWED_XTOOLS]:
            self.progress.finish(f"xtool:{r}", "skipped", _t("İzin verilmeyen tool","Tool not allowed"))
        for t in safe:
            if t in WARN_TOOLS:
                self.progress.warn(f"{t}: {_t(*WARN_TOOLS[t])}")

        available = [t for t in safe if tool_exists(t)]
        for m in [t for t in safe if not tool_exists(t)]:
            self.progress.finish(f"xtool:{m}", "skipped", _t("PATH'de yok", "not in PATH"))
        if not available:
            return

        phases = {}
        for t in available:
            phases.setdefault(TOOL_PHASE.get(t, 9), []).append(t)

        _hook_done = False
        for phase in sorted(phases):
            tools = phases[phase]
            # Both run massdns with the same words and resolvers: shuffledns is only needed if puredns brings nothing.
            spare = "puredns" in tools and "shuffledns" in tools
            if spare:
                tools.remove("shuffledns")
            if phase == 0 and ("puredns" in tools or "shuffledns" in tools):
                self._write_resolvers()

            if phase >= 1 and after_enum_hook is not None and not _hook_done:
                try:
                    after_enum_hook()
                except Exception:
                    pass
                _hook_done = True

            if phase >= 1 and self._subs_file is None:
                self._write_subs_file()

            if phase >= 2 and self._live_file is None:
                self._derive_live_fallback()
            if parallel and len(tools) > 1:
                ts = [threading.Thread(target=self._run_one, args=(t,), daemon=True) for t in tools]
                for th in ts:
                    th.start()
                for th in ts:
                    th.join()
            else:
                for t in tools:
                    self._run_one(t)
            if spare and self._brute_done:
                self.progress.finish("xtool:shuffledns", "skipped",
                                     _t("puredns aynı listeyi zaten denedi", "puredns already tried the same list"))
            elif spare:
                self._run_one("shuffledns")
            if phase == 1:
                self._build_live_file()

        if after_enum_hook is not None and not _hook_done:
            try:
                after_enum_hook()
            except Exception:
                pass

    def _write_subs_file(self):
        subs = set(self.ds.get_values("subdomain"))
        subs.add(self.domain)
        self._subs_file = os.path.join(self.raw_dir, "_subdomains.txt")
        try:
            with open(self._subs_file, "w", encoding="utf-8") as f:
                f.write("\n".join(sorted(subs)) + "\n")
            self.progress.info(_t(f"probe için {len(subs)} subdomain dosyalandı", f"{len(subs)} subdomains written to file for probing"))
        except Exception:
            self._subs_file = None

    def _build_live_file(self):
        httpx_raw = os.path.join(self.raw_dir, "httpx_raw.json")
        live = set()
        if os.path.exists(httpx_raw):
            import json
            try:
                with open(httpx_raw, encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if not line.startswith("{"):
                            continue
                        try:
                            o = json.loads(line)
                        except json.JSONDecodeError:
                            continue
                        u = o.get("url") or o.get("input")
                        if u:
                            live.add(u)
            except Exception:
                pass
        if live:
            self._live_file = os.path.join(self.raw_dir, "_live.txt")
            with open(self._live_file, "w", encoding="utf-8") as f:
                f.write("\n".join(sorted(live)) + "\n")
            self.progress.info(_t(f"nuclei/gowitness için {len(live)} CANLI host dosyalandı", f"{len(live)} LIVE hosts written to file for nuclei/gowitness"))

    def _derive_live_fallback(self):
        if self._subs_file and os.path.exists(self._subs_file):
            self._live_file = self._subs_file

    def _write_resolvers(self):
        self._resolvers = os.path.join(self.raw_dir, "_resolvers.txt")
        try:
            with open(self._resolvers, "w", encoding="utf-8") as f:
                f.write("\n".join(PUBLIC_RESOLVERS) + "\n")
        except Exception:
            self._resolvers = None

    def _first_existing(self, paths):
        for p in paths:
            if os.path.exists(p) and os.path.getsize(p):
                return p
        return None

    def _run_one(self, tool):
        name = f"xtool:{tool}"
        self.progress.start(name)

        if tool == "masscan" and (not hasattr(os, "geteuid") or os.geteuid() != 0):
            self.progress.finish(name, "skipped", _t("root (sudo) gerektirir", "requires root (sudo)")); return
        if tool in ("ffuf", "feroxbuster") and not self._first_existing(FFUF_WORDLISTS):
            self.progress.finish(name, "skipped", t("wordlist bulunamadı (seclists?)","wordlist not found (seclists?)")); return
        if tool in ("puredns", "shuffledns"):
            if not self._first_existing(DNS_WORDLISTS):
                self.progress.finish(name, "skipped", _t("DNS wordlist yok (seclists?)", "DNS wordlist missing (seclists?)")); return
            if not self._resolvers or not os.path.exists(self._resolvers):
                self.progress.finish(name, "skipped", _t("resolver listesi yok", "resolver list missing")); return
            if not tool_exists("massdns"):
                self.progress.finish(name, "skipped", t("massdns gerekli (bağımlılık)","massdns required (dependency)")); return
            if tool == "shuffledns":
                return self._run_shuffledns(name)
            if tool == "puredns":
                return self._run_puredns(name)

        if tool == "arjun":
            return self._finish_generic(name, tool, self._run_arjun())
        if tool == "dalfox":
            return self._finish_generic(name, tool, self._run_dalfox())
        if tool == "nuclei":
            return self._run_nuclei(name)
        if tool == "gowitness":
            return self._run_gowitness(name)
        if tool == "feroxbuster":
            return self._run_feroxbuster(name)
        if tool == "ffuf":
            return self._run_ffuf(name)
        if tool == "testssl":
            return self._run_testssl(name)
        if tool == "paramspider":
            return self._run_paramspider(name)
        if tool == "subfinder":
            return self._run_subfinder(name)
        if tool == "gau":
            return self._run_gau(name)
        if tool == "naabu":
            return self._run_naabu(name)
        if tool == "masscan":
            return self._run_masscan(name)
        if tool == "gitleaks":
            return self._run_gitleaks(name)
        if tool == "jsluice":
            return self._run_jsluice(name)

        if tool in BATCHED_CRAWLERS:
            return self._run_crawler_batched(name, tool)
        if tool == "httpx" and not self._httpx_bin():
            self.progress.finish(name, "skipped",
                                 t("PD httpx bulunamadı (PATH'teki 'httpx' python kütüphanesi). "
                                   "Kali'de: 'httpx-toolkit' kur, ya da ~/go/bin'i PATH'e öne al",
                                   "PD httpx not found ('httpx' in PATH is the python library). "
                                   "On Kali: install 'httpx-toolkit', or put ~/go/bin first in PATH"))
            return

        cmd = self._build_cmd(tool)
        if cmd is None:
            self.progress.finish(name, "skipped", t("girdi yok (liste boş)","no input (empty list)")); return

        raw_path = os.path.join(self.raw_dir, f"{tool}_raw{self._ext(tool)}")
        result = run_tool(cmd, timeout=self._to(tool), input_data=None,
                          max_output_bytes=self._max_out, raw_path=raw_path)

        if tool in LINE_SAFE_TOOLS:
            self._finish_streaming(name, tool, result)
        else:
            self._finish_generic(name, tool, result)

    def _ingest_raw(self, tool, result):
        path = getattr(result, "raw_path", None)
        if not path or not os.path.exists(path):
            return self._store(tool, parse_output(tool, result.stdout or "").values)
        total, lost, CHUNK = 0, 0, 20000
        with open(path, encoding="utf-8", errors="replace") as f:
            while buf := list(itertools.islice(f, CHUNK)):
                try:
                    total += self._store(tool, parse_output(tool, "".join(buf)).values)
                except Exception:           # one odd part must not cost the others
                    lost += len(buf)
        if lost:
            self.progress.warn(_t(f"{tool}: {lost} satır işlenemedi (raw/ dosyasında duruyor)",
                                  f"{tool}: {lost} lines could not be processed (they are in the raw/ file)"))
        return total

    def _finish_streaming(self, name, tool, result):
        total = self._ingest_raw(tool, result)
        if total == 0:
            if getattr(result, "skipped", False):
                self.progress.finish(name, "skipped", _t("manuel atlandı (henüz çıktı yoktu)", "manually skipped (no output yet)")); return
            p = getattr(result, "raw_path", None)
            had = bool(p and os.path.exists(p) and os.path.getsize(p) > 0)
            if result.error and "returncode" in str(result.error) and tool == "httpx":
                self.progress.finish(name, "error",
                    t("hata (PD httpx değil python httpx olabilir: 'which httpx')",
                      "error (PD httpx may be python httpx: 'which httpx')")); return
            if had:
                self.progress.finish(name, "empty",
                    t("çıktı vardı ama ayrıştırılamadı (parser/scope) — raw/ dosyasına bak",
                      "had output but couldn't parse (parser/scope) — check raw/ file")); return
            self.progress.finish(name, "empty", self._diagnose_empty(tool, result)); return
        if getattr(result, "skipped", False):
            note = t(" (atlandı — bulunanlar korundu)", " (skipped — found items kept)")
        elif getattr(result, "partial", False):
            note = t(" (kısmi — süre/çıktı sınırı, bulunanlar korundu)",
                     " (partial — time/output limit, found items kept)")
        else:
            note = ""
        self.progress.finish(name, "ok", f"{total} " + t("veri", "items") + note)

    def _crawler_targets(self):
        if self._crawl_scope == "apex":
            return [f"https://{self.domain}"]
        src = self._subs_file if self._crawl_scope == "all" else self._live_file
        if not src or not os.path.exists(src):
            src = self._live_file or self._subs_file
        if not src or not os.path.exists(src):
            return []
        seen, out = set(), []
        try:
            for line in open(src, encoding="utf-8"):
                u = line.strip()
                if not u:
                    continue
                if not u.startswith("http"):
                    u = "https://" + u

                u = u.replace(":443/", "/").replace(":80/", "/")
                if u.endswith(":443"):
                    u = u[:-4]
                elif u.endswith(":80"):
                    u = u[:-3]
                if u not in seen:
                    seen.add(u); out.append(u)
                if len(out) >= self._crawl_max:
                    break
        except Exception:
            return []
        return out

    def _batches(self, items):
        b = self._crawl_batch
        for i in range(0, len(items), b):
            yield items[i:i + b]

    def _browser_flags(self):
        """--headless --js-browser-dl: katana itself crawls with Chrome (for sites whose firewall blocks the plain crawl).

        With --headless alone browser_pages.py runs the pages. katana with many tabs reports most of them as failed
        (42 of 55 in a test with 8 sites) and then its links are lost too, so it makes the plain crawl, which is complete.
        """
        if not (self._headless and self._js_browser_dl):
            return []
        flags = ["-headless", "-no-sandbox", "-c", "4", "-p", "2", "-timeout", "20"]
        if any(tool_exists(b) for b in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable")):
            flags.append("-system-chrome")          # else katana downloads a browser of its own
        if self._katana_xhr is None:
            r = run_tool(["katana", "-h"], timeout=20)
            self._katana_xhr = "-xhr-extraction" in (r.stdout or "") + (r.stderr or "")
            if not self._katana_xhr:
                self.progress.warn(_t("Bu katana sürümü tarayıcının gönderdiği istekleri yazamıyor (-xhr yok) → katana'yı güncelle",
                                      "This katana version cannot write down the requests of the browser (no -xhr) → update katana"))
        if self._katana_xhr:
            flags += ["-xhr", "-jsonl", "-omit-raw", "-omit-body"]
        if self._js_resp_dir:
            flags += ["-sr", "-srd", self._js_resp_dir]
        return flags

    def _login_flags(self):
        """With the login of the user katana must not follow "log out" or "delete": it would end the session."""
        from core.http_client import auth_active
        from core.url_constructor import crawler_stop
        return ["-cos", crawler_stop()] if auth_active() else []

    def _crawler_cmd(self, tool, list_file, depth):
        if tool == "katana":

            cmd = ["katana", "-list", list_file, "-silent", "-nc", "-d", depth,
                   "-jc", "-kf", "all", "-fs", "rdn",
                   "-rl", str(self._katana_rl)] + (self._browser_flags() or ["-c", "10", "-p", "5"]) + self._login_flags()
            _extra = self._xtool_extra_headers(authscan=True)
            if _extra:
                cmd += _extra
            elif self._random_agent:
                cmd += ["-H", "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                              "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"]
            if self._crawl_mrs > 0:
                cmd += ["-mrs", str(self._crawl_mrs)]
            if self._crawl_timeout > 0:
                cmd += ["-ct", str(self._crawl_timeout)]
            return cmd
        if tool == "gospider":

            cmd = ["gospider", "-S", list_file, "-d", depth]
            if self._crawl_timeout > 0:
                cmd += ["--timeout", str(max(1, self._crawl_timeout))]
            return cmd
        return None

    def _crawl_depth_for(self):
        if self._crawl_depth > 0:
            return str(self._crawl_depth)
        return "3" if self._crawl_scope == "apex" else "2"

    def _run_crawler_batched(self, name, tool):
        targets = self._crawler_targets()
        ext = self._ext(tool)

        if not targets:
            d = self.domain
            fdepth = str(self._crawl_depth) if self._crawl_depth > 0 else "3"
            if tool == "katana":
                cmd = ["katana", "-u", f"https://{d}", "-silent", "-nc",
                       "-d", fdepth, "-jc", "-kf", "all", "-fs", "rdn", "-rl", str(self._katana_rl)] + self._browser_flags() + self._login_flags()
                _extra = self._xtool_extra_headers(authscan=True)
                if _extra:
                    cmd += _extra
                elif self._random_agent:
                    cmd += ["-H", "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                                  "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"]
                if self._crawl_mrs > 0:
                    cmd += ["-mrs", str(self._crawl_mrs)]
                if self._crawl_timeout > 0:
                    cmd += ["-ct", str(self._crawl_timeout)]
                stdin = None
            elif tool == "gospider":
                cmd, stdin = (["gospider", "-s", f"https://{d}", "-q",
                               "-d", fdepth], None)
            else:
                cmd, stdin = (["hakrawler", "-d", fdepth, "-subs", "-u"], f"https://{d}\n")
            raw = os.path.join(self.raw_dir, f"{tool}_raw{ext}")
            r = run_tool(cmd, timeout=self._to(tool), input_data=stdin,
                         max_output_bytes=self._max_out, raw_path=raw)
            total = self._ingest_raw(tool, r)
            note = t(" (kısmi)", " (partial)") if getattr(r, "partial", False) else ""
            self.progress.finish(name, "ok" if total else "empty", f"{total} " + t("veri", "items") + note)
            return

        batches = list(self._batches(targets))
        depth = self._crawl_depth_for()
        total, partial_any, ok_batches, skipped_any = 0, False, 0, False
        for bi, chunk in enumerate(batches, 1):
            bf = os.path.join(self.raw_dir, f"_crawl_{tool}_b{bi}.txt")
            try:
                with open(bf, "w", encoding="utf-8") as f:
                    f.write("\n".join(chunk) + "\n")
            except Exception:
                continue
            if tool == "hakrawler":
                cmd, stdin = (["hakrawler", "-d", depth, "-subs", "-u"], "\n".join(chunk) + "\n")
            else:
                cmd, stdin = (self._crawler_cmd(tool, bf, depth), None)
            raw = os.path.join(self.raw_dir, f"{tool}_raw_b{bi}{ext}")
            r = run_tool(cmd, timeout=self._to(tool), input_data=stdin,
                         max_output_bytes=self._max_out, raw_path=raw)
            total += self._ingest_raw(tool, r)
            partial_any = partial_any or getattr(r, "partial", False)
            ok_batches += 1
            if getattr(r, "skipped", False):

                skipped_any = True
                break
        note = ""
        if skipped_any:
            note = " · " + t("atlandı (kalan parçalar çalıştırılmadı)", "skipped (remaining batches not run)")
        elif partial_any:
            note = " · " + t("kısmi parça(lar) var", "partial batch(es)")
        self.progress.finish(name, "ok" if total else ("skipped" if skipped_any else "empty"),
                             f"{total} " + t("veri", "items") + f" · {ok_batches} " + t("parça", "batches") + f"×{self._crawl_batch} " + t("host", "hosts") + f"{note}")

    def _finish_generic(self, name, tool, result):
        if not result.stdout or not result.stdout.strip():
            reason = result.error or t("çıktı yok", "no output")
            err = (getattr(result, "stderr", "") or "").strip().replace("\n", " ")
            if err and result.error:
                reason = f"{result.error} → {err[:90]}"
            status = "error" if result.killed or "returncode" in str(result.error or "") else "empty"
            if tool == "httpx" and "returncode" in str(result.error or ""):
                reason += "  (PATH'te PD httpx yerine python httpx olabilir: 'which httpx')"
            self.progress.finish(name, status, reason); return
        parsed = parse_output(tool, result.stdout)
        if not parsed.ok or not parsed.values:
            self.progress.finish(name, "empty", t("sonuç yok","no results")); return
        total = self._store(tool, parsed.values)
        if total == 0:
            self.progress.finish(name, "empty", _t("veri yok", "no data")); return
        note = ""
        if getattr(result, "partial", False):

            note = t(" (kısmi — süre/çıktı sınırı, bulunanlar korundu)",
                     " (partial — time/output limit, found items kept)")
        self.progress.finish(name, "ok", f"{total} " + t("veri", "items") + note)

    def _store(self, tool, values):
        total = 0
        for dtype, vals in split_typed(values).items():
            if dtype not in ("subdomain", "url", "port", "ip", "technology",
                             "secret", "parameter", "email", "meta"):
                continue
            for v in vals:
                if tool in ("ffuf", "feroxbuster") and dtype == "subdomain":
                    continue
                if v.startswith("browser_request=") and not self.ds._host_in_scope(safe_host(v.split("|")[1])):
                    continue

                if self.ds.add(dtype, v, tool) is not None:
                    total += 1
        return total

    _ARJUN_STATIC = re.compile(r"\.(js|css|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot|"
                               r"map|mp4|webm|pdf|zip|gz|xml|txt)(\?|$)", re.I)

    def _arjun_targets(self, cap=12):
        urls = set()
        for u in self.ds.get_values("url"):
            if u.startswith("http") and not self._ARJUN_STATIC.search(u):
                urls.add(u)

        from urllib.parse import urlparse as _up
        for v in self.ds.get_values("meta"):
            if v.startswith("js_endpoint="):
                p = v.split("=", 1)[1].split("|", 2)
                if len(p) == 3 and p[2].startswith("/") and not self._ARJUN_STATIC.search(p[2]):

                    try:
                        _src = p[1][6:] if p[1].startswith("[dyn] ") else p[1]
                        src_host = _up(_src).netloc if _src.startswith("http") else ""
                    except Exception:
                        src_host = ""
                    host = src_host or self.domain
                    urls.add(f"https://{host}{p[2]}")

        DYN = re.compile(r"\?|/api/|/v\d+/|/graphql|/search|/query|/filter|/user|"
                         r"/account|/order|/product|/item|/profile|/cart|/checkout", re.I)

        def _prio(u):
            if "?" in u:
                return 0
            if DYN.search(u):
                return 1
            if (u.rstrip("/").count("/") > 2):
                return 2
            return 3

        ranked = sorted(urls, key=lambda u: (_prio(u), len(u)))
        ranked = [u for u in ranked if _prio(u) <= 2]
        return ranked[:cap]

    def _run_arjun(self):
        raw_path = os.path.join(self.raw_dir, "arjun_raw.json")
        targets = self._arjun_targets()
        if targets:
            capped = os.path.join(self.raw_dir, "_arjun_targets.txt")
            with open(capped, "w", encoding="utf-8") as f:
                f.write("\n".join(targets) + "\n")
            target_args = ["-i", capped]
            note = f"{len(targets)} dinamik endpoint"
        elif self._live_file and os.path.exists(self._live_file):

            lines = [l.strip() for l in open(self._live_file, encoding="utf-8")
                     if l.strip().startswith("http")][:8]
            capped = os.path.join(self.raw_dir, "_arjun_targets.txt")
            with open(capped, "w", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")
            target_args = ["-i", capped] if lines else ["-u", f"https://{self.domain}"]
            note = t("canlı kökler (dinamik endpoint yok)", "live roots (no dynamic endpoints)")
        else:
            target_args = ["-u", f"https://{self.domain}"]
            note = t("sadece apex", "apex only")
        run_tool(["arjun", *target_args, "-oJ", raw_path, "-q", "-m", "GET,POST"],
                 timeout=self._to("arjun"), max_output_bytes=self._max_out)
        if os.path.exists(raw_path):
            try:
                content = _read_capped(raw_path)
                if content and content != "{}":
                    return RunResult(stdout=content, returncode=0, error=None)
            except Exception:
                pass
        return RunResult(stdout="", returncode=1,
                         error=t(f"param yok ({note}) — hedef WAF/CDN olabilir veya param almıyor",
                                  f"no params ({note}) — target may be WAF/CDN or takes no params"))

    def _dalfox_targets(self, cap=60):
        from urllib.parse import urlparse as _up, parse_qs as _pq
        cand = set()
        for u in self.ds.get_values("url"):
            if u.startswith("http") and "?" in u and "=" in u and not self._ARJUN_STATIC.search(u):
                cand.add(u)
        seen = set(); uniq = []
        for u in sorted(cand):
            try:
                p = _up(u); sig = (p.netloc, p.path, tuple(sorted(_pq(p.query).keys())))
            except Exception:
                sig = u
            if sig in seen:
                continue
            seen.add(sig); uniq.append(u)
        return uniq[:cap]

    def _run_dalfox(self):
        raw_path = os.path.join(self.raw_dir, "dalfox_raw.json")
        targets = self._dalfox_targets()
        if not targets:
            return RunResult(stdout="", returncode=1,
                             error=t("parametreli URL yok (XSS yüzeyi yok)",
                                     "no parametered URLs (no XSS surface)"))
        tf = os.path.join(self.raw_dir, "_dalfox_targets.txt")
        try:
            with open(tf, "w", encoding="utf-8") as fh:
                fh.write("\n".join(targets) + "\n")
        except Exception:
            return RunResult(stdout="", returncode=1, error=t("hedef dosyası yazılamadı", "could not write target file"))
        cmd = ["dalfox", "file", tf, "--silence", "--no-color", "--no-spinner",
               "--format", "json", "-o", raw_path, "-w", "30",
               "--skip-bav",
               "--skip-mining-dict",
               "--skip-grepping"]
        if self._random_agent:
            cmd += ["--user-agent",
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                    "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"]
        run_tool(cmd, timeout=self._to("dalfox"), max_output_bytes=self._max_out)
        if os.path.exists(raw_path):
            try:
                content = _read_capped(raw_path)
                if content and content not in ("[]", "{}"):
                    return RunResult(stdout=content, returncode=0, error=None)
            except Exception:
                pass
        return RunResult(stdout="", returncode=1,
                         error=t(f"XSS bulunamadı ({len(targets)} URL test edildi)",
                                 f"no XSS found ({len(targets)} URLs tested)"))

    NUCLEI_GROUP = 15           # hosts for one run, more with much memory: 47 hosts have taken 6.5 GB

    def _run_nuclei(self, name):
        target = self._live_file
        if not target or not os.path.exists(target):
            self.progress.finish(name, "skipped", t("canlı host listesi yok (httpx çalıştır)","no live host list (run httpx)")); return
        out = os.path.join(self.raw_dir, "nuclei_raw.json")
        sev = self.config.get("nuclei_severity", "medium,high,critical")
        with open(target, encoding="utf-8", errors="ignore") as f:
            hosts = list(dict.fromkeys(x.strip() for x in f if x.strip()))
        open(out, "w").close()
        size = max(self.NUCLEI_GROUP, int(_free_memory() / 1024 * 3.5))
        n = min(10, -(-len(hosts) // size))            # ten groups at most: each one loads the templates again
        todo = [(hosts[i::n], False) for i in range(n)]
        limit, started = self._to("nuclei"), time.time()
        unfinished, note, err, n = [], "", "", 0
        while todo:
            group, careful = todo.pop(0)
            left = None if limit is None else limit - (time.time() - started)
            if left is not None and left < 5:
                note = t("süre aşıldı", "timed out")
                unfinished += group + [h for g, _c in todo for h in g]
                break
            n += 1
            lst, part = (os.path.join(self.raw_dir, f"_nuclei_b{n}{x}") for x in (".txt", ".json"))
            with open(lst, "w", encoding="utf-8") as f:
                f.write("\n".join(group) + "\n")
            cmd = ["nuclei", "-l", lst, "-jsonl", "-o", part, "-silent",
                   "-severity", sev, "-rl", "200", "-c", "10" if careful else "30",
                   *(["-bs", "5", "-interactions-cache-size", "1000"] if careful else []),
                   "-timeout", "8", "-retries", "1"]
            result = run_tool(cmd, timeout=left and int(left), max_output_bytes=self._max_out, env=_go_memory_limit())
            err = err or (result.stderr or "").strip().replace("\n", " ")
            found = ""
            if os.path.exists(part):
                found = _read_capped(part)
                with open(out, "a", encoding="utf-8") as f:            # findings made before a crash count
                    f.write(found if not found or found.endswith("\n") else found + "\n")
            for x in (lst, part):
                try:
                    os.remove(x)
                except OSError:
                    pass
            if result.skipped:
                note = t("atlandı (manuel Ctrl+K)", "skipped (manual Ctrl+K)")
                unfinished += group + [h for g, _c in todo for h in g]
                break
            if result.killed and (len(group) > 1 or not careful):       # out of memory: again with fewer hosts at a time
                self.progress.warn(t(f"nuclei bellek yüzünden kapandı ({len(group)} host) → daha küçük parçalarla tekrar deneniyor",
                                     f"nuclei ran out of memory ({len(group)} hosts) → trying again in smaller parts"))
                half = -(-len(group) // 2)
                todo[:0] = [(g, True) for g in (group[:half], group[half:]) if g]
            elif result.error:
                note = str(result.error)
                unfinished += group
        rest = f" · {len(unfinished)}/{len(hosts)} " + t("host TAMAMLANMADI", "hosts NOT FINISHED") + (f" ({note})" if note else "") if unfinished else ""
        if unfinished:
            with open(os.path.join(self.raw_dir, "_nuclei_unfinished.txt"), "w", encoding="utf-8") as f:
                f.write("\n".join(dict.fromkeys(unfinished)) + "\n")
            rest += " → raw/_nuclei_unfinished.txt"

        content = _read_capped(out)
        if not content:
            reason = t("bulgu yok", "no findings") + rest
            if err:
                reason = f"{reason} → {err[:90]}"
            self.progress.finish(name, "error" if unfinished else "empty", reason); return
        total = self._store("nuclei", list(dict.fromkeys(parse_output("nuclei", content).values)))
        self.progress.finish(name, "ok", f"{total} " + t("bulgu", "findings") + rest)

    def _apex_in_scope(self):
        try:
            return bool(self.ds._host_in_scope(self.domain))
        except Exception:
            return True

    def _run_feroxbuster(self, name):
        if not self._apex_in_scope():
            self.progress.finish(name, "skipped", _t("apex --scope dışı → aktif dizin-fuzz atlandı",
                                                     "apex out of --scope → active dir-fuzz skipped")); return
        wl = self._first_existing(FFUF_WORDLISTS)
        if not wl:
            self.progress.finish(name, "skipped", _t("wordlist yok (seclists?)", "wordlist missing (seclists?)")); return
        out = os.path.join(self.raw_dir, "feroxbuster_raw.json")
        cmd = ["feroxbuster", "-u", f"https://{self.domain}", "-w", wl,
               "-q", "--json", "-o", out, "--no-state",
               "--filter-status", "404,429,500,503"]
        result = run_tool(cmd, timeout=self._to("feroxbuster"), max_output_bytes=self._max_out)
        content = ""
        if os.path.exists(out):
            try:
                content = _read_capped(out)
            except Exception:
                pass
        if not content:
            err = (getattr(result, "stderr", "") or "").strip().replace("\n", " ")
            if result.error:
                reason = result.error + (f" → {err[:90]}" if err else "")
            else:
                reason = t("dizin bulunamadı — NORMAL olabilir (WAF/CDN 403/429 filtrelendi "
                           "ya da wordlist eşleşmedi). Sadece apex taranır",
                           "no directories found — may be NORMAL (WAF/CDN 403/429 filtered "
                           "or wordlist didn't match). Only apex scanned")
            self.progress.finish(name, "empty", reason); return

        parsed = parse_output("feroxbuster", content).values
        if parsed and parsed[0].startswith("meta:fuzz_catchall="):
            p = parsed[0].split("=", 1)[1].split("|", 2)
            kept = parsed[1:]
            for item in [parsed[0]] + kept:
                self.ds.add("meta", item.split(":", 1)[1], "feroxbuster")
            extra = f", {len(kept)} anomali tutuldu" if kept else ""
            self.progress.finish(name, "empty" if not kept else "ok",
                                 t("CDN catch-all", "CDN catch-all") + f" ({p[2]}×{p[1]}) " + t("elendi", "filtered") + extra)
            return
        self._finish_generic(name, "feroxbuster",
                             RunResult(stdout=content, returncode=0, error=None))

    _JSLUICE_URL_LIMIT_PER_BATCH = 50
    _JSLUICE_MAX_TOTAL_JS = 5000

    def _run_jsluice(self, name):
        if not tool_exists("jsluice"):
            self.progress.finish(name, "skipped",
                                 t("jsluice yok — 'go install github.com/BishopFox/jsluice/cmd/jsluice@latest'",
                                   "jsluice not installed — 'go install github.com/BishopFox/jsluice/cmd/jsluice@latest'"))
            return

        has_js_meta = False
        try:
            for v in self.ds.get_values("meta"):
                if v.startswith("js_file="):
                    has_js_meta = True
                    break
        except Exception:
            pass

        if not has_js_meta:
            self.progress.finish(name, "skipped",
                                 t("meta:js_file yok — JS analizinden sonra tekrar denenecek",
                                   "no meta:js_file yet — will retry after JS analysis"))
            return

        try:
            run_jsluice_from_meta(
                self.ds, self.progress, self.domain,
                timeout_sec=self._to("jsluice"),
                progress_name=name,
            )
        except Exception as e:
            self.progress.finish(name, "empty", t(f"jsluice hatasi: {e}", f"jsluice error: {e}"))

    def _read_out_or_stdout(self, out_file, result):
        content = ""
        if out_file and os.path.exists(out_file):
            try:
                content = _read_capped(out_file)
            except Exception:
                content = ""
        if not content:
            content = (getattr(result, "stdout", "") or "").strip()
        return content

    def _diagnose_empty(self, tool, result):
        err = (getattr(result, "stderr", "") or "").strip().replace("\n", " ")
        rc = getattr(result, "returncode", 0) or 0
        e = str(getattr(result, "error", "") or "")
        if "bulunamadı" in e or "not found" in e:
            return t("araç PATH'te yok (kurulu değil / 'which " + tool + "')",
                     "tool not in PATH (not installed / 'which " + tool + "')")
        if "timeout" in e:
            return t(f"süre doldu ({e}) — --patient veya --no-tool-timeout dene",
                     f"timed out ({e}) — try --patient or --no-tool-timeout")
        if "çıktı sınırı" in e or "output limit" in e:
            return e
        if rc and rc != 0:
            return t("hata çıkışı", "error exit") + f" (rc={rc})" + (f" → stderr: {err[:160]}" if err else "")
        if err:
            return t("araç çalıştı, çıktı YOK", "tool ran, NO output") + f" → stderr: {err[:180]}"
        if tool in ("puredns", "shuffledns"):
            return t("boş — mass-DNS brute-force: 6 public resolver rate-limit'lemiş olabilir "
                     "ya da wordlist eşleşmedi (resolver listesi büyütülmeli)",
                     "empty — mass-DNS brute-force: 6 public resolvers may be rate-limiting "
                     "or wordlist didn't match (grow the resolver list)")
        if tool in ("subfinder", "assetfinder", "findomain", "amass"):
            return t("boş — pasif kaynaklar rate-limit'lemiş olabilir (API key ekle veya bekle)",
                     "empty — passive sources may be rate-limiting (add an API key or wait)")
        if tool == "gau":
            return t("boş — gau config bozuk olabilir (rm ~/.gau.toml) ya da rate-limit",
                     "empty — gau config may be broken (rm ~/.gau.toml) or rate-limit")
        if tool == "urlfinder":
            return t("boş — urlfinder tüm kaynaklardan 0 URL. API key'ler yoksa "
                     "sessizce atlar; wayback/commoncrawl rate-limit ihtimali; ya da hedefin geçmiş URL kaydı yok",
                     "empty — urlfinder got 0 URLs from all sources. Without API keys it "
                     "silently skips; wayback/commoncrawl may be rate-limiting; or target has no historical URLs")
        return t("boş — çıktı ve stderr yok (araç bir şey bulamadı)",
                 "empty — no output and no stderr (tool found nothing)")

    def _dns_brute(self, name, tool, cmd_for):
        """Brute force with the first word list that exists; the user's own list wins."""
        wl = self._first_existing(DNS_WORDLISTS)
        if wl == _BUNDLED_DNS_WL:
            self.progress.warn(_t("seclists DNS wordlist yok → gömülü 482-label fallback kullanılıyor (daha dar). "
                                  "Tam brute kapsamı için: apt install seclists",
                                  "seclists DNS wordlist missing → using bundled 482-label fallback (narrower). "
                                  "For full brute coverage: apt install seclists"))
        out = os.path.join(self.raw_dir, f"{tool}_raw.txt")
        result = run_tool(cmd_for(wl, out), timeout=self._to(tool), max_output_bytes=self._max_out)
        content = self._read_out_or_stdout(out, result)
        if not content:
            self.progress.finish(name, "empty", self._diagnose_empty(tool, result)); return
        total = self._store(tool, parse_output(tool, content).values)
        self._brute_done = bool(total)
        self.progress.finish(name, "ok" if total else "empty",
                             f"{total} " + t("veri", "items") + f" ({os.path.basename(wl)})")

    def _run_shuffledns(self, name):
        self._dns_brute(name, "shuffledns", lambda wl, out: [
            "shuffledns", "-d", self.domain, "-w", wl, "-r", self._resolvers,
            "-silent", "-mode", "bruteforce", "-o", out])

    def _run_puredns(self, name):
        self._dns_brute(name, "puredns", lambda wl, out: [
            "puredns", "bruteforce", wl, self.domain, "-r", self._resolvers, "-q", "-w", out])

    def _resolved_hosts_for_ports(self, cap=200):
        from urllib.parse import urlparse
        seen, out = set(), []
        for h in (self.domain,):
            if h and h not in seen:
                seen.add(h); out.append(h)
        src = self._live_file
        if src and os.path.exists(src):
            try:
                for line in open(src, encoding="utf-8"):
                    u = line.strip()
                    if not u:
                        continue

                    host = (urlparse(u if "://" in u else "https://" + u).hostname or "")
                    if host and host not in seen:
                        seen.add(host); out.append(host)
                    if len(out) >= cap:
                        break
            except Exception:
                pass
        return out

    def _run_naabu(self, name):
        hosts = self._resolved_hosts_for_ports()

        try:
            hosts = [h for h in hosts if self.ds._host_in_scope(h)]
        except Exception:
            pass
        if not hosts:
            self.progress.finish(name, "skipped", _t("kapsamda host yok (apex --scope dışı) → port taraması atlandı",
                                                     "no in-scope host (apex out of --scope) → port scan skipped")); return
        raw = os.path.join(self.raw_dir, "naabu_raw.json")
        if len(hosts) > 1:
            tf = os.path.join(self.raw_dir, "_naabu_targets.txt")
            try:
                with open(tf, "w", encoding="utf-8") as f:
                    f.write("\n".join(hosts) + "\n")
                cmd = ["naabu", "-list", tf, "-top-ports", "1000", "-json", "-silent"]
            except Exception:
                cmd = ["naabu", "-host", hosts[0], "-top-ports", "1000", "-json", "-silent"]
        else:
            cmd = ["naabu", "-host", hosts[0], "-top-ports", "1000", "-json", "-silent"]
        result = run_tool(cmd, timeout=self._to("naabu"),
                          max_output_bytes=self._max_out, raw_path=raw)
        self._finish_streaming(name, "naabu", result)

    def _run_gau(self, name):
        cfg = os.path.join(self.raw_dir, ".gau.toml")
        if os.path.exists(os.path.expanduser("~/.gau.toml")):       # may hold the user's keys
            cfg = None
        try:
            if cfg is None:
                raise FileExistsError
            with open(cfg, "w", encoding="utf-8") as f:
                f.write('threads = 5\n'
                        'verbose = false\n'
                        'retries = 5\n'
                        'timeout = 45\n'
                        'providers = ["wayback","commoncrawl","otx","urlscan"]\n'
                        'blacklist = ["ttf","woff","svg","png","jpg","gif","css"]\n'
                        'json = false\n\n'
                        '[urlscan]\n  apikey = ""\n\n'
                        '[filters]\n'
                        '  from = ""\n  to = ""\n'
                        '  matchstatuscodes = []\n  matchmimetypes = []\n'
                        '  filterstatuscodes = []\n  filtermimetypes = []\n')
        except Exception:
            cfg = None
        raw = os.path.join(self.raw_dir, "gau_raw.txt")

        result = run_tool(["gau", "--subs"] + (["--config", cfg] if cfg else []) + [self.domain],
                          timeout=self._to("gau"), max_output_bytes=self._max_out,
                          raw_path=raw, cwd=self.raw_dir)
        self._finish_streaming(name, "gau", result)

    def _run_subfinder(self, name):
        out = os.path.join(self.raw_dir, "subfinder_raw.txt")
        pc = self._provider_config()
        pc_args = (["-pc", pc] if pc else [])

        cmd = ["subfinder", "-d", self.domain, "-all", "-recursive", "-silent", "-o", out] + pc_args
        result = run_tool(cmd, timeout=self._to("subfinder"), max_output_bytes=self._max_out)
        content = self._read_out_or_stdout(out, result)
        if not content:

            try:
                if os.path.exists(out):
                    os.remove(out)
            except Exception:
                pass
            self.progress.info(t("subfinder -all boş döndü → varsayılan kaynaklarla tekrar deneniyor (FN koruması)",
                                  "subfinder -all returned empty → retrying with default sources (FN guard)"))
            cmd2 = ["subfinder", "-d", self.domain, "-silent", "-o", out] + pc_args
            result = run_tool(cmd2, timeout=self._to("subfinder"), max_output_bytes=self._max_out)
            content = self._read_out_or_stdout(out, result)
        if not content:
            self.progress.finish(name, "empty", self._diagnose_empty("subfinder", result)); return
        total = self._store("subfinder", parse_output("subfinder", content).values)
        self.progress.finish(name, "ok" if total else "empty", f"{total} " + t("veri","items"))

    def _run_masscan(self, name):
        if not self._apex_in_scope():
            self.progress.finish(name, "skipped", _t("apex --scope dışı → port taraması atlandı",
                                                     "apex out of --scope → port scan skipped")); return
        out = os.path.join(self.raw_dir, "masscan_raw.json")
        cmd = ["masscan", self.domain, "-p1-65535", "--rate=1000", "-oJ", out]
        result = run_tool(cmd, timeout=self._to("masscan"), max_output_bytes=self._max_out)
        content = ""
        if os.path.exists(out):
            try:
                content = _read_capped(out)
            except Exception:
                pass
        if not content:
            reason = result.error or t("port yok (root gerekli olabilir: sudo)", "no ports (root may be required: sudo)")
            err = (getattr(result, "stderr", "") or "").strip().replace("\n", " ")
            if err and result.error:
                reason = f"{result.error} → {err[:90]}"
            self.progress.finish(name, "empty", reason); return
        total = self._store("masscan", parse_output("masscan", content).values)
        self.progress.finish(name, "ok" if total else "empty", f"{total} " + t("veri","items"))

    def _run_gitleaks(self, name):
        out = os.path.join(self.raw_dir, "gitleaks_raw.json")
        cmd = ["gitleaks", "detect", "--source", self.raw_dir, "--no-git",
               "--report-format", "json", "--report-path", out, "--redact"]
        result = run_tool(cmd, timeout=self._to("gitleaks"), max_output_bytes=self._max_out)
        content = ""
        if os.path.exists(out):
            try:
                content = _read_capped(out)
            except Exception:
                pass
        if not content or content == "[]":
            self.progress.finish(name, "empty", result.error or _t("secret yok", "no secrets")); return
        total = self._store("gitleaks", parse_output("gitleaks", content).values)
        self.progress.finish(name, "ok" if total else "empty", f"{total} " + t("veri","items"))

    def _run_paramspider(self, name):
        results_dir = os.path.join(self.raw_dir, "results")
        result = run_tool(["paramspider", "-d", self.domain],
                          timeout=self._to("paramspider"),
                          max_output_bytes=self._max_out, cwd=self.raw_dir)
        content = ""

        for fn in (f"{self.domain}.txt", f"{self.domain}"):
            p = os.path.join(results_dir, fn)
            if os.path.exists(p):
                try:
                    content = _read_capped(p)
                except Exception:
                    content = ""
                if content:
                    break
        if not content:
            content = (getattr(result, "stdout", "") or "").strip()
        if not content:
            reason = result.error or t("URL yok", "no URLs")
            self.progress.finish(name, "empty", reason); return
        total = self._store("paramspider", parse_output("paramspider", content).values)
        note = t(" (kısmi)", " (partial)") if getattr(result, "partial", False) else ""
        self.progress.finish(name, "ok" if total else "empty", f"{total} " + t("veri", "items") + note)

    def _run_ffuf(self, name):
        if not self._apex_in_scope():
            self.progress.finish(name, "skipped", _t("apex --scope dışı → aktif fuzz atlandı",
                                                     "apex out of --scope → active fuzz skipped")); return
        wl = self._first_existing(FFUF_WORDLISTS)
        if not wl:
            self.progress.finish(name, "skipped", t("wordlist bulunamadı (seclists?)","wordlist not found (seclists?)")); return
        out = os.path.join(self.raw_dir, "ffuf_raw.json")
        cmd = ["ffuf", "-u", f"https://{self.domain}/FUZZ", "-w", wl,
               "-of", "json", "-o", out, "-fc", "404,429,500,503",
               "-mc", "200,201,204,301,302,307,401,403,405",
               "-t", "50", "-timeout", "10", "-s"]
        result = run_tool(cmd, timeout=self._to("ffuf"), max_output_bytes=self._max_out)
        content = ""
        if os.path.exists(out):
            try:
                content = _read_capped(out)
            except Exception:
                pass
        if not content or content == "{}":
            reason = result.error or t("sonuç yok","no results")
            err = (getattr(result, "stderr", "") or "").strip().replace("\n", " ")
            if err and result.error:
                reason = f"{result.error} → {err[:90]}"
            self.progress.finish(name, "empty", reason); return
        parsed = parse_output("ffuf", content).values
        if parsed and parsed[0].startswith("meta:fuzz_catchall="):
            p = parsed[0].split("=", 1)[1].split("|", 2)
            kept = parsed[1:]
            for item in [parsed[0]] + kept:
                self.ds.add("meta", item.split(":", 1)[1], "ffuf")
            extra = f", {len(kept)} anomali tutuldu" if kept else ""
            self.progress.finish(name, "empty" if not kept else "ok",
                                 t("CDN catch-all", "CDN catch-all") + f" ({p[2]}×{p[1]}) " + t("elendi", "filtered") + extra)
            return
        total = self._store("ffuf", parsed)
        note = t(" (kısmi)", " (partial)") if getattr(result, "partial", False) else ""
        self.progress.finish(name, "ok" if total else "empty", f"{total} " + t("bulgu", "findings") + note)

    def _run_testssl(self, name):
        if not self._apex_in_scope():
            self.progress.finish(name, "skipped", _t("apex --scope dışı → TLS taraması atlandı",
                                                     "apex out of --scope → TLS scan skipped")); return
        out = os.path.join(self.raw_dir, "testssl_raw.json")
        cmd = ["testssl", "--quiet", "--color", "0", "--fast", "--sneaky",
               "--jsonfile", out, f"https://{self.domain}"]
        result = run_tool(cmd, timeout=self._to("testssl"), max_output_bytes=self._max_out)
        content = ""
        if os.path.exists(out):
            try:
                content = _read_capped(out)
            except Exception:
                pass
        if not content:
            reason = result.error or t("SSL bulgusu yok", "no SSL findings")
            err = (getattr(result, "stderr", "") or "").strip().replace("\n", " ")
            if err and result.error:
                reason = f"{result.error} → {err[:90]}"
            self.progress.finish(name, "empty", reason); return
        total = self._store("testssl", parse_output("testssl", content).values)
        note = t(" (kısmi)", " (partial)") if getattr(result, "partial", False) else ""
        self.progress.finish(name, "ok" if total else "empty", f"{total} " + t("SSL bulgusu", "SSL findings") + note)

    def _is_pd_httpx(self, binary="httpx"):
        try:
            r = run_tool([binary, "-version"], timeout=10)
            blob = (r.stdout or "") + (getattr(r, "stderr", "") or "")
            if "projectdiscovery" in blob.lower():
                return True
            if "no such option" in blob.lower() or "[OPTIONS] URL" in blob:
                return False
            import re as _re
            return bool(_re.search(r"v?\d+\.\d+\.\d+", blob))
        except Exception:
            return False

    def _httpx_bin(self):
        if getattr(self, "_httpxbin_cache", "X") != "X":
            return self._httpxbin_cache
        import shutil
        result = None
        if shutil.which("httpx-toolkit") and self._is_pd_httpx("httpx-toolkit"):
            result = "httpx-toolkit"
        elif shutil.which("httpx") and self._is_pd_httpx("httpx"):
            result = "httpx"
        self._httpxbin_cache = result
        return result

    def _run_gowitness(self, name):
        target = self._live_file
        if not target or not os.path.exists(target):
            self.progress.finish(name, "skipped", t("canlı host listesi yok","no live host list")); return
        shot_dir = os.path.join(self.raw_dir, "screenshots")
        os.makedirs(shot_dir, exist_ok=True)
        hosts, seen = [], set()
        try:
            for line in open(target, encoding="utf-8"):
                u = line.strip()
                if u and u not in seen:
                    seen.add(u); hosts.append(u)
                if len(hosts) >= self._crawl_max:
                    break
        except Exception:
            hosts = []
        if not hosts:
            self.progress.finish(name, "skipped", t("canlı host yok","no live hosts")); return
        batches = list(self._batches(hosts))
        last_err = None
        for bi, chunk in enumerate(batches, 1):
            bf = os.path.join(self.raw_dir, f"_gw_b{bi}.txt")
            try:
                with open(bf, "w", encoding="utf-8") as f:
                    f.write("\n".join(chunk) + "\n")
            except Exception:
                continue
            r = run_tool(["gowitness", "scan", "file", "-f", bf, "-s", shot_dir],
                         timeout=self._to("gowitness"), max_output_bytes=self._max_out)
            last_err = r.error or last_err
            if getattr(r, "skipped", False):
                break
        pngs = glob.glob(os.path.join(shot_dir, "*.png")) + glob.glob(os.path.join(shot_dir, "*.jpeg"))
        if pngs:
            self.progress.finish(name, "ok",
                f"{len(pngs)} " + t("ekran görüntüsü","screenshots") + f" · {len(batches)} " + t("parça","batches") + f" → raw/screenshots/")
        else:
            self.progress.finish(name, "empty", last_err or t("görüntü yok","no screenshots"))

    def _provider_config(self):
        if self._subfinder_pc is not None:
            return self._subfinder_pc or None
        keys = self._api_keys
        if not keys:
            self._subfinder_pc = ""
            return None
        try:
            lines = []
            for src in ("chaos", "shodan", "github"):
                if keys.get(src):
                    lines.append(f"{src}:")
                    lines.append(f"  - {keys[src]}")
            if not lines:
                self._subfinder_pc = ""
                return None
            # Not in raw/: that folder is kept and searched for secrets, so the user's own keys became findings.
            fd, path = tempfile.mkstemp(prefix="recon_subfinder_", suffix=".yaml")
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")
            atexit.register(lambda: os.path.exists(path) and os.remove(path))
            self._subfinder_pc = path
            return path
        except Exception:
            self._subfinder_pc = ""
            return None

    def _primary_web_target(self):
        apex = f"https://{self.domain}"
        src = self._live_file
        live_exists = bool(src and os.path.exists(src))

        if live_exists and getattr(self, "_pwt_cache", None) is not None:
            return self._pwt_cache
        if not src or not os.path.exists(src):
            return apex
        from urllib.parse import urlparse
        live = []
        try:
            for line in open(src, encoding="utf-8"):
                u = line.strip()
                if u:
                    live.append(u if "://" in u else "https://" + u)
        except Exception:
            return apex

        def host(u):
            try:

                return (urlparse(u).hostname or "").lower()
            except Exception:
                return ""
        apex_h = self.domain.lower()
        result = apex
        if live:
            result = live[0]
            for u in live:
                if host(u) == apex_h:
                    result = u
                    break
            else:
                for u in live:
                    if host(u) == "www." + apex_h:
                        result = u
                        break
        if live_exists:
            self._pwt_cache = result
        return result

    def _xtool_extra_headers(self, authscan=False):
        out, seen = [], set()
        try:
            from core.http_client import get_default_headers, get_authscan_header_pairs
        except Exception:
            return []

        if authscan or cf_gate.on():        # with --cf-browser: its cookie, for all tools
            try:
                cf_gate.fresh(self.domain)
                for name, value in cf_gate.merge(dict(get_authscan_header_pairs() if authscan else ()), self.domain).items():
                    ln = (name or "").lower()
                    if ln and ln not in seen:
                        seen.add(ln)
                        out += ["-H", f"{name}: {value}"]
            except Exception:
                pass

        try:
            dh = get_default_headers()
        except Exception:
            dh = {}
        ck = dh.get("Cookie")
        if ck and "cookie" not in seen:
            seen.add("cookie")
            out += ["-H", f"Cookie: {ck}"]
        _BOT_UA = f"Mozilla/5.0 (X11; Linux x86_64) ReconCEPTOR/{VERSION}"
        ua = dh.get("User-Agent")
        if ua and ua != _BOT_UA and "user-agent" not in seen:
            out += ["-H", f"User-Agent: {ua}"]
        return out

    def _build_cmd(self, tool):
        d = self.domain
        subs = self._subs_file
        wl = self._first_existing(FFUF_WORDLISTS)
        dns_wl = self._first_existing(DNS_WORDLISTS)
        res = self._resolvers
        cmds = {

            "subfinder":   ["subfinder", "-d", d, "-silent"] +
                           (["-pc", self._provider_config()] if self._provider_config() else []),
            "amass":       ["amass", "enum", "-passive", "-d", d],
            "assetfinder": ["assetfinder", "--subs-only", d],
            "findomain":   ["findomain", "-t", d, "--quiet"],
            "bbot":        ["bbot", "-t", d, "-f", "subdomain-enum", "--json", "--silent", "--yes"],
            "puredns":     ["puredns", "bruteforce", dns_wl or "", d, "-r", res or "", "-q"],
            "shuffledns":  ["shuffledns", "-d", d, "-w", dns_wl or "", "-r", res or "",
                            "-silent", "-mode", "bruteforce"],

            "dnsx":  (["dnsx", "-l", subs, "-silent", "-a", "-resp"] if subs
                      else ["dnsx", "-d", d, "-silent"]),

            "httpx": ([self._httpx_bin() or "httpx", "-l", subs, "-silent", "-json", "-td", "-title",
                       "-sc", "-fr", "-timeout", "10", "-retries", "1",
                       "-rl", "150", "-t", "60"] + (self._xtool_extra_headers() or (["-random-agent"] if self._random_agent else [])) if subs
                      else [self._httpx_bin() or "httpx", "-u", d, "-silent", "-json", "-td", "-title", "-sc", "-fr"]
                           + (self._xtool_extra_headers() or (["-random-agent"] if self._random_agent else []))),

            "gau":         ["gau", "--subs", d],

            "urlfinder":   ["urlfinder", "-d", d, "-all", "-silent"],
            "paramspider": ["paramspider", "-d", d],

            "naabu":   ["naabu", "-host", d, "-top-ports", "1000", "-json", "-silent"],
            "nmap":    ["nmap", "-sV", "--open", "-T4", "--top-ports", "1000",
                        "--host-timeout", "300s", "-oX", "-", d],

            "wafw00f": ["wafw00f", self._primary_web_target(), "-a"],
            "whatweb": ["whatweb", self._primary_web_target(), "--log-json=-"],

            "feroxbuster": ["feroxbuster", "-u", f"https://{d}", "-w", wl or "",
                            "-q", "--json", "--no-state",
                            "--filter-status", "404,429,500,503"],
            "trufflehog":  ["trufflehog", "filesystem", self.raw_dir, "--json", "--no-update"],
        }
        return cmds.get(tool, [tool, d])

    def _ext(self, tool):
        if tool in {"amass", "bbot", "naabu", "masscan",
                    "httpx", "wafw00f", "whatweb", "testssl", "ffuf",
                    "feroxbuster", "trufflehog", "gitleaks"}:
            return ".json"
        if tool == "nmap":
            return ".xml"
        return ".txt"

def _local_js(url, js_store, tmp_dir):
    """The file the JS stage already downloaded (with its headers, session and retries), or None."""
    from core.http_client import _js_cache_path
    body = js_store.get(url) if js_store is not None else None
    if not body:
        path = _js_cache_path(url)
        return path if path and os.path.exists(path) else None
    path = os.path.join(tmp_dir, hashlib.sha1(url.encode("utf-8", "replace")).hexdigest() + ".js")
    with open(path, "w", encoding="utf-8", errors="replace") as f:
        f.write(body)
    return path


def run_jsluice_from_meta(ds, progress, domain, timeout_sec=300, progress_name="jsluice", js_store=None):
    with tempfile.TemporaryDirectory(prefix="recon_jsl_") as tmp_dir:
        _run_jsluice_from_meta(ds, progress, domain, timeout_sec, progress_name, js_store, tmp_dir)


def _run_jsluice_from_meta(ds, progress, domain, timeout_sec, progress_name, js_store, tmp_dir):
    if not tool_exists("jsluice"):
        try:
            progress.start(progress_name,
                          t("jsluice AST post-JS", "jsluice AST post-JS"))
            progress.finish(progress_name, "skipped",
                          t("jsluice yok — 'go install github.com/BishopFox/jsluice/cmd/jsluice@latest'",
                            "jsluice not installed"))
        except Exception:
            pass
        return

    try:
        progress.start(progress_name,
                      t("jsluice AST tabanli JS URL discovery (post-JS)",
                        "jsluice AST-based JS URL discovery (post-JS)"))
    except Exception:
        pass

    js_urls = []
    seen_js = set()
    try:
        for v in ds.get_values("meta"):
            if v.startswith("js_file="):
                url = v.split("=", 1)[1]
                if url.startswith(("http://", "https://")) and url not in seen_js:
                    seen_js.add(url)
                    js_urls.append(url)
    except Exception:
        pass

    if not js_urls:
        try:
            progress.finish(progress_name, "skipped",
                          t("meta:js_file yok", "no meta:js_file"))
        except Exception:
            pass
        return

    already_seen_urls = set()
    try:
        for v in ds.get_values("meta"):
            if v.startswith("js_candidate=") and "|jsluice_" in v:
                parts = v.split("|", 4)
                if len(parts) >= 4:
                    already_seen_urls.add((parts[3], safe_host(parts[2])))
    except Exception:
        pass

    if len(js_urls) > _JSLUICE_MAX_TOTAL_JS:
        try:
            progress.warn(t(f"jsluice: {len(js_urls)} JS dosyasından yalnız {_JSLUICE_MAX_TOTAL_JS} tanesi taranacak",
                            f"jsluice: scanning only {_JSLUICE_MAX_TOTAL_JS} of {len(js_urls)} JS files"))
        except Exception:
            pass
    js_urls = sorted(js_urls)[:_JSLUICE_MAX_TOTAL_JS]

    found_lines = []
    errors = 0
    url_of = {}
    for i in range(0, len(js_urls), _JSLUICE_URL_LIMIT_PER_BATCH):
        batch = js_urls[i:i + _JSLUICE_URL_LIMIT_PER_BATCH]
        args = []
        for u in batch:
            path = _local_js(u, js_store, tmp_dir)
            if path:
                url_of[path] = u
            args.append(path or u)
        cmd = ["jsluice", "urls", "-c", "5", "-u"] + args
        try:
            result = run_tool(cmd, timeout=timeout_sec)
        except Exception:
            errors += 1
            continue
        if getattr(result, "error", None) and (getattr(result, "timed_out", False) or not result.stdout):
            errors += 1
        if getattr(result, "stdout", None):
            found_lines.extend(result.stdout.splitlines())

    if not found_lines:
        try:
            progress.finish(progress_name, "empty",
                          t(f"{len(js_urls)} JS taranıp bulgu yok" + (f" ({errors} hata)" if errors else ""),
                            f"{len(js_urls)} JS scanned, no findings" + (f" ({errors} errors)" if errors else "")))
        except Exception:
            pass
        return

    counts = {"high": 0, "medium": 0, "low": 0}
    seen_global = set()
    emitted = 0
    ext_emitted = 0
    skipped_dup = 0
    skipped_fp = 0
    seen_ext = set()
    seen_param = set()
    param_emitted = 0
    _PARAM_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_\-.\[\]]{0,60}$")

    def _type_priority(line):
        try:
            t = str(json.loads(line).get("type", ""))
        except Exception:
            return 3

        if (t in ("fetch", "xhr.open", "WebSocket")
                or t.startswith("axios.")
                or (("." in t) and t.rsplit(".", 1)[-1] in ("get", "post", "put", "delete", "patch"))):
            return 0
        if t in ("template-literal", "concatenation", "import"):
            return 1
        return 2
    found_lines = sorted(found_lines, key=_type_priority)

    for line in found_lines:
        line = line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            data = json.loads(line)
        except (ValueError, TypeError):
            continue
        url = data.get("url", "").strip()
        if not url or len(url) < 2:
            continue
        js_type = str(data.get("type", "unknown"))
        src_js = data.get("filename", "").strip()
        src_js = url_of.get(src_js, src_js)
        method = str(data.get("method", "")).strip()
        qparams = data.get("queryParams") or []
        bparams = data.get("bodyParams") or []
        if not isinstance(qparams, list):
            qparams = []
        if not isinstance(bparams, list):
            bparams = []
        key = (url, js_type, safe_host(src_js))
        if key in seen_global:
            continue
        seen_global.add(key)

        if _JSLUICE_STATIC_ASSET.search(url):
            continue

        if _JSLUICE_DOC_INTERNAL.search(url) or _JSLUICE_OOXML_NS.search(url):
            skipped_fp += 1
            continue

        if url.lower().startswith((
            "mailto:", "tel:", "sms:", "javascript:", "data:", "blob:",
            "about:", "file:", "chrome:", "brave:", "edge:", "opera:",
            "vscode:", "vbscript:",
        )):
            skipped_fp += 1
            continue

        if url.startswith("//"):

            if url.startswith("//about:") or url.startswith("///"):
                skipped_fp += 1
                continue
            url_check = "https:" + url
        else:
            url_check = url

        if _JSLUICE_VITE_DEV_FILE.search(url):
            skipped_fp += 1
            continue

        if _JSLUICE_ROUTER_PLACEHOLDER.search(url):
            skipped_fp += 1
            continue

        if _JSLUICE_CDN_INTERNAL.search(url):
            skipped_fp += 1
            continue

        if re.search(r'%[a-z_]{2,20}%', url, re.I):
            skipped_fp += 1
            continue

        if url.startswith(("http://", "https://", "//")):
            try:
                _host_check = (urlparse_module(url_check).hostname or "")
                if _host_check.endswith(".") or "." not in _host_check:
                    skipped_fp += 1
                    continue
            except Exception:
                skipped_fp += 1
                continue

        # jsluice writes EXPR for a value it cannot know; the other modules write {}.
        url, url_check = (re.sub(r"(?<![A-Za-z])EXPR(?![A-Za-z])", "{}", x) for x in (url, url_check))
        if not re.search(r"[A-Za-z0-9]", re.sub(r"^https?:", "", url).replace("{}", "")):
            skipped_fp += 1
            continue

        is_abs = url.startswith(("http://", "https://", "//", "ws://", "wss://"))

        if is_abs:
            try:

                _host = (urlparse_module(url).hostname or "").lower().rstrip(".")

                in_scope = True
                if hasattr(ds, "_host_in_scope"):
                    try:
                        in_scope = ds._host_in_scope(_host)
                    except Exception:
                        in_scope = False
                if not in_scope:

                    safe_ext_url = url_check.replace("|", "%7C")
                    if safe_ext_url in seen_ext:
                        continue
                    seen_ext.add(safe_ext_url)
                    safe_src_ext = (src_js or "-").replace("|", "%7C")

                    ext_val = f"jsluice|{safe_src_ext}|{safe_ext_url}"
                    try:
                        if ds.add("meta", f"js_external={ext_val}", "jsluice") is not None:
                            ext_emitted += 1
                    except Exception:
                        pass
                    continue
            except Exception:

                skipped_fp += 1
                continue

        has_api = bool(_JSLUICE_API_SHAPE.search(url))
        conf = _jsluice_confidence_score(js_type, is_abs, has_api)

        hint_parts = []
        if method:
            hint_parts.append(f"method={method}")
        if qparams:
            hint_parts.append(f"q={','.join(qparams[:3])}")
        if bparams:
            hint_parts.append(f"b={','.join(bparams[:3])}")
        hint = " ".join(hint_parts)[:100] if hint_parts else js_type

        safe_src = (src_js or "-").replace("|", "%7C")
        safe_url = url_check.replace("|", "%7C")
        safe_hint = hint.replace("|", "%7C")[:100]
        safe_type = "jsluice_" + re.sub(r"[^a-zA-Z0-9_]", "_", js_type)[:30]

        for _pn in list(qparams) + list(bparams):
            _pn = str(_pn).strip()
            if not _pn or _pn in seen_param or not _PARAM_NAME_RE.match(_pn):
                continue
            seen_param.add(_pn)
            try:
                if ds.add("parameter", _pn, "jsluice") is not None:
                    param_emitted += 1
            except Exception:
                pass

        if (safe_url, safe_host(src_js)) in already_seen_urls:
            skipped_dup += 1
            continue

        meta_val = f"js_candidate={conf}|{safe_type}|{safe_src}|{safe_url}|{safe_hint}"
        try:
            if ds.add("meta", meta_val, "jsluice") is not None:
                counts[conf] = counts.get(conf, 0) + 1
                emitted += 1
                already_seen_urls.add((safe_url, safe_host(src_js)))
        except Exception:
            pass

    msg_tr = f"{emitted} aday ({counts['high']} yüksek, {counts['medium']} orta, {counts['low']} düşük)"
    msg_en = f"{emitted} candidates ({counts['high']} high, {counts['medium']} medium, {counts['low']} low)"
    if ext_emitted:
        msg_tr += f" · {ext_emitted} dış ref"
        msg_en += f" · {ext_emitted} external"
    if param_emitted:
        msg_tr += f" · {param_emitted} parametre"
        msg_en += f" · {param_emitted} params"
    if skipped_fp:
        msg_tr += f" · {skipped_fp} FP elendi (Vite/router/CDN)"
        msg_en += f" · {skipped_fp} FPs filtered (Vite/router/CDN)"
    if skipped_dup:
        msg_tr += f" · {skipped_dup} dedup"
        msg_en += f" · {skipped_dup} dedup"
    if errors:
        msg_tr += f" · {errors} batch hatası"
        msg_en += f" · {errors} batch errors"
    try:
        progress.finish(progress_name, "ok" if (emitted or ext_emitted) else "empty", t(msg_tr, msg_en))
    except Exception:
        pass
