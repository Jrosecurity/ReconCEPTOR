<h1 align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="assets/readme/cover-mobile.svg">
    <img src="assets/readme/cover.svg" alt="ReconCEPTOR — Reconnaissance and OSINT framework by JRosecurity. Python 3.10+, Linux, Turkish and English." width="100%">
  </picture>
</h1>

[Overview](#readme-overview) · [Analysis](#readme-analysis) · [Installation](#readme-setup) · [Usage](#readme-usage) · [Reports](#readme-reports) · [Architecture](#readme-architecture) · [Privacy](#readme-privacy) · [Tests](#readme-tests)

<p align="center"><strong>v1.4.3</strong> · <a href="CHANGELOG.md">Changelog</a></p>

<a name="readme-overview"></a>

## <img src="assets/readme/overview.svg" alt="" width="24" height="24"> Overview

ReconCEPTOR traces the URLs a web application actually calls. It reads JavaScript bundles, checks how endpoints respond, and shows what changed since the previous scan.

<p>
  <picture>
    <source media="(max-width: 600px)" srcset="assets/readme/workflow-mobile.svg">
    <img src="assets/readme/workflow.svg" alt="Discovery inventories hosts, routes, and bundles. Verification records endpoint responses. Monitoring compares each run against its saved baseline." width="100%">
  </picture>
</p>

> **Authorized use only.** Scan systems you own or have explicit permission to test. For a bug bounty engagement, follow the scope published by the program.

<details open>
<summary><strong>Full capability reference</strong></summary>

| Capability | Coverage |
|---|---|
| **Deep JS analysis** | Literal + **dynamic** endpoint discovery (Nuxt/Next/Vite/React/Vue/Angular aware), Pinia/Vuex const-tables, Supabase `.from()/.rpc()`, Firestore, baseURL reconstruction (also across the files of a bundle), SPA routes, source maps, addresses in HTML attributes |
| **Obfuscated JS** | String tables of javascript-obfuscator (plain, base64, RC4), packed scripts and `eval` modules are decoded without running the code; files that stay unreadable are named in the report |
| **Browser step** | `--headless` opens the pages in real Chrome and records every request they send, including those that exist only at run time |
| **Cloudflare box** | `--cf-browser` opens a visible Chrome window, **you** tick the box, the scan goes on with that cookie. Nothing is solved automatically |
| **Live verification** | Every candidate is probed: per-host baselines, scope-gated redirect following, status-aware liveness (401/403/405 = *exists*), soft-404 & SPA-shell rejection, circuit breaker |
| **Secrets** | 36+ vendor patterns + connection strings + JWT decoding (alg/exp/claims) + **optional live verification** against the real provider |
| **Active checks (content-verified)** | Subdomain takeover · sensitive-file exposure (`.git`/`.env`/dumps) · CORS reflection · GraphQL introspection — each confirmed by response **content**, not a status code |
| **API spec & identity parse** | OpenAPI/Swagger specs are **parsed** (not just detected) into documented endpoints + params + auth schemes · OIDC/OAuth `.well-known` into issuer/scopes/`registration_endpoint` (DCR) — scope-filtered; disable with `--no-apispec` |
| **Cloud & DNS intel** | S3/GCS/Azure/Firebase/Supabase bucket exposure · SPF/DMARC/CAA/MTA-STS/BIMI/DKIM/DNSSEC/NS posture |
| **Origin discovery** | Real server of every host behind a CDN (DNS history, certificates, SPF/MX, neighbours), proven by comparing pages; ready-made Shodan/Censys dorks |
| **Subdomains** | Passive + active + a 194-prefix adaptive permutation engine (3-level hierarchical combos) |
| **Attack-surface map** | URLs, ports, parameters, technologies, supply-chain & cache-deception leads |
| **Monitoring / diff** | Auto-baseline: a re-scan surfaces only what's **new** since last time |
| **Resumable scans** | Power loss or a crash mid-scan? Re-run with `--resume` — it continues from the **last completed phase**; finished work (katana crawl, JS fetch, analysis) is reused, not redone. Crash-safe checkpoint (atomic + WAL-synced); changing args safely forces a fresh scan |
| **Reporting** | Interactive HTML (search, regex, filter chips, one-click full-URL export) + JSON + Markdown + JSONL |
| **WAF-aware** | Cloudflare/Akamai challenge detection, optional browser-TLS (JA3) impersonation, `blocked ≠ dead` (never silently drops a WAF'd endpoint) |
| **Bilingual** | English (default) and Turkish (`--lang tr`) |

</details>

<a name="readme-analysis"></a>

## <img src="assets/readme/analysis.svg" alt="" width="24" height="24"> JavaScript analysis

A route and its API base can live in different parts of a bundle. ReconCEPTOR resolves the two together before recording the response.

| Component | Role |
| :--- | :--- |
| `js_readable` · `js_link` | Decode obfuscated files. Resolve base addresses and clients that a file takes from another one. |
| `jsanalyzer` | Extracts literal endpoints, source maps, and potential secrets. Inspects JWT claims. |
| `deep_js` | Reads HTTP client calls, framework patterns, configuration tables, and base paths. |
| `deep_js_reconstruct` | Joins a route and its base URL offline to recover the request URL. |
| `deep_js_verify` | Checks reconstructed URLs within the configured scope. |
| `browser_pages` | Records the requests of the pages in Chrome (`--headless`). |
| `spa_routes` | Maps client-side pages defined by Vue, React, and Angular routers. |

### Reading verification results

ReconCEPTOR compares responses with a random-path baseline for each host. This helps identify soft 404 pages and single-page apps that return the same HTML shell for unknown routes. Authentication and method restrictions are recorded separately from successful content responses. A challenge is recorded as **blocked**. Sustained blocking trips a circuit breaker.

<a name="readme-setup"></a>

## <img src="assets/readme/setup.svg" alt="" width="24" height="24"> Installation

Python 3.10+ on Linux (Kali or Parrot). The default interface language is English. Use `--lang tr` for Turkish.

```bash
git clone https://github.com/Jrosecurity/ReconCEPTOR.git
cd ReconCEPTOR
python3 -m venv .venv && source .venv/bin/activate      # Kali and Debian refuse a system-wide pip install
pip install -r requirements.txt
```

API keys are optional. To configure a provider, copy `config.yaml.example` to `config.yaml` and add your own keys (for `--origin`: `origin_keys.conf.example` to `origin_keys.conf`). The project also accepts provider credentials through environment variables. Missing tools and providers are skipped.

<details open>
<summary><strong>Optional tools and passive sources</strong></summary>

External tools are discovered on your `PATH`.

```text
subfinder assetfinder findomain amass puredns shuffledns dnsx     (subdomains/DNS)
httpx naabu masscan nmap                                          (probing/ports)
katana gau gospider hakrawler urlfinder                           (crawling/URLs)
jsluice gitleaks trufflehog                                       (JavaScript/secrets)
nuclei dalfox ffuf feroxbuster arjun paramspider                  (vuln/content/params)
wafw00f whatweb testssl gowitness                                 (WAF/tech/TLS/screenshots)
```

Passive sources require no local installation. `crt.sh, hackertarget, AlienVault OTX, urlscan, anubisdb, commoncrawl, wayback, bgp.he.net, Postman`.

Supported key variables include `CHAOS_API_KEY`, `SHODAN_API_KEY`, `ST_API_KEY`, `GITHUB_TOKEN`, and `OTX_API_KEY`.

</details>

<a name="readme-usage"></a>

## <img src="assets/readme/usage.svg" alt="" width="24" height="24"> Usage

```bash
# Basic
python3 ReconCEPTOR.py -d example.com
```

<details open>
<summary><strong>More usage examples</strong></summary>

```bash
# ⭐ Recommended full run — deep scan, complete JS pipeline, all high-value modules,
# origin discovery, unlimited JS + endpoint verification, noisy/slow tools excluded.
python3 ReconCEPTOR.py -d example.com --xtool all \
  --exclude amass,gowitness,nmap,ffuf,asn,bbot,naabu,dalfox,arjun \
  --js --js-max 0 --js-html-max 500 --js-scope all --verify-secrets --no-tool-timeout \
  --js-verify-max 0 --threads 10 --js-verify-delay 0.3 --random-agent \
  --oob --discover --cloud --mode deep --bypass --origin -ov \
  --historical --cachetest --supplychain --deep-js --deep-js-verify --deep-js-verify-max 0 \
  --js-fetch-throttle 0.5

# Turkish output (English is the default)
python3 ReconCEPTOR.py -d example.com --lang tr

# Deep scan + full JS pipeline (reconstruct + live-verify the hidden API)
python3 ReconCEPTOR.py -d example.com --mode deep --deep-js --deep-js-verify

# Target with many hosts: no limit on the JS files, the pages searched for them and the endpoints to verify (takes longer)
python3 ReconCEPTOR.py -d example.com --js --js-scope all --js-max 0 --js-html-max 0 --js-verify-max 0 \
  --deep-js --deep-js-verify --deep-js-verify-max 0

# JS-only: crawl + analyze + verify JavaScript, skip vuln modules
python3 ReconCEPTOR.py -d example.com --js-only --deep-js --deep-js-verify

# Addresses that exist only while a page runs: record what the pages send in real Chrome
python3 ReconCEPTOR.py -d example.com --js --deep-js --deep-js-verify --headless

# Cloudflare asks to tick a box: you tick it in the window that opens, the scan waits up to 10 minutes
python3 ReconCEPTOR.py -d example.com --js --deep-js --deep-js-verify --cf-browser --cf-wait 10

# Read the JS from a HAR file that you saved in the browser, and verify the endpoints
python3 ReconCEPTOR.py -d example.com --js-har site.har --js-har-verify --deep-js --deep-js-verify

# Analyze a specific list of JS files (e.g. collected from the browser)
python3 ReconCEPTOR.py -d example.com --js-urls my_js_urls.txt --deep-js --deep-js-verify

# Authenticated scan — reach the login-gated surface (dashboards, role-based JS, internal APIs).
# The header/cookie is sent ONLY to the target apex + subdomains, never to 3rd-party hosts (no token leak).
python3 ReconCEPTOR.py -d example.com -H "Authorization: Bearer eyJ..." --deep-js --deep-js-verify
python3 ReconCEPTOR.py -d example.com --cookie "session=abc; token=xyz"
python3 ReconCEPTOR.py -d example.com --headers-file auth_headers.txt   # many headers, 'Name: Value' per line

# Resume an interrupted scan (power loss / crash) — continues from the last finished phase
python3 ReconCEPTOR.py -d example.com --resume
#   ...or point at a specific scan directory:
python3 ReconCEPTOR.py -d example.com --resume outputs/example_com_20260101_120000_ab12cd

# Tight scope (out-of-scope hosts are never touched)
python3 ReconCEPTOR.py -d example.com --scope "*.api.example.com,*.app.example.com"

# Find the real origin IP behind the CDN
python3 ReconCEPTOR.py -d example.com --origin -ov

# Opt-in heavier modules
python3 ReconCEPTOR.py -d example.com --cloud --discover --bypass --oob --cachetest
```

</details>

<details open>
<summary><strong>Command-line options</strong></summary>

| Flag | Description |
|---|---|
| `-d, --domain` | Target domain (**required**) |
| `--scope` | `apex` (main only) or patterns like `*.api.site.com` (comma-separated) |
| `--mode fast\|deep` | Scan depth |
| `--deep-js` / `--deep-js-verify` | Dynamic JS reconstruction / baseURL-aware live verification |
| `--headless` | Open the pages in real Chrome and record the requests they send (needs Chrome/Chromium) |
| `--js-only` / `--js-urls FILE` / `--js-har FILE` | Isolated JS workflows (crawl / URL list / browser HAR) |
| `--origin` | Discover the real servers behind the CDN: apex and subdomains (no key needed; keys in `origin_keys.conf` find more) |
| `--origin-hosts N` | Number of hosts behind a CDN that `--origin` searches (default 30) |
| `--check-hosts N` | Live hosts that get the exposure / CORS / GraphQL / API-spec checks (default 200, highest priority first; `0` = unlimited) |
| `--cloud` `--discover` `--bypass` `--oob` `--cachetest` | Opt-in modules (buckets / content-discovery / 403-bypass / blind-SSRF / cache-deception) |
| `--verify-secrets` | Validate found secrets against their real provider (opt-in) |
| `--cf-browser` · `--cf-wait MIN` | Sites where Cloudflare asks to tick a box: a visible Chrome window opens, **you** tick it, the scan goes on with that cookie (`cf_clearance` only) and asks again when it ends. Waits 5 minutes at most by default (`0.5` = 30 s, `0` = no limit), then the scan goes on without |
| `-H, --header` · `--cookie` · `--headers-file` | Authenticated scan — send a session header/cookie to reach login-gated surface. **Scope-gated:** sent only to the target apex + subdomains, never to 3rd-party hosts (no credential leak) |
| `--random-agent` | Random realistic browser UA (helps with WAF/CDN) |
| `--threads N` · `--js-verify-delay S` | Concurrency / politeness (raise delay on Cloudflare) |
| `--fresh` | Ignore the saved baseline for this run |
| `--resume [DIR]` | Resume an interrupted scan from the last completed phase (auto-finds the latest matching scan, or point to a directory) |
| `--lang tr\|en` · `--output DIR` | Language / output directory |

</details>

<details>
<summary><strong>All other options</strong></summary>

| Flag | Description |
|---|---|
| **Tools and speed** | |
| `--xtool LIST` · `--exclude LIST` | External tools to run (`all` or a list) / tools to leave out |
| `--parallel` | Run passive modules and tools of the same phase side by side |
| `--patient` · `--tool-timeout-mult N` · `--no-tool-timeout` | Tool timeouts: 4x / N times / none |
| `--tool-max-output-mb MB` | Stop a tool whose output grows beyond this size (default: off) |
| `--timeout-read SEC` · `--retry N` | Passive sources: read timeout (45) / retries (4) |
| **Crawler** | |
| `--crawl-scope apex\|live\|all` | Which hosts are crawled (default `live`) |
| `--crawl-depth N` · `--crawl-max N` · `--crawl-batch N` | Depth (0 = automatic) / most hosts (1000) / hosts per batch (25, keeps memory low) |
| `--crawl-timeout SEC` · `--crawl-mrs-mb MB` | Longest time per batch (0 = no limit) / largest response that katana reads (4) |
| `--katana-rate N` | Requests per second of katana (120); lower it for WAFs |
| `--js-browser-dl` | With `--headless`: keep the JS files that katana loads in the browser, for sites that block scripts |
| **JavaScript** | |
| `--js` · `--js-scope apex\|all` | Analyse JS files / of the main domain only (default) or of all subdomains |
| `--js-max N` · `--js-html-max N` · `--js-max-mb MB` | Most JS files (500) / pages searched for JS (100) / size of one file (16); `0` = no limit, for the size the default |
| `--js-verify-max N` · `--js-verify-max-delay SEC` | Most endpoints to verify on each host (800, `0` = all) / ceiling of the automatic slow-down when a WAF refuses (2.0, `0` = off) |
| `--js-verify-limited MIN` | On hosts that limit requests (429): minutes for similar pages (`/en/skin/a`, `/de/skin/b`, …) and guesses after the endpoints themselves (10, `0` = no limit). Pages left over: `raw/_js_endpoints_similar.txt` |
| `--js-fetch-throttle SEC` | Ceiling of the automatic delay per host while JS files are fetched (default: off) |
| `--deep-js-max N` · `--deep-js-verify-max N` | Most candidates of `--deep-js` (0 = all) / most requests of its verification, all hosts together (2000, `0` = no limit). JS files that were not followed to the end: `raw/_js_files_short.txt` |
| `--js-har-fetch` · `--js-har-verify` | With `--js-har`: also fetch the JS files that the HAR refers to / also verify the endpoints |
| `--no-map-guess` | Do not look for undeclared source maps (`.map`) |
| **Checks** | |
| `--no-takeover` `--no-dnsintel` `--no-expose` `--no-cors` `--no-graphql` `--no-apispec` | Leave out a check that is on by default |
| `--supplychain` · `--no-supplychain-network` | Dependencies in the JS bundles / inventory only, without asking npm and CDNs |
| `--historical` · `--no-historical-live` | Old URLs from archives / do not check whether they are still alive |
| `--oob-server DOMAIN` | Your own interactsh server for `--oob` |
| `--nuclei-severity LIST` | Severities that nuclei reports (default `medium,high,critical`) |
| `--perm-max N` | Most candidates of the subdomain permutation engine (0 = automatic) |
| `-ov, --origin-verbose` · `--no-asn-scan` | `--origin` step by step / without scanning neighbouring addresses |
| **Network, keys, runs** | |
| `--resolve HOST:IP` | Send the requests for a host to this address, for example to a found origin (repeatable) |
| `--insecure` | Accept invalid certificates |
| `--api-shodan` `--api-st` `--api-chaos` `--api-github` | API keys on the command line |
| `-vak, --verify-api-keys` | Check at the start whether your API keys work |
| `--import-baseline FILE` | Compare this scan with an older `report.json` |
| `--no-debug-log` | Do not write `logs/reconceptor_debug.log` |

</details>

Run `python3 ReconCEPTOR.py --help` for the full option set.

<a name="readme-reports"></a>

## <img src="assets/readme/reports.svg" alt="" width="24" height="24"> Reports

Each scan writes a timestamped directory under `outputs/`. Open `report.html` for an interactive review or use the structured files for further analysis.

<p align="center">
  <img src="assets/readme/report-endpoints.png" alt="ReconCEPTOR HTML report — JS live endpoints view with category, severity, and status filters." width="100%">
  <br>
  <img src="assets/readme/report-findings.png" alt="ReconCEPTOR HTML report — sensitive file exposure, secrets, and vulnerability categories." width="100%">
</p>

<p align="center"><sub><em>Screenshots show a scan of <a href="https://github.com/NeuraLegion/brokencrystals">brokencrystals</a> — an intentionally vulnerable demo application, not a real target.</em></sub></p>

| File | Contents |
| :--- | :--- |
| `report.html` | Self-contained offline viewer: a hierarchical path-tree filter (include/exclude globs, e.g. only `/api/v2/**`), category/severity/status chips with live counts, plain and regex search, per-row selection with TXT/CSV/JSON export, sortable columns, and dark/light themes. |
| `report.json` | Complete structured results. |
| `report.md` | Markdown summary for sharing or review. |
| `findings.jsonl` | High-priority findings, one JSON object per line. |
| `raw/` | Per-category records, including hosts, blocked URLs, JavaScript endpoints, and potential secrets. |

**Comparing runs.** The first scan saves a baseline for the domain. Later scans use it to identify new findings.

<a name="readme-architecture"></a>

## <img src="assets/readme/architecture.svg" alt="" width="24" height="24"> Architecture

ReconCEPTOR normalizes and deduplicates results in a disk-backed SQLite datastore shared by the analysis modules and reporter.

| Directory | Responsibility |
| :--- | :--- |
| `core/` | Storage, scope, HTTP client, monitoring, normalization, reporting, and language support. |
| `modules/passive/` | Collectors for public data sources and historical records. |
| `modules/active/` | In-scope checks and analysis of collected evidence. |
| `modules/xtool/` | Wrappers for optional external tools. |
| `utils/` | DNS and probing helpers. |
| `tests/` | Unit tests and the offline lab. |

<details open>
<summary><strong>Processing order</strong></summary>

```text
domain → monitor/diff → scope → passive sources → API sources → favicon → crawl (katana/gau/…)
       → historical URLs → browser step (--headless) → DNS intel → ANALYZE (live probe + JS verify)
       → supply-chain → cache-deception → report (HTML / JSON / MD / JSONL)
```

</details>

<a name="readme-privacy"></a>

## <img src="assets/readme/privacy.svg" alt="" width="24" height="24"> Privacy

Scans run locally and write results to disk. Network requests go to the target, public reconnaissance services, and providers you enable. Scope rules apply to probing and redirects.

Supply credentials through local configuration, environment variables, or supported command-line options. The repository excludes local key files, scan output, logs, and databases through `.gitignore`.

Distribute the project by cloning the repository, not by archiving the working folder — a working copy can hold untracked local files (config, scan output, notes) that `.gitignore` keeps out of git but an archive would include.

<a name="readme-tests"></a>

## Tests

```bash
python3 -m pytest -q tests                  # unit tests
python3 tests/lab/run_lab.py                # full scan of a fake target with known answers (own DNS and servers, no internet)
python3 tests/lab/run_lab.py --hard         # webpack / Vite / obfuscated bundles with known endpoints
python3 tests/lab/run_lab.py --multi        # one target with many hosts: which host does a path belong to?
python3 tests/lab/run_lab.py --mixed        # 22 random sites with known requests (tests/lab/mixed_src makes new ones)
python3 tests/lab/run_lab.py --browser      # addresses that exist only while the page runs (needs katana and Chrome)
python3 tests/lab/run_lab.py --hard --har offline   # the same sites, recorded with Chrome and read from the HAR file
python3 tests/lab/run_lab.py --cf           # a fake Cloudflare box for --cf-browser (needs Chrome, Xvfb and xdotool)
python3 tests/lab/origin.py                 # servers behind a fake CDN for --origin
```

The tests need `pytest`; the lab runs in a private network namespace and sends nothing to the internet.

<a name="readme-license"></a>

## License

Released under the [MIT License](LICENSE). © 2026 JRosecurity.

---

<img src="assets/readme/jrosecurity.svg" alt="" width="24" height="24"> **JRosecurity** · ReconCEPTOR · [Back to overview](#readme-overview)
