# Changelog

All notable changes to ReconCEPTOR are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.4.5] - 2027-01-01

Found in the results of two scans of real targets.

### Fixed
- JS of pages that only the verification meets: the script of one page names the next page (`/components/play`), which was confirmed
  at the very end, and its own scripts were never read. Such pages are read now, and what their JS calls is verified in the same
  way, up to three steps deep; the same for pages that content discovery finds. Which scripts a page loads is noted from the
  answers that the checks get anyway, so that pages without a new script cost no request.
- Content discovery: below a page with a variable name (`/slots/[slotId]`), where the server answers 200 to every name and the
  browser draws "not found", `/slots/admin`, `/slots/config`, ... were reported. Hits with 200 are compared with made-up names of
  the same directory now, like the refusals since 1.4.4.

### Added
- `run_lab.py --multi`: a site whose pages are named only by the scripts of other pages (19 known endpoints instead of 11; 1.4.4
  finds 14 of them).

## [1.4.4] - 2026-12-31

Found by checking the results of a scan of a real target (243 subdomains, 89 live hosts).

### Fixed
- A page of the target that leads to a site out of scope ("log in with Facebook") was analyzed as a page of the target: its
  addresses and tokens were reported for the target and tried there. Such pages are named in the output and left out.
- Origin discovery: a redirect that a server gives to every name was taken for one made for the target ("likely" origins at a
  short-link service). The control requests follow redirects now, and a server whose answers change by themselves proves nothing.
- Content discovery: a firewall that refuses now and then, or every address with a certain word (`admin`, `.env`), filled the
  results with 403. Each refusal is compared with made-up names after the scan of the host; the sensitive ones still go to `--bypass`.
- Addresses that `--deep-js` had put together and confirmed were missing in `js_live_endpoints.txt`, and their short form was
  listed as unverified (`/mfa` for `/auth/v3/mfa`).
- The folder of a Next.js or Nuxt application (`/shop/_next/static/x.js`) is tried for all addresses in its files.
- Names that are no files were requested as JavaScript and listed as missing or blocked: languages of moment.js (`./de-at.js`),
  module names of webpack, colours of an editor (`constant.numeric.hex.js`), the event `gtm.js`.
- `?__cf_chl_tk=...` of Cloudflare's check made several pages out of one.
- A token that a page makes anew at every visit is one finding, not one per page (the others: `raw/_js_tokens_same_kind.txt`).
- `/*!sc*/` and `/login?to=/login?to=1` are no endpoints.
- AlienVault OTX asks for a key now and AnubisDB may know nothing about a domain: both were shown as "unreachable".

### Changed
- `--bypass` tries 40 addresses instead of 25, and endpoints of the JS, content discovery and sensitive files take turns, as do the
  hosts. Before, `.env` of the first eight hosts used up the list.
- `--discover` looks below the directories that a host really uses instead of the first ones of the alphabet.

## [1.4.3] - 2026-12-31

Tested with random sites: applications written by a generator, built with real bundlers and run once to know every request.

### Added
- `run_lab.py --mixed`: 22 random sites with known answers, scanned with the whole script. `tests/lab/mixed_src` makes new ones.
- What a page leaves for its scripts (`<script>window.CONFIG = {api: "/svc"}</script>`, `/config.js`) is used in the files that it
  loads: `fetch(CONFIG.api + "/items")` is `/svc/items` now. If pages say different things, each file gets those of its own pages.
- `raw/_js_files_short.txt`: JS files whose code was not followed to the end, mostly libraries. The scan says how many there are.

### Changed
- No fixed work budget for a JS file any more: its code is followed as long as new addresses come, and given up only after a long
  time without one. This and the fixes below take about a quarter more work for the JS analysis than 1.4.2.
- `--js-verify-max` (800) counts for each host. All hosts shared it, so that on targets with many hosts endpoints were never tried.
- Of the interesting URLs the first 50 of every host are requested, in addition to the first 300 of all hosts together.
- Other limits that all hosts shared: 40 manifests and 30 configuration files are for each host now, frames and redirect targets
  grow with the number of pages. The texts kept for linking the files of a bundle are compressed (files up to
  8 MB instead of 1.5 MB); if something is left out, a warning says so.

### Fixed
- Classes compiled for old browsers (Babel and SWC: `{key: "put", value: function ...}`): requests made with their methods were
  found only as `/rpc/v1/{}`, now with their address.
- Methods called `delete`: `api.delete("/x/" + id)` of an own class was read as the word `delete`.
- redux-saga: `call(api.post, "/orders", data)` and `call([api, api.post], "/orders")` are requests.
- Async functions compiled for old browsers (`.apply(this, arguments)`), also with a condition as address.
- Clients whose base address is only in the page (`window.CFG.root`), is `location.origin + "/v3"`, or is handed over by another
  file of the bundle, also over three files; functions that form an address (`id => "tickets/" + id`) in another file.
- In big files the calls that certainly belong to a class are read first, so that library code no longer uses up the time for it.
- What was found of a request before its work ran out is reported; it was thrown away. Every request gets its turn before any of
  them gets a second one.
- Functions that call themselves with something else each time (`walk(dir + "/sub")`, nested tables): the next turns are followed
  too, up to two, and it stops as soon as a turn brings nothing new.
- `x = {...x, ...y}` made the callers of a function look like none, so that its requests were missing.
- `new class {...}("/svc")`: requests of a class that is created where it is written had no base address.
- socket.io and others that take `localhost` where there is no page: the path is reported, not `https://localhost/socket.io/`.
- Two joined addresses (`//https://{}`) are no longer reported.
- An endless loop in ky's own code hid all requests of a ky client with `prefix`.
- A request after a call of an own wrapper function could be taken for a part of it.
- `new Request("GET", url)` of superagent: `/GET`, `/POST`, `/HEAD` were reported as addresses.

## [1.4.2] - 2026-12-30

JavaScript addresses without a slash in front of them.

### Fixed
- A base address that is not known and ends with a slash: `fetch(cfg.apiUrl + "v2/me/" + id)` was reported as `/{}v2/me/{}`.
  It is `/v2/me/{}` now, and is tried with the base addresses of the site as before.
- One word as address, where the code shows that it is requested: `$.ajax({url: "search"})`, `request({url: "refund", method:
  "POST"})`, `(0, n.A)({...})`, `n.Z.post("claim")` in minified code, `new EventSource("stream")`, two letters (`axios.get("me")`),
  and words that come from a variable or a table (`fetch(ROUTES.PAY)`), also from a table in another file of the bundle.
  Words that may be anything (`t("checkout")`, `map.get("title")`, `db.put("store", x)`) are still left out.
- Newer bundlers write every text with backticks (`` `post` `` instead of `"post"`). Such texts are read as ordinary text now, also in
  conditions and tables.
- A condition on the end of a base address: in `base.endsWith("/api") && (url = base + "v2/" + path)` the address is
  `/apiv2/...`; it was missing. `base.replace(/\/api$/, "")` is followed as well.
- `window.open(url, "name")`: the name of the window was taken for an address.
- `deep_js_reconstruct`: for `axios.post(PAY.CLAIM)` it guessed `/PAY/CLAIM` from the names although the value was known.

## [1.4.1] - 2026-12-30

Found in the first long scan of a real site behind Cloudflare.

### Added
- `--js-verify-limited MINUTES` (default 10): on a host that limits requests, similar pages and guesses get this much time at
  most. What is left over is listed in `raw/_js_endpoints_similar.txt`. Hosts without a limit are tried completely, as before.

### Fixed
- Verification asked for thousands of pages of one kind (`/en/skin/a`, `/de/skin/b`, …) before many API addresses, and the rate
  limit of the site was used up. Endpoints written in the code and API addresses come first now, then guesses at other hosts and
  base addresses, then a few samples for each kind of page and the rest. This also decides what `--js-verify-max` leaves out.
- One host that refused everything stopped the verification of all hosts ("skipped by circuit-breaker"). Each host is counted
  for itself now, and what was skipped is asked again after a pause.
- A rate limit was not recognised when the page used for comparison came from the store of the CDN, or when it counted only one
  directory such as `/api/`. The pace is now lowered until the site no longer refuses.
- False "live": an error (503, 403) that a CDN had stored for one address, and a single odd answer to OPTIONS. Both are asked
  again, past the store, before they count.
- The script of Cloudflare's own check (`/cdn-cgi/challenge-platform/`, a new address on every page) was downloaded and
  analysed thousands of times and gave addresses that do not exist.
- Addresses that are none: error texts (`/api/x: HTTP 500`), patterns of robots.txt fetched as pages, the remains of JSON
  escapes that crawlers leave (`/en\`, `\u0026`), and "not found" pages that repeat the requested address in every language.
- `--resume` kept "live" and "blocked" endpoints of the earlier run even if the new check refuted them. They are asked again;
  a live one is removed only when the site clearly answers that it does not exist.
- nuclei could use up the memory of the computer and was then reported as `returncode=-9` with no results. It runs in groups of
  hosts (larger ones with more free memory) with a memory target now; a group that is killed is tried again in smaller parts,
  and hosts that could not be finished are named (`raw/_nuclei_unfinished.txt`). Any tool that the system kills is reported.

### Removed
- A test database (`localhost`) that was published with 1.4.0 by mistake.

## [1.4.0] - 2026-12-29

### Added
- JavaScript: string tables of javascript-obfuscator (plain, base64, RC4, split strings, wrapper functions, control-flow
  objects; versions 0.x to 5.x), Dean Edwards packed scripts and `eval(atob("..."))` are decoded without running the code.
- JavaScript: base addresses, HTTP clients and route tables that a file takes from another file of the bundle are resolved
  (webpack 4/5, Next.js, Turbopack, ES modules); `atob`, `String.fromCharCode`, reversed text and awaited values are followed.
- Addresses in HTML attributes (`<form action>`, `hx-get`, `data-url`, `onclick`), Laravel Ziggy and Symfony FOSJsRouting
  tables, and base addresses in a JSON file that the application loads first (`/config.json`).
- Relative paths are resolved against the page that loads a script, not only against the host of the script; a bundle used
  by several sites is checked on each of them (up to five).
- `--headless`: a browser step of its own (Chrome over a pipe, up to four pages per host) records every request that the pages
  send, with method and page, and the JS files that they load at run time. All of it goes through the normal verification.
- JS files that could not be decoded are named in the report, because addresses in them may be missing.
- `--origin` looks for the server of every host behind the CDN (30 by default, `--origin-hosts N`; not only the main domain), also on ports 8443 and 8080;
  DNS history without a key (mnemonic, robtex), certificate search (Netlas), small networks in SPF records. It says which
  sources did not answer, and lists old addresses that let nobody in.
- `--cf-browser`, `--cf-wait MINUTES`: when Cloudflare asks to tick a box, a visible Chrome window opens on that host, the user
  ticks it, and the requests that were refused meanwhile are sent again with the cookie of that visit (`cf_clearance` only, sent
  only to the hosts it is meant for). When the cookie ends, the window opens again. If nobody comes in time the scan goes on and
  the window stays open. Nothing is solved automatically. Without the option nothing changes.
- `--check-hosts N`: number of live hosts for the exposure, CORS, GraphQL and API-spec checks (default 200).
- `tests/`: unit tests and an offline lab with known endpoints.

### Fixed
- Verification: interesting URLs, OpenAPI operations and content discovery are compared with made-up names at the same place,
  so catch-all pages and login walls are no longer reported as live. Slow hosts get few, patient requests instead of being
  called dead; hosts without https are analysed over http.
- Hosts that need 6 to 8 seconds for an answer: the made-up names for the comparison got less time than the endpoint itself, so
  a real endpoint could end up as "blocked". Both are waited for equally long now.
- One slow address (a start page, a report) no longer makes the whole host count as slow, which left out most checks on it.
- CORS: the worst finding of a host is reported; a harmless one on the start page hid a critical one on an API route.
- Without the package `requests`: a redirect took the login to another host, and a JS file that broke off counted as complete.
- A scan with `--cookie`/`--header` no longer sends the login to other hosts and never requests logout or delete addresses.
- katana followed "log out" and "delete" links with the login of `--cookie`; it now keeps away from them.
- `--headless` ran katana with 50 tabs; most pages failed there and their requests were never read. katana now makes the plain
  crawl next to the browser step, and uses Chrome itself (with few tabs) only together with `--js-browser-dl`.
- `--js-har`: files with a BOM (Fiddler), in UTF-16 or cut off are read, scripts sent as `text/html` are kept, and scripts
  from a CDN host are resolved against the page that loaded them.
- An API host is asked when the script's own host answers 401 to everything.
- Takeover: the whole CNAME chain and wildcard DNS are considered. DNS timeouts are no longer reported as missing records.
- Cloud: names of discovered hosts are tried as buckets; S3 redirects to another region are followed.
- Supply chain: only packages and hosts that were verified as free are critical; dead and unclear ones are told apart.
- Secrets: a refused key counts as invalid only if the service says so; restricted keys are reported as valid.
- `--origin` reported every server with a wildcard certificate of the target (mail, Jenkins, ...) as confirmed origin and missed
  real ones on pages with tokens or timestamps. A server now counts when it sends the same page as the CDN, compared with its
  answer for a foreign name. Servers in address ranges shared by a CDN and a hosting company are no longer dropped unseen.
- `--origin`: LeakIX, WhoisXML, ZoomEye and FOFA are asked at their current addresses; Censys Platform tokens are supported.
- `-vak` also checks FOFA, ZoomEye, OTX and Censys Platform keys; Censys dorks use the field names of the Censys Platform.
- DNS intelligence no longer takes "com" for the company name of domains such as shop.com or x.com.
- An inline script that also holds a tracking snippet (dataLayer, intercom, segment.io, ...) lost the API addresses written on
  the same line. PDFs and archives that the code requests (`fetch("/files/all-users.zip")`) were dropped without a word.
- "Private Key" is reported only with key material behind the header line (jsencrypt, forge and jose carry the bare line);
  RSA/EC keys written without a header are found. Decoded base64 comments and stylesheets are no longer taken for endpoints.
- Deep JS: the same route on two sites is kept for both, addresses and file names are no longer cut at 200-250 characters
  (a cut one was verified as a wrong address), foreign WebSocket servers are listed as external, failures are logged.
- Reports: keys that are public by design and expired JWTs were "HIGH" in the terminal and Markdown reports; all reports now
  use one severity. Links lead to the page that loads a script and to http:// where a host has no https. The Markdown report
  lists verified (working) keys. `/api/.../credentials` is no longer called a leaked credentials file.
- Sensitive files, cache deception and historical URLs: when the control request (a made-up name) got no answer, a file was
  reported without the comparison, or all old URLs of the host were skipped. The control is now asked patiently up to three
  times. Historical URLs on another port (`https://x.com:8443/...`) are compared on that port; before, they were never checked.
- Resume notices changed options (login, limits, sources). Monitoring compares with imported reports correctly.
- One broken item no longer hides the rest of a report section; the version is read from one place.
- Favicon hash, origin search, urlscan/hackertarget host filter, CommonCrawl, gau, bbot and subfinder configuration.

### Changed
- Pattern search in JS files is about four times faster: a pattern is skipped when the text it needs is not in the file.
- The packages `ijson` and `mmh3` are not needed any more. Tested with Python 3.10 (with and without the
  optional packages) and 3.14.
- README: all options, the new features, installation in a virtual environment.
- More is verified, so a scan sends more requests than 1.3.4; repeated questions to slow hosts are answered from memory.

## [1.3.4] - 2026-12-25

### Changed
- The default interface language is now **English** (`--lang en`). Use `--lang tr`
  for Turkish. Language is resolved before the intro banner, so the whole run —
  banner included — honours the selected language.

### Fixed
- `--lang en`: six report strings were still hardcoded Turkish and leaked in
  English mode — the `MAIN DOMAIN` host label (terminal live-endpoints, terminal
  JS analysis, Markdown JS analysis, Markdown live-endpoints) and the `source:`
  prefix (terminal reconstructed-endpoints and terminal deep-JS candidates) are
  now bilingual.
- Version strings aligned to 1.3.4 across the banner, argparse description and
  report footer (the scan banner still read v1.3.2).

## [1.3.3] - 2026-12-25

### Fixed
- Supply chain: known-compromised CDNs (polyfill.io, bootcss, etc.) referenced
  via import-maps, bare URLs or JS-discovered external refs were only flagged
  when they appeared as an actual `<script>`/`<link>` tag. They are now matched
  across every CDN reference, closing a false-negative that missed compromised
  dependencies not written as script tags.
- Supply chain: dead/dangling detection now also covers arbitrary cross-origin
  `<script src>` hosts (not just known CDN hosts), so a dead third-party script
  host open to takeover is no longer silently missed.
- Supply chain: an `http://` (cleartext) external `.js` discovered from JS
  references is now flagged as an HTTP/MITM risk; previously only dead/compromised
  checks ran on those references.
- `--lang en`: the dangling-CDN `<link>`/preload reason and the SRI-missing
  reason were hardcoded Turkish; both are now bilingual.

### Changed
- Supply chain dependency-confusion severity is now gated on provenance:
  a package that is unclaimed on npm (404) and declared in a dependency manifest
  (package.json/lock) stays 🔴 high-confidence dependency-confusion, while one
  only scraped from bundle JS (not in any manifest) is reported as 🟡 "may be a
  build alias — verify" to avoid false RCE alarms on webpack/tsconfig aliases.

## [1.3.2] - 2026-12-23

### Fixed
- `--lang en`: supply-chain packages whose npm status could not be verified
  were shown as "🟢 SAFE" in English reports instead of "🟡 STATUS UNKNOWN"
  (dependency-confusion candidate). The report now keys on the internal risk
  state in both languages, so an uncertain package is never mislabeled as safe.
- Monitor diff no longer reports spurious "new" findings when the scan language
  changes between runs. Supply-chain, JS-secret and CORS diff keys now use the
  language-stable fields (risk/type/identifier, source/value, level/URL) instead
  of the translated description text. The baseline stamp is bumped accordingly,
  so an existing baseline is treated as a clean first scan on upgrade.

### Changed
- English (`--lang en`) report/terminal localization gaps closed: CORS finding
  details, interesting-port notes, origin-verification signal labels, the JS
  truncation warning, the "code:" snippet prefix, origin candidate-filtering
  messages and the `--bypass`/`-ov` auto-enable notices are now bilingual.
- JS "unfetchable host" status tags stored in machine-readable output
  (`report.json`/JSONL) are now language-neutral codes (`WAF_BLOCKED`/
  `UNFETCHED`/`PARTIAL`); the human-facing badges stay localized.

## [1.3.1] - 2026-12-23

### Security
- Broaden `.gitignore` so session artifacts cannot be committed — auth/header/
  cookie files (`auth*.txt`, `*headers*.txt`, `cookies*.txt`), HAR captures
  (`*.har`), generated reports written outside `outputs/` (`report.html`,
  `report.json`, `report.md`), and SSH/registry credentials (`id_rsa*`,
  `*.ppk`, `.npmrc`, `.pypirc`).
- Redact the `=` form of sensitive flags in the debug log: `--api-*=KEY` and
  `--cookie=…` were logged verbatim while only the space-separated form was
  masked. The headers-file parser no longer echoes the content of an invalid
  line.
- The CORS reflection probe now sends a reserved `.example` Origin instead of a
  registrable domain.

### Documentation
- Label the README report screenshots as an intentionally vulnerable demo
  application, not a real target.
- Add the previously missing `[1.2.0]` and `[1.2.1]` changelog entries (their
  notes had been folded into `[1.2.2]`).

## [1.3.0] - 2026-12-23

### Added
- **JavaScript flow analysis (`core/js_flow.py`)** — a step-budgeted abstract
  evaluator that follows a request address back through the functions, classes,
  and objects that build it, evaluated once for every way a wrapper is reached
  (call sites, instances, loops). This recovers endpoint URLs that pattern/regex
  extraction alone misses — wrapper functions (`fetch(this.base + path)`),
  constant/route tables, dotted references, dependency-injection and merge
  helpers — while anything that cannot be known stays a placeholder (no
  fabricated hosts). Work is bounded by steps, never by time, so pathological or
  minified input cannot hang the scan; results are merged additively with the
  existing regex findings and a failure falls back to whatever was found so far.
- **Unified endpoint-existence oracle (`modules/active/live_judge.py`)** — one
  rule for "does this endpoint exist?" across the JS verification stages: an
  endpoint exists when the server answers it differently from made-up names at
  the same location (differential comparison), so a blanket `401` login wall or
  a generic error page is no longer mistaken for a live route. Rate-limit aware
  (`429`/`503` backoff, honours `Retry-After`). Shared by endpoint verification,
  reconstruction, and deep-JS verification.

### Changed
- Endpoint verification now delegates existence decisions to the shared oracle,
  with extra patience for API/gateway-style hosts that serve only part of a path
  set.

### Fixed
- Broader, more accurate JavaScript extraction (`core/js_eval.py`,
  `core/js_parse.py`, `core/js_refs.py`) — module-federation manifests, framework
  file-naming conventions, and base-URL likelihood scoring, with validator/schema
  pointers no longer treated as URLs.
- Discovered hostnames are checked for DNS existence (`utils/dns_utils.py`)
  before use, dropping names that no longer resolve.
- Passive source robustness (`modules/passive/sources.py`) — large crt.sh
  responses are no longer truncated (busy domains kept all names), with retry
  when a host-sorted result fills the row limit.

## [1.2.2] - 2026-12-21

### Fixed
- **JavaScript analysis false negatives** — improved extraction of webpack and
  Next.js chunks (named chunks, hashless references, numeric-id variants, and
  cache-busted URLs) and broader secret detection (more key names, backtick
  values, trailing-character keys) with fewer example/placeholder false drops.
- **Endpoint verification targeting** — absolute-URL endpoints now keep their
  original scheme and port, so live/dead results are attributed to the correct
  service instead of a default `https` host.
- Additional false-positive and parsing fixes across `deep_js`, `spa_routes`,
  endpoint reconstruction, and the HAR analyzer.

### Added
- `core/js_parse.py`, `core/js_eval.py`, and `core/js_refs.py` — JavaScript
  parsing, evaluation, and reference-resolution helpers.

## [1.2.1] - 2026-12-21

### Fixed
- **Complete English localization of report content** — all user-facing
  finding text (findings, hints, JWT/secret/DNS messages, blocked-host labels,
  the report's Source/Detail cells, CLI help) now renders fully in English
  under `--lang en`; previously some finding content and the HTML report's
  `source:` prefix still leaked Turkish. Internal severity/status keys are
  unchanged, so detection, scoring, and scope behavior are identical in both
  languages.

### Added
- **Report screenshots** in the README (interactive `report.html` viewer).

## [1.2.0] - 2026-12-21

### Changed
- **Rebuilt the HTML report viewer** — the interactive `report.html` is now a
  single self-contained, offline viewer with a dense professional UI: a
  hierarchical/layered path-tree filter (include/exclude globs, e.g. only
  `/api/v2/**` not `/api/v1/**`), multi-select category/severity/status chips
  with live counts, plain+regex search, per-row selection with TXT/CSV/JSON
  export, an always-visible Source column, sortable columns, virtualized
  rendering for tens of thousands of rows, dark/light themes, keyboard
  shortcuts, and a fixed results-scroll container (no more jump-to-top). The
  viewer ships as `core/report_template.html`; `save_html` injects the scan
  data into it. Bilingual (TR/EN) UI, XSS-safe (no `innerHTML` for data).

## [1.1.3] - 2026-12-21

### Fixed
- **Reconstructed/Manual-Review merge** — endpoints that were reconstructed and
  live-verified (e.g. `https://host/api/info`) are no longer also listed as
  unresolved relative twins (`/api/info`) under Manual Review. The two sections
  are now de-duplicated (verified-only, path/host-aware) across the terminal,
  Markdown, and HTML reports, so a resolved endpoint appears once.
- **WAF challenge parameter noise** — Incapsula/Imperva and Cloudflare challenge
  query parameters (`cwudnsai`, `cinfo`, `incident_id`, `__cf_chl_*`, …) and
  their challenge-resource URLs are filtered from discovered parameters, keeping
  the parameter list to real application inputs.

### Changed
- **Passive subdomain robustness** — flaky passive sources now retry once more on
  HTTP 429/5xx with backoff, reducing run-to-run subdomain variance.

## [1.1.2] - 2026-12-16

Reset release — repository re-initialized with fresh history under semantic
versioning starting at 1.1.2.

### Added
- **Deep JS analysis** — literal and dynamic endpoint discovery across modern
  frameworks (Nuxt, Next, Vite, React, Vue, Angular), Pinia/Vuex constant
  tables, Supabase `.from()/.rpc()`, Firestore, baseURL reconstruction, SPA
  route extraction, and source maps.
- **Multi-apex scope** — authorize several apex domains in a single engagement
  with strict, scope-aware host attribution.
- **Offline HAR mode** (`--js-har`) — analyze JavaScript bodies captured from a
  browser HAR with zero network traffic; optional `--js-har-fetch` and
  `--js-har-verify` tiers for nested fetch and live endpoint verification.
- **Standalone HAR endpoint verifier** — HAR-driven, offline endpoint
  classification that distinguishes blocked, redirected, and live responses
  behind WAF/Cloudflare without re-crawling.
- **Isolated JS modes** — `--js-only` (JS-focused pipeline) and `--js-urls`
  (analyze a supplied URL list).
- **Live endpoint verification** — status-aware liveness probing that
  distinguishes authenticated, blocked, and dead endpoints.
- **Passive and active discovery** — subdomain enumeration, historical URL
  mining, permutation, cloud bucket exposure (S3/GCS/Azure/Firebase), DNS
  security intelligence (SPF/DMARC/CAA/MTA-STS/BIMI/DKIM/DNSSEC), subdomain
  takeover, exposure, CORS, GraphQL, and 403 bypass checks.
- **Secret detection** — content-verified key/token/connection-string finders
  with optional live verification.
- **Reporting** — interactive HTML report plus JSON, Markdown, and JSONL
  outputs, with a diff/baseline monitoring mode.
- Bilingual output (Turkish / English) and a live elapsed-time counter.
- MIT License.

### Changed
- Extensive false-positive / false-negative hardening of the JavaScript
  pipeline (literal/dynamic extraction, Supabase/Firestore detection, secret
  classification, live verification, and HAR challenge detection) verified
  against real-world targets and locked with behavioral regression tests.

### Security
- Strict scope enforcement: out-of-scope hosts are never probed, and
  cloud-metadata / link-local hosts are blocked from HAR seeding.
- Offline HAR and cache-only modes make no network requests, including
  skipping API-key verification.
