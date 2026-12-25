# Changelog

All notable changes to ReconCEPTOR are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
