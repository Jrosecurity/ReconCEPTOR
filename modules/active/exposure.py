
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse as _urlparse, urljoin as _urljoin

from core.http_client import get_text
from core.i18n import t
from core.runner import skip_requested, reset_skip

CHECKS = [

    ("git-config",  "/.git/config",         re.compile(r"\[core\]|\[remote ", re.I)),
    ("git-head",    "/.git/HEAD",           re.compile(r"ref:\s*refs/")),
    ("svn-wc",      "/.svn/wc.db",          re.compile(r"SQLite format 3")),
    ("svn-entries", "/.svn/entries",        re.compile(r"(?m)^(dir|file)$|svn://|\bhas-props\b")),
    ("hg",          "/.hg/requires",        re.compile(r"(?m)^(revlogv1|dotencode|store|fncache)$")),

    ("env",         "/.env",                re.compile(r"(?m)^[A-Za-z_][A-Za-z0-9_]{2,}\s*=\s*\S")),
    ("env-prod",    "/.env.production",     re.compile(r"(?m)^[A-Za-z_][A-Za-z0-9_]{2,}\s*=\s*\S")),
    ("env-local",   "/.env.local",          re.compile(r"(?m)^[A-Za-z_][A-Za-z0-9_]{2,}\s*=\s*\S")),
    ("env-dev",     "/.env.dev",            re.compile(r"(?m)^[A-Za-z_][A-Za-z0-9_]{2,}\s*=\s*\S")),
    ("env-staging", "/.env.staging",        re.compile(r"(?m)^[A-Za-z_][A-Za-z0-9_]{2,}\s*=\s*\S")),
    ("env-backup",  "/.env.backup",         re.compile(r"(?m)^[A-Za-z_][A-Za-z0-9_]{2,}\s*=\s*\S")),
    ("env-bak",     "/.env.bak",            re.compile(r"(?m)^[A-Za-z_][A-Za-z0-9_]{2,}\s*=\s*\S")),

    ("aws-cred",    "/.aws/credentials",    re.compile(r"aws_access_key_id", re.I)),
    ("kube-config", "/.kube/config",        re.compile(r"(?m)^(apiVersion|clusters|kind:\s*Config)")),
    ("terraform",   "/terraform.tfstate",   re.compile(r'"terraform_version"|"lineage"')),
    ("npmrc",       "/.npmrc",              re.compile(r"_authToken|_auth\s*=|//.+/:_password", re.I)),
    ("firebase",    "/.firebaserc",         re.compile(r'"projects"\s*:')),
    ("gcp-sa",      "/service-account.json", re.compile(r'"type"\s*:\s*"service_account"|"private_key"')),

    ("actuator-env",  "/actuator/env",      re.compile(r'"propertySources"|"activeProfiles"')),
    ("actuator-env2", "/env",               re.compile(r'"propertySources"|"activeProfiles"')),
    ("actuator-heap", "/actuator/heapdump", re.compile(r"JAVA PROFILE")),
    ("actuator-cfg",  "/actuator/configprops", re.compile(r'"contexts"|"beans"|"prefix"')),

    ("sql-dump",    "/backup.sql",          re.compile(r"CREATE TABLE|INSERT INTO|DROP TABLE", re.I)),
    ("sql-dump2",   "/dump.sql",            re.compile(r"CREATE TABLE|INSERT INTO", re.I)),
    ("sql-db",      "/database.sql",        re.compile(r"CREATE TABLE|INSERT INTO", re.I)),

    ("wp-config",   "/wp-config.php.bak",   re.compile(r"DB_PASSWORD|DB_NAME", re.I)),
    ("wp-config2",  "/wp-config.php~",      re.compile(r"DB_PASSWORD|DB_NAME", re.I)),
    ("wp-config3",  "/wp-config.php.save",  re.compile(r"DB_PASSWORD|DB_NAME", re.I)),
    ("laravel-log", "/storage/logs/laravel.log", re.compile(r"production\.ERROR|\.php:\d+|Stack trace", re.I)),
    ("web-config",  "/web.config",          re.compile(r"<configuration|<connectionStrings", re.I)),
    ("appsettings", "/appsettings.json",    re.compile(r'"ConnectionStrings"|"DefaultConnection"', re.I)),

    ("ssh-key",     "/.ssh/id_rsa",         re.compile(r"BEGIN (RSA|OPENSSH|DSA|EC) PRIVATE KEY")),
    ("htpasswd",    "/.htpasswd",           re.compile(r"\$apr1\$|\$2[aby]\$|:\{SHA\}|:\$6\$")),

    ("docker-comp", "/docker-compose.yml",  re.compile(r"(?m)^\s*services\s*:") ),
    ("dockerfile",  "/Dockerfile",          re.compile(r"(?m)^\s*FROM\s+\S")),
    ("gitlab-ci",   "/.gitlab-ci.yml",      re.compile(r"(?m)^\s*(stages|script)\s*:")),

    ("phpinfo",     "/phpinfo.php",         re.compile(r"phpinfo\(\)|<title>PHP \d", re.I)),
    ("ds-store",    "/.DS_Store",           re.compile(r"Bud1")),
    ("server-stat", "/server-status",       re.compile(r"Apache Server Status|Server uptime", re.I)),

    ("git-logs",    "/.git/logs/HEAD",      re.compile(r"(?m)^[0-9a-f]{40}\s+[0-9a-f]{40}\s+.+<.+@.+>")),
    ("git-index",   "/.git/index",          re.compile(r"^DIRC")),
    ("git-creds",   "/.git-credentials",    re.compile(r"https?://[^:/\s]+:[^@/\s]+@")),

    ("swagger",     "/swagger.json",        re.compile(r'"swagger"\s*:|"openapi"\s*:')),
    ("openapi",     "/openapi.json",        re.compile(r'"openapi"\s*:|"swagger"\s*:')),
    ("apidocs-v2",  "/v2/api-docs",         re.compile(r'"swagger"\s*:|"openapi"\s*:|"paths"\s*:')),
    ("apidocs-v3",  "/v3/api-docs",         re.compile(r'"openapi"\s*:|"paths"\s*:')),

    ("elmah",       "/elmah.axd",           re.compile(r"(?i)ELMAH|Error Log for")),
    ("trace-axd",   "/trace.axd",           re.compile(r"(?i)Application Trace|Request Details|trace\.axd")),

    ("sftp-config", "/sftp-config.json",    re.compile(r'"type"\s*:\s*"s?ftp"|"password"\s*:[^,}]+,[^}]*"host"\s*:|"host"\s*:[^,}]+,[^}]*"password"\s*:')),
    ("netrc",       "/.netrc",              re.compile(r"(?m)^\s*machine\s+\S+\s+login\s+\S+\s+password\s+\S+")),

    ("composer",    "/composer.json",       re.compile(r'"require"\s*:|"name"\s*:.*/')),
    ("composer-lock","/composer.lock",      re.compile(r'"content-hash"\s*:|"packages"\s*:')),
    ("gemfile",     "/Gemfile",             re.compile(r"(?m)^\s*(source\s+['\"]https|gem\s+['\"])")),

    ("circleci",    "/.circleci/config.yml", re.compile(r"(?ms)^\s*jobs\s*:.*^\s*(steps|docker|executor|workflows)\s*:|^\s*orbs\s*:")),
    ("travis",      "/.travis.yml",         re.compile(r"(?ms)^\s*language\s*:.*^\s*(script|install|before_install|jobs|matrix)\s*:|^\s*(dist|before_install|matrix)\s*:")),

    ("idea-ws",     "/.idea/workspace.xml", re.compile(r"<project\b|<component\b")),

    ("laravel-ign", "/_ignition/health-check", re.compile(r'"can_execute_commands"')),
    ("laravel-tel", "/telescope/requests", re.compile(r'Laravel Telescope|id="telescope"|telescope-app|window\.Telescope')),
    ("symfony-prof","/_profiler/",          re.compile(r'Symfony Profiler|sf-toolbarreset|class="sf-toolbar')),
    ("go-pprof",    "/debug/pprof/",        re.compile(r'Types of profiles available|full goroutine stack dump')),
    ("wp-users",    "/wp-json/wp/v2/users", re.compile(r'"avatar_urls"\s*:|"slug"\s*:.{0,80}"avatar')),
    ("spring-map",  "/actuator/mappings",   re.compile(r'"dispatcherServlet|"servletMappings"|"handlerMethod"|"route_id"')),
    ("spring-thread","/actuator/threaddump", re.compile(r'"threadName"\s*:|"threadState"\s*:')),
    ("rails-routes","/rails/info/routes",   re.compile(r"(?i)Path Helper|URI Pattern|Controller#Action")),

    ("next-build-id","/_next/BUILD_ID",     re.compile(r"^[A-Za-z0-9_-]{6,64}\s*$")),
    ("next-cfg-bak", "/next.config.js.bak", re.compile(r"module\.exports\s*=|export\s+default|nextConfig")),
    ("env-prod-lcl", "/.env.production.local", re.compile(r"(?m)^[A-Za-z_][A-Za-z0-9_]{2,}\s*=\s*\S")),

    ("webpack-stats","/stats.json",         re.compile(r'"assets"\s*:.*"chunks"\s*:|"modules"\s*:.*"identifier"')),
    ("asset-manif",  "/asset-manifest.json",re.compile(r'"files"\s*:\s*\{|"main\.js"\s*:|"main\.css"\s*:')),
    ("dist-manifest","/dist/manifest.json", re.compile(r'"files"\s*:|"assets"\s*:|"chunks"\s*:')),

    ("graphql-sdl",  "/schema.graphql",     re.compile(r"(?m)^\s*type\s+\w+\s*[{@]|^\s*(query|mutation|subscription)\s+")),
    ("graphql-json", "/graphql-schema.json",re.compile(r'"__schema"\s*:|"types"\s*:.*"kind"\s*:')),

    ("poetry-lock",  "/poetry.lock",        re.compile(r"(?m)^\[\[package\]\]|^name\s*=|^version\s*=")),
    ("pyproject",    "/pyproject.toml",     re.compile(r"(?m)^\[(tool\.poetry|build-system|project)\]|^name\s*=|^dependencies\s*=")),
    ("pipfile",      "/Pipfile",            re.compile(r"(?m)^\[\[?source\]\]?|^\[packages\]|^\[dev-packages\]")),
    ("pipfile-lock", "/Pipfile.lock",       re.compile(r'"_meta"\s*:|"default"\s*:.*"hashes"')),
    ("pypirc",       "/.pypirc",            re.compile(r"(?m)^\[(distutils|pypi|testpypi)\]|username\s*=|password\s*=")),

    ("cargo-lock",   "/Cargo.lock",         re.compile(r"(?m)^\[\[package\]\]|^name\s*=|^version\s*=.*\"\d+\.\d+")),
    ("cargo-toml",   "/Cargo.toml",         re.compile(r"(?m)^\[package\]|^name\s*=|^\[dependencies\]")),

    ("go-sum",       "/go.sum",             re.compile(r"(?m)^[a-z0-9./]+\s+v\d+\.\d+\.\d+\S*\s+h1:")),
    ("go-mod",       "/go.mod",             re.compile(r"(?m)^module\s+\S+|^go\s+\d+\.\d+|^require\s+")),

    ("pnpm-lock",    "/pnpm-lock.yaml",     re.compile(r"(?m)^lockfileVersion:|^packages:\s*$|^importers:")),
    ("yarn-lock",    "/yarn.lock",          re.compile(r"(?m)^# yarn lockfile v\d+|^__metadata:|^\S+@\S+:\s*$")),
    ("lerna",        "/lerna.json",         re.compile(r'"lerna"\s*:|"packages"\s*:.*"version"\s*:')),
    ("nx",           "/nx.json",            re.compile(r'"tasksRunnerOptions"\s*:|"targetDefaults"\s*:|"namedInputs"\s*:')),

    ("web-xml",      "/WEB-INF/web.xml",    re.compile(r"<web-app\b|<servlet\b|<servlet-mapping\b|<security-constraint\b")),
    ("context-xml",  "/META-INF/context.xml", re.compile(r"<Context\b|<Resource\b|<Environment\b")),
    ("app-props",    "/WEB-INF/classes/application.properties", re.compile(r"(?m)^(spring\.|server\.|datasource\.|app\.)")),

    ("docker-ovrr",  "/docker-compose.override.yml", re.compile(r"(?m)^\s*services\s*:|^\s*version\s*:")),
    ("docker-prod",  "/docker-compose.prod.yml",    re.compile(r"(?m)^\s*services\s*:|^\s*version\s*:")),
    ("env-docker",   "/.env.docker",        re.compile(r"(?m)^[A-Z_][A-Z0-9_]{2,}\s*=\s*\S")),

    ("master-key",   "/config/master.key",  re.compile(r"^[a-f0-9]{32}\s*$")),
    ("prod-key",     "/config/credentials/production.key", re.compile(r"^[a-f0-9]{32}\s*$")),

    ("tls-key-server", "/server.key",   re.compile(r"-----BEGIN (?:RSA |DSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")),
    ("tls-key-pem",    "/privkey.pem",  re.compile(r"-----BEGIN (?:RSA |DSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")),
    ("tls-key-priv",   "/private.key",  re.compile(r"-----BEGIN (?:RSA |DSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")),
    ("ssh-ed25519",    "/.ssh/id_ed25519", re.compile(r"-----BEGIN OPENSSH PRIVATE KEY-----")),
    ("ssh-ecdsa",      "/.ssh/id_ecdsa",   re.compile(r"-----BEGIN (?:EC |OPENSSH )PRIVATE KEY-----")),

    ("rails-db",     "/config/database.yml", re.compile(r"(?m)^\s*(adapter|database|username|password):\s*\S")),

    ("backup-zip",   "/backup.zip",    re.compile(r"^PK\x03\x04")),
    ("backup-zip2",  "/www.zip",       re.compile(r"^PK\x03\x04")),
    ("backup-zip3",  "/backup.tar.zip", re.compile(r"^PK\x03\x04")),

    ("docker-cfg",   "/.docker/config.json", re.compile(r'"auths"\s*:\s*\{')),
    ("dockercfg",    "/.dockercfg",          re.compile(r'"auth"\s*:\s*"[A-Za-z0-9+/=]{16,}"')),

    ("pgpass",       "/.pgpass",             re.compile(r"(?m)^(?:\*|[^:\s]+):(?:\*|\d{1,5}):[^:]*:[^:]+:\S")),

    ("actuator-idx", "/actuator",            re.compile(r'"_links"\s*:\s*\{\s*"')),

    ("actuator-gw",  "/actuator/gateway/routes", re.compile(r'"route_definition"\s*:|"predicate"\s*:\s*"|"route_id"\s*:')),

    ("go-expvar",    "/debug/vars",          re.compile(r'"cmdline"\s*:\s*\[|"memstats"\s*:\s*\{')),

    ("heapdump-root","/heapdump",            re.compile(r"JAVA PROFILE")),
]

_HTML_OK = {"phpinfo", "server-stat", "elmah", "trace-axd", "laravel-tel",
            "symfony-prof", "go-pprof", "rails-routes"}

def _is_html(body):
    if not body:
        return False

    b = body[:2048]

    b = b.lstrip("﻿").lstrip()

    b_lower = b.lower()

    if re.match(r"<!doctype\s+html|<html[\s>]|<head[\s>]|<body[\s>]", b_lower):
        return True

    return bool(re.match(r"<(h[1-6]|p|div|span|title|meta|link|script|nav|main|section|article)[\s>]",
                         b_lower))

_PUBLIC_ARTIFACT = {"asset-manif", "dist-manifest", "next-build-id"}

def check_exposures(live_urls, datastore, progress, threads=20, limit=500):
    try:
        progress.section("Hassas Dosya Ifsasi")
    except Exception:
        pass
    hosts = list(live_urls)[:limit]
    if not hosts:
        try:
            progress.finish("exposure", "skipped", t("canli host yok","no live hosts"))
        except Exception:
            pass
        return {"found": 0, "items": []}

    found = []
    public_found = []
    lock = threading.Lock()
    from modules.active.analyzer import _probe_once

    def _check(base):
        if skip_requested():
            return
        base = base.rstrip("/")

        try:
            if _probe_once(base) is None:
                return
        except Exception:
            pass
        for typ, path, sig in CHECKS:
            if skip_requested():
                break
            url = base + path

            try:
                s0 = _probe_once(url, want_body=True)
            except Exception:
                continue
            if s0 is None:
                continue
            st = s0.get("status")
            if st in (403, 401):

                with lock:
                    try:
                        datastore.add("meta", f"blocked403={path}|{url}", "exposure")
                    except Exception:
                        pass
                continue
            if st == 200:

                body = s0.get("body") or ""
            elif st in (301, 302, 303, 307, 308):

                loc = (s0.get("location") or "").strip()
                try:
                    _bh = (_urlparse(base).hostname or "").lower()

                    _lh = (_urlparse(("https:" + loc) if loc.startswith("//") else loc).hostname or "").lower() \
                          if ("://" in loc or loc.startswith("//")) else _bh
                except Exception:
                    _lh = ""; _bh = "x"
                if not _lh or _lh != _bh:
                    continue

                _loc_abs = _urljoin(url, loc)
                try:
                    _lr = _probe_once(_loc_abs, want_body=True)
                    body = (_lr.get("body") if _lr and _lr.get("status") == 200 else "") or ""
                except Exception:
                    body = ""
            else:
                continue
            if not body:
                continue
            if typ not in _HTML_OK and _is_html(body):
                continue

            _scan = body[:8192]
            _bn = path.rsplit("/", 1)[-1]
            for _echo in (path, _bn):
                if _echo and len(_echo) >= 4:
                    _scan = _scan.replace(_echo, " ")

            if sig.search(_scan):
                with lock:
                    if typ in _PUBLIC_ARTIFACT:
                        public_found.append((typ, url))
                        datastore.add("meta", f"exposure_info={typ}|{url}", "exposure")
                    else:
                        found.append((typ, url))
                        datastore.add("meta", f"exposure={typ}|{url}", "exposure")

    try:
        reset_skip()
        with ThreadPoolExecutor(max_workers=max(4, threads)) as pool:
            list(pool.map(_check, hosts))
    except Exception:
        pass

    try:
        _pub = (f" + {len(public_found)} " + t("public build (recon)", "public build (recon)")) if public_found else ""
        if found:
            _msg = f"{len(found)} " + t("HASSAS DOSYA IFSASI", "SENSITIVE FILE EXPOSURE") + _pub
        elif public_found:
            _msg = f"{len(public_found)} " + t("public build dosyası (recon, hassas değil)", "public build file (recon, not sensitive)")
        else:
            _msg = t("ifsa yok", "no exposure")
        progress.finish("exposure", "ok" if (found or public_found) else "empty", _msg)
    except Exception:
        pass
    return {"found": len(found), "items": found, "public": public_found}
