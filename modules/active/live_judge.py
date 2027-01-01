"""One rule for every "does this endpoint exist?" question of the JS stages.

An endpoint exists when the server answers it differently from made-up names at the same place. The status code
alone proves nothing: 401 for everything under /api/ is a login wall, and 404 for one name may be a real route.
"""
import os
import re
import threading
import time
from collections import deque
from urllib.parse import unquote, urlsplit

from core import cf_gate
from core.url_constructor import FILL_ID

DEAD = (404, 410)
BUSY = frozenset({429, 502, 503, 504, *range(520, 531)})
SLOW_FROM = 3.5         # seconds for one answer; such a host gets fewer requests and a longer timeout
_CHANGING = {"POST", "PUT", "PATCH", "DELETE"}
_EXT = re.compile(r"\.(?:json|xml|php\d?|aspx?|ashx|asmx|svc|jspx?|do|action|html?|pdf|csv|xlsx?|docx?|zip|gz|tar|rar|7z|txt|cgi|cfm|"
                  r"png|jpe?g|gif|svg)$", re.I)
_VOLATILE = re.compile(r"[0-9a-fA-F]{8,}|[A-Za-z0-9+/_=\-]{24,}|\d+")
_ERROR_PAGE = re.compile(r"/(?:404|not-?found|errors?)(?:\b|/|\.|$)", re.I)


def body_keys(body, url, echo=""):
    """(fingerprint, fingerprint without the requested name) of a body, both blind to numbers, IDs and tokens."""
    def key(s):
        return hash(_VOLATILE.sub("#", s))
    p = urlsplit(url)
    name = p.path.rstrip("/").rpartition("/")[2]
    text = body
    for part in sorted({p.path, unquote(p.path), p.query, unquote(p.query), echo, unquote(echo)}, key=len, reverse=True):
        if len(part) > 3:
            text = text.replace(part, "").replace(part.replace("/", "\\/"), "").replace(part.replace("&", "&amp;"), "")
    for part in {name, echo.rstrip("/").rpartition("/")[2]} - {""}:
        text = re.sub(r"(?<![A-Za-z0-9])" + re.escape(part) + r"(?![A-Za-z0-9])", "", text)
    return key(body), key(text)


def neighbour(path, name):
    """`path` with its last fixed part replaced: /users/999999999 -> /<name>/999999999, a.php -> <name>.php"""
    path, q, query = path.partition("?")
    parts = path.split("/")
    for i in range(len(parts) - 1, -1, -1):
        if parts[i] and FILL_ID not in parts[i]:
            ext = _EXT.search(parts[i])
            parts[i] = name + (ext.group(0) if ext else "")
            return "/".join(parts) + q + query
    return "/" + name + q + query


def _fresh(url):
    """The same address with a query for which no CDN has an answer in store."""
    url = url.partition("#")[0]
    return url + ("&" if "?" in url else "?") + "zz9=" + os.urandom(4).hex()


def directory(url):
    """Host and directory of a page; directories with a number in their name count as one."""
    p = urlsplit(url)
    return p.netloc + re.sub(r"[^/]*\d[^/]*", "0", p.path.rpartition("/")[0])


class _Rate:
    """How fast requests go out. Hosts that are refused at the same moment share one: a firewall in front of a whole
    domain counts them together."""
    FIRST_PAUSE = 0.3
    WIDEST = 2.0            # seconds between two requests at most

    def __init__(self):
        self.lock = threading.Lock()
        self.next = self.gap = self.floor = self.hold = self.held_at = self.raised = self.too_fast = 0.0
        self.pause, self.good, self.recent = self.FIRST_PAUSE, 0, deque(maxlen=300)

    def wait(self):
        """Sleeps until the next request may go out; returns its start time."""
        slot = None
        while True:
            with self.lock:
                now = time.monotonic()
                if now < self.hold:         # everybody waits, then the requests go out one after the other
                    at, slot = self.hold, None
                elif slot is None:
                    at = slot = max(now, self.next)
                    self.next = at + self.gap
                else:
                    at = slot
                if at <= now:
                    self.recent.append(now)
                    return now
            time.sleep(at - now)

    def answered(self):
        with self.lock:
            self.pause, self.good = self.FIRST_PAUSE, self.good + 1
            if self.good % 100 == 0:
                self.floor *= 0.9
            if self.gap and self.good % 10 == 0:
                self.gap = max(self.gap * 0.85 if self.gap > 0.01 else 0.0, self.floor)

    def slower(self, began, at_least, penalty):
        with self.lock:
            now = time.monotonic()
            if began <= self.held_at or now < self.hold:        # belongs to the pause that is already on
                return
            if self.pause == self.FIRST_PAUSE:                  # the requests of the last second were too many
                self.too_fast = 1.0 / max(10, sum(x > now - 1.0 for x in self.recent))
            self.recent.clear()
            if penalty:                         # each one costs seconds: worth keeping some distance from the limit
                again = self.gap * 1.6 if self.floor and self.good >= 10 else self.floor        # that pace was still too fast
                self.gap = self.floor = min(self.WIDEST, max(again, self.too_fast * 1.6))
            elif now - self.raised > 1.0:         # one step for a whole burst of refusals
                self.raised, self.gap = now, min(0.5, max(0.02, self.floor, self.gap * 1.5))
            self.held_at, self.hold, self.good = now, now + max(self.pause, at_least), 0
            self.pause = min(10.0, self.pause * 2.5)            # twelve tries outlast a limit of one minute


class _Host:
    """"Too many requests" can mean three things, and they need different reactions: some requests are refused (slower,
    ask again), everything is refused for a while (all wait, then slower), or only this address is refused while others
    are answered (that is its own answer; nobody waits)."""
    SILENCE, SILENCE_NEW = 12, 6            # unanswered requests in a row; _NEW: the host has never answered
    LOST = 8                                # addresses in a row refused to the last try
    LONGEST = 60                            # a longer Retry-After is not slept through: the host is asked now and then
    PATIENCE = 90                           # seconds without any answer before a host is given up (twice that with fewer than
                                            # LOST addresses): many limits last a minute
    AREA = 5                                # addresses of one directory refused to the last try, while others are answered

    def __init__(self):
        self.lock, self.rate = threading.Lock(), _Rate()
        self.silent, self.answered, self.refusing = 0, False, 0.0
        self.control = self.refusal = None      # an address answered normally; the last refusal
        self.lost, self.areas = 0, {}
        self.slow = self.measured = False       # needs more than the usual timeout for its answers, see is_slow()
        self.kept, self.made = {}, {}           # answers of a slow host, for the stages that ask the same again
        self.pages = {}                         # what a page runs -> some pages that run it, see note_page()

    @property
    def limits(self):
        """The host counts requests and has made us wait for seconds."""
        return bool(self.rate.floor)

    def note_page(self, sig):
        """Pages that only a check has met: jsanalyzer.unread_pages() looks there for code that nobody has read."""
        url = (sig or {}).get("final_url")
        if not url or "scripts" not in sig:
            return
        (scripts, code), cut = sig["scripts"], bool(sig.get("cut"))
        if not 200 <= (sig.get("status") or 0) < 300:           # an error page can be the application, its own code is not
            code, cut = frozenset(), False
        if scripts or code or cut:
            with self.lock:
                some = self.pages.setdefault((scripts, code, cut, directory(url) if code or cut else ""), [])
                if url not in some and len(some) < 3:
                    some.append(url)

    def dead(self):
        if self.lost and time.monotonic() - self.refusing > self.PATIENCE * (1 if self.lost >= self.LOST else 2):
            return True
        return self.silent >= (self.SILENCE if self.answered else self.SILENCE_NEW)

    def refused(self, sig):
        st = {sig.get("status"), sig.get("orig_status")} if sig else ()
        return 429 in st or (503 in st and self.answered)       # nginx limits with 503; so does a dead host

    def note(self, sig, url):
        """An answer that is not a refusal."""
        with self.lock:
            self.silent = 0 if sig else self.silent + 1
            if not sig or {sig.get("status"), sig.get("orig_status")} & BUSY:
                return
            self.answered, self.control, self.refusing, self.lost, self.refusal = True, url, 0.0, 0, None
            self.areas.pop(Judge._area(url), None)
        self.rate.answered()

    def is_slow(self, base, ask):
        """After an answer that took seconds: is it the whole host, or only that address (a report, a start page, the
        first start of a server)? A made-up name tells; asked once. On a slow host many checks are left out."""
        with self.lock:
            if self.measured:
                return self.slow
            self.measured = True
        began = cf_gate.clock()
        ask(f"{base}/zz9{os.urandom(6).hex()}-notfound", timeout=Judge.SLOW)
        self.slow = cf_gate.clock() - began > SLOW_FROM
        return self.slow

    def slow_down(self, sig, began):
        with self.lock:
            now, asked = time.monotonic(), str(sig.get("retry_after") or "")
            self.refusing = self.refusing or now
            asked, since = int(asked) if asked.isdigit() else 0, now - self.refusing
        self.rate.slower(began, asked if asked <= self.LONGEST else 0, since > 2.5 or asked > 2)

    def new_round(self):
        """A host that was given up gets a second chance."""
        with self.lock:
            self.silent = min(self.silent, (self.SILENCE if self.answered else self.SILENCE_NEW) - 1)
            if self.lost:                       # one address decides
                self.lost, self.refusing = 0, time.monotonic() - 2 * self.PATIENCE


def hosts_of(datastore):
    """What the earlier stages have learnt about each host."""
    try:
        hosts = datastore.__dict__.setdefault("_judge_hosts", {})
    except Exception:
        return {}
    for host in list(hosts.values()):
        host.new_round()
    return hosts


def host_state(datastore, base):
    """The _Host of an address like https://h, shared by all stages."""
    return datastore.__dict__.setdefault("_judge_hosts", {}).setdefault(urlsplit(base).netloc, _Host())


def _methods(sig):
    return {m.strip().upper() for k in ("allow", "acam") for m in (sig.get(k) or "").split(",")} & _CHANGING


class Judge:
    """`probe(url, **kw)` follows redirects, `once(url, method=)` does not; both return a dict or None."""

    def __init__(self, probe, once, hosts=None):
        self._cache, self._lock, self._hosts = {}, threading.Lock(), {} if hosts is None else hosts
        self._mine = set()                      # asked by this stage: a second question is meant to be a new one
        self.probe, self.once = self._kept(self._paced(probe), "probe"), self._kept(self._paced(once), "once")

    def _host(self, url):
        with self._lock:
            return self._hosts.setdefault(urlsplit(url).netloc, _Host())

    def _common_rate(self, host, url):
        """Hosts refused at the same moment have a common limit. After a penalty all hosts of the domain are taken to
        have one: asking too slowly costs less than the next penalty."""
        def domain(netloc):
            return netloc.split(":")[0].split(".")[-2:]
        with self._lock:
            mine = domain(urlsplit(url).netloc)
            for netloc, h in self._hosts.items():
                if h.rate is host.rate or not (host.answered and h.answered):
                    continue
                if host.rate.floor and domain(netloc) == mine:
                    h.rate = host.rate
                elif h.rate.floor and domain(netloc) == mine or time.monotonic() - h.rate.held_at < 2.0:
                    host.rate = h.rate

    def _kept(self, fn, kind):
        """Each answer of a slow host takes seconds: one that an earlier stage got is used once more."""
        def ask(url, **kw):
            key, host = (kind, url, kw.get("method") or "GET"), self._host(url)
            with self._lock:
                again = key in self._mine
                self._mine.add(key)
            if host.slow and not again and key in host.kept:
                return dict(host.kept[key])
            began = cf_gate.clock()
            sig = fn(url, **kw)
            if self._usable(sig) and cf_gate.clock() - began > SLOW_FROM and not set(kw) - {"method", "timeout"}:
                host.kept[key] = dict(sig)
            return sig
        return ask

    def _paced(self, fn):
        def ask(url, **kw):
            host, sig, alone, area = self._host(url), None, 0, ""
            for _ in range(12):
                if host.dead():
                    return host.refusal
                began = host.rate.wait()
                if host.dead():
                    return host.refusal
                if host.slow:
                    kw.setdefault("timeout", self.SLOW)
                start = cf_gate.clock()
                sig = fn(url, **kw)
                if not host.refused(sig):
                    host.note(sig, url)
                    if sig:
                        sig["took"] = cf_gate.clock() - start
                        if sig["took"] > SLOW_FROM:
                            host.is_slow("{0.scheme}://{0.netloc}".format(urlsplit(url)), fn)
                    return sig
                control = host.control
                other = fn(_fresh(control)) if control and control != url else None     # not the copy a CDN keeps
                if other and not host.refused(other):
                    if self._area_limited(host, url, sig, fn):          # a limit for /api/ only: slower, like any limit
                        host.slow_down(sig, began)
                        area = url
                        continue
                    alone += 1
                    if alone == 3:          # three times refused while another address was answered each time
                        return sig
                    time.sleep(0.3)
                    continue
                self._common_rate(host, url)
                host.slow_down(other or sig, began)
            with host.lock:
                if area:
                    host.areas[self._area(area)] = host.areas.get(self._area(area), 0) + 1
                else:
                    host.lost, host.refusal = host.lost + 1, sig
            return sig
        return ask

    @staticmethod
    def _area(url):
        return urlsplit(url).path.lstrip("/").partition("/")[0]

    def _area_limited(self, host, url, sig, fn):
        """429 for this address while others are answered: does the whole directory get it? A directory that never
        answers is not waited for again and again."""
        if 429 not in (sig.get("status"), sig.get("orig_status")) or host.areas.get(self._area(url), 0) >= host.AREA:
            return False
        p = urlsplit(url)
        return host.refused(fn(f"{p.scheme}://{p.netloc}{neighbour(p.path or '/', self._name(0))}"))

    SLOW = 15.0             # seconds

    def ask(self, base, path, patient=False):
        """Answer to GET. `patient`: once more with a longer timeout (slow endpoint, connection broken once). A host
        that has never answered gets this for its first requests only."""
        sig = self.probe(base + path)
        host = self._host(base)
        if sig is None and patient and not host.slow and (host.answered or host.silent <= 3):
            sig = self.probe(base + path, timeout=self.SLOW)
        host.note_page(sig)
        return sig

    def slow(self, base):
        return self._host(base).slow

    def limits(self, base):
        return self._host(base).limits

    def new_round(self):
        with self._lock:
            hosts = list(self._hosts.values())
            if cf_gate.on():                    # made-up names were challenged as well: ask for them again
                for slot in [s for c in (self._cache, *(h.made for h in hosts)) for s in c.values()]:
                    if slot[1] and slot[1].get("blocked"):
                        slot[2] = 0
        for host in hosts:
            host.new_round()

    def _cached(self, key, make, tries=3):
        host = self._host(key[0])
        with self._lock:
            slot = (host.made if host.slow else self._cache).setdefault(key, [threading.Lock(), None, 0])
        with slot[0]:
            sig = slot[1]
            # "Busy" or no answer is not remembered at once: the next endpoint asks again, three times at most.
            if slot[2] < tries and (sig is None or sig.get("blocked") or sig.get("status") in BUSY):
                slot[1] = make()
                slot[2] += 1
            return slot[1]

    @staticmethod
    def _name(i):
        """Two kinds of made-up names: a route may accept letters only."""
        return "zz9" + os.urandom(6).hex() + "-notfound" if i == 0 else \
            "q" + "".join(chr(97 + b % 26) for b in os.urandom(11))

    def _time(self, sig):
        """What is compared with a slow answer is waited for as long; the usual timeout may have been too short for it."""
        return {"timeout": self.SLOW} if (sig or {}).get("took", 0) > SLOW_FROM else {}

    def made_up(self, base, path, i=0, method="", sig=None):
        """Answer to the i-th made-up name at the place of `path`, which answered with `sig`."""
        more = self._time(sig)

        def make():
            url = base + neighbour(path, self._name(i))
            return self.once(url, method=method, **more) if method else self.probe(url, **more)
        return self._cached((base, neighbour(path, "\0"), i, method), make, 5 if more else 3)

    @staticmethod
    def _keys(sig):
        if sig.get("keys"):
            return sig["keys"]
        kind, n = (sig.get("status"), sig.get("title"), bool(sig.get("is_html"))), sig.get("length") or 0
        return kind + (n,), kind + (n - len(sig.get("first_url") or ""),)       # the page may repeat the address

    @staticmethod
    def _usable(sig):
        return bool(sig) and not sig.get("blocked") and sig.get("status") not in BUSY

    @classmethod
    def _equal(cls, a, b):
        ka, kb = cls._keys(a), cls._keys(b)
        return ka[0] == kb[0] or ka[1] == kb[1]

    @staticmethod
    def _target(sig):
        """Where the first redirect goes, without the query and the requested name."""
        loc = sig.get("first_loc") or sig.get("location") or ""
        if not loc:
            return None
        p = urlsplit(loc)
        name = urlsplit(sig.get("first_url") or "").path.rstrip("/").rpartition("/")[2]
        return p.netloc.lower(), "/".join("" if x == name else x for x in p.path.rstrip("/").split("/"))

    def _like(self, sig, other, stable):
        if sig.get("status") != other.get("status") or self._target(sig) != self._target(other):
            return False
        if self._equal(sig, other):
            return True
        if stable:
            return False
        # Made-up names get changing answers here, so only a clear difference counts.
        if (sig.get("title") or "") != (other.get("title") or ""):
            return False
        if sig.get("is_html") and other.get("is_html") or sig.get("truncated") or other.get("truncated"):
            return True
        a, b = sig.get("length") or 0, other.get("length") or 0
        return abs(a - b) <= max(80, int(b * 0.08))

    def verdict(self, base, path, sig):
        """live | same (as made-up names) | dead | busy | blocked | none (no answer) | unknown (nothing to compare)"""
        if sig is None:
            return "none"
        if sig.get("blocked"):
            return "blocked"
        st, first = sig.get("status") or 0, sig.get("orig_status") or sig.get("status") or 0
        if st in BUSY or first in BUSY:
            return "live" if self._busy_alone(base, path, first, **self._time(sig)) else "busy"
        moved = 300 <= first < 400
        if st in DEAD or st == 0:
            return "dead"
        target = self._target(sig)
        if moved and target and _ERROR_PAGE.search(target[1]):
            return "dead"
        one = self.made_up(base, path, sig=sig)
        if not self._usable(one):
            return "unknown"
        data = 200 <= st < 300 and not sig.get("is_html")
        if one.get("status") in DEAD and data:
            return "live"
        two = self.made_up(base, path, 1, sig=sig)
        stable = self._usable(two)
        if not stable:
            two = one
        elif one.get("status") != two.get("status") or not self._equal(one, two):
            stable = False
        if self._like(sig, one, stable) or self._like(sig, two, stable):
            return "same"
        if not data:        # a firewall may have started to refuse everything since the made-up names were asked
            for _ in range(2):
                now = self.probe(base + neighbour(path, self._name(0)), **self._time(sig))
                if now and (not self._usable(now) or self._like(sig, now, stable)):
                    return "blocked"
                again = self.probe(base + path, **self._time(sig))      # a server that answers 403 or 404 at random proves nothing
                if again and again.get("status") != st:
                    return "busy" if again.get("status") in BUSY else "same"
            if st >= 400 and not self._lasts(base, path, sig, one, two):
                return "unknown"
        return "live"

    def _lasts(self, base, path, sig, *made_up):
        """An error that a CDN has stored for one address looks like a route of its own. Asked past the store, a real
        route still answers differently from made-up names."""
        now = self.probe(_fresh(base + path), **self._time(sig))
        return now is None or self._usable(now) and (
            now.get("status") == sig.get("status")
            or now.get("status") not in DEAD and not any(self._like(now, x, True) for x in made_up))

    def _busy_alone(self, base, path, status, **more):
        """502 or 429 at this address only, each time, while made-up names next to it are answered: a real route."""
        for _ in range(2):
            other = self.probe(base + neighbour(path, self._name(0)), **more)
            if not self._usable(other) or other.get("orig_status") in BUSY:
                return False
            time.sleep(0.4)
            sig = self.probe(base + path, **more)
            if not sig or (sig.get("orig_status") or sig.get("status")) != status:
                return False
        for _ in range(2):                                      # not only a copy that a CDN keeps of one bad moment
            now = self.probe(_fresh(base + path), **more)
            if not now or (now.get("orig_status") or now.get("status")) != status:
                return False
        return True

    def own_404(self, base, path, sig):
        """The 404 of a route ("no such customer") is not the 404 of an unknown path."""
        if not sig or sig.get("status") not in DEAD or sig.get("redirected"):
            return False
        one, two = self.made_up(base, path, sig=sig), self.made_up(base, path, 1, sig=sig)
        return bool(one and two and one.get("status") == two.get("status") == sig["status"]
                    and not one.get("blocked") and self._equal(one, two) and not self._equal(sig, one)
                    and not self._equal(sig, two))

    def options(self, base, path):
        """Status of OPTIONS if it shows a route that a made-up name does not have (POST-only endpoints), else None."""
        path = path.split("#", 1)[0]
        sig = self.once(base + path, method="OPTIONS")
        if not sig or sig.get("blocked") or sig.get("status") in BUSY:
            return None
        other = self.made_up(base, path, 0, "OPTIONS", sig)
        if not other or other.get("blocked") or other.get("status") in BUSY:
            return None
        st = self._shows_route(sig, other)
        if not st:
            return None
        # One refusal out of turn, or one that a CDN keeps, is no route: both are asked once more.
        sig, other = (self.once(u, method="OPTIONS") for u in (_fresh(base + path), base + neighbour(path, self._name(0))))
        return st if self._usable(sig) and self._usable(other) and self._shows_route(sig, other) == st else None

    def refutes(self, base, path, careful=False):
        """Is a result of an earlier run clearly wrong? No answer, a refusal or a missing comparison prove nothing.
        `careful`: an address that is never asked with GET."""
        if not careful:
            sig = self.ask(base, path)
            kind = self.verdict(base, path, sig)
            if kind == "unknown":                                   # an error: gone past the store, or could it not be compared?
                one, now = self.made_up(base, path, sig=sig), self.probe(_fresh(base + path), **self._time(sig))
                if not (self._usable(one) and self._usable(now) and (now.get("status") in DEAD or self._like(now, one, True))):
                    return False
            elif kind not in ("dead", "same") or not sig.get("status"):
                return False
        if self.options(base, path):
            return False
        sig = self.once(base + path, method="OPTIONS")
        other = self.made_up(base, path, 0, "OPTIONS", sig)
        return self._usable(sig) and self._usable(other) and not self._shows_route(sig, other)

    @staticmethod
    def _shows_route(sig, other):
        st, ost = sig.get("status") or 0, other.get("status") or 0
        if 200 <= st < 300 and (400 <= ost < 500 or _methods(sig) - _methods(other)):
            return st
        return st if st in (401, 403, 405) and ost in DEAD else None
