"""All addresses that may be a server of the target, with the reason for each."""
import re
from concurrent.futures import ThreadPoolExecutor

from core.i18n import t
from modules.active.origin import freesources as _free
from modules.active.origin import sources as _keyed
from modules.active.origin.iputil import is_valid_public_ip as _valid

_URL_IP = re.compile(r"^(?:https?|wss?)://((?:\d{1,3}\.){3}\d{1,3})(?=[:/]|$)")


def collect(domain, ds, targets, direct):
    """(candidates, report). candidates: {ip: {"src": set, "hosts": set of hosts that had this address, "seen": (first, last)}},
    report: {source: number of addresses or the reason why it did not answer}."""
    cand, report = {}, {}

    def add(ip, src, host=None, first=None, last=None):
        ip = str(ip or "").strip()
        if not _valid(ip):
            return 0
        c = cand.setdefault(ip, {"src": set(), "hosts": set(), "seen": (None, None)})
        c["src"].add(src)
        if host:
            c["hosts"].add(host.lower().strip("."))
        a, b = c["seen"]
        c["seen"] = (min(filter(None, (a, first)), default=None), max(filter(None, (b, last)), default=None))
        return 1

    for h, ips in direct.items():
        for ip in ips:
            add(ip, "subdomain")
    for ip in ds.get_values("ip"):
        add(ip, "resolved")
    for v in ds.get_values("meta"):
        if v.startswith("favicon_origin="):
            add(v.split("=", 1)[1].split("|")[0], "favicon-shodan")
        elif v.startswith("origin_candidate="):
            p = v.split("=", 1)[1].split("|")
            add(p[0], p[1].strip() if len(p) > 1 else "other")
    for kind in ("url", "js_endpoint"):             # an address that the pages or scripts of the target use themselves
        try:
            for v in ds.get_values(kind):
                m = _URL_IP.match(v)
                if m:
                    add(m.group(1), "in-js-or-url")
        except Exception:
            pass
    hosts = [domain] + [h for h in targets if h != domain]

    def ask(item):
        name, fn = item
        try:
            return name, fn(hosts), ""
        except _free.SourceError as e:
            return name, list(e.rows), str(e)
        except (ValueError, KeyError, TypeError, AttributeError) as e:
            return name, [], f"{type(e).__name__}"
        except Exception as e:
            return name, [], f"{type(e).__name__}: {e}"[:80]
    todo = _free.FREE_SOURCES + _keyed.with_keys()
    with ThreadPoolExecutor(len(todo)) as pool:
        for name, rows, err in pool.map(ask, todo):
            count = len({r[0] for r in rows if add(r[0], name, *r[1:])})
            report[name] = err + (t(f" → yine de {count} adres", f" → still {count} addresses") if count else "") if err else count
    return cand, report
