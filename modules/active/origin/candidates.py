
import ipaddress
from modules.active.origin.iputil import is_valid_public_ip as _valid_ip

def collect_candidates(domain, datastore, progress=None, use_sources=True):
    cand = {}

    def _add(ip, source):
        if not _valid_ip(ip):
            return
        cand.setdefault(ip, set()).add(source)

    for ip in datastore.get_values("ip"):
        _add(ip, "resolved")

    for v in datastore.get_values("meta"):
        if v.startswith("favicon_origin="):
            ip = v[len("favicon_origin="):].split("|")[0].strip()
            _add(ip, "favicon-shodan")
        elif v.startswith("origin_candidate="):

            parts = v[len("origin_candidate="):].split("|")
            if parts:
                _add(parts[0].strip(), parts[1].strip() if len(parts) > 1 else "other")

    if use_sources:
        try:
            from modules.active.origin import freesources as _free
            for ip, srcs in _free.collect_free(domain, progress).items():
                for s in srcs:
                    _add(ip, s)
        except Exception:
            pass

    if use_sources:
        try:
            from modules.active.origin import sources as _src
            for ip, srcs in _src.collect_from_sources(domain, progress).items():
                for s in srcs:
                    _add(ip, s)
        except Exception:
            pass

    return cand
