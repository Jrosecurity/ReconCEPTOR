
import os

_CACHE = None

def _candidate_paths():
    paths = []
    env = os.environ.get("ORIGIN_KEYS_FILE")
    if env:
        paths.append(env)

    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.abspath(os.path.join(here, "..", "..", ".."))
    paths.append(os.path.join(root, "origin_keys.conf"))
    paths.append(os.path.expanduser("~/.reconceptor/origin_keys.conf"))
    return paths

def load_keys():
    global _CACHE
    if _CACHE is not None:
        return _CACHE
    keys = {}
    for path in _candidate_paths():
        if not path or not os.path.isfile(path):
            continue
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#") or "=" not in line:
                        continue
                    k, v = line.split("=", 1)
                    k, v = k.strip(), v.strip().strip('"').strip("'")
                    if k and v:
                        keys[k.upper()] = v
            break
        except Exception:
            continue
    _CACHE = keys
    return keys

def get(name, default=None):

    v = load_keys().get(name.upper(), default)
    if v:
        return v

    _MAIN_MAP = {
        "SHODAN_API_KEY": "shodan",
        "SECURITYTRAILS_API_KEY": "securitytrails",
        "CHAOS_API_KEY": "chaos",
        "CHAOS": "chaos",
        "OTX_API_KEY": "otx",
    }
    main_name = _MAIN_MAP.get(name.upper())
    if main_name:
        try:
            from core.config import load_config
            mv = load_config().get(main_name)
            if mv:
                return mv
        except Exception:
            pass
    return default

def has(name):
    return bool(get(name))

def reset_cache():
    global _CACHE
    _CACHE = None
