
import os

from core.i18n import t

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
_PROJECT_ROOT = os.path.dirname(_SCRIPT_DIR)
CONFIG_FILE = os.path.join(_PROJECT_ROOT, "config.yaml")

EXAMPLE_CONFIG = """\
# ReconCEPTOR - Configuration
# If a key is missing the related module is skipped; the scan keeps running.
#   Chaos         : https://cloud.projectdiscovery.io
#   Shodan        : https://account.shodan.io/register
#   SecurityTrails: https://securitytrails.com/app/signup
#   GitHub        : https://github.com/settings/tokens (public_repo scope is enough)
#   OTX/AlienVault: https://otx.alienvault.com/settings (anonymous passive_dns is rate-limited 429 -> key REQUIRED)

api_keys:
  chaos: ""
  shodan: ""
  securitytrails: ""
  github: ""
  otx: ""
"""

_KEYS = ("chaos", "shodan", "securitytrails", "github", "otx")

def load_config(cli_overrides=None):
    config = {k: None for k in _KEYS}

    if os.path.exists(CONFIG_FILE):
        try:
            api_keys = _parse_yaml_simple(CONFIG_FILE).get("api_keys", {})
            for k, v in api_keys.items():
                if k in config and v and str(v).strip():
                    config[k] = str(v).strip()
        except Exception as e:
            print(f"\033[93m[!] {t('config.yaml okunamadı, API key kullanılmıyor', 'config.yaml could not be read, no API keys are used')}: {e}\033[0m")
    else:
        _create_example_config()

    env_map = {"CHAOS_API_KEY": "chaos", "SHODAN_API_KEY": "shodan",
               "ST_API_KEY": "securitytrails", "GITHUB_TOKEN": "github",
               "OTX_API_KEY": "otx"}
    for env, key in env_map.items():
        val = os.environ.get(env, "").strip()
        if val:
            config[key] = val

    if cli_overrides:
        for k, v in cli_overrides.items():
            if v and k in config:
                config[k] = v
    return config

def _parse_yaml_simple(filepath):
    result, section = {}, None
    with open(filepath, encoding="utf-8-sig") as f:         # Windows editors put a mark in front of the first key
        for line in f:
            stripped = line.rstrip()
            if not stripped or stripped.lstrip().startswith("#"):
                continue
            indent = len(line) - len(line.lstrip())
            if ":" in stripped:
                raw_key, _, raw_val = stripped.partition(":")
                key = raw_key.strip()

                rawv = raw_val.strip()
                if rawv[:1] in ('"', "'"):
                    q = rawv[0]
                    end = rawv.find(q, 1)
                    val = rawv[1:end] if end != -1 else rawv[1:]
                else:

                    for _i in range(1, len(rawv)):
                        if rawv[_i] == "#" and rawv[_i - 1] in " \t":
                            rawv = rawv[:_i].rstrip()
                            break
                    val = rawv
                if indent == 0:
                    section = key
                    result[key] = {}
                elif section and isinstance(result.get(section), dict):
                    result[section][key] = val
                else:
                    result[key] = val
    return result

def _create_example_config():
    try:
        with open(CONFIG_FILE, "w", encoding="utf-8") as f:
            f.write(EXAMPLE_CONFIG)
        try:
            os.chmod(CONFIG_FILE, 0o600)
        except Exception:
            pass
        print(f"\033[93m[!] {t('Örnek config oluşturuldu', 'Example config created')}: {CONFIG_FILE}\033[0m")
    except Exception:
        pass

def active_keys(config):
    return [k for k, v in config.items() if v]
