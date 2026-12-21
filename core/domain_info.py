
import json as _json
from datetime import datetime, timezone

try:
    from core.http_client import get_text
except Exception:
    get_text = None

def _parse_date(s):
    if not s:
        return None
    s = s.strip()
    for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%S.%f%z",
                "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"):
        try:
            dt = datetime.strptime(s.replace("Z", "+0000") if fmt.endswith("%z") and "Z" in s else s, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt
        except ValueError:
            continue

    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except Exception:
        return None

def _fmt(dt):
    return dt.strftime("%Y-%m-%d") if dt else "?"

def get_domain_info(domain, timeout=12):
    info = {"created": None, "expires": None, "updated": None, "registrar": None,
            "age_days": None, "days_to_expiry": None, "expired": False,
            "expiring_soon": False, "ok": False}
    try:
        return _get_domain_info_inner(domain, timeout, info)
    except Exception:
        return info

def _get_domain_info_inner(domain, timeout, info):
    if not get_text:
        return info

    d = domain.strip().lower().lstrip("*.").split("/")[0]
    parts = d.split(".")

    _TWO_LEVEL_TLD = {
        "com.tr", "net.tr", "org.tr", "gov.tr", "edu.tr", "co.uk", "org.uk", "gov.uk", "ac.uk",
        "me.uk", "com.br", "net.br", "org.br", "gov.br", "com.au", "net.au", "org.au", "co.jp",
        "ne.jp", "or.jp", "co.nz", "com.cn", "net.cn", "org.cn", "gov.cn", "com.mx", "co.za",
        "org.za", "com.sg", "com.hk", "com.tw", "co.in", "co.kr", "com.ua", "com.ar", "com.co",
    }
    if len(parts) >= 3 and ".".join(parts[-2:]) in _TWO_LEVEL_TLD:
        apex = ".".join(parts[-3:])
    elif len(parts) >= 2:
        apex = ".".join(parts[-2:])
    else:
        apex = d

    raw = None
    for url in (f"https://rdap.org/domain/{apex}",
                f"https://rdap.verisign.com/com/v1/domain/{apex}"):
        try:
            raw = get_text(url, timeout=timeout, retries=1, expect_json=True)
            if raw:
                break
        except Exception:
            continue
    if not raw:
        return info

    try:
        data = _json.loads(raw)
    except Exception:
        return info
    if not isinstance(data, dict):
        return info

    try:

        for ev in (data.get("events", []) or []):
            if not isinstance(ev, dict):
                continue
            action = (ev.get("eventAction") or "").lower()
            dt = _parse_date(ev.get("eventDate"))
            if not dt:
                continue
            if "registration" in action:
                info["created"] = dt
            elif "expiration" in action:
                info["expires"] = dt
            elif "last changed" in action or "last update" in action:
                info["updated"] = dt

        for ent in (data.get("entities", []) or []):
            if not isinstance(ent, dict):
                continue
            roles = ent.get("roles", []) or []
            if "registrar" in roles:
                try:
                    vcard = ent.get("vcardArray", [])
                    if len(vcard) > 1:
                        for item in vcard[1]:
                            if item and item[0] == "fn":
                                info["registrar"] = item[3]
                                break
                except Exception:
                    pass
                if not info["registrar"]:
                    info["registrar"] = ent.get("handle")
                break
    except Exception:
        pass

    now = datetime.now(timezone.utc)
    if info["created"]:
        info["age_days"] = (now - info["created"]).days
    if info["expires"]:
        dte = (info["expires"] - now).days
        info["days_to_expiry"] = dte
        info["expired"] = dte < 0
        info["expiring_soon"] = 0 <= dte <= 30
    info["ok"] = bool(info["created"] or info["expires"])
    return info

def format_domain_info(info, lang="tr"):
    C = {"g": "\033[92m", "y": "\033[93m", "r": "\033[91m", "gray": "\033[90m", "rst": "\033[0m"}
    if not info or not info.get("ok"):
        return f"  {C['gray']}" + ("whois/RDAP bilgisi alınamadı" if lang == "tr"
                                    else "whois/RDAP info unavailable") + C['rst']
    tr = lang == "tr"
    lines = []
    created = _fmt(info.get("created"))
    expires = _fmt(info.get("expires"))
    age = info.get("age_days")
    dte = info.get("days_to_expiry")

    if tr:
        age_str = f" ({age // 365} yıl {age % 365} gün önce)" if age is not None else ""
        lines.append(f"  {C['gray']}Kuruluş:{C['rst']} {created}{C['gray']}{age_str}{C['rst']}")
        if info.get("expired"):
            lines.append(f"  {C['r']}⚠ Süre DOLMUŞ:{C['rst']} {expires} ({abs(dte)} gün önce)")
        elif info.get("expiring_soon"):
            lines.append(f"  {C['y']}⚠ Yakında bitiyor:{C['rst']} {expires} ({dte} gün kaldı)")
        else:
            dte_str = f" ({dte} gün kaldı)" if dte is not None else ""
            lines.append(f"  {C['gray']}Bitiş:{C['rst']} {expires}{C['gray']}{dte_str}{C['rst']}")
        if info.get("registrar"):
            lines.append(f"  {C['gray']}Kayıt firması:{C['rst']} {info['registrar']}")
    else:
        age_str = f" ({age // 365}y {age % 365}d ago)" if age is not None else ""
        lines.append(f"  {C['gray']}Created:{C['rst']} {created}{C['gray']}{age_str}{C['rst']}")
        if info.get("expired"):
            lines.append(f"  {C['r']}⚠ EXPIRED:{C['rst']} {expires} ({abs(dte)}d ago)")
        elif info.get("expiring_soon"):
            lines.append(f"  {C['y']}⚠ Expiring soon:{C['rst']} {expires} ({dte}d left)")
        else:
            dte_str = f" ({dte}d left)" if dte is not None else ""
            lines.append(f"  {C['gray']}Expires:{C['rst']} {expires}{C['gray']}{dte_str}{C['rst']}")
        if info.get("registrar"):
            lines.append(f"  {C['gray']}Registrar:{C['rst']} {info['registrar']}")
    return "\n".join(lines)
