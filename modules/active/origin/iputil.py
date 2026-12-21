
import ipaddress

_SPECIAL_BLOCK = []
for _c in [
    "100.64.0.0/10",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "198.18.0.0/15",
    "240.0.0.0/4",
    "192.88.99.0/24",
    "2001:db8::/32",
    "64:ff9b::/96",
    "100::/64",
]:
    try:
        _SPECIAL_BLOCK.append(ipaddress.ip_network(_c))
    except ValueError:
        pass

def is_valid_public_ip(ip):
    try:
        a = ipaddress.ip_address(str(ip).strip())
    except (ValueError, TypeError):
        return False
    if (a.is_private or a.is_loopback or a.is_reserved or a.is_multicast
            or a.is_link_local or a.is_unspecified):
        return False
    for net in _SPECIAL_BLOCK:
        if a.version == net.version and a in net:
            return False
    return True
