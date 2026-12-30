
import ipaddress
from modules.active.origin.iputil import is_valid_public_ip

_MAX_ASN_IPS = 1024
_MAX_NEIGHBOR_IPS = 512
_NEIGHBOR_PREFIX = 24

def asn_prefix_ips(datastore, cap=_MAX_ASN_IPS):
    out = set()
    prefixes = []
    for v in datastore.get_values("meta"):
        if v.startswith("asn_prefix="):
            prefixes.append(v[len("asn_prefix="):].strip())

    def _size(p):
        try:
            return ipaddress.ip_network(p, strict=False).num_addresses
        except ValueError:
            return 1 << 32
    for pfx in sorted(prefixes, key=_size):
        try:
            net = ipaddress.ip_network(pfx, strict=False)
        except ValueError:
            continue
        if net.version != 4:
            continue

        if net.prefixlen < 20:
            continue
        for host in net.hosts():
            ip = str(host)
            if is_valid_public_ip(ip):
                out.add(ip)
                if len(out) >= cap:
                    return out
    return out

def neighbor_ips(seed_ips, prefix=_NEIGHBOR_PREFIX, cap=_MAX_NEIGHBOR_IPS):
    """The addresses next to found servers, the nearest first and in turn, so that the limit does not cut off a seed."""
    nets = {}
    for ip in dict.fromkeys(map(str, seed_ips)):
        try:
            if ipaddress.ip_address(ip).version == 4:
                nets.setdefault(ipaddress.ip_network(f"{ip}/{prefix}", strict=False), ipaddress.ip_address(ip))
        except ValueError:
            continue
    rows = [sorted((h for h in net.hosts() if h != seed), key=lambda h, s=seed: abs(int(h) - int(s))) for net, seed in nets.items()]
    out = []
    for i in range(max(map(len, rows), default=0)):
        for row in rows:
            if i < len(row) and is_valid_public_ip(str(row[i])) and len(out) < cap:
                out.append(str(row[i]))
    return out
