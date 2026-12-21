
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

def neighbor_ips(seed_ips, prefix=_NEIGHBOR_PREFIX, cap=_MAX_NEIGHBOR_IPS, org_prefixes=None):
    out = set()
    seeds = set(str(s) for s in seed_ips)
    org_nets = []
    for p in (org_prefixes or []):
        try:
            org_nets.append(ipaddress.ip_network(p, strict=False))
        except ValueError:
            pass
    for ip in seeds:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if addr.version != 4:
            continue
        try:
            net = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
        except ValueError:
            continue
        for host in net.hosts():
            nip = str(host)
            if nip in seeds:
                continue
            if org_nets:
                try:
                    naddr = ipaddress.ip_address(nip)
                except ValueError:
                    continue
                if not any(naddr.version == n.version and naddr in n for n in org_nets):
                    continue
            if is_valid_public_ip(nip):
                out.add(nip)
                if len(out) >= cap:
                    return out
    return out
