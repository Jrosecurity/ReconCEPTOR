
import ipaddress
import subprocess
import shutil
import re
import json
import os
import time
import threading
import urllib.request

_CDN_RANGES = {
    "Cloudflare": [
        "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
        "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
        "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
        "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    ],
    "Fastly": [
        "23.235.32.0/20", "43.249.72.0/22", "103.244.50.0/24", "103.245.222.0/23",
        "103.245.224.0/24", "104.156.80.0/20", "140.248.64.0/18", "140.248.128.0/17",
        "146.75.0.0/17", "151.101.0.0/16", "157.52.64.0/18", "167.82.0.0/17",
        "185.31.16.0/22", "199.27.72.0/21", "199.232.0.0/16",
    ],
    "AWS CloudFront": [
        "13.32.0.0/15", "13.35.0.0/16", "18.64.0.0/14", "52.46.0.0/18",
        "52.84.0.0/15", "52.222.128.0/17", "54.182.0.0/16", "54.192.0.0/16",
        "54.230.0.0/16", "54.239.128.0/18", "54.240.128.0/18", "204.246.164.0/22",
        "205.251.192.0/19", "216.137.32.0/19", "99.84.0.0/16", "64.252.0.0/18",
    ],

    "Render": [
        "216.24.56.0/22",
    ],

    "Netlify": [

        "104.198.14.52/32", "104.198.14.104/32",
    ],
    "Fly.io": [
        "137.66.0.0/16", "137.66.24.0/22",
        "213.188.192.0/18", "66.241.124.0/22",
    ],

    "Cloudflare Workers/Pages": [
        "162.159.0.0/16",
        "104.16.0.0/13",
    ],
    "GitHub Pages": [
        "185.199.108.0/22",
    ],
    "GitLab Pages": [
        "35.185.44.232/32", "35.227.234.132/32",
    ],
    "Firebase Hosting": [
        "199.36.158.100/32", "151.101.1.195/32",
    ],
    "Bitrix24/1c-bitrix Cloud": [
        "185.15.240.0/22",
    ],
    "Shopify Plus": [
        "23.227.38.0/24", "23.227.32.0/20",
    ],
    "Squarespace/Weebly": [
        "198.185.159.0/24", "198.49.23.0/24",
        "199.34.228.0/24",
    ],
    "Wix": [
        "185.230.60.0/22",
    ],
    "WP Engine": [
        "141.193.32.0/23",
    ],

    "Pantheon": [
        "23.185.0.0/17",
    ],
    "Section.io": [
        "23.79.224.0/20",
    ],
    "Zenlayer/CDNetworks": [
        "45.121.100.0/22", "103.107.100.0/22",
    ],
    "Level3/Lumen CDN": [
        "8.253.0.0/16", "4.28.0.0/16",
    ],

    "Akamai": [
        "23.32.0.0/11", "23.192.0.0/11", "104.64.0.0/10", "184.24.0.0/13",
        "184.50.0.0/15", "184.84.0.0/14", "2.16.0.0/13", "95.100.0.0/15",
        "96.16.0.0/15", "96.6.0.0/15", "88.221.0.0/16", "72.246.0.0/15",
    ],
    "Vercel": ["76.76.21.0/24", "76.76.19.0/24"],
    "Google Cloud CDN/GFE": ["35.190.0.0/17", "35.191.0.0/16", "130.211.0.0/22"],
    "Incapsula/Imperva": [
        "199.83.128.0/21", "198.143.32.0/19", "149.126.72.0/21", "103.28.248.0/22",
        "45.64.64.0/22", "185.11.124.0/22", "192.230.64.0/18", "45.60.0.0/16",
        "107.154.0.0/16", "45.223.0.0/16",
    ],
    "Sucuri": ["192.88.134.0/23", "185.93.228.0/22", "66.248.200.0/22", "208.109.0.0/22"],
    "StackPath": ["151.139.0.0/19", "205.185.208.0/20", "69.16.175.0/24"],
    "DDoS-Guard": ["190.115.16.0/20", "186.2.160.0/19", "45.132.32.0/22", "45.135.240.0/22"],
    "Azure Front Door/CDN": [
        "13.107.0.0/16", "150.171.0.0/16", "204.79.197.0/24", "13.107.246.0/24",
        "13.107.213.0/24", "13.107.253.0/24",
    ],
    "BunnyCDN": ["89.187.160.0/20", "138.199.0.0/16", "143.244.48.0/20"],
    "KeyCDN": ["185.144.156.0/22"],
    "CDN77": ["185.59.220.0/22", "5.104.64.0/21", "212.32.240.0/21"],
    "Gcore": ["92.223.64.0/18", "5.188.0.0/18", "185.100.68.0/22"],
    "Arvancloud": ["185.143.232.0/22", "94.182.152.0/21", "185.215.232.0/22"],
    "CacheFly": ["205.234.160.0/19", "204.93.150.0/24"],
    "Edgio/Limelight": ["68.142.64.0/18", "69.164.0.0/18", "208.111.128.0/17", "45.54.0.0/17"],
    "Qrator": ["185.94.108.0/22", "84.201.184.0/22", "80.83.232.0/21"],
    "Alibaba CDN": ["47.246.0.0/16", "106.11.0.0/16"],
    "Tencent CDN": ["150.109.0.0/16", "119.28.0.0/16"],
    "Medianova": ["185.104.184.0/22"],
    "X4B": ["103.216.220.0/22", "185.153.176.0/22"],

    "EdgeCast/Verizon": [
        "72.21.80.0/20", "93.184.216.0/22", "152.195.0.0/16",
        "192.16.48.0/20", "198.7.16.0/20",
    ],
    "ChinaNetCenter/Wangsu": ["119.147.0.0/16", "219.76.0.0/18", "58.211.0.0/16"],
    "ChinaCache": ["221.204.0.0/16", "42.236.0.0/16"],
    "Yunjiasu/Baidu-CDN": ["180.97.156.0/22", "103.235.44.0/22"],
    "Myra Security": ["146.0.72.0/21"],
}

_CDN_V6_RANGES = {
    "Cloudflare": ["2606:4700::/32", "2a06:98c0::/29", "2803:f800::/32",
                   "2405:b500::/32", "2405:8100::/32", "2c0f:f248::/32"],
    "Fastly": ["2a04:4e40::/32", "2620:11a:a000::/40"],
    "Akamai": ["2600:1400::/24", "2a02:26f0::/32"],
}

def _build_networks():
    nets = []
    for provider, cidrs in _CDN_RANGES.items():
        for c in cidrs:
            try:
                nets.append((ipaddress.ip_network(c), provider))
            except ValueError:
                continue
    for provider, cidrs in _CDN_V6_RANGES.items():
        for c in cidrs:
            try:
                nets.append((ipaddress.ip_network(c), provider))
            except ValueError:
                continue
    return nets

_NETWORKS = _build_networks()
_CDNCHECK_CACHE = {}
_CDNCHECK_LOCK = threading.Lock()
_BATCH_TRIED = set()
_BATCH_FAILED = []

def _canon_ip(ip):
    try:
        return str(ipaddress.ip_address(ip.strip()))
    except ValueError:
        return ip.strip()

_AWS_EDGE_SERVICES = ("GLOBALACCELERATOR", "CLOUDFRONT")
_AWS_CACHE_FILE = os.path.join(os.path.expanduser("~"), ".reconceptor", "aws_edge_ranges.json")
_AWS_CACHE_TTL = 7 * 24 * 3600

_AWS_EDGE_FALLBACK = ["75.2.0.0/17", "99.83.0.0/16", "15.197.0.0/16", "3.33.0.0/16"]
_AWS_EDGE_NETWORKS = None
_AWS_EDGE_LOCK = threading.Lock()

def _load_aws_edge_cidrs():
    try:
        if time.time() - os.stat(_AWS_CACHE_FILE).st_mtime < _AWS_CACHE_TTL:
            with open(_AWS_CACHE_FILE) as fh:
                d = json.load(fh)
            if isinstance(d, list) and d:
                return d
    except Exception:
        pass
    try:
        req = urllib.request.Request("https://ip-ranges.amazonaws.com/ip-ranges.json",
                                     headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=15) as _resp:
            data = json.load(_resp)
        out = [p["ip_prefix"] for p in data.get("prefixes", [])
               if p.get("service") in _AWS_EDGE_SERVICES and p.get("ip_prefix")]
        out += [p["ipv6_prefix"] for p in data.get("ipv6_prefixes", [])
                if p.get("service") in _AWS_EDGE_SERVICES and p.get("ipv6_prefix")]
        if out:
            try:
                os.makedirs(os.path.dirname(_AWS_CACHE_FILE), exist_ok=True)
                _tmp = _AWS_CACHE_FILE + ".tmp"
                with open(_tmp, "w") as fh:
                    json.dump(out, fh)
                os.replace(_tmp, _AWS_CACHE_FILE)
            except Exception:
                pass
            return out
    except Exception:
        pass
    try:
        with open(_AWS_CACHE_FILE) as fh:
            d = json.load(fh)
        if isinstance(d, list) and d:
            return d
    except Exception:
        pass
    return list(_AWS_EDGE_FALLBACK)

def _aws_edge_networks():
    global _AWS_EDGE_NETWORKS
    if _AWS_EDGE_NETWORKS is None:
        with _AWS_EDGE_LOCK:
            if _AWS_EDGE_NETWORKS is None:
                nets = []
                for c in _load_aws_edge_cidrs():
                    try:
                        nets.append(ipaddress.ip_network(c))
                    except ValueError:
                        continue
                _AWS_EDGE_NETWORKS = nets
    return _AWS_EDGE_NETWORKS

def cdn_by_ranges(ip):
    """Name of the CDN by the built-in ranges only: no download, no external tool."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    return next((provider for net, provider in _NETWORKS if addr.version == net.version and addr in net), None)

def _cdn_by_cidr(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return (False, None)
    for net, provider in _NETWORKS:
        if addr.version == net.version and addr in net:
            return (True, provider)
    for net in _aws_edge_networks():
        if addr.version == net.version and addr in net:
            return (True, "AWS-Edge(GA/CloudFront)")
    return (False, None)

def _cdn_by_cdncheck(ip):
    key = _canon_ip(ip)
    if key in _CDNCHECK_CACHE:
        return _CDNCHECK_CACHE[key]
    if key in _BATCH_TRIED:
        return None
    if not shutil.which("cdncheck"):
        return None
    try:

        proc = subprocess.run(["cdncheck", "-resp", "-silent"], input=key + "\n",
                              capture_output=True, text=True, timeout=10)
        if proc.returncode != 0:
            return None
        low = _ANSI_RE.sub("", proc.stdout).lower()
        if "[cdn]" in low or "[waf]" in low:
            prov = "CDN/WAF"
            m = re.search(r"\[(?:cdn|waf)\]\s*\[([^\]]+)\]", low)
            if m:
                prov = m.group(1)
            res = (True, prov)
        else:
            res = (False, None)
        with _CDNCHECK_LOCK:
            _CDNCHECK_CACHE[key] = res
        return res
    except Exception:
        return None

def is_cdn_ip(ip):
    r = _cdn_by_cdncheck(ip)
    if r is not None and r[0]:
        return r
    c = _cdn_by_cidr(ip)
    if c[0]:
        return c
    return (False, None)

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")

def _cdncheck_batch(ips):
    if not shutil.which("cdncheck"):
        return

    uncached = [c for c in dict.fromkeys(_canon_ip(ip) for ip in ips) if c not in _CDNCHECK_CACHE]
    if not uncached:
        return

    if len(uncached) > 1000:        # one slow part must not cost the answers for all the others
        for i in range(0, len(uncached), 1000):
            _cdncheck_batch(uncached[i:i + 1000])
        return
    if len(_BATCH_FAILED) >= 2:
        _BATCH_TRIED.update(uncached)
        return
    try:
        proc = subprocess.run(["cdncheck", "-resp", "-silent"], input="\n".join(uncached) + "\n",
                              capture_output=True, text=True,
                              timeout=min(300, 15 + len(uncached) // 50))
    except Exception:
        proc = None
    if proc is None or proc.returncode != 0:
        _BATCH_FAILED.append(1)             # do not start it once per address now; the built-in ranges still decide
        _BATCH_TRIED.update(uncached)
        return
    flagged = {}
    for line in proc.stdout.splitlines():
        low = _ANSI_RE.sub("", line).lower().strip()
        m_ip = re.match(r"([0-9a-f:.]+)", low)
        if not m_ip:
            continue
        if "[cdn]" in low or "[waf]" in low:
            prov = "CDN/WAF"
            m = re.search(r"\[(?:cdn|waf)\]\s*\[([^\]]+)\]", low)
            if m:
                prov = m.group(1)
            flagged[_canon_ip(m_ip.group(1))] = (True, prov)
    with _CDNCHECK_LOCK:
        for c in uncached:
            _CDNCHECK_CACHE[c] = flagged.get(c, (False, None))

# Ranges in which ordinary servers live next to the CDN of the same company: hosting, load balancers, whole provinces of an
# internet provider. An address there can be the real server, unless the target uses the CDN of that very company.
_MIXED = ("Tencent CDN", "ChinaNetCenter/Wangsu", "ChinaCache", "Gcore", "BunnyCDN", "Google Cloud CDN/GFE", "Qrator", "AWS-Edge(GA/CloudFront)")
_MIXED_NETS = [ipaddress.ip_network(c) for c in ("106.11.0.0/16", "4.28.0.0/16")]

def may_be_server(ip, provider):
    """Is this "CDN" address in a range that also holds ordinary servers?"""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if any(addr in n for n in _MIXED_NETS if n.version == addr.version):
        return True
    if provider == "AWS-Edge(GA/CloudFront)":           # accelerators have one owner, the CloudFront ranges do not
        return addr.version == 4 and any(addr in ipaddress.ip_network(n) for n in _AWS_EDGE_FALLBACK)
    return provider in _MIXED

def filter_cdn_ips(ips, target_cdns=None):
    """(others, [(address, CDN)]). With `target_cdns` (the CDNs that the target uses) addresses in mixed ranges stay candidates."""
    _cdncheck_batch(ips)
    origin, cdn = [], []
    for ip in ips:
        is_cdn, prov = is_cdn_ip(ip)
        if is_cdn and target_cdns is not None:
            own = _cdn_by_cidr(ip)[1]           # cdncheck has other names for the same companies
            if may_be_server(ip, own) and own not in target_cdns:
                is_cdn = False
        if is_cdn:
            cdn.append((ip, prov))
        else:
            origin.append(ip)
    return origin, cdn
