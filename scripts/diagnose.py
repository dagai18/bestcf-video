"""Optional local-only comparison of the original 14 public names. No publication."""
import ipaddress
import json
import socket
import urllib.request
from concurrent.futures import ThreadPoolExecutor

import aggregate as a
import local_speedtest as p

OLD = (
    "www.shopify.com", "store.ubi.com", "jobsdb.com", "staticdelivery.nexusmods.com",
    "saas.sin.fan", "cf.090227.xyz", "yg1.ygkkk.dpdns.org", "kickstarter.com",
    "serviceshub.samsclub.com", "www.bis.gov", "ikankeji.com", "www.allianz.com",
    "cf.468123.xyz", "cfplus.255520.xyz",
)


def compare(name):
    try:
        ips = [r[4][0] for r in socket.getaddrinfo(name, 443, 0, socket.SOCK_STREAM)]
    except OSError:
        ips = []
    v4 = list(dict.fromkeys(ip for ip in ips if ":" not in ip))
    v6 = set(ips)-set(v4)
    fake = sum(ipaddress.ip_address(ip) in ipaddress.ip_network("198.18.0.0/15") for ip in v4)
    cf = [ip for ip in v4 if a.valid_ip(ip)]
    doh = "未知"
    first = []
    try:
        req = urllib.request.Request("https://cloudflare-dns.com/dns-query?name="+name+"&type=A",
                                     headers={"accept": "application/dns-json", "User-Agent": a.UA})
        with urllib.request.urlopen(req, timeout=5) as f:
            data = json.loads(f.read(64000))
            rr = [o["data"] for o in data.get("Answer", []) if o.get("type")==1]
            if rr:
                doh = "同集" if set(rr)==set(v4) else f"不同(交集{len(set(rr)&set(v4))})"
                first = [ip for ip in rr if a.valid_ip(ip)][:1]
    except Exception as e:
        doh = "未知-" + type(e).__name__
    return (f"{name} A={len(v4)} AAAA={len(v6)} 保留段={fake} CFv4={len(cf)} DoH={doh}",
            list(dict.fromkeys(cf[:1]+first)))


def diagnose(settings=None, log=print):
    if settings:
        exe = settings["exe"]
        if p.tun_running(exe):
            raise p.ProbeError("请先退出 TUN 以免二次转发")
        out, _, _ = p.parse_node(settings["node"])
        p.check_core(exe, out)
    log("旧名单对照，仅本机记录。CFv4 只统计官方表内地址，保留段不自动等同 Fake-IP。")
    with ThreadPoolExecutor(4) as pool:
        rows = list(pool.map(compare, OLD))
    cache = {}
    for line, ips in rows:
        log(line)
        if not settings:
            continue
        for ip in ips:
            if ip not in cache:
                try:
                    with p.start_core(exe, out, ip) as via:
                        cache[ip] = "YouTube 204 返回，用时 %d ms" % p.youtube(via)
                except Exception as e:
                    cache[ip] = str(e) if isinstance(e, p.ProbeError) else type(e).__name__
            log("    " + ip + "  " + cache[ip])
    log("对照完成。每个域名最多测系统和 DoH 各首个合规 IPv4，不代替完整订阅或视频测试。")


if __name__ == "__main__":
    diagnose()
