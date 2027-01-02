#!/usr/bin/env python3
"""bestcf-video 全新优选（2027-01-02 推倒重来）。

新方法：只用「优选域名」入口（域名:443#备注），不用 CF 官方优选 IP 名单、
不用反代/中转 IP、不用本地测速数据、不用探针。

诚实说明：edgetunnel 的 worker 跑在 Cloudflare 上，任何入口最终都进 CF。
优选域名与旧名单的区别在入口形态：地址栏填的是大厂/社区维护的域名，
由 DNS 解析到 CF 边缘（SNI/Host 仍是用户自己的 worker 域名），
而不是一份扫描出来的 CF IP 或第三方反代服务器 IP 列表。

选法（证据驱动，不靠境外 runner 测速排序）：
1. 多个域名源取共识：VPS789 监测榜（约每 30 分钟更新、带时间戳）、
   精选域名迷你版、亚洲企业域名、YGKKK 维护域名、全量域名池，
   加一份社区汇总的官方大厂域名种子。
2. 硬门槛：域名经 DoH 解析，A 记录必须落在 Cloudflare 官方网段内
   （每轮拉官方 ips-v4 核对）。这一步把「反代换域名壳」和非 CF 域名挡掉。
3. 连通门槛：对解析 IP 做 TLS 握手 + /cdn-cgi/trace（SNI=该域名），
   证明它确实是活着的 CF 边缘入口。runner 在境外，其延迟/colo
   不能代表广东联通线路，只作存活门槛和极小权重 tiebreak，不作主排名。
4. 粘性排名：分数与历史 EMA 混合，上一轮榜首有小额守擂加成，
   挑战者要明显更好才换榜首，避免每 30 分钟洗牌换掉用户单选的节点。
5. 多样性：同一维护者后缀最多 1 条进前列，前 3 名尽量不同类别，
   这样 #1 不行时 #2 是真备选。

输出：ip/fresh.txt 为主名单（14 条），ip/panel.txt 与所有旧名单路径
同步同一份内容，旧名单在所有入口消失。源失效自动跳过，不阻塞整轮；
全部源失效时保留上一轮名单不覆盖。
"""
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UA = {"User-Agent": "bestcf-video-fresh/1.0 (+https://github.com/dagai18/bestcf-video)"}
TIMEOUT = 15
LIST_SIZE = 14

# (名称, URL, 类别, 基础权重) —— 权重只表达源的证据强度，不是速度
SOURCES = [
    ("VPS789监测", "https://bestcf.tools12345.com/vps789/top50.txt", "监测", 30),
    ("精选迷你", "https://bestcf.tools12345.com/domain/mini.txt", "精选", 22),
    ("亚洲域名", "https://bestcf.tools12345.com/domain/Domain-Asia.txt", "亚洲", 10),
    ("YGKKK维护", "https://bestcf.tools12345.com/domain/ygkkk/all.txt", "维护", 14),
    ("域名全量", "https://bestcf.tools12345.com/domain/all.txt", "全量", 4),
]
# 同源镜像兜底（主站拉不到时用，仍算同一个源，不重复计共识）
MIRRORS = {
    "VPS789监测": "https://bestcf.pages.dev/vps789/top50.txt",
    "域名全量": "https://bestcf.pages.dev/domain/all.txt",
}
# 社区「CloudFlare 优选域名汇总」里的官方大厂域名种子，每轮都要过解析门槛
OFFICIAL_SEED = [
    "www.visa.com.hk", "www.visa.com.tw", "www.visa.com.sg", "www.shopify.com",
    "mfa.gov.ua", "store.ubi.com", "time.is", "icook.hk", "icook.tw",
    "japan.com", "singapore.com", "www.digitalocean.com", "staticdelivery.nexusmods.com",
]
SEED_WEIGHT = 18
# 社区维护的三网优选域名种子（维护者用 DNS 把域名指向较好的 CF 入口，
# 与企业域名是不同路线；每轮同样要过 CF 官方网段解析门槛）
MAINTAINER_SEED = [
    "cf.090227.xyz", "saas.sin.fan", "cf.877774.xyz", "cu.877774.xyz",
    "cloudflare.182682.xyz", "cloudflare-dl.byoip.top",
]
MAINTAINER_WEIGHT = 16

# Cloudflare 官方 IPv4 网段（兜底值；每轮优先拉官方 ips-v4 刷新）
CF_CIDRS_FALLBACK = [
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
]

DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9-]+\.)+[a-z]{2,}$")
IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def fetch(url):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
        return r.read().decode("utf-8", "ignore")


def parse_entries(text):
    """解析 域名:端口#备注 行，只留域名（IP 条目一律丢弃），只留 443。"""
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        addr = line.split("#", 1)[0].strip().lower()
        if ":" in addr:
            host, _, port = addr.rpartition(":")
            if port != "443":
                continue
        else:
            host = addr
        if IP_RE.match(host) or not DOMAIN_RE.match(host):
            continue
        if host not in out:
            out.append(host)
    return out


def cf_networks():
    try:
        nets = [ipaddress.ip_network(l.strip()) for l in fetch(
            "https://www.cloudflare.com/ips-v4").splitlines() if l.strip()]
        if len(nets) >= 10:
            return nets
    except Exception as e:
        print(f"ips-v4 拉取失败，用兜底网段: {e}")
    return [ipaddress.ip_network(c) for c in CF_CIDRS_FALLBACK]


def doh_a(domain):
    """用 DoH 拿真实 A 记录（绕开本地 fake-IP DNS）。"""
    url = f"https://cloudflare-dns.com/dns-query?name={domain}&type=A"
    req = urllib.request.Request(url, headers={**UA, "accept": "application/dns-json"})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
        j = json.load(r)
    return [a["data"] for a in j.get("Answer", []) if a.get("type") == 1]


def tls_trace(domain, ip):
    """TLS 握手 + /cdn-cgi/trace，返回 (colo, 秒) 或 (None, 秒)。"""
    t0 = time.time()
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((ip, 443), timeout=8) as s:
            with ctx.wrap_socket(s, server_hostname=domain) as ss:
                ss.sendall(f"GET /cdn-cgi/trace HTTP/1.1\r\nHost: {domain}\r\n"
                           f"User-Agent: curl\r\nConnection: close\r\n\r\n".encode())
                data = ss.recv(8192).decode("utf-8", "ignore")
        colo = None
        for line in data.splitlines():
            if line.startswith("colo="):
                colo = line[5:].strip()
        return colo, time.time() - t0
    except Exception:
        return None, time.time() - t0


def suffix_key(domain):
    """多样性键：维护者后缀（如 cf.3666888.xyz / ygkkk.dpdns.org）归为一组。"""
    parts = domain.split(".")
    return ".".join(parts[-3:]) if len(parts) >= 4 else domain


def load_history():
    p = os.path.join(ROOT, "ip", "fresh-history.json")
    try:
        with open(p, encoding="utf-8") as f:
            h = json.load(f)
        if isinstance(h, dict) and h.get("version") == 1:
            return h
    except Exception:
        pass
    return {"version": 1, "ema": {}, "rounds": {}, "last_top": None}


def collect():
    """拉各源，返回 {域名: {score, sources, category}} 与源状态报告。"""
    cand = {}
    report = []
    for name, url, cat, weight in SOURCES:
        try:
            entries = parse_entries(fetch(url))
        except Exception as e:
            mirror = MIRRORS.get(name)
            entries = []
            if mirror:
                try:
                    entries = parse_entries(fetch(mirror))
                    report.append(f"{name}: 主站失败({e})，镜像拿到 {len(entries)} 条")
                except Exception as e2:
                    report.append(f"{name}: 失败跳过 ({e2})")
            else:
                report.append(f"{name}: 失败跳过 ({e})")
        if entries:
            if not any(name in r for r in report):
                report.append(f"{name}: {len(entries)} 条域名")
            n = len(entries)
            for i, d in enumerate(entries):
                # 源内名次衰减：榜首拿满权重，末尾拿 40%
                s = weight * (1 - 0.6 * i / max(n - 1, 1))
                c = cand.setdefault(d, {"score": 0.0, "sources": [], "category": cat})
                c["score"] += s
                c["sources"].append(name)
                if weight >= 22:
                    c["category"] = cat
    for d in OFFICIAL_SEED:
        c = cand.setdefault(d, {"score": 0.0, "sources": [], "category": "官方"})
        c["score"] += SEED_WEIGHT
        c["sources"].append("官方种子")
        c["category"] = "官方"
    for d in MAINTAINER_SEED:
        c = cand.setdefault(d, {"score": 0.0, "sources": [], "category": "维护"})
        c["score"] += MAINTAINER_WEIGHT
        c["sources"].append("维护种子")
        if c["category"] not in ("官方", "监测"):
            c["category"] = "维护"
    return cand, report


def validate(cand, nets):
    """解析门槛 + TLS 存活门槛。返回通过者 dict（附 colo/延迟）。"""
    domains = sorted(cand, key=lambda d: -cand[d]["score"])[:80]

    def check(d):
        try:
            ips = doh_a(d)
        except Exception:
            return d, None
        if not ips:
            return d, None
        in_cf = [ip for ip in ips
                 if any(ipaddress.ip_address(ip) in net for net in nets)]
        # 必须全部解析到 CF 官方网段，才不是反代壳/非 CF 域名
        if len(in_cf) != len(ips):
            return d, None
        colo, secs = tls_trace(d, in_cf[0])
        return d, {"ips": in_cf, "colo": colo, "secs": secs}

    passed = {}
    with ThreadPoolExecutor(max_workers=16) as ex:
        for d, info in ex.map(check, domains):
            if info:
                passed[d] = info
    # TLS 环境异常（如本地 fake-IP 拦截）时全员无 colo：只靠解析门槛，不误杀
    tls_ok = [d for d, i in passed.items() if i["colo"]]
    if passed and len(tls_ok) < max(3, len(passed) * 0.2):
        print(f"警告: TLS trace 仅 {len(tls_ok)}/{len(passed)} 成功，疑似运行环境拦截，"
              "本轮只用解析门槛")
        for i in passed.values():
            i["tls_unavailable"] = True
    else:
        passed = {d: i for d, i in passed.items() if i["colo"]}
    return passed


def rank(cand, passed, history):
    ema, rounds = history["ema"], history["rounds"]
    scored = []
    for d, info in passed.items():
        base = cand[d]["score"]
        # 共识加成：被多个独立源收录
        base += 6 * (len(set(cand[d]["sources"])) - 1)
        # 存活轮次加成（封顶），新域名靠共识也能进榜
        base += min(rounds.get(d, 0), 20) * 0.5
        # runner 延迟只作极小 tiebreak（不能代表联通线路）
        if info.get("colo") and not info.get("tls_unavailable"):
            base += max(0.0, 2.0 - info["secs"])
        final = 0.65 * base + 0.35 * ema.get(d, base)
        if d == history.get("last_top"):
            final *= 1.05  # 守擂加成：挑战者要明显更好才换榜首
        scored.append((d, final, base))
    scored.sort(key=lambda x: -x[1])

    # 多样性贪心：同后缀惩罚；前 3 名同类别惩罚
    picked, used_suffix, used_cat = [], {}, {}
    pool = list(scored)
    while pool and len(picked) < LIST_SIZE:
        best, best_adj = None, -1e18
        for d, final, base in pool:
            adj = final
            if used_suffix.get(suffix_key(d)):
                adj -= 25
            if len(picked) < 3 and used_cat.get(cand[d]["category"]):
                adj -= 20
            if adj > best_adj:
                best, best_adj = (d, final, base), adj
        picked.append(best)
        pool.remove(best)
        used_suffix[suffix_key(best[0])] = True
        used_cat[cand[best[0]]["category"]] = True
    return picked


def main():
    if "--self-test" in sys.argv:
        assert parse_entries("www.shopify.com:443#x\n104.18.1.1:443#ip丢弃\n"
                             "mfa.gov.ua:8443#非443丢弃\ntime.is\n") == \
            ["www.shopify.com", "time.is"]
        assert suffix_key("yg1.ygkkk.dpdns.org") == "ygkkk.dpdns.org"
        assert suffix_key("www.shopify.com") == "www.shopify.com"
        nets = [ipaddress.ip_network(c) for c in CF_CIDRS_FALLBACK]
        assert any(ipaddress.ip_address("104.18.42.54") in n for n in nets)
        assert not any(ipaddress.ip_address("117.177.57.169") in n for n in nets)
        print("self-test ok")
        return

    cand, report = collect()
    for r in report:
        print(r)
    if not cand:
        print("全部源失效，保留上一轮名单")
        return
    nets = cf_networks()
    passed = validate(cand, nets)
    print(f"候选 {len(cand)} 个域名，解析+连通门槛通过 {len(passed)} 个")
    if len(passed) < 6:
        print("通过者太少，保留上一轮名单不覆盖")
        return

    history = load_history()
    picked = rank(cand, passed, history)

    lines = []
    for d, final, base in picked:
        cat = cand[d]["category"]
        src = "+".join(sorted(set(cand[d]["sources"])))
        colo = passed[d].get("colo") or "-"
        lines.append(f"{d}:443#优选域名-{cat}-{src}")
        print(f"{d} score={final:.1f} cat={cat} src={src} colo(runner)={colo}")
    content = "\n".join(lines) + "\n"

    # 主名单 + panel + 所有旧路径同步同一份，旧名单无处可订阅
    targets = ["ip/fresh.txt", "ip/panel.txt", "ip/video.txt", "ip/cf.txt",
               "ip/proxy.txt", "ip/all.txt", "ip/unicom.txt",
               "ip/proxy-stable.txt", "domain/all.txt"]
    for t in targets:
        p = os.path.join(ROOT, t)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            f.write(content)

    # 更新历史（EMA + 存活轮次），只保留仍在候选池的
    for d, final, base in picked:
        history["ema"][d] = round(0.5 * history["ema"].get(d, base) + 0.5 * base, 2)
        history["rounds"][d] = history["rounds"].get(d, 0) + 1
    history["ema"] = {d: v for d, v in history["ema"].items() if d in cand}
    history["rounds"] = {d: v for d, v in history["rounds"].items() if d in cand}
    history["last_top"] = picked[0][0]
    history["updated"] = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime())
    with open(os.path.join(ROOT, "ip", "fresh-history.json"), "w", encoding="utf-8") as f:
        json.dump(history, f, ensure_ascii=False, indent=1)
    print(f"已写 {len(lines)} 条到 fresh.txt 等 {len(targets)} 个路径")


if __name__ == "__main__":
    main()
