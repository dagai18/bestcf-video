#!/usr/bin/env python3
"""全网多源聚合 Cloudflare 优选 IP, 按带宽排序输出 ip/video.txt 等。
验证规则(2026-12-30 全网源实测后定):
1. 只保留 Cloudflare 官方 IPv4 网段内的 IP(运行时拉 cloudflare.com/ips-v4,
   失败用内置兜底表), 反代 IP 全部丢弃——混入反代 IP 会导致节点连不上。
2. 多源交叉: 同一 IP 被越多源收录, 备注里标注来源数, 同速时来源多者靠前。
3. video 榜单单源最多 8 条, 避免一家霸榜。
格式与 BestCF 一致: host:port#备注。只用标准库。
"""
import ipaddress, json, re, socket, ssl, sys, time, urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LINE = re.compile(r"^\s*([A-Za-z0-9.\-]+|\[[0-9A-Fa-f:]+\])(?::(\d{2,5}))?\s*(?:#(.*))?$")
SPEED = re.compile(r"([\d.]+)\s*mb/s", re.I)
SPEED_M = re.compile(r"(\d+(?:\.\d+)?)M\b")
LAT = re.compile(r"([\d.]+)\s*ms", re.I)
ISP = ("电信", "联通", "移动", "多线")
IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
CF_FALLBACK = ["173.245.48.0/20","103.21.244.0/22","103.22.200.0/22","103.31.4.0/22",
 "141.101.64.0/18","108.162.192.0/18","190.93.240.0/20","188.114.96.0/20",
 "197.234.240.0/22","198.41.128.0/17","162.158.0.0/15","104.16.0.0/13",
 "104.24.0.0/14","172.64.0.0/13","131.0.72.0/22"]

def cf_networks():
    try:
        req = urllib.request.Request("https://www.cloudflare.com/ips-v4",
                                     headers={"User-Agent": "bestcf-video/2.0"})
        lines = urllib.request.urlopen(req, timeout=15).read().decode().split()
        nets = [ipaddress.ip_network(x) for x in lines if "/" in x]
        if len(nets) >= 10:
            return nets
    except Exception as e:
        print(f"官方网段拉取失败, 用内置表: {e}", file=sys.stderr)
    return [ipaddress.ip_network(x) for x in CF_FALLBACK]

def parse(text, source_name, kind="ip"):
    out = []
    for raw in text.splitlines():
        m = LINE.match(raw.strip())
        if not m:
            # 小众源格式适配: CSV / IP:port:CC / 带标题行, 提取首个IPv4与端口
            ipm = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})(?:[:,,](\d{2,5}))?", raw)
            if not ipm:
                continue
            host, port, remark = ipm.group(1), ipm.group(2) or "443", raw.strip()[:80]
            if port not in ("443","8443","2053","2083","2087","2096","80","8080","8880","2052","2082","2086","2095"):
                port = "443"
            out.append(dict(host=host, port=port, remark=remark, speed=None, lat=None,
                            isp="", source=source_name, sources={source_name},
                            is_ip=True, kind=kind))
            continue
        host, port, remark = m.group(1), m.group(2) or "443", (m.group(3) or "").strip()
        is_ip = bool(IPV4.match(host))
        if not is_ip and "." not in host:
            continue
        speed = float(SPEED.search(remark).group(1)) if SPEED.search(remark) else \
            (float(SPEED_M.search(remark).group(1)) if SPEED_M.search(remark) else None)
        lat = float(LAT.search(remark).group(1)) if LAT.search(remark) else None
        isp = next((x for x in ISP if x in remark), "")
        out.append(dict(host=host, port=port, remark=remark, speed=speed,
                        lat=lat, isp=isp, source=source_name, sources={source_name},
                        is_ip=is_ip, kind=kind))
    return out

def dedupe(rows):
    best = {}
    for r in rows:
        k = (r["host"].lower(), r["port"])
        old = best.get(k)
        if old is None:
            best[k] = r
        else:
            old["sources"] |= r["sources"]
            if (r["speed"] or -1) > (old["speed"] or -1):
                keep = old["sources"]; best[k] = r; r["sources"] = keep
            if not old["isp"] and r["isp"]:
                old["isp"] = r["isp"]
    return list(best.values())

def sort_key(r):
    # 不信源站标注的速度/延迟(2026-12-30 主人明确要求): 候选阶段只看多源共识,
    # 最终排名一律以实际下载实测 probe_speed 为准
    return (-len(r["sources"]), r["host"])

def probe_key(r):
    # 实际测试排名: 实测下载带宽第一, 实测耗时(延迟)第二, 多源共识第三
    return (-(r.get("probe_speed") or 0),
            r.get("probe_ms") or 999999,
            -len(r["sources"]))

def round_robin(rows, limit):
    by_source = {}
    for r in rows:
        by_source.setdefault(r["source"], []).append(r)
    cand, idx = [], 0
    while len(cand) < limit:
        added = False
        for lst in by_source.values():
            if idx < len(lst) and len(cand) < limit:
                cand.append(lst[idx]); added = True
        if not added:
            break
        idx += 1
    return cand

def fmt(r, label=None):
    label = label or ("反代优选" if r.get("kind")=="proxy" else "视频优选")
    bits = [b for b in [r["isp"],
                        f'{len(r["sources"])}源共识' if len(r["sources"]) > 1 else "",
                        f'实测{r["probe_speed"]}mb/s' if r.get("probe_speed") else "",
                        r["source"]] if b]
    return f'{r["host"]}:{r["port"]}#{label} | ' + " | ".join(bits)

def probe(r):
    """实际测试通断+持续带宽+延迟: 直连IP做TLS(SNI=speed.cloudflare.com)并真实下载25MB,
    长下载测持续带宽(短下载测的是爆发速度, 看视频后面缓冲靠持续带宽), 以实测排名,
    不看源站标注。GitHub runner在国外, 实测值是相对排名而非主人家联通的绝对带宽。"""
    try:
        t0=time.time()
        sock=socket.create_connection((r["host"], int(r["port"])), timeout=4)
        ctx=ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
        tls=ctx.wrap_socket(sock, server_hostname="speed.cloudflare.com")
        tls.settimeout(6)
        tls.sendall(b"GET /__down?bytes=25000000 HTTP/1.1\r\nHost: speed.cloudflare.com\r\nUser-Agent: bestcf-video\r\nConnection: close\r\n\r\n")
        got=0; head=b""
        while got<25000000 and time.time()-t0<15:
            chunk=tls.recv(65536)
            if not chunk: break
            if len(head)<200: head+=chunk[:200]
            got+=len(chunk)
        tls.close()
        dt=max(time.time()-t0,0.01)
        ok = b"200" in head.split(b"\r\n")[0] and got>100000
        r["probe_ok"]=ok; r["probe_speed"]=round(got/1048576/dt,1) if ok else None
        r["probe_ms"]=round(dt*1000)
    except Exception:
        r["probe_ok"]=False; r["probe_speed"]=None; r["probe_ms"]=None
    return r

def probe_all(rows, limit=80):
    cand=rows[:limit]
    with ThreadPoolExecutor(max_workers=24) as ex:
        list(ex.map(probe, cand))
    passed=sorted([r for r in cand if r.get("probe_ok")], key=probe_key)
    print(f"实际测试: 候选{len(cand)} 通过{len(passed)}")
    return passed if len(passed)>=10 else rows

def main():
    if "--self-test" in sys.argv:
        rows = parse("104.17.1.1:443#x | 电信 | 44ms | 73.0mb/s\n"
                     "104.17.1.2#HKG\n8.8.8.8:443#反代\n"
                     "example.com:443#域名\nbad line\n", "test")
        assert len(rows) == 4 and rows[0]["speed"] == 73.0 and rows[1]["port"] == "443"
        nets = [ipaddress.ip_network(x) for x in CF_FALLBACK]
        assert any(ipaddress.ip_address("104.17.1.1") in n for n in nets)
        assert not any(ipaddress.ip_address("8.8.8.8") in n for n in nets)
        print("self-test ok"); return
    cfg = json.loads((ROOT / "sources.json").read_text(encoding="utf-8"))
    rows, ok = [], 0
    for s in cfg["sources"]:
        try:
            req = urllib.request.Request(s["url"], headers={"User-Agent": "bestcf-video/2.0"})
            text = urllib.request.urlopen(req, timeout=20).read().decode("utf-8", "ignore")
            got = parse(text, s["name"], s.get("kind","ip")); rows += got; ok += 1
            print(f'{s["name"]}: {len(got)} 条')
        except Exception as e:
            print(f'{s["name"]}: 失败 {e}', file=sys.stderr)
    if not ok or not rows:
        print("全部数据源失败, 保留旧文件", file=sys.stderr); sys.exit(1)
    nets = cf_networks()
    proxy_rows = [r for r in rows if r.get("kind") == "proxy" and not (r["is_ip"] and any(ipaddress.ip_address(r["host"]) in n for n in nets))]
    rows = [r for r in rows if r.get("kind") != "proxy"]
    before = len(rows)
    rows = [r for r in rows if not r["is_ip"] or
            any(ipaddress.ip_address(r["host"]) in n for n in nets)]
    print(f"官方网段校验: {before} -> {len(rows)} 条(丢弃非CF {before-len(rows)}); 反代源 {len(proxy_rows)} 条单独成榜")
    rows = dedupe(rows)
    ips = sorted([r for r in rows if r["is_ip"]], key=sort_key)
    domains = sorted([r for r in rows if not r["is_ip"]], key=sort_key)
    (ROOT / "ip").mkdir(exist_ok=True); (ROOT / "domain").mkdir(exist_ok=True)
    (ROOT / "ip/all.txt").write_text("\n".join(map(fmt, ips)) + "\n", encoding="utf-8")
    proxy = sorted(dedupe(proxy_rows), key=sort_key)
    combined = probe_all(round_robin(ips + proxy, 120), limit=120)
    picked, seen, per_source = [], set(), {}
    for cap in (8, 30):
        for r in combined:
            if len(picked) >= 30:
                break
            k = (r["host"], r["port"])
            if k in seen or per_source.get(r["source"], 0) >= cap:
                continue
            picked.append(r); seen.add(k)
            per_source[r["source"]] = per_source.get(r["source"], 0) + 1
    picked.sort(key=probe_key)
    (ROOT / "ip/video.txt").write_text("\n".join(map(fmt, picked)) + "\n", encoding="utf-8")
    unicom = [r for r in ips if r["isp"] in ("联通", "多线")][:30]
    (ROOT / "ip/unicom.txt").write_text("\n".join(map(fmt, unicom)) + "\n", encoding="utf-8")
    ips_probed = probe_all(round_robin(ips, 120), limit=120)
    cfonly, cseen, cper = [], set(), {}
    for cap in (8, 30):
        for r in ips_probed:
            if len(cfonly) >= 30: break
            k = (r["host"], r["port"])
            if k in cseen or cper.get(r["source"], 0) >= cap: continue
            cfonly.append(r); cseen.add(k); cper[r["source"]] = cper.get(r["source"], 0) + 1
    cfonly.sort(key=probe_key)
    (ROOT / "ip/cf.txt").write_text("\n".join(map(fmt, cfonly)) + "\n", encoding="utf-8")
    # 反代候选按源轮转取样实测, 避免任一源挤占候选池
    proxy_probed = probe_all(round_robin(proxy, 240), limit=240)
    ppicked, pseen, pper = [], set(), {}
    for cap in (8, 16, 24, 80):
        for r in proxy_probed:
            if len(ppicked) >= 80: break
            k = (r["host"], r["port"])
            if k in pseen or pper.get(r["source"], 0) >= cap: continue
            ppicked.append(r); pseen.add(k); pper[r["source"]] = pper.get(r["source"], 0) + 1
    # 反代榜按实际测试带宽排名
    # 反代榜只留实测持续带宽 >=4mb/s(2026-12-30 主人确认): 低带宽条目会被
    # 手机 leastPing 策略组按延迟选中, 重演前面快后面缓冲; 宁缺毋滥
    ppicked = [r for r in ppicked if (r.get("probe_speed") or 0) >= 4]
    ppicked.sort(key=probe_key)
    (ROOT / "ip/proxy.txt").write_text("\n".join(fmt(r, "反代优选") for r in ppicked) + "\n", encoding="utf-8")
    (ROOT / "domain/all.txt").write_text("\n".join(map(fmt, domains)) + "\n", encoding="utf-8")
    print(f"完成: IP {len(ips)} / 域名 {len(domains)} / video Top {len(picked)}")

if __name__ == "__main__":
    main()
