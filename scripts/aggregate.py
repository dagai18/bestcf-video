#!/usr/bin/env python3
"""聚合公开三网实测优选源, 按报告下载速度降序输出 ip/video.txt, ip/all.txt, domain/all.txt
格式与 BestCF 一致: host:port#备注
只用标准库。任一源失败不影响其他源; 全部失败则保留旧文件并退出非零。
"""
import json, re, sys, urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LINE = re.compile(r"^\s*([A-Za-z0-9.\-]+|\[[0-9A-Fa-f:]+\]):(\d{2,5})\s*(?:#(.*))?$")
SPEED = re.compile(r"([\d.]+)\s*mb/s", re.I)
LAT = re.compile(r"([\d.]+)\s*ms", re.I)
ISP = ("电信", "联通", "移动", "多线")
IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")

def parse(text, source_name):
    out = []
    for raw in text.splitlines():
        m = LINE.match(raw.strip())
        if not m:
            continue
        host, port, remark = m.group(1), m.group(2), (m.group(3) or "").strip()
        speed = float(SPEED.search(remark).group(1)) if SPEED.search(remark) else None
        lat = float(LAT.search(remark).group(1)) if LAT.search(remark) else None
        isp = next((x for x in ISP if x in remark), "")
        out.append(dict(host=host, port=port, remark=remark, speed=speed,
                        lat=lat, isp=isp, source=source_name,
                        is_ip=bool(IPV4.match(host))))
    return out

def dedupe(rows):
    best = {}
    for r in rows:
        k = (r["host"].lower(), r["port"])
        old = best.get(k)
        # 保留测速信息最全/速度最高的一条
        if old is None or (r["speed"] or -1) > (old["speed"] or -1):
            best[k] = r
    return list(best.values())

def sort_key(r):
    # 三网混排: 只看带宽, 其次延迟; 运营商/地区/端口不限, 无测速排最后
    return (-(r["speed"] if r["speed"] is not None else -1),
            r["lat"] if r["lat"] is not None else 9999)

def fmt(r):
    bits = [b for b in [r["isp"],
                        f'{r["lat"]:.0f}ms' if r["lat"] else "",
                        f'{r["speed"]:.1f}mb/s' if r["speed"] else "",
                        r["source"]] if b]
    return f'{r["host"]}:{r["port"]}#视频优选 | ' + " | ".join(bits)

def main():
    if "--self-test" in sys.argv:
        rows = parse("1.2.3.4:443#x | 电信 | 44ms | 73.0mb/s\n"
                     "example.com:443#域名\nbad line\n", "test")
        assert len(rows) == 2 and rows[0]["speed"] == 73.0 and rows[0]["isp"] == "电信"
        assert rows[1]["is_ip"] is False
        print("self-test ok"); return
    cfg = json.loads((ROOT / "sources.json").read_text(encoding="utf-8"))
    rows, ok = [], 0
    for s in cfg["sources"]:
        try:
            req = urllib.request.Request(s["url"], headers={"User-Agent": "bestcf-video/1.0"})
            text = urllib.request.urlopen(req, timeout=20).read().decode("utf-8", "ignore")
            got = parse(text, s["name"]); rows += got; ok += 1
            print(f'{s["name"]}: {len(got)} 条')
        except Exception as e:
            print(f'{s["name"]}: 失败 {e}', file=sys.stderr)
    if not ok or not rows:
        print("全部数据源失败, 保留旧文件", file=sys.stderr); sys.exit(1)
    rows = dedupe(rows)
    ips = sorted([r for r in rows if r["is_ip"]], key=sort_key)
    domains = sorted([r for r in rows if not r["is_ip"]], key=sort_key)
    (ROOT / "ip").mkdir(exist_ok=True); (ROOT / "domain").mkdir(exist_ok=True)
    (ROOT / "ip/all.txt").write_text("\n".join(map(fmt, ips)) + "\n", encoding="utf-8")
    # video.txt: 三网混排带宽 Top 30; unicom.txt: 只留联通+多线, 给联通宽带直用
    picked = ips[:30]
    unicom = [r for r in ips if r["isp"] in ("联通", "多线")][:30]
    (ROOT / "ip/unicom.txt").write_text("\n".join(map(fmt, unicom)) + "\n", encoding="utf-8")
    (ROOT / "ip/video.txt").write_text("\n".join(map(fmt, picked)) + "\n", encoding="utf-8")
    (ROOT / "domain/all.txt").write_text("\n".join(map(fmt, domains)) + "\n", encoding="utf-8")
    print(f"完成: IP {len(ips)} / 域名 {len(domains)} / video Top {len(picked)}")

if __name__ == "__main__":
    main()
