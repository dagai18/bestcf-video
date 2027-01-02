#!/usr/bin/env python3
"""全网多源聚合 Cloudflare 优选 IP, 按带宽排序输出 ip/video.txt 等。
验证规则(2026-12-30 全网源实测后定):
1. 只保留 Cloudflare 官方 IPv4 网段内的 IP(运行时拉 cloudflare.com/ips-v4,
   失败用内置兜底表), 反代 IP 全部丢弃——混入反代 IP 会导致节点连不上。
2. 多源交叉: 同一 IP 被越多源收录, 备注里标注来源数, 同速时来源多者靠前。
3. video 榜单单源最多 8 条, 避免一家霸榜。
格式与 BestCF 一致: host:port#备注。只用标准库。
稳定榜(2026-12-31 主人反馈反代节点普遍容易断流、策略组尤其卡后新增):
ip/proxy.txt 原榜(80条/实测>=4mb/s)保持不变; 另出 ip/proxy-stable.txt 供单选
长视频, 入选必须在已发布反代榜连续存活多轮, 且本轮两次严格复测都完整下满
25MB(提前断开/中途停滞直接淘汰), 按最差成绩排名, 宁缺毋滥不凑数。
稳定榜前2名备注带"-前2"标记: 策略组别名正则过滤填"前2"即只选当前前2名,
可建2节点故障转移组(主节点死了才切备用), 随名单更新自动跟随。
面板榜(2026-12-31 晚主人反馈反代全卡后新增): edgetunnel 自定义优选最多导入
约30个IP, 面板只填 ip/panel.txt 一条链接即可全部导入。2027-01-01主人要求
全部反代IP(2027-01-01晚主人明确: 中转IP用不了, 全部改反代, 别搞探针):
从反代池(kind=proxy)已实测通过者中选28条, 按25MB实测持续带宽+多轮
连活历史+粘性排名, 不用任何国内/Globalping探针参与筛选排序, 备注不带
探针耗时。cf.txt/proxy.txt等原榜保持不变。只收标准HTTPS端口, 排除主人
联通线路实测失败的IP。
自动源发现(2027-01-01主人要求GitHub自己搜新源/替换差源): 脚本每轮用
GitHub Search API轮换关键词找新反代源, 试用限量+同门槛实测, 按历史
表现转正/停用, 记账在ip/auto-sources.json与ip/source-history.json;
发现失败只跳过, 不影响定时更新。
速度单位修正: 旧版算的是MiB/s却标mb/s(差8.39倍), 现统一真Mbps;
历史文件version<2时自动换算。探针必须完整下满25MB正文才算通过
(旧版下到100KB就算过, 提前断开的反而显得快)。
"""
import hashlib, ipaddress, json, os, re, socket, ssl, statistics, sys, time, urllib.error, urllib.parse, urllib.request
from datetime import datetime, timezone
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

def _download(host, port, timeout=20):
    """直连IP TLS(SNI=speed.cloudflare.com)下载25MB正文。
    返回 (body字节, 首字节后耗时秒, 连接+TLS毫秒, 是否完整下满) 或 None。
    注意: 这测的是 runner->反代->CF测速站, 不经过 edgetunnel worker 的
    VLESS-WS 链路, 也不经过主人家联通线路, 只能做相对排名。"""
    try:
        t0=time.time()
        sock=socket.create_connection((host, int(port)), timeout=4)
        ctx=ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
        tls=ctx.wrap_socket(sock, server_hostname="speed.cloudflare.com")
        conn_ms=round((time.time()-t0)*1000)
        tls.settimeout(6)
        tls.sendall(b"GET /__down?bytes=25000000 HTTP/1.1\r\nHost: speed.cloudflare.com\r\nUser-Agent: bestcf-video\r\nConnection: close\r\n\r\n")
        body=0; buf=b""; head_done=False; status_ok=False; t_first=None; closed=False
        while body<25000000 and time.time()-t0<timeout:
            chunk=tls.recv(65536)
            if not chunk:
                closed=True; break
            if t_first is None: t_first=time.time()
            if not head_done:
                buf+=chunk
                if b"\r\n\r\n" in buf:
                    head,rest=buf.split(b"\r\n\r\n",1)
                    status_ok=b" 200" in head.split(b"\r\n")[0]
                    body+=len(rest); head_done=True
                continue
            body+=len(chunk)
        tls.close()
        if not status_ok or t_first is None:
            return None
        dt=max(time.time()-t_first,0.01)
        full = body>=22500000
        if closed and not full:
            return None  # 提前断开=断流, 不管前面多快都淘汰
        return body, dt, conn_ms, full
    except Exception:
        return None

PROBE_CACHE = {}  # 同轮内同一host:port只测一次(反代/中转池多有重叠,
                  # 重测既浪费时间又触发speed.cloudflare.com限流)

def probe(r):
    """实测: 必须完整下满25MB(或超时但已持续下载>=8MB, 按实际速度排名靠后),
    提前断开直接淘汰。速度为真Mbps(正文字节*8/首字节后耗时)。"""
    key = f'{r["host"]}:{r["port"]}'
    if key in PROBE_CACHE:
        r.update(PROBE_CACHE[key]); r["probed"] = True
        return r
    res=_download(r["host"], r["port"])
    r["probed"]=True
    if res and (res[3] or res[0]>=8000000):
        body,dt,conn_ms,full=res
        r["probe_ok"]=True
        r["probe_speed"]=round(body*8/1e6/dt,1)
        r["probe_ms"]=conn_ms
    else:
        r["probe_ok"]=False; r["probe_speed"]=None; r["probe_ms"]=None
    PROBE_CACHE[key] = {"probe_ok": r["probe_ok"],
                        "probe_speed": r["probe_speed"],
                        "probe_ms": r["probe_ms"]}
    return r

def probe_all(rows, limit=80):
    cand=rows[:limit]
    # 并发太高会互相抢带宽使排名失真(旧版24并发), 降到8
    with ThreadPoolExecutor(max_workers=8) as ex:
        list(ex.map(probe, cand))
    passed=sorted([r for r in cand if r.get("probe_ok")], key=probe_key)
    print(f"实际测试: 候选{len(cand)} 通过{len(passed)}")
    # 旧版通过<10时回退到未实测名单发布, 等于把没测过的发出去, 取消
    return passed

# ---- 稳定榜: 连活多轮 + 两次严格复测, 专供单选长视频(不用策略组) ----
STABLE_MIN_STREAK = 8      # 连续出现在已发布反代榜的轮数(每轮约30分钟)
STABLE_MIN_SPEED = 42.0    # 历史最低/当前/每次复测都必须达到(真Mbps, 约旧口径5MiB/s)
STABLE_MIN_MEDIAN = 55.0   # 历史中位速度下限(真Mbps, 约旧口径6.5MiB/s)
STABLE_MAX = 20
STABLE_CANDIDATES = 36     # 进入严格复测的候选上限, 控制每轮耗时
HISTORY_KEEP = 96          # ip/proxy-history.json 保留轮数(约48小时)

def strict_probe(host, port):
    """严格复测一次: 必须完整下载25MB正文(>=90%), 提前关闭/停滞/超时都算断流淘汰。
    返回真Mbps。"""
    res=_download(host, port, timeout=25)
    if res and res[3]:
        return round(res[0]*8/1e6/res[1],1)
    return None

def streak_stats(rounds, key):
    """rounds: 旧->新; 返回(连续存活轮数, 历史速度列表 新->旧)"""
    speeds = []
    for rnd in reversed(rounds):
        e = rnd.get("entries", {}).get(key)
        if not e:
            break
        speeds.append(e["speed"])
    return len(speeds), speeds

def stable_line(r, idx):
    # 前2名带"-前2"标记, 策略组正则"前2"只选这两条做故障转移; 第3名起无标记
    tag = "-前2" if idx < 2 else ""
    return (f'{r["host"]}:{r["port"]}#反代优选-稳定{tag} | 实测{min(r["repeat_speeds"])}mb/s | '
            f'连活{r["streak"]}轮 | 复测2/2 | 最低{r["worst"]}mb/s | {r["source"]}')

def build_stable(ppicked):
    hist_path = ROOT / "ip/proxy-history.json"
    rounds = []
    if hist_path.exists():
        try:
            hist = json.loads(hist_path.read_text(encoding="utf-8"))
            rounds = hist.get("rounds", [])
            if hist.get("version", 1) < 2:
                # 旧历史速度是MiB/s误标mb/s, 换算为真Mbps再比较
                for rnd in rounds:
                    for e in rnd.get("entries", {}).values():
                        e["speed"] = round(e["speed"] * 8.388608, 1)
        except Exception as e:
            print(f"稳定榜历史读取失败, 从本轮重新累计: {e}", file=sys.stderr)
    cur = {f'{r["host"]}:{r["port"]}': {"speed": r["probe_speed"], "source": r["source"]}
           for r in ppicked}
    rounds.append({"ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                   "entries": cur})
    rounds = rounds[-HISTORY_KEEP:]
    hist_path.write_text(json.dumps({"version": 2, "rounds": rounds},
                                     ensure_ascii=False, sort_keys=True) + "\n",
                         encoding="utf-8")
    cand = []
    for r in ppicked:
        key = f'{r["host"]}:{r["port"]}'
        streak, speeds = streak_stats(rounds, key)
        if (streak >= STABLE_MIN_STREAK and speeds
                and min(speeds) >= STABLE_MIN_SPEED
                and statistics.median(speeds) >= STABLE_MIN_MEDIAN
                and (r.get("probe_speed") or 0) >= STABLE_MIN_SPEED):
            cand.append(dict(r, streak=streak, hist_min=min(speeds),
                             hist_median=round(statistics.median(speeds), 1)))
    cand.sort(key=lambda r: (-min(r["hist_min"], 20), -r["streak"], -r["hist_median"]))
    cand = cand[:STABLE_CANDIDATES]
    print(f"稳定榜: 连活>={STABLE_MIN_STREAK}轮候选 {len(cand)} 条, 两次严格复测中")
    alive = cand
    for trial in (1, 2):
        with ThreadPoolExecutor(max_workers=6) as ex:
            speeds = list(ex.map(lambda r: strict_probe(r["host"], r["port"]), alive))
        nxt = []
        for r, sp in zip(alive, speeds):
            if sp is not None and sp >= STABLE_MIN_SPEED:
                r.setdefault("repeat_speeds", []).append(sp); nxt.append(r)
        alive = nxt
        print(f"稳定榜复测{trial}/2: 通过 {len(alive)} 条")
        if not alive:
            break
    for r in alive:
        r["worst"] = min(r["hist_min"], min(r["repeat_speeds"]))
    alive.sort(key=lambda r: (-min(r["worst"], 20), -r["streak"], -r["hist_median"]))
    picked, per_source, per_24 = [], {}, {}
    for r in alive:
        if len(picked) >= STABLE_MAX:
            break
        net24 = ".".join(r["host"].split(".")[:3]) if IPV4.match(r["host"]) else r["host"]
        if per_source.get(r["source"], 0) >= 4 or per_24.get(net24, 0) >= 3:
            continue
        picked.append(r)
        per_source[r["source"]] = per_source.get(r["source"], 0) + 1
        per_24[net24] = per_24.get(net24, 0) + 1
    out = ROOT / "ip/proxy-stable.txt"
    if not picked and out.exists() and out.read_text(encoding="utf-8").strip():
        print("稳定榜本轮无通过者, 保留上一版不清空", file=sys.stderr)
        return []
    lines = [stable_line(r, i) for i, r in enumerate(picked)]
    out.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    print(f"稳定榜完成: {len(picked)} 条 -> ip/proxy-stable.txt")
    return picked


# ---- 面板榜: 全部反代IP 28条, 无探针, edgetunnel自定义优选只填这一条链接 ----
PANEL_MAX = 28            # edgetunnel最多导入约30个, 留余量确保全部进来
PANEL_PORTS = {"443","8443","2053","2083","2087","2096"}  # 只收标准HTTPS端口
# 主人联通线路2026-12-31晚实测失败/无网/极慢, 面板榜排除(原榜/稳定榜保留观察)
PANEL_DENY = {"64.49.28.173:443", "129.146.46.164:443",
              "141.98.198.177:443", "107.149.184.240:8443"}

# ---- 主人本地实测画像(广东联通: 2027-01-01 22:25晚高峰110候选广泛测速
# + 23:10快速测速 + 2027-01-02 08:23早上快速测速) ----
# runner国外测速与主人线路排名完全相反(美国住宅runner测754mb/s本地仅1.1),
# 故本地数据权重最高: 前列IP置顶, 源按本地表现加权/降权, 全灭源停用进panel。
# 早上普遍比晚高峰快(Romaluo晚10.4->早19.4), 数值取最近一次实测;
# 昨晚流畅但今早不可用者(天诚2/GuardSkill/sdfiuhwieuh)保留原实测值,
# 用LOCAL_RANK_FACTOR折扣降位, 不删除(晚高峰可能恢复)。
# 注意: Romaluo昨晚测速最快但主人反馈加载卡顿+CF真人验证频繁, 播放报告
# 优先于测速, 若再卡应降其排名而非只看带宽。
LOCAL_TOP = {  # ip:port -> (本地持续Mbps, 源, 实测日期) 日期用于衰减/过期
    "14.198.167.222:8443": (19.4, "Romaluo-混合池", "2027-01-02"),
    "154.26.190.226:8443": (11.1, "天诚2-反代", "2027-01-01"),
    "188.255.156.202:443": (9.5, "Cdngogo-反代", "2027-01-02"),
    "68.64.178.42:443": (8.3, "GuardSkill-反代精选", "2027-01-01"),
    "188.255.156.209:443": (8.9, "Cdngogo-反代", "2027-01-02"),
    "154.7.181.45:443": (7.5, "sdfiuhwieuh-地区精选", "2027-01-01"),
    "45.136.13.153:443": (10.0, "burylove-亚洲反代", "2027-01-02"),
    "139.84.135.130:443": (5.7, "Bigshark-反代", "2027-01-01"),
    "108.160.135.122:443": (4.6, "LZ-联通反代", "2027-01-01"),
    "140.115.53.51:443": (4.0, "天诚-反代", "2027-01-01"),
    "207.148.99.230:443": (3.8, "Wwuyi123-反代", "2027-01-01"),
    "167.179.95.9:443": (3.1, "qjt0409-JP反代", "2027-01-01"),
    # 本地快的官方CF IP也混排(主人: 不是反代也可以, 按本地带宽排不限类型)
    "104.16.0.145:443": (10.6, "NiREvil-海外延迟", "2027-01-02"),
    "104.19.116.111:443": (11.0, "CFYes-三网", "2027-01-02"),
    "104.16.87.66:443": (9.8, "LancelotRar-扫描Top50", "2027-01-02"),
    "104.17.117.15:443": (5.7, "IPDB-官方优选", "2027-01-01"),
    "162.159.198.1:8443": (5.7, "BestCF-优选域名全量", "2027-01-01"),
    "104.16.152.242:443": (5.7, "WeTest-三网", "2027-01-01"),
    "104.17.108.183:443": (5.5, "IPDB-官方优选", "2027-01-01"),
    "104.16.147.127:443": (5.4, "NiREvil-海外延迟", "2027-01-01"),
    "104.17.100.170:443": (5.3, "WeTest-三网", "2027-01-01"),
    "104.17.147.94:443": (5.1, "IPDB-官方优选", "2027-01-01"),
}
LOCAL_RANK_FACTOR = {  # 昨晚快/流畅但今早不可用: 降位保留, 待晚高峰复测
    "154.26.190.226:8443": 0.45,   # 天诚2 晚11.1且播放流畅, 早不可用
    "68.64.178.42:443": 0.5,       # GuardSkill 晚8.3, 早失败
    "154.7.181.45:443": 0.5,       # sdfiuhwieuh 晚7.5, 早超时
}
LOCAL_SRC_W = {  # 本地快源加权 / 慢源降权(美国类本地普遍1-2Mbps)
    "天诚2-反代": 1.5, "Cdngogo-反代": 2.5, "Romaluo-混合池": 3.5,
    "GuardSkill-反代精选": 1.2, "Mia-反代": 1.6, "sdfiuhwieuh-地区精选": 1.2,
    "burylove-亚洲反代": 2.2, "LuoLi-洛璃亚洲": 1.8,
    "duduskying-HK反代": 1.8, "duduskying-JP反代": 1.8, "duduskying-SG反代": 1.8, "duduskying-TW反代": 1.8, "Joname-聚合优选": 1.2, "Bigshark-反代": 1.6, "LZ-联通反代": 1.5,
    "天诚-反代": 1.3, "Wwuyi123-反代": 1.2,
    "wshdliu-美国住宅": 0.2, "LeilaoMi-美国精选": 0.2, "KafeMars-美国反代": 0.25,
    "千启-SG反代": 0.5, "辣子鸡-反代": 0.5, "S5公益-反代": 0.5,
    "S5公益-SG反代": 0.4, "chris202010-反代": 0.6, "xgonce-实测池": 0.6,
    "CM-反代": 0.7, "MJZ-电信反代": 0.8, "NiREvil-海外延迟": 2.2, "IPDB-官方优选": 1.8, "WeTest-三网": 1.8, "CFYes-三网": 2.2, "LancelotRar-扫描Top50": 2.0, "BestCF-优选域名全量": 1.6,
}
LOCAL_SRC_DISABLE = {"CB-X2-Jun-反代", "RX-SG反代", "FarelRA-实测池",
                     "PAzzxb-家宽反代", "qjt0409-HK反代"}  # 本地全灭
# ---- 本地画像衰减(主人2027-01-02: 不要死板认为某个源一直好) ----
# 本地数据只是先验, 不是永久钉死: 置顶加成半衰期3天、10天过期(不再注入,
# 回到runner实测排名竞争); 源权重半衰期7天向1.0回归; runner本轮实测弱
# (<34mb/s)的本地条目加成再折半, runner强实测的新条目可推翻旧置顶。
# 新本地数据进来时更新数值+日期即可刷新先验。
LOCAL_PROFILE_DATE = "2027-01-02"
LOCAL_PIN_HALF_LIFE_D = 3.0
LOCAL_PIN_EXPIRE_D = 10.0
LOCAL_SRC_HALF_LIFE_D = 7.0
def _age_days(date_str):
    try:
        d = datetime.strptime(date_str, "%Y-%m-%d").date()
    except Exception:
        return 999.0
    return max(0.0, (datetime.now(timezone.utc).date() - d).days)
def local_decay(measured_date):
    age = _age_days(measured_date)
    if age > LOCAL_PIN_EXPIRE_D:
        return 0.0
    return 0.5 ** (age / LOCAL_PIN_HALF_LIFE_D)
def local_boost(k, runner_speed=None, injected=False):
    mbps, _src, measured = LOCAL_TOP[k]
    decay = local_decay(measured)
    if decay <= 0:
        return 0.0
    boost = (1500.0 + mbps * 120.0) * decay * LOCAL_RANK_FACTOR.get(k, 1.0)
    if injected:
        boost *= 0.85  # 本轮runner没测到, 不确定性折扣
    elif runner_speed is not None and runner_speed < 34:
        boost *= 0.5   # runner实测弱, 新证据推翻一部分先验
    return boost
def local_src_w(source):
    w = LOCAL_SRC_W.get(source, 1.0)
    if w == 1.0:
        return 1.0
    decay = 0.5 ** (_age_days(LOCAL_PROFILE_DATE) / LOCAL_SRC_HALF_LIFE_D)
    return 1.0 + (w - 1.0) * decay

def panel_score(r):
    # 排名第一权重=实测持续带宽+稳定性(多轮历史/粘性/广东探针耗时),
    # 地区只作小幅参考加权、不是硬限制(2027-01-01主人明确: 域名/IP/
    # 国家地区都没要求, 只要加载快+不断流); 亚洲中转在国内线路通常
    # 略稳, 只给小加成, 带宽明显更高者照样排前面
    tag = r["source"] + " " + (r.get("remark") or "")
    w = 1.0
    if "联通" in tag:
        w = 1.35
    elif any(k in tag for k in ("HK","香港","TW","台湾","MO","澳门")):
        w = 1.3
    elif any(k in tag for k in ("JP","日本","SG","新加坡","KR","韩国","亚洲")):
        w = 1.22
    elif "家宽" in tag:
        w = 1.05
    # runner速度超过约250Mbps对视频已无区别, 封顶避免单轮峰值噪声主导排名
    consensus = 1.0 + 0.05 * min(max(len(r.get("sources") or {1}) - 1, 0), 4)
    return min(r.get("probe_speed") or 0, 250.0) * w * consensus * local_src_w(r["source"])

# ---- 国内视角重排(2026-12-31晚主人反馈panel节点仍卡/多条用不了后换方法) ----
# runner在国外, 测出的速度预测不了联通线路。改用Globalping免费API(免key,
# 未认证250 tests/小时/IP, 每measurement<=50探针): 从国内联通(AS4837
# eyeball)探针向候选IP发HTTPS请求(Host=speed.cloudflare.com, /robots.txt
# 免认证允许), 取TCP+TLS+首字节总耗时中位数。国内测不通/总耗时过高=
# 线路丢包或绕路, 直接淘汰或大幅降权, 再叠加runner持续带宽排名。
# 中转候选池56条 x 2探针=112 tests/轮, 每小时2轮=224<250限额;
# 同一IP限额被占时自动降为1探针或跳过(回退历史探针数据), 不阻塞出榜。
GP_POOL_RELAY = 56        # 中转池(含稳定榜/上一轮回填)上限, 选28条
GP_MAX_CANDS = 56         # 56候选x2探针x2轮/小时=224<250限额, 留余量
GP_PROBES = 2
GP_MAX_MS = 1500     # 国内探针有效耗时超过此值视为线路差, 严格层淘汰
GP_BACKFILL_MS = 4000  # 回填层上限: 测得通但慢可回填, 测不通/无探针数据永不进panel
GP_API = "https://api.globalping.io/v1"
# 主人在广东联通(2027-01-01指定广东探针)。Globalping的state只支持美国州,
# 广东只能按城市名筛。2027-01-01查探针表: 广东eyeball共3个(广州电信/
# 广州移动/东莞电信), 广东联通eyeball为0(建测422 no_probes_found)。
# 退而求其次顺序: 广东联通 > 广东任意运营商 > 华南邻近联通(南宁/福州)
# > 全国联通。实际用哪级写进备注, 不拿远距离探针冒充广东。
GP_GD_CITIES = ["Guangzhou", "Shenzhen", "Dongguan", "Foshan", "Zhuhai",
                "Zhongshan", "Huizhou", "Jiangmen", "Shantou"]
def gp_tiers(probes):
    """(备注标签, locations) 按优先级; 每级总探针数由根limit封顶。"""
    def loc(city=None, asn=None, limit=1):
        d = {"country": "CN", "tags": ["eyeball-network"], "limit": limit}
        if city: d["city"] = city
        if asn: d["asn"] = asn
        return d
    return [
        ("广东联通探针", [loc(c, 4837) for c in GP_GD_CITIES[:probes]]),
        ("广东探针", [loc("Guangzhou"), loc("Dongguan")][:probes]),
        ("华南联通探针", [loc("Nanning", 4837), loc("Fuzhou", 4837)][:probes]),
        ("全国联通探针", [loc(asn=4837, limit=probes)]),
    ]

def gp_factor(cn_ms):
    """国内耗时对排名的修正系数: 550ms为基准, 越慢惩罚越重(1.5次方)。"""
    if not cn_ms:
        return 1.0
    return max(0.15, min(2.0, (550.0 / cn_ms) ** 1.5))

# ---- 稳定性: 多轮国内探针历史 + 上一轮位置粘性(2027-01-01凌晨反馈:
# 刚上线好流畅, 几分钟后又卡/不稳定; 查提交发现第1名一轮就换人,
# 单选节点被30分钟重排换掉/订阅更新断流, 且单轮2探针噪声大) ----
PANEL_HIST_KEEP = 24      # ip/panel-history.json保留轮数(约12小时)
PANEL_HIST_WINDOW = 5     # 排名用最近5轮国内探针(含本轮)

def cn_effective(values):
    """多轮国内耗时 -> 有效耗时: 中位与最差各占约一半, 波动大/偶发超慢
    的节点被最差值拖住, 不靠单轮好运冲到前面。"""
    if not values:
        return None
    return round(0.45 * statistics.median(values) + 0.55 * max(values))

def history_factor(rounds_measured, rounds_ok):
    """新节点降权(没历史不直接冲第1, 先在榜内积累轮次);
    时通时不通按成功率1.5次方惩罚。"""
    base = {0: 0.5, 1: 0.55, 2: 0.75, 3: 0.9}.get(rounds_measured, 1.0)
    if rounds_measured:
        base *= (rounds_ok / rounds_measured) ** 1.5
    return base

def sticky_bonus(prev_pos):
    """上一轮靠前且本轮仍合格的节点保留位置的迟滞系数: 挑战者要明显
    更好(第1名需约1.6倍分数)才能换掉现任, 避免无谓churn断流;
    本轮不合格(测不通/有效耗时>1500)时严格层直接淘汰, 粘性救不回。"""
    if prev_pos is None:
        return 1.0
    return {0: 1.6, 1: 1.45, 2: 1.32, 3: 1.22, 4: 1.15}.get(
        prev_pos, 1.08 if prev_pos < 10 else 1.03)

def panel_rank_score(r):
    return (panel_score(r) * gp_factor(r.get("cn_eff") or r.get("cn_ms"))
            * r.get("hist_factor", 1.0) * r.get("sticky", 1.0))

def load_panel_history():
    path = ROOT / "ip/panel-history.json"
    if path.exists():
        try:
            return json.loads(path.read_text(encoding="utf-8")).get("rounds", [])
        except Exception as e:
            print(f"面板历史读取失败, 重新累计: {e}", file=sys.stderr)
    return []

def prev_panel_positions():
    path = ROOT / "ip/panel.txt"
    pos = {}
    if path.exists():
        for i, line in enumerate(path.read_text(encoding="utf-8").splitlines()):
            key = line.split("#")[0].strip()
            if key:
                pos[key] = i
    return pos

def apply_cn_history(cands, rounds, tier=None):
    """把最近几轮国内探针并入候选: 写cn_eff(多轮有效耗时)/hist_factor。
    rounds为旧->新的历史(不含本轮), 本轮结果在候选cn_ms/cn_ok里。
    只并入与本轮同一探针级别的历史(广东/全国探针耗时不可比, 换级重置)。"""
    if tier:
        rounds = [r for r in rounds if r.get("probe_tier") == tier]
    recent = rounds[-PANEL_HIST_WINDOW + 1:]
    for r in cands:
        key = f'{r["host"]}:{r["port"]}'
        values, measured, ok = [], 0, 0
        for rnd in recent:
            e = rnd.get("entries", {}).get(key)
            if e is None:
                continue
            measured += 1
            if e.get("cn_ms"):
                values.append(e["cn_ms"]); ok += 1
        if "cn_ok" in r:  # 本轮实际测过(建测失败的没有cn_ok, 不计)
            measured += 1
            if r.get("cn_ms"):
                values.append(r["cn_ms"]); ok += 1
        r["cn_eff"] = cn_effective(values)
        r["cn_rounds"] = measured
        r["hist_factor"] = history_factor(measured, ok)

def _gp_req(path, body=None):
    req = urllib.request.Request(
        GP_API + path,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json",
                 "User-Agent": "bestcf-video/2.0 (github.com/dagai18/bestcf-video)"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.load(resp)

def globalping_cn(cands):
    """给候选dict原地写入cn_ms/cn_ok(国内探针HTTPS总耗时中位数)。
    探针按广东联通>广东任意>华南联通>全国联通分级尝试(首条建测决定级别,
    其余复用同一组探针保证可比)。返回(测通条数, 实际探针标签);
    失败/限额时返回(0, None), 调用方用历史探针数据回填。"""
    if os.environ.get("BESTCF_NO_GLOBALPING"):
        return 0, None
    uniq, seen = [], set()
    for r in cands:
        k = f'{r["host"]}:{r["port"]}'
        if k not in seen and r["port"] in PANEL_PORTS and k not in PANEL_DENY:
            seen.add(k); uniq.append(r)
    uniq = uniq[:GP_MAX_CANDS]  # 稳定榜额外成员也计入, 防超免费额度
    if not uniq:
        return 0, None
    probes = GP_PROBES
    try:
        lim = _gp_req("/limits")["rateLimit"]["measurements"]["create"]
        remaining = lim.get("remaining", 0)
        if remaining < len(uniq):
            print(f"Globalping限额不足(剩{remaining}), 本轮跳过国内重排", file=sys.stderr)
            return 0, None
        if remaining < len(uniq) * GP_PROBES:
            probes = 1
    except Exception as e:
        print(f"Globalping限额查询失败, 继续尝试: {e}", file=sys.stderr)
    # 首条按级别尝试建测锁定同一组探针, 其余复用保证可比;
    # 某级无探针(422 no_probes_found)自动降下一级, 标签如实记录
    ids, first_id, tier_label = {}, None, None
    for r in uniq:
        body = {"type": "http", "target": r["host"], "timeout": 15,
                "measurementOptions": {"protocol": "HTTPS", "port": int(r["port"]),
                    "request": {"host": "speed.cloudflare.com",
                                "method": "GET", "path": "/robots.txt"}}}
        if first_id is not None:
            body["locations"] = first_id
            mid = None
            for attempt in range(3):  # 连接被断时重试, 避免整轮只测到首条
                try:
                    mid = _gp_req("/measurements", body)["id"]
                    break
                except urllib.error.HTTPError as e:
                    print(f"Globalping建测失败 HTTP{e.code}, 已建{len(ids)}条继续", file=sys.stderr)
                    break
                except Exception as e:
                    if attempt == 2:
                        print(f"Globalping建测失败 {e}, 已建{len(ids)}条继续", file=sys.stderr)
                    time.sleep(2 * (attempt + 1))
            if mid is None:
                continue  # 跳过这一条继续建后面的, 不让一次断连截断整轮
            time.sleep(0.2)  # 放慢建测节奏, 避免连接被断
        else:
            mid = None
            for label, locations in gp_tiers(probes):
                body["locations"] = locations
                try:
                    mid = _gp_req("/measurements", body)["id"]
                    tier_label = label
                    break
                except urllib.error.HTTPError as e:
                    if e.code == 422:  # 该级无可用探针, 降级
                        print(f"Globalping {label} 无探针, 降级", file=sys.stderr)
                        continue
                    print(f"Globalping建测失败 HTTP{e.code}", file=sys.stderr)
                    break
                except Exception as e:
                    print(f"Globalping建测失败 {e}", file=sys.stderr)
                    break
            if mid is None:
                return 0, None
            first_id = mid
        ids[f'{r["host"]}:{r["port"]}'] = (r, mid)
    if not ids:
        return 0, None
    def poll(item):
        r, mid = item
        deadline = time.time() + 45
        while time.time() < deadline:
            try:
                d = _gp_req(f"/measurements/{mid}")
            except Exception:
                time.sleep(1.5); continue
            if d.get("status") == "finished":
                totals = [x["result"]["timings"]["total"] for x in d.get("results", [])
                          if x.get("result", {}).get("status") == "finished"
                          and x["result"].get("timings", {}).get("total")]
                r["cn_ok"] = len(totals)
                r["cn_ms"] = round(statistics.median(totals)) if totals else None
                return bool(totals)
            time.sleep(1.2)
        r["cn_ok"] = 0; r["cn_ms"] = None
        return False
    with ThreadPoolExecutor(max_workers=12) as ex:
        done = sum(ex.map(poll, list(ids.values())))
    print(f"Globalping{tier_label}: 候选{len(uniq)} 建测{len(ids)} 测通{done} (每条{probes}探针)")
    return done, tier_label

def prev_panel_entries():
    """上一轮panel中转条目解析回候选(回填用): 带上轮实测速度/来源,
    本轮仍要过广东探针关, 不是免测入榜。旧版CF优选条目不再回填
    (2027-01-01起panel全部中转IP); 旧反代条目同属第三方中转服务器,
    保留回填资格但要与中转池候选同场竞争。"""
    path = ROOT / "ip/panel.txt"
    relay = []
    if not path.exists():
        return relay
    for line in path.read_text(encoding="utf-8").splitlines():
        if "#" not in line:
            continue
        key, remark = line.split("#", 1)
        if remark.startswith("CF优选"):
            continue
        host, _, port = key.strip().rpartition(":")
        m = re.search(r"实测([\d.]+)mb/s", remark)
        if not host or not m:
            continue
        relay.append({"host": host, "port": port or "443",
                      "probe_speed": float(m.group(1)),
                      "source": remark.rsplit("|", 1)[-1].strip(),
                      "prev_panel": True})
    return relay

ASIAN_TAGS = ("HK","香港","TW","台湾","MO","澳门","JP","日本","SG",
              "新加坡","KR","韩国","亚洲","联通")
def is_asian_relay(r):
    tag = r["source"] + " " + (r.get("remark") or "")
    return any(k in tag for k in ASIAN_TAGS)

def ensure_asian_in_top(rows, top=5, need=2):
    """前几名尽量有亚洲中转可选(主人手动换节点时有近距离备选);
    只把已入选的亚洲条目往前挪, 不引入未入选条目。"""
    rows = list(rows)
    if len(rows) <= top:
        return rows
    head, tail = rows[:top], rows[top:]
    asian_head = [r for r in head if is_asian_relay(r)]
    if len(asian_head) >= need:
        return rows
    pulled = [r for r in tail if is_asian_relay(r)][:need - len(asian_head)]
    if not pulled:
        return rows
    non_asian = [r for r in head if not is_asian_relay(r)]
    keep = non_asian[:top - need]
    displaced = non_asian[top - need:]
    rest = displaced + [r for r in tail if r not in pulled]
    return keep + asian_head + pulled + rest

def build_panel(proxy_cands, stable_picked):
    """全部反代IP 28条: 反代池25MB实测通过者按持续带宽+连活历史排名。
    不用广东/Globalping探针筛选排序(2027-01-01晚主人明确别搞探针)。"""
    rounds = []
    hist_path = ROOT / "ip/proxy-history.json"
    if hist_path.exists():
        try:
            rounds = json.loads(hist_path.read_text(encoding="utf-8")).get("rounds", [])
        except Exception:
            rounds = []
    stable_keys = {f'{r["host"]}:{r["port"]}' for r in (stable_picked or [])}
    prev_pos = prev_panel_positions()
    pool = []
    for r in proxy_cands:
        k = f'{r["host"]}:{r["port"]}'
        if r["port"] not in PANEL_PORTS or k in PANEL_DENY:
            continue
        if r["source"] in LOCAL_SRC_DISABLE:
            continue
        if (r.get("probe_speed") or 0) < 34 and not (k in LOCAL_TOP and local_decay(LOCAL_TOP[k][2]) > 0):
            continue
        streak, speeds = streak_stats(rounds, k)
        r = dict(r, streak=streak,
                 hist_min=min(speeds) if speeds else None)
        # 连活越久越稳: 0轮0.6倍, 8轮起满额; 稳定榜成员(连活+两次复测)加成
        hist_factor = 0.6 + 0.4 * min(streak, 8) / 8
        if k in stable_keys:
            hist_factor *= 1.3
        sticky = sticky_bonus(prev_pos.get(k)) if prev_pos.get(k, 99) < 10 else 1.0
        r["panel_rank"] = panel_score(r) * hist_factor * sticky
        if k in LOCAL_TOP:  # 本地先验加成(衰减中), 与runner实测分相加竞争
            boost = local_boost(k, runner_speed=r.get("probe_speed") or 0)
            if boost > 0:
                r["local_mbps"] = LOCAL_TOP[k][0]
                r["panel_rank"] += boost
        pool.append(r)
    # 本地前列本轮未被runner测到也注入(未过期才注入, 过期自动消失不钉死)
    in_pool = {f'{r["host"]}:{r["port"]}' for r in pool}
    for k, (mbps, src, _measured) in LOCAL_TOP.items():
        boost = local_boost(k, injected=True)
        if boost > 0 and k not in in_pool and k not in PANEL_DENY:
            host, _, port = k.rpartition(":")
            pool.append({"host": host, "port": port, "source": src,
                         "probe_speed": mbps, "local_mbps": mbps,
                         "streak": 0, "panel_rank": boost})
    pool.sort(key=lambda x: -x["panel_rank"])
    picked, seen, per_source, per_24 = [], set(), {}, {}
    trial_picked = [0]
    for cap_source, cap_24 in ((3, 2), (6, 4), (28, 28)):
        for r in pool:
            if len(picked) >= PANEL_MAX:
                break
            k = f'{r["host"]}:{r["port"]}'
            if k in seen:
                continue
            if r.get("src_status") == "trial" and trial_picked[0] >= TRIAL_PANEL_CAP:
                continue
            net24 = ".".join(r["host"].split(".")[:3]) if IPV4.match(r["host"]) else r["host"]
            if per_source.get(r["source"], 0) >= cap_source or per_24.get(net24, 0) >= cap_24:
                continue
            seen.add(k); picked.append(r)
            if r.get("src_status") == "trial":
                trial_picked[0] += 1
            per_source[r["source"]] = per_source.get(r["source"], 0) + 1
            per_24[net24] = per_24.get(net24, 0) + 1
        if len(picked) >= PANEL_MAX:
            break
    picked.sort(key=lambda x: -x["panel_rank"])
    lines = []
    for r in picked:
        k = f'{r["host"]}:{r["port"]}'
        tag = " | 稳定" if k in stable_keys else (f' | 连活{r.get("streak",0)}轮' if r.get("streak",0) >= 4 else "")
        speed = (f'本地实测{r["local_mbps"]}mb/s' if r.get("local_mbps")
                 else f'实测{r["probe_speed"]}mb/s')
        kind = '本地优选-面板' if r.get('local_mbps') else '反代优选-面板'
        lines.append(f'{k}#{kind}{tag} | {speed} | {r["source"]}')
    out = ROOT / "ip/panel.txt"
    if len(lines) < PANEL_MAX // 2 and out.exists() and out.read_text(encoding="utf-8").strip():
        print("面板榜本轮反代通过太少, 保留上一版不清空", file=sys.stderr)
        return []
    out.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    srcs = {}
    for r in picked:
        srcs[r["source"]] = srcs.get(r["source"], 0) + 1
    print(f"面板榜完成: {len(lines)} 条全反代(无探针) 来源{srcs} -> ip/panel.txt")
    return picked

# ---- 自动发现/淘汰中转源(2027-01-01主人要求: GitHub自己搜新源加进来、
# 替换不好的源, 全程在Actions里跑, 不靠人工找源) ----
# workflow只提交ip/与domain/目录, 故记账文件放ip/下:
# ip/auto-sources.json  自动源清单(试用/转正/停用, 脚本自维护)
# ip/source-history.json 每源历史表现+已查仓库缓存+搜索轮转状态
# workflow没给脚本注入token, 用未认证GitHub API: search 10次/分钟、
# core 60次/小时; 每轮只发1次search+最多3次tree, 远低于限额;
# 若环境里有GITHUB_TOKEN/GH_TOKEN则自动用上。发现步骤全程限时+容错,
# 任何失败只跳过发现, 主名单照常更新, 绝不拖垮定时轮。
# 安全: 搜索结果是外部不可信内容, 只当数据解析IP:端口, 不执行任何代码;
# 新源先试用(候选与panel名额都限量), 条目过与正式源相同的25MB实测+
# 广东探针+黑名单+标准端口门槛才能进panel; 镜像源(与现有源条目高度
# 重合)直接拒绝。手工源(sources.json)永不删除, 只降权; 连续拉取失败
# 24轮(约12小时)才冷却跳过24轮再重试, 偶发失败不误杀。
AUTO_LIST_PATH = ROOT / "ip/auto-sources.json"
AUTO_HIST_PATH = ROOT / "ip/source-history.json"
DISCOVERY_QUERIES = ["proxyip", "cfip proxyip", "优选IP proxyip",
                     "edgetunnel proxyip", "反代IP cloudflare",
                     "中转 proxyip", "proxyip in:name", "bestcf proxyip"]
DISCOVERY_DEADLINE_S = 100   # 发现步骤总时限, 超时即停(主流程不受影响)
MAX_NEW_REPOS = 3            # 每轮最多细查3个新仓库
MAX_FILES_PER_REPO = 2
MAX_TRIAL_ACTIVE = 8         # 试用源上限, 满了不再发现新源
MAX_PROMOTED = 15            # 转正自动源上限, 超了淘汰最差的
MAX_AUTO_TOTAL = 60          # 自动源清单总上限(含停用), 防无限膨胀
TRIAL_PROBE_BUDGET = 24      # 试用源每轮最多占200个实测候选中的24个
TRIAL_PANEL_CAP = 2          # 试用源每轮最多进panel 2条
RAW_CAP_BYTES = 2_000_000    # 新源文件大小上限, 超大直接拒绝
SEEN_REPOS_CAP = 500

class GhRateLimited(Exception):
    pass

def _load_json_safe(path, default):
    """记账文件损坏/不存在时自愈: 回退默认结构重新累计, 不让主流程崩。
    (workflow每轮提交ip/, 损坏文件会被本轮写回的完好版本覆盖。)"""
    try:
        if path.exists():
            d = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(d, dict):
                return d
            print(f"[auto-src] {path.name} 结构异常, 重置记账", file=sys.stderr)
    except Exception as e:
        print(f"[auto-src] {path.name} 读取失败({e}), 重置记账", file=sys.stderr)
    return json.loads(json.dumps(default))

def load_source_state():
    hist = _load_json_safe(AUTO_HIST_PATH,
        {"version": 1, "round": 0, "query_idx": 0, "cooldown_until": 0,
         "seen_repos": {}, "sources": {}})
    for k, v in (("round", 0), ("query_idx", 0), ("cooldown_until", 0),
                 ("seen_repos", {}), ("sources", {})):
        hist.setdefault(k, v)
    auto = _load_json_safe(AUTO_LIST_PATH, {"version": 1, "sources": []})
    if not isinstance(auto.get("sources"), list):
        auto = {"version": 1, "sources": []}
    return hist, auto

def save_source_state(hist, auto):
    # 已查仓库缓存封顶: 先丢最旧的已拒绝/停用记录
    seen = hist.get("seen_repos", {})
    if len(seen) > SEEN_REPOS_CAP:
        drop = sorted(seen.items(),
                      key=lambda kv: (kv[1].get("verdict") in ("trial", "promoted"),
                                      kv[1].get("last_checked", 0)))
        for k, _ in drop[:len(seen) - SEEN_REPOS_CAP]:
            seen.pop(k, None)
    # 自动源清单封顶: 先丢最旧的停用源
    srcs = auto.get("sources", [])
    if len(srcs) > MAX_AUTO_TOTAL:
        disabled = sorted([s for s in srcs if s.get("status") == "disabled"],
                          key=lambda s: s.get("added_round", 0))
        for s in disabled[:len(srcs) - MAX_AUTO_TOTAL]:
            srcs.remove(s)
    for path, data in ((AUTO_HIST_PATH, hist), (AUTO_LIST_PATH, auto)):
        tmp = path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, sort_keys=True,
                                  indent=1) + "\n", encoding="utf-8")
        tmp.replace(path)  # 原子替换, 写一半崩了也不留坏文件

def src_stat(hist, name, url, origin, status):
    st = hist["sources"].get(name)
    if st is None:
        st = {"name": name, "url": url, "origin": origin, "status": status,
              "rounds": 0, "fetch_ok": 0, "fetch_fail_streak": 0,
              "entries_last": 0, "probed": 0, "probe_pass": 0,
              "panel_picked": 0, "last_round": 0,
              "cooldown_until_round": 0, "recheck_round": 0}
        hist["sources"][name] = st
    st["url"] = url
    if origin == "auto":
        st["origin"] = "auto"
    return st

def _pass_rate(st):
    return st["probe_pass"] / st["probed"] if st.get("probed") else 0.0

def _fetch_rate(st):
    return st["fetch_ok"] / st["rounds"] if st.get("rounds") else 0.0

def evaluate_source(st):
    """按历史表现决定自动源状态(纯函数式, 便于自测)。
    返回新status; 手工源不走这里(永不移除, 只降权/冷却)。"""
    status = st.get("status", "trial")
    if st.get("fetch_fail_streak", 0) >= 6:
        return "disabled"          # 连续6轮(约3小时)拉不到才停用, 防误杀
    if status == "trial":
        if (st["rounds"] >= 4 and _fetch_rate(st) >= 0.75
                and st["probed"] >= 12 and _pass_rate(st) >= 0.25
                and (st["panel_picked"] >= 1 or _pass_rate(st) >= 0.5)):
            return "promoted"
        if st["rounds"] >= 8 and st["probed"] >= 16 and _pass_rate(st) < 0.10:
            return "disabled"
    elif status == "promoted":
        if (st["rounds"] >= 16 and st["probed"] >= 30
                and _pass_rate(st) < 0.08 and st["panel_picked"] == 0):
            return "trial"         # 长期垫底降回试用, 再不行会被停用
    return status

def _auto_score(st):
    return st.get("panel_picked", 0) * 2 + _pass_rate(st) + _fetch_rate(st) * 0.5

def enforce_auto_caps(auto, hist):
    """试用/转正数量封顶, 超了把最差的停用(腾位置给新源)。"""
    for status, cap in (("promoted", MAX_PROMOTED), ("trial", MAX_TRIAL_ACTIVE)):
        group = [s for s in auto["sources"] if s.get("status") == status]
        if len(group) <= cap:
            continue
        group.sort(key=lambda s: _auto_score(hist["sources"].get(s["name"], {})))
        for s in group[:len(group) - cap]:
            s["status"] = "disabled"
            st = hist["sources"].get(s["name"])
            if st:
                st["status"] = "disabled"
                st["recheck_round"] = hist["round"] + 96
            print(f"[auto-src] {status}超上限{cap}, 停用最差源 {s['name']}")

def _gh_get(url, timeout=10):
    """GitHub API GET; 限流抛GhRateLimited, 其余异常原样抛给调用方降级。"""
    headers = {"User-Agent": "bestcf-video/2.0",
               "Accept": "application/vnd.github+json"}
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.load(resp), resp.headers
    except urllib.error.HTTPError as e:
        if e.code in (403, 429):
            raise GhRateLimited(f"HTTP{e.code}") from e
        raise

def validate_relay_rows(rows, nets):
    """新源条目与正式源同一门槛: 公网IPv4、非CF官方段、标准端口、
    不在主人线路黑名单。返回去重后的行。"""
    out, seen = [], set()
    for r in rows:
        if not r.get("is_ip") or r["port"] not in PANEL_PORTS:
            continue
        key = f'{r["host"]}:{r["port"]}'
        if key in seen or key in PANEL_DENY:
            continue
        try:
            ip = ipaddress.ip_address(r["host"])
        except ValueError:
            continue
        if not ip.is_global or any(ip in n for n in nets):
            continue
        seen.add(key); out.append(r)
    return out

def _jaccard(a, b):
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)

def _is_mirror(new_keys, existing_sets):
    """与任一现有源条目高度重合=镜像/转载, 拒绝(避免同一批IP换名灌水)。"""
    for keys in existing_sets:
        if _jaccard(new_keys, keys) > 0.8:
            return True
        if keys and len(new_keys & keys) / max(len(new_keys), 1) > 0.9:
            return True
    return False

def _candidate_files(tree):
    """从仓库文件树挑看起来是IP列表的文件, 按相关性打分取前几名。"""
    scored = []
    for item in tree:
        if item.get("type") != "blob":
            continue
        path = item.get("path", "")
        low = path.lower()
        if not low.endswith((".txt", ".csv", ".json")):
            continue
        if any(k in low for k in ("readme", "license", ".github",
                                  "test", "example", "sample", "demo")):
            continue
        if not any(k in low for k in ("proxy", "relay", "中转", "cfip", "ip")):
            continue
        size = item.get("size") or 0
        if size < 200 or size > RAW_CAP_BYTES:
            continue
        score = 0
        if any(k in low for k in ("proxy", "relay", "中转")):
            score += 3
        if any(k in low for k in ("hk", "jp", "sg", "kr", "tw", "asia", "香港", "日本")):
            score += 2
        if low.endswith(".txt"):
            score += 1
        scored.append((score, path))
    scored.sort(reverse=True)
    return [p for _, p in scored[:MAX_FILES_PER_REPO]]

def discover_trial_sources(hist, auto, known_urls, known_repos,
                           existing_sets, nets, deadline):
    """搜GitHub找新中转源, 返回[{name,url,repo,rows}]试用源(已验证条目)。
    全程限时限量; 限流/失败/超时都只是跳过, 返回已有结果。"""
    found = []
    trial_active = sum(1 for s in auto["sources"] if s.get("status") == "trial")
    if trial_active >= MAX_TRIAL_ACTIVE:
        print(f"[auto-src] 试用源已满({trial_active}/{MAX_TRIAL_ACTIVE}), 本轮不发现新源")
        return found
    if time.time() < hist.get("cooldown_until", 0):
        print("[auto-src] GitHub API限流冷却中, 本轮跳过发现")
        return found
    query = DISCOVERY_QUERIES[hist["query_idx"] % len(DISCOVERY_QUERIES)]
    hist["query_idx"] += 1  # 每轮换一个关键词, 避免反复搜同一批
    import urllib.parse
    url = ("https://api.github.com/search/repositories?q="
           + urllib.parse.quote(query)
           + "&sort=updated&order=desc&per_page=30")
    try:
        data, headers = _gh_get(url, timeout=12)
    except GhRateLimited as e:
        hist["cooldown_until"] = int(time.time()) + 3600
        print(f"[auto-src] 搜索被限流({e}), 冷却1小时, 主名单照常更新", file=sys.stderr)
        return found
    except Exception as e:
        print(f"[auto-src] 搜索失败({e}), 本轮跳过发现", file=sys.stderr)
        return found
    remaining = headers.get("x-ratelimit-remaining")
    print(f"[auto-src] 搜索「{query}」命中{data.get('total_count')}仓 "
          f"(search限额剩{remaining})")
    now = time.time()
    keywords = ("proxyip", "cfip", "优选", "中转", "反代", "edgetunnel",
                "bestcf", "proxy ip")
    cands = []
    for it in data.get("items", []):
        full = it.get("full_name", "")
        if not full or full == "dagai18/bestcf-video" or full in known_repos:
            continue
        if it.get("archived"):
            continue
        seen = hist["seen_repos"].get(full)
        if seen and now - seen.get("last_checked", 0) < 7 * 86400:
            continue  # 一周内查过的不重复查(缓存防重复搜同一批)
        text = (full + " " + (it.get("description") or "")).lower()
        if not any(k in text for k in keywords):
            continue
        try:
            pushed = datetime.strptime(it.get("pushed_at", ""),
                                       "%Y-%m-%dT%H:%M:%SZ").replace(
                                           tzinfo=timezone.utc).timestamp()
        except Exception:
            continue
        if now - pushed > 45 * 86400:
            continue  # 太久没更新的仓库大概率是死源
        cands.append(it)
    auto_urls = {s["url"] for s in auto["sources"]}
    auto_names = {s["name"] for s in auto["sources"]}
    for it in cands[:MAX_NEW_REPOS]:
        if time.time() > deadline or trial_active + len(found) >= MAX_TRIAL_ACTIVE:
            print("[auto-src] 发现步骤超时/试用名额满, 停止细查")
            break
        full = it["full_name"]
        branch = it.get("default_branch") or "main"
        verdict, reason = "rejected", ""
        try:
            tree_data, _ = _gh_get(
                f"https://api.github.com/repos/{full}/git/trees/{branch}?recursive=1",
                timeout=12)
            files = _candidate_files(tree_data.get("tree", []))
            if not files:
                reason = "无IP列表文件"
            for path in files:
                if time.time() > deadline:
                    break
                raw_url = (f"https://raw.githubusercontent.com/{full}/{branch}/"
                           + urllib.parse.quote(path))
                if raw_url in known_urls or raw_url in auto_urls:
                    reason = "与现有源同URL"
                    continue
                try:
                    req = urllib.request.Request(
                        raw_url, headers={"User-Agent": "bestcf-video/2.0"})
                    with urllib.request.urlopen(req, timeout=10) as resp:
                        blob = resp.read(RAW_CAP_BYTES + 1)
                except Exception as e:
                    reason = f"拉取失败{e}"
                    continue
                if len(blob) > RAW_CAP_BYTES:
                    reason = "文件超大"
                    continue
                stem = re.sub(r"[^A-Za-z0-9]+", "-",
                              f"{full}-{Path(path).stem}").strip("-")[:36]
                name = f"auto-{stem}"
                if name in auto_names:
                    name = f"{name}-{hashlib.md5(raw_url.encode()).hexdigest()[:6]}"
                parsed = parse(blob.decode("utf-8", "ignore"), name, "proxy")
                ip_parsed = [r for r in parsed if r.get("is_ip")]
                valid = validate_relay_rows(parsed, nets)
                if len(valid) < 20:
                    reason = f"有效中转条目太少({len(valid)})"
                    continue
                if ip_parsed and len(valid) / len(ip_parsed) < 0.5:
                    reason = "多为CF官方段/非标准端口, 不像中转源"
                    continue
                keys = {f'{r["host"]}:{r["port"]}' for r in valid}
                if _is_mirror(keys, existing_sets):
                    reason = "与现有源条目高度重合(镜像)"
                    continue
                for r in valid:
                    r["origin"] = "auto"; r["src_status"] = "trial"
                found.append({"name": name, "url": raw_url, "repo": full,
                              "rows": valid})
                auto_urls.add(raw_url); auto_names.add(name)
                existing_sets.append(keys)
                verdict, reason = "trial", f"{path} 有效{len(valid)}条"
                print(f"[auto-src] 新试用源 {name} <- {full}/{path} 有效{len(valid)}条")
                break  # 每仓最多收1个文件, 防单仓灌水
        except GhRateLimited as e:
            hist["cooldown_until"] = int(time.time()) + 3600
            print(f"[auto-src] 查仓被限流({e}), 冷却1小时", file=sys.stderr)
            hist["seen_repos"][full] = {"last_checked": int(now),
                                        "verdict": "rate_limited", "reason": str(e)}
            break
        except Exception as e:
            reason = f"查仓失败{e}"
        hist["seen_repos"][full] = {"last_checked": int(now),
                                    "verdict": verdict, "reason": reason[:120]}
        if verdict != "trial":
            print(f"[auto-src] 候选仓 {full} 未收: {reason}")
    return found

def capped_sample(rows, limit, cap_of, trial_budget):
    """按源轮转取样带每源上限; 试用源总预算封顶, 不挤占正式源候选名额;
    正式源不够时才回填, 试用超预算只在池子整体太小时才用。"""
    by = {}
    for r in rows:
        by.setdefault(r["source"], []).append(r)
    ptr = {s: 0 for s in by}
    out = []
    def take(want_trial, budget):
        while len(out) < budget:
            added = False
            for src, lst in by.items():
                if len(out) >= budget:
                    break
                if (lst[0].get("src_status") == "trial") != want_trial:
                    continue
                if ptr[src] >= min(cap_of(src), len(lst)):
                    continue
                out.append(lst[ptr[src]]); ptr[src] += 1; added = True
            if not added:
                break
    take(False, limit - trial_budget)
    take(True, min(limit, len(out) + trial_budget))
    take(False, limit)
    if len(out) < limit:
        take(True, limit)
    return out


def main():
    if "--self-test" in sys.argv:
        rows = parse("104.17.1.1:443#x | 电信 | 44ms | 73.0mb/s\n"
                     "104.17.1.2#HKG\n8.8.8.8:443#反代\n"
                     "example.com:443#域名\nbad line\n", "test")
        assert len(rows) == 4 and rows[0]["speed"] == 73.0 and rows[1]["port"] == "443"
        nets = [ipaddress.ip_network(x) for x in CF_FALLBACK]
        assert any(ipaddress.ip_address("104.17.1.1") in n for n in nets)
        assert not any(ipaddress.ip_address("8.8.8.8") in n for n in nets)
        rounds = [{"entries": {"1.2.3.4:443": {"speed": 9.0}}},
                  {"entries": {"1.2.3.4:443": {"speed": 7.0}, "5.6.7.8:443": {"speed": 8.0}}},
                  {"entries": {"1.2.3.4:443": {"speed": 6.0}}}]
        assert streak_stats(rounds, "1.2.3.4:443") == (3, [6.0, 7.0, 9.0])
        assert streak_stats(rounds, "5.6.7.8:443") == (0, [])
        assert re.search(r"实测([2-9][0-9]|[0-9]{3})(\.[0-9]+)?mb/s",
                         "x#反代优选-稳定 | 实测21.3mb/s | 连活13轮")
        demo = {"host": "1.2.3.4", "port": "443", "repeat_speeds": [21.3, 25.0],
                "streak": 13, "worst": 18.0, "source": "test"}
        assert "反代优选-稳定-前2 | 实测21.3mb/s" in stable_line(demo, 0)
        assert "前2" in stable_line(demo, 1) and "前2" not in stable_line(demo, 2)
        assert panel_score({"source":"LZ-联通反代","probe_speed":50}) > panel_score({"source":"x-美国","probe_speed":50})
        # 中转地区加权: 港台 > 日新韩 > 长途美国; 备注里的地区标注也算
        assert panel_score({"source":"万物-中转HK","probe_speed":50}) > panel_score({"source":"RX-中转JP","probe_speed":50}) > panel_score({"source":"LeilaoMi-中转US","probe_speed":50})
        assert panel_score({"source":"CM-中转打包","remark":"香港","probe_speed":50}) > panel_score({"source":"CM-中转打包","remark":"美国","probe_speed":50})
        assert "64.49.28.173:443" in PANEL_DENY and PANEL_MAX <= 30
        assert gp_factor(550) == 1.0 and gp_factor(1100) < 0.4 and gp_factor(300) > 1.5
        assert GP_MAX_CANDS * GP_PROBES * 2 <= 250  # 每小时2轮不超Globalping免key限额
        assert GP_POOL_RELAY <= GP_MAX_CANDS and PANEL_MAX == 28  # 全中转28条
        tiers = gp_tiers(2)
        assert [t[0] for t in tiers] == ["广东联通探针", "广东探针",
                                         "华南联通探针", "全国联通探针"]
        assert tiers[1][1][0]["city"] == "Guangzhou" and "asn" not in tiers[1][1][0]
        assert cn_effective([500, 520, 2000]) > 1200  # 最差值拖住波动节点
        assert cn_effective([600, 620, 640]) < 650
        assert history_factor(1, 1) < history_factor(4, 4) == 1.0  # 新节点降权
        assert history_factor(4, 2) < 0.4  # 时通时不通重罚
        assert sticky_bonus(0) > sticky_bonus(5) > sticky_bonus(None) == 1.0
        demo2 = [{"host": "1.1.1.1", "port": "443", "cn_ms": 600, "cn_ok": 2},
                 {"host": "2.2.2.2", "port": "443", "cn_ms": 600, "cn_ok": 2}]
        apply_cn_history(demo2, [{"entries": {"1.1.1.1:443": {"cn_ms": 620, "cn_ok": 2}}}])
        assert demo2[0]["hist_factor"] > demo2[1]["hist_factor"]  # 有历史者占优
        # 自动源: 条目校验(CF官方段/私网/黑名单/非标准端口全丢)
        vrows = parse("8.8.8.8:443#x\n104.17.1.1:443#cf\n192.168.1.1:443#lan\n"
                      "64.49.28.173:443#deny\n9.9.9.9:12345#badport\n"
                      "1.1.1.1:8443#ok\ngarbage line\n", "t", "relay")
        valid = validate_relay_rows(vrows, nets)
        assert [r["host"] for r in valid] == ["8.8.8.8", "1.1.1.1"], valid
        # 镜像判定
        assert _is_mirror({"a:443","b:443"}, [{"a:443","b:443","c:443"}])
        assert not _is_mirror({"a:443","x:443"}, [{"a:443","b:443","c:443"}])
        # 源升降级: 试用表现好转正 / 差停用 / 连续拉取失败停用 / 偶发失败不误杀
        good = {"status":"trial","rounds":5,"fetch_ok":5,"fetch_fail_streak":0,
                "probed":20,"probe_pass":10,"panel_picked":1}
        assert evaluate_source(good) == "promoted"
        bad = dict(good, rounds=9, fetch_ok=9, probed=20, probe_pass=1, panel_picked=0)
        assert evaluate_source(bad) == "disabled"
        flaky = dict(good, fetch_fail_streak=2)
        assert evaluate_source(flaky) == "promoted"  # 偶发失败不清零表现
        dead = dict(good, fetch_fail_streak=6)
        assert evaluate_source(dead) == "disabled"
        young = dict(good, rounds=2, fetch_ok=2, probed=4, probe_pass=4)
        assert evaluate_source(young) == "trial"  # 轮次不够不转正
        # 试用源候选预算封顶, 不挤占正式源
        demo_rows = ([{"host":f"1.0.0.{i}","port":"443","source":"manual","src_status":"manual"}
                      for i in range(50)]
                     + [{"host":f"2.0.0.{i}","port":"443","source":"trial1","src_status":"trial"}
                        for i in range(50)])
        sampled = capped_sample(demo_rows, 40, lambda src: 6 if src=="trial1" else 100, 10)
        assert sum(1 for r in sampled if r["source"]=="trial1") <= 6
        assert len(sampled) == 40
        # 记账文件损坏自愈
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            f.write("{broken json"); bad_path = Path(f.name)
        assert _load_json_safe(bad_path, {"a": 1}) == {"a": 1}
        # 限流冷却时发现直接跳过(不发网络请求)
        hist_demo = {"round":1,"query_idx":0,"cooldown_until":int(time.time())+3600,
                     "seen_repos":{},"sources":{}}
        assert discover_trial_sources(hist_demo, {"sources":[]}, set(), set(), [], nets, 0) == []
        # 候选文件挑选: 只收IP列表类文件
        files = _candidate_files([
            {"type":"blob","path":"proxyip/HK.txt","size":5000},
            {"type":"blob","path":"README.md","size":5000},
            {"type":"blob","path":"src/main.py","size":5000},
            {"type":"blob","path":"ips.csv","size":5000},
            {"type":"blob","path":"huge-proxy.txt","size":9000000}])
        assert files[0] == "proxyip/HK.txt" and "huge-proxy.txt" not in files
        demo_asian = [{"source":"US-中转","remark":""}] * 5 + \
                     [{"source":"万物-中转HK","remark":""},
                      {"source":"RX-中转JP","remark":""}]
        reordered = ensure_asian_in_top(demo_asian)
        assert sum(1 for r in reordered[:5] if is_asian_relay(r)) == 2
        assert panel_score({"source":"x","probe_speed":50,"sources":{"a","b","c"}}) > \
               panel_score({"source":"x","probe_speed":50,"sources":{"a"}})
        print("self-test ok"); return
    cfg = json.loads((ROOT / "sources.json").read_text(encoding="utf-8"))
    hist, auto = load_source_state()
    hist["round"] += 1
    round_no = hist["round"]
    # 停用自动源到复查轮次: 降回试用再给一次机会(源可能恢复了)
    for s in auto["sources"]:
        st = hist["sources"].get(s["name"], {})
        if s.get("status") == "disabled" and st.get("recheck_round", 0) <= round_no:
            s["status"] = "trial"
            if st:
                st["status"] = "trial"; st["fetch_fail_streak"] = 0
            print(f'[auto-src] 停用源 {s["name"]} 到期复查, 降回试用')
    fetch_list = [dict(s, origin="manual",
                       src_status="manual" if s.get("kind") == "relay" else "")
                  for s in cfg["sources"]]
    fetch_list += [dict(s, kind="proxy", origin="auto",
                        src_status=s.get("status", "trial"))
                   for s in auto["sources"] if s.get("status") in ("trial", "promoted")]
    rows, ok = [], 0
    relay_entry_sets = []  # 各中转源条目集合, 供新源镜像判定
    for s in fetch_list:
        is_relay = s.get("kind") == "relay"
        st = src_stat(hist, s["name"], s["url"], s["origin"],
                      s.get("src_status") or "manual") if is_relay else None
        if st is not None:
            st["status"] = s.get("src_status") or st["status"]
            if st.get("cooldown_until_round", 0) > round_no:
                print(f'[auto-src] {s["name"]} 冷却中(连续拉取失败), 本轮跳过')
                continue
        try:
            req = urllib.request.Request(s["url"], headers={"User-Agent": "bestcf-video/2.0"})
            cap = 4_000_000 if s["origin"] == "auto" else 16_000_000
            blob = urllib.request.urlopen(req, timeout=20).read(cap + 1)
            if len(blob) > cap:
                raise ValueError(f"文件超大>{cap}字节")
            got = parse(blob.decode("utf-8", "ignore"), s["name"], s.get("kind","ip"))
            for r in got:
                r["origin"] = s["origin"]; r["src_status"] = s.get("src_status", "")
            rows += got; ok += 1
            print(f'{s["name"]}: {len(got)} 条')
            if st is not None:
                st["rounds"] += 1; st["fetch_ok"] += 1
                st["fetch_fail_streak"] = 0; st["entries_last"] = len(got)
                st["last_round"] = round_no
                relay_entry_sets.append(
                    {f'{r["host"]}:{r["port"]}' for r in got if r.get("is_ip")})
        except Exception as e:
            print(f'{s["name"]}: 失败 {e}', file=sys.stderr)
            if st is not None:
                st["rounds"] += 1; st["fetch_fail_streak"] += 1
                st["last_round"] = round_no
                if s["origin"] == "manual" and st["fetch_fail_streak"] >= 24:
                    # 手工源永不删除; 连续失败约12小时才冷却24轮再重试
                    st["cooldown_until_round"] = round_no + 24
                    print(f'[auto-src] 手工源 {s["name"]} 连续失败'
                          f'{st["fetch_fail_streak"]}轮, 冷却24轮后重试')
    if not ok or not rows:
        print("全部数据源失败, 保留旧文件", file=sys.stderr); sys.exit(1)
    nets = cf_networks()
    # 自动发现新中转源(试用): 失败/限流/超时都只跳过, 不影响主名单
    try:
        known_urls = {s["url"] for s in fetch_list}
        known_repos = set()
        for s in fetch_list:
            m = re.search(r"raw\.githubusercontent\.com/([^/]+)/([^/]+)/", s["url"])
            if m:
                known_repos.add(f"{m.group(1)}/{m.group(2)}")
        known_repos |= {s.get("repo") for s in auto["sources"] if s.get("repo")}
        new_trials = discover_trial_sources(
            hist, auto, known_urls, known_repos, relay_entry_sets, nets,
            time.time() + DISCOVERY_DEADLINE_S)
        for t in new_trials:
            auto["sources"].append({"name": t["name"], "url": t["url"],
                                    "repo": t["repo"], "status": "trial",
                                    "added_round": round_no})
            st = src_stat(hist, t["name"], t["url"], "auto", "trial")
            st.update(rounds=1, fetch_ok=1, fetch_fail_streak=0,
                      entries_last=len(t["rows"]), last_round=round_no)
            rows += t["rows"]
    except Exception as e:
        print(f"[auto-src] 发现步骤异常({e}), 跳过, 主名单照常更新", file=sys.stderr)
    proxy_rows = [r for r in rows if r.get("kind") == "proxy" and not (r["is_ip"] and any(ipaddress.ip_address(r["host"]) in n for n in nets))]
    # 中转IP必须是第三方中转服务器: 非CF官方段才算, 混入官方段的丢弃
    relay_rows = [r for r in rows if r.get("kind") == "relay" and r["is_ip"]
                  and not any(ipaddress.ip_address(r["host"]) in n for n in nets)]
    rows = [r for r in rows if r.get("kind") not in ("proxy", "relay")]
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
    if picked:
        (ROOT / "ip/video.txt").write_text("\n".join(map(fmt, picked)) + "\n", encoding="utf-8")
    else:
        print("video榜本轮无通过者, 保留上一版", file=sys.stderr)
    unicom = [r for r in ips if r["isp"] in ("联通", "多线")][:30]
    (ROOT / "ip/unicom.txt").write_text("\n".join(map(fmt, unicom)) + "\n", encoding="utf-8")
    # CF榜复用combined阶段已实测通过的CF条目, 不够30再测未测过的候选。
    # 旧版对同一批CF紧接着重测25MB, 触发speed.cloudflare.com限流,
    # 2027-01-01凌晨120条只过1条, cf.txt只剩1条, panel的CF配额随之塌陷。
    ips_probed = [r for r in combined if r.get("kind") != "proxy"]
    if len(ips_probed) < 30:
        rest = [r for r in round_robin(ips, len(ips)) if not r.get("probed")]
        for i in range(0, len(rest), 60):
            if len(ips_probed) >= 30:
                break
            ips_probed += probe_all(rest[i:i+60], limit=60)
        ips_probed.sort(key=probe_key)
    print(f"CF候选池: 实测通过{len(ips_probed)}条")
    cfonly, cseen, cper = [], set(), {}
    for cap in (8, 30):
        for r in ips_probed:
            if len(cfonly) >= 30: break
            k = (r["host"], r["port"])
            if k in cseen or cper.get(r["source"], 0) >= cap: continue
            cfonly.append(r); cseen.add(k); cper[r["source"]] = cper.get(r["source"], 0) + 1
    cfonly.sort(key=probe_key)
    if cfonly:
        (ROOT / "ip/cf.txt").write_text("\n".join(map(fmt, cfonly)) + "\n", encoding="utf-8")
    else:
        print("cf榜本轮无通过者, 保留上一版", file=sys.stderr)
    # 反代候选按源轮转取样实测, 避免任一源挤占候选池;
    # 联通/亚洲源排前面优先进入候选池(国内线路更可能稳)
    def src_pri(r):
        if r["source"] in LOCAL_SRC_DISABLE: return 9
        return -local_src_w(r["source"])  # 本地快源优先进候选池
    proxy.sort(key=lambda r: (src_pri(r), -len(r["sources"])))
    proxy_probed = probe_all(round_robin(proxy, 240), limit=240)
    ppicked, pseen, pper = [], set(), {}
    for cap in (8, 16, 24, 80):
        for r in proxy_probed:
            if len(ppicked) >= 80: break
            k = (r["host"], r["port"])
            if k in pseen or pper.get(r["source"], 0) >= cap: continue
            ppicked.append(r); pseen.add(k); pper[r["source"]] = pper.get(r["source"], 0) + 1
    # 反代榜按实际测试带宽排名
    # 反代榜只留实测持续带宽 >=34Mbps(真Mbps, 约旧口径4MiB/s): 低带宽条目会被
    # 手机 leastPing 策略组按延迟选中, 重演前面快后面缓冲; 宁缺毋滥
    ppicked = [r for r in ppicked if (r.get("probe_speed") or 0) >= 34]
    ppicked.sort(key=probe_key)
    if ppicked:
        (ROOT / "ip/proxy.txt").write_text("\n".join(fmt(r, "反代优选") for r in ppicked) + "\n", encoding="utf-8")
    else:
        print("反代榜本轮无通过者, 保留上一版", file=sys.stderr)
    stable_picked = build_stable(ppicked)
    # 面板榜全部反代IP: 直接用反代池本轮25MB实测通过者, 无探针筛选排序
    panel_picked = build_panel(proxy_probed, stable_picked) or []
    for r in panel_picked:
        st = hist["sources"].get(r["source"])
        if st is not None:
            st["panel_picked"] += 1
    # 自动源升降级 + 上限淘汰 + 记账落盘(失败不影响已写好的名单)
    try:
        for s in auto["sources"]:
            st = hist["sources"].get(s["name"])
            if st is None:
                continue
            new_status = evaluate_source(st)
            if new_status != s.get("status"):
                print(f'[auto-src] {s["name"]}: {s.get("status")} -> {new_status} '
                      f'(轮{st["rounds"]} 拉取{_fetch_rate(st):.0%} '
                      f'实测{st["probe_pass"]}/{st["probed"]} 入选{st["panel_picked"]})')
                s["status"] = new_status
                if new_status == "disabled":
                    st["recheck_round"] = round_no + 96  # 约48小时后复查
            st["status"] = s["status"]
        enforce_auto_caps(auto, hist)
        save_source_state(hist, auto)
        counts = {}
        for s in auto["sources"]:
            counts[s.get("status")] = counts.get(s.get("status"), 0) + 1
        print(f"[auto-src] 第{round_no}轮记账完成: 自动源{counts} "
              f"已查仓库{len(hist['seen_repos'])}个")
    except Exception as e:
        print(f"[auto-src] 记账保存失败({e}), 名单已更新不受影响", file=sys.stderr)
    (ROOT / "domain/all.txt").write_text("\n".join(map(fmt, domains)) + "\n", encoding="utf-8")
    print(f"完成: IP {len(ips)} / 域名 {len(domains)} / video Top {len(picked)}")

if __name__ == "__main__":
    main()
