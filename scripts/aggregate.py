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
全部中转IP: 中转IP=非CF官方段的第三方中转服务器(香港/日本/新加坡等VPS把
443流量原样转进Cloudflare, 入口决定落地机房), 源取ym-cfip中转IP池十四源
口径(kind=relay), 不再混CF官方优选与普通反代榜条目; cf.txt/proxy.txt等
原榜保持不变。只收标准HTTPS端口(非常规端口在国内常被限速/干扰, runner
测不出), 排除主人联通线路实测失败的IP, 亚洲中转加权(长途美国源runner
快、国内未必), 再经广东探针筛选排名(见下)。
速度单位修正: 旧版算的是MiB/s却标mb/s(差8.39倍), 现统一真Mbps;
历史文件version<2时自动换算。探针必须完整下满25MB正文才算通过
(旧版下到100KB就算过, 提前断开的反而显得快)。
"""
import ipaddress, json, os, re, socket, ssl, statistics, sys, time, urllib.error, urllib.request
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


# ---- 面板榜: 全部中转IP 28条, edgetunnel自定义优选只填这一条链接 ----
PANEL_MAX = 28            # edgetunnel最多导入约30个, 留余量确保全部进来
PANEL_PORTS = {"443","8443","2053","2083","2087","2096"}  # 只收标准HTTPS端口
# 主人联通线路2026-12-31晚实测失败/无网/极慢, 面板榜排除(原榜/稳定榜保留观察)
PANEL_DENY = {"64.49.28.173:443", "129.146.46.164:443",
              "141.98.198.177:443", "107.149.184.240:8443"}

def panel_score(r):
    # 亚洲中转(港台日新韩)在国内线路通常比长途美国中转更稳, runner速度
    # 打折加权; 地区看源名与备注标注(来源标注, 最终由广东探针实测裁决)
    tag = r["source"] + " " + (r.get("remark") or "")
    w = 1.0
    if "联通" in tag:
        w = 1.6
    elif any(k in tag for k in ("HK","香港","TW","台湾","MO","澳门")):
        w = 1.5
    elif any(k in tag for k in ("JP","日本","SG","新加坡","KR","韩国","亚洲")):
        w = 1.35
    elif "家宽" in tag:
        w = 1.15
    # runner速度超过约250Mbps对视频已无区别, 封顶避免单轮峰值噪声主导排名
    return min(r.get("probe_speed") or 0, 250.0) * w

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

def build_panel(relay_cands, stable_picked):
    """全部中转IP 28条(硬配额, 不混CF优选/普通反代榜条目)。
    候选先经广东探针筛选排名: 严格层有效耗时<=1500ms, 不够时回填
    测得通但慢的(<=4000ms), 再不够放宽来源/网段上限; 无探针数据或
    本轮测不通的永不进panel。"""
    pool = sorted(relay_cands, key=lambda x: -panel_score(x))[:GP_POOL_RELAY - 8]
    # 上一轮中转条目/稳定榜成员若在本轮中转候选里, 给它留池位(粘性+历史);
    # 池外条目一律不回填, 保证28条全部来自中转源(不混反代榜条目)
    pool_keys = {f'{r["host"]}:{r["port"]}' for r in pool}
    relay_by_key = {f'{r["host"]}:{r["port"]}': r for r in relay_cands}
    refill_keys = [f'{r["host"]}:{r["port"]}'
                   for r in prev_panel_entries() + (stable_picked or [])]
    for k in refill_keys:
        if k not in pool_keys and k in relay_by_key and len(pool) < GP_POOL_RELAY:
            pool.append(relay_by_key[k]); pool_keys.add(k)
    for r in sorted(relay_cands, key=lambda x: -panel_score(x)):
        if len(pool) >= GP_POOL_RELAY:
            break
        k = f'{r["host"]}:{r["port"]}'
        if k not in pool_keys:
            pool.append(r); pool_keys.add(k)
    prev_pos = prev_panel_positions()
    hist_rounds = load_panel_history()
    gp_done, tier_label = globalping_cn(pool)
    if not tier_label:  # 本轮没测成: 用最近一轮同级历史探针数据, 标签如实沿用
        tier_label = next((r.get("probe_tier") for r in reversed(hist_rounds)
                           if r.get("probe_tier")), "联通探针")
    apply_cn_history(pool, hist_rounds, tier=tier_label)
    for r in pool:
        r["sticky"] = sticky_bonus(prev_pos.get(f'{r["host"]}:{r["port"]}'))
    if gp_done:  # 本轮国内结果入历史, 供下几轮多轮排名(workflow提交ip目录)
        entries = {f'{r["host"]}:{r["port"]}': {"cn_ms": r.get("cn_ms"),
                                                "cn_ok": r.get("cn_ok", 0)}
                   for r in pool if "cn_ok" in r}
        hist_rounds.append({"ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "probe_tier": tier_label, "entries": entries})
        (ROOT / "ip/panel-history.json").write_text(
            json.dumps({"version": 1, "rounds": hist_rounds[-PANEL_HIST_KEEP:]},
                       ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")
    ranked = sorted(pool, key=lambda x: -panel_rank_score(x))
    # 稳定成员只保留标签, 不再优先排前: 顺序完全由广东探针+带宽决定,
    # 保证单选第1条就是广东视角最优
    stable_keys = {f'{r["host"]}:{r["port"]}' for r in (stable_picked or [])}
    picked, seen, per_source, per_24 = [], set(), {}, {}
    def try_add(r, cap_source, cap_24):
        k = f'{r["host"]}:{r["port"]}'
        if k in seen or k in PANEL_DENY or r["port"] not in PANEL_PORTS:
            return
        net24 = ".".join(r["host"].split(".")[:3]) if IPV4.match(r["host"]) else r["host"]
        if per_source.get(r["source"],0) >= cap_source or per_24.get(net24,0) >= cap_24:
            return
        seen.add(k); picked.append((r, k in stable_keys))
        per_source[r["source"]] = per_source.get(r["source"],0)+1
        per_24[net24] = per_24.get(net24,0)+1
    # 三层回填, 全部要求有广东探针数据且测得通(本轮测不通直接排除,
    # 无探针数据不进panel): 严格<=1500ms -> 同耗时放宽多样性上限 ->
    # 测通但慢<=4000ms(先放宽上限再放宽耗时, 尽量28条都在严格层)
    for max_ms, cap_source, cap_24 in ((GP_MAX_MS, 3, 2),
                                       (GP_MAX_MS, 6, 4),
                                       (GP_BACKFILL_MS, 6, 4)):
        for r in ranked:
            if len(picked) >= PANEL_MAX: break
            eff = r.get("cn_eff") or r.get("cn_ms")
            if not eff or eff > max_ms or r.get("cn_ok", 1) == 0:
                continue
            try_add(r, cap_source, cap_24)
        if len(picked) >= PANEL_MAX:
            break
    if len(picked) < PANEL_MAX:
        print(f"面板榜中转配额不足: {len(picked)}/{PANEL_MAX}"
              f"({tier_label}测通条目不够, 不用无探针条目凑数)", file=sys.stderr)
    def cn_tag(r):
        ms = r.get("cn_eff") or r.get("cn_ms")  # 多轮有效耗时, 标签如实写探针级别
        return f' | {tier_label}{ms}ms' if ms else ""
    picked.sort(key=lambda x: -panel_rank_score(x[0]))  # 回填层不打乱名次
    lines = []
    for r, stable in picked:
        sp = min(r["repeat_speeds"]) if stable and r.get("repeat_speeds") else r["probe_speed"]
        tag = " | 稳定" if stable else ""
        lines.append(f'{r["host"]}:{r["port"]}#中转优选-面板{tag} | 实测{sp}mb/s{cn_tag(r)} | {r["source"]}')
    out = ROOT / "ip/panel.txt"
    if len(lines) < PANEL_MAX // 2 and out.exists() and out.read_text(encoding="utf-8").strip():
        print("面板榜本轮探针通过太少, 保留上一版不清空", file=sys.stderr)
        return
    out.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    vals = [r.get("cn_eff") or r.get("cn_ms") for r, _ in picked]
    vals = [v for v in vals if v]
    rng = f"{min(vals)}-{max(vals)}ms" if vals else "无"
    srcs = {}
    for r, _ in picked:
        srcs[r["source"]] = srcs.get(r["source"], 0) + 1
    print(f"面板榜完成: {len(lines)} 条全中转 {tier_label}{rng} "
          f"来源{srcs} -> ip/panel.txt")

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
        if "联通" in r["source"]: return 0
        if any(k in r["source"] for k in ("JP","SG","HK","KR","TW","亚洲","家宽")): return 1
        return 2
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
    # 面板榜全部中转IP: 中转源按源轮转取样实测(亚洲中转源优先进池),
    # 与反代池重叠的条目复用同轮探针缓存, 不重复下载
    relay = sorted(dedupe(relay_rows), key=sort_key)
    relay.sort(key=lambda r: (src_pri(r), -len(r["sources"])))
    relay_probed = probe_all(round_robin(relay, 200), limit=200)
    relay_cands = [r for r in relay_probed
                   if r["port"] in PANEL_PORTS
                   and f'{r["host"]}:{r["port"]}' not in PANEL_DENY]
    relay_cands.sort(key=lambda x: -panel_score(x))
    print(f"中转候选池: 源条目{len(relay)} 实测通过{len(relay_probed)} "
          f"标准端口{len(relay_cands)}")
    build_panel(relay_cands, stable_picked)
    (ROOT / "domain/all.txt").write_text("\n".join(map(fmt, domains)) + "\n", encoding="utf-8")
    print(f"完成: IP {len(ips)} / 域名 {len(domains)} / video Top {len(picked)}")

if __name__ == "__main__":
    main()
