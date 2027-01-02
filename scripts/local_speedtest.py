#!/usr/bin/env python3
"""Local only. Keep the node and GitHub credentials off the public runner."""
import argparse
import base64
import copy
import http.client
import json
import os
import random
import re
import secrets
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from contextlib import contextmanager
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

import aggregate as a

API = "https://api.github.com/repos/dagai18/bestcf-video"
BLOCK = 512 * 1024
TLS = ssl.create_default_context()
TLS.set_alpn_protocols(["http/1.1"])
WIN_FLAGS = getattr(subprocess, "CREATE_NO_WINDOW", 0)


class ProbeError(Exception):
    """Only constant, sanitized messages may be printed."""


def parse_node(link):
    u = urllib.parse.urlsplit(link.strip())
    q = dict(urllib.parse.parse_qsl(u.query, keep_blank_values=True))
    if u.scheme not in ("vless", "trojan") or not u.hostname or not u.username or u.password:
        raise ProbeError("需单条 VLESS 或 Trojan 分享链接")
    if q.get("security") != "tls" or q.get("encryption", "none") != "none" or q.get("flow"):
        raise ProbeError("只支持 edgetunnel 的普通 TLS 节点")
    if any(q.get(key) not in (None, "", "0", "false") for key in
           ("allowInsecure", "insecure", "ech", "fragment", "pinSHA256", "pqv", "tlsFragment")):
        raise ProbeError("不接受跳过证书校验、ECH、固定证书或特殊分片")
    net = q.get("type", "ws")
    host = q.get("authority" if net == "grpc" else "host", "").strip().lower()
    sni = q.get("sni", "").strip().lower()
    if host != sni or not re.fullmatch(r"(?:[a-z0-9-]+\.)+[a-z]{2,63}", sni):
        raise ProbeError("请核对 Worker 的 SNI 和 Host 或 authority，应为同一域名")
    tls = {"serverName": sni, "allowInsecure": False}
    if q.get("fp"):
        tls["fingerprint"] = q["fp"]
    if q.get("alpn"):
        tls["alpn"] = [x.strip() for x in q["alpn"].split(",")]
    stream = {"network": net, "security": "tls", "tlsSettings": tls}
    path = q.get("path") or "/"
    if net == "ws":
        stream["wsSettings"] = {"host": host, "path": path}
    elif net == "grpc":
        stream["grpcSettings"] = {"authority": host, "serviceName": q.get("serviceName", ""),
                                  "multiMode": q.get("mode") == "multi"}
    elif net == "xhttp":
        extra = json.loads(q.get("extra") or "{}")
        allowed = {"xPaddingObfsMode", "xPaddingMethod", "xPaddingPlacement", "xPaddingHeader", "xPaddingKey", "xmux"}
        if not isinstance(extra, dict) or set(extra) - allowed:
            raise ProbeError("无法忠实复现此 XHTTP 配置")
        stream["xhttpSettings"] = {"host": host, "path": path, "mode": q.get("mode", "auto"), "extra": extra}
    else:
        raise ProbeError("支持 WS、gRPC 或 XHTTP")
    key = urllib.parse.unquote(u.username)
    if u.scheme == "vless":
        node = {"vnext": [{"address": u.hostname, "port": 443,
                           "users": [{"id": str(uuid.UUID(key)), "encryption": "none"}]}]}
    else:
        node = {"servers": [{"address": u.hostname, "port": 443, "password": key}]}
    return {"protocol": u.scheme, "streamSettings": stream, "settings": node}, u.hostname, host


def build(outbound, ip, port, password):
    if not a.valid_ip(ip):
        raise ProbeError("不接受 CF 网段外地址")
    out = copy.deepcopy(outbound)
    next(iter(out["settings"].values()))[0]["address"] = ip
    inbound = {"listen": "127.0.0.1", "port": port, "protocol": "http",
               "settings": {"accounts": [{"user": "probe", "pass": password}]}}
    return {"log": {"loglevel": "none"}, "inbounds": [inbound], "outbounds": [out]}


def payload(config):
    return json.dumps(config, ensure_ascii=False).encode("utf-8")


def check_core(exe, out):
    config = build(out, "104.16.1.1", 38001, "test")
    r = subprocess.run([exe, "run", "-test", "-c", "stdin:"], input=payload(config),
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       timeout=12, creationflags=WIN_FLAGS)
    if r.returncode:
        raise ProbeError("Xray 配置检查失败，检查核心版本与传输参数")


@contextmanager
def start_core(exe, out, ip):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    pw = secrets.token_hex(16)
    conf = build(out, ip, port, pw)
    proc = subprocess.Popen([exe, "run", "-c", "stdin:"], stdin=subprocess.PIPE,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=WIN_FLAGS)
    try:
        proc.stdin.write(payload(conf))
        proc.stdin.close()
        for _ in range(70):
            if proc.poll() is not None:
                raise ProbeError("核心退出")
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.12):
                    pass
            except OSError:
                time.sleep(0.06)
                continue
            yield port, pw
            return
        raise ProbeError("核心启动超时")
    finally:
        if proc.poll() is None:
            proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def tunnel(proxy, host):
    port, password = proxy
    conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=5, context=TLS)
    auth = base64.b64encode(("probe:" + password).encode()).decode()
    conn.set_tunnel(host, 443, {"Proxy-Authorization": "Basic " + auth})
    return conn


def millis(t0):
    return max(1, round((time.monotonic() - t0) * 1000))


def youtube(proxy):
    conn = tunnel(proxy, "www.youtube.com")
    try:
        t = time.monotonic()
        conn.request("GET", "/generate_204", headers={"Host": "www.youtube.com", "User-Agent": "Mozilla/5.0"})
        r = conn.getresponse()
        if r.status != 204:
            raise ProbeError("YouTube HTTP " + str(r.status))
        return millis(t)
    finally:
        conn.close()


def block(conn, offset):
    t0 = time.monotonic()
    end = offset + BLOCK - 1
    headers = {"Host": "dl.google.com", "Range": f"bytes={offset}-{end}",
               "Accept-Encoding": "identity", "User-Agent": "bestcf-video/2"}
    conn.request("GET", "/android/repository/platform-tools-latest-windows.zip", headers=headers)
    r = conn.getresponse()
    if r.status != 206 or not re.fullmatch(fr"bytes {offset}-{end}/\d+", r.getheader("Content-Range", "")):
        raise ProbeError("分段 HTTP " + str(r.status))
    if r.getheader("Content-Length") != str(BLOCK):
        raise ProbeError("分段长度异常")
    last = time.monotonic()
    size, gap = 0, 1
    while size < BLOCK:
        buf = r.read1(min(32768, BLOCK-size))
        gap = max(gap, millis(last))
        last = time.monotonic()
        if not buf or millis(t0) > 6000:
            raise ProbeError("分段截断或超时")
        size += len(buf)
    r.close()
    return millis(t0), gap


def sample(exe, out, ip, stage):
    with start_core(exe, out, ip) as proxy:
        cold = youtube(proxy)
        if cold > a.P["max_start_ms"]:
            raise ProbeError("冷启动慢")
        conn = tunnel(proxy, "dl.google.com")
        try:
            offset = secrets.randbelow(8) * BLOCK
            b, g = block(conn, offset)
            w = 1
            if stage == 2:
                # Space several requests over time and keep the worst observation.
                for i, delay in enumerate((0.35, 2.5, 2.5, 2.5), 1):
                    time.sleep(delay)
                    warm, g2 = block(conn, offset + i*BLOCK)
                    w, b, g = max(w, warm), max(b, warm), max(g, g2)
                    if w > a.P["max_warm_ms"] or g > a.P["max_gap_ms"]:
                        raise ProbeError("持续分段超限")
            return {"start": cold, "block": b, "gap": g, "warm": w}
        finally:
            conn.close()


def measure(exe, out, entries, log=print, test=sample, pause=time.sleep):
    results = {ip: {"ip": ip, "src": src, "passes": 0} for ip, src in entries}
    for stage in (1, 2):
        if stage == 2:
            if not any(x["passes"] == 1 for x in results.values()):
                break
            pause(4)
        for ip, row in results.items():
            if row["passes"] != stage - 1:
                continue
            try:
                metrics = test(exe, out, ip, stage)
                for k, val in metrics.items():
                    row[k] = max(val, row.get(k, 0))
                if a.quality(dict(row, passes=2)) is None:
                    raise ProbeError("分段或停顿超限")
                row["passes"] = stage
                log(f"{ip} 第{stage}次通过 " + " ".join(f"{k}={v}ms" for k, v in metrics.items()
                                                  if k != "warm" or stage == 2))
            except Exception as e:
                reason = str(e) if isinstance(e, ProbeError) else type(e).__name__
                log(f"{ip} 第{stage}次失败 {reason}")
    return list(results.values())


def public(name):
    req = urllib.request.Request(API + "/contents/" + name + "?ref=main",
                                 headers={"Accept": "application/vnd.github.raw+json", "User-Agent": a.UA})
    with urllib.request.urlopen(req, timeout=12) as resp:
        return json.loads(resp.read(150000))


def addresses(host):
    try:
        return sorted({r[4][0] for r in socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)
                       if a.valid_ip(r[4][0])})
    except OSError:
        return []


def choose(now, queue, previous, original, worker, resolve=addresses):
    # Every managed source (seed/backup/discovered) may nominate candidates;
    # the local double test, not the source, decides the ranking.
    groups = {}
    for item in queue.get("items", []):
        src = item.get("src")
        if (isinstance(src, str) and src not in ("template", "worker")
                and a.fresh(src, item.get("at"), now) and a.valid_ip(item.get("ip"))):
            groups.setdefault(src, []).append(item["ip"])
    groups["template"] = resolve(original)
    groups["worker"] = resolve(worker)
    rng = random.Random(now // 1800)
    for group in groups.values():
        rng.shuffle(group)
    chosen = {}
    for item in previous[:a.P["max_nodes"]]:
        if isinstance(item.get("src"), str) and a.valid_ip(item.get("ip")):
            chosen[item["ip"]] = item["src"]
    while len(chosen) < a.P["max_candidates"] and any(groups.values()):
        for src, pool in groups.items():
            while pool:
                ip = pool.pop()
                if a.valid_ip(ip) and ip not in chosen:
                    chosen[ip] = src
                    break
            if len(chosen) == a.P["max_candidates"]:
                break
    return list(chosen.items())


def candidates(now, original, worker, log):
    try:
        q = public(a.QUEUE)
        if not any(a.fresh(x["src"], x["at"], now) for x in q["items"]):
            raise ValueError()
    except Exception:
        log("公开候选队列缺失或过期，直接读取联通候选源")
        q = {"items": a.collect(now, a.PIN)}
    previous = []
    try:
        h = public(a.HIST)
        if h.get("version") == 2:
            previous = [dict(ip=ip, src=h["records"][ip]["src"]) for ip in h["order"]]
    except Exception:
        log("暂时无法读取上轮前四名")
    return choose(now, q, previous, original, worker)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def dispatch(token, report):
    body = {"ref": "main", "inputs": {"report": json.dumps(report, separators=(",", ":"))}}
    req = urllib.request.Request(API + "/actions/workflows/update.yml/dispatches", data=payload(body),
                                 headers={"User-Agent": a.UA, "Authorization": "Bearer " + token,
                                          "Accept": "application/vnd.github+json", "Content-Type": "application/json"})
    try:
        with urllib.request.build_opener(NoRedirect).open(req, timeout=18) as r:
            if not 200 <= r.status < 300:
                raise ProbeError("GitHub 未接受报告")
    except urllib.error.HTTPError as e:
        raise ProbeError(f"GitHub HTTP {e.code}，请检查工作流版本及单仓库 Actions 读写权限") from None


def tun_running(exe):
    # Refuse a known v2rayN TUN loop. Other VPN software cannot be ruled out.
    path = Path(exe).resolve().parents[2] / "guiConfigs" / "guiNConfig.json" if len(Path(exe).resolve().parents) > 2 else None
    if path and path.exists():
        return bool(json.loads(path.read_text(encoding="utf-8-sig")).get("TunModeItem", {}).get("EnableTun"))
    return False


def once(settings, send=False, log=print):
    exe = settings["exe"]
    if tun_running(exe):
        raise ProbeError("检测到 v2rayN TUN 已启用，本轮暂停，避免重复走代理")
    out, addr, host = parse_node(settings["node"])
    check_core(exe, out)
    now = int(time.time())
    entries = candidates(now, addr, host, log)
    if not entries:
        raise ProbeError("没有候选地址，本轮不提交")
    log(f"候选 {len(entries)} 个，分两轮串行测试")
    rows = measure(exe, out, entries, log)
    passed = [r for r in rows if a.quality(r) is not None]
    log(f"双测合格 {len(passed)}/{len(rows)}")
    if send:
        if tun_running(exe) or time.time() - now > 1200:
            raise ProbeError("路由状态变化或本轮耗时过长，已取消提交")
        report = {"v": 2, "at": int(time.time()), "profile": settings["profile"], "items": rows}
        dispatch(settings["token"], report)
        log("GitHub 已接收报告，发布结果以 Actions 日志为准")
    else:
        log("仅预览，未提交")
    return passed


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--check-core", metavar="XRAY")
    p.add_argument("--preview", metavar="XRAY")
    args = p.parse_args()
    if args.check_core:
        for net in ("ws", "grpc", "xhttp"):
            for proto in ("vless", "trojan"):
                link = (proto + "://00000000-0000-4000-8000-000000000001@192.0.2.1:443?"
                        "security=tls&sni=example.org&host=example.org&authority=example.org&fp=chrome&type=" + net)
                out = parse_node(link)[0]
                check_core(args.check_core, out)
        print("Xray config ok (6 synthetic templates, offline)")
    elif args.preview:
        from getpass import getpass
        once({"exe": args.preview, "node": getpass("粘贴一条自有节点，输入不回显：")})
    else:
        p.print_help()


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print(str(e) if isinstance(e, ProbeError) else type(e).__name__)
        sys.exit(1)
