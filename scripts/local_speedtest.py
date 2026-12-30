#!/usr/bin/env python3
"""在你自己的宽带上实测优选 IP 的真实下载带宽, 输出视频优先排名。
串行测速(并行会抢带宽失真)。纯标准库, Windows/macOS/Linux 均可。
用法: python local_speedtest.py --input ip/all.txt --top 30 --out ip/video-local.txt
原理: TLS 连到候选 IP(SNI=speed.cloudflare.com), 下载 Cloudflare 测速文件计时。
"""
import argparse, re, socket, ssl, statistics, time
from pathlib import Path

LINE = re.compile(r"^\s*(\d{1,3}(?:\.\d{1,3}){3}):(\d{2,5})")

def tcp_latency(ip, port, tries=3):
    ts = []
    for _ in range(tries):
        t0 = time.perf_counter()
        try:
            with socket.create_connection((ip, port), timeout=3):
                ts.append((time.perf_counter() - t0) * 1000)
        except OSError:
            pass
    return statistics.median(ts) if ts else None

def download_mbps(ip, port, seconds=8, total=50_000_000):
    ctx = ssl.create_default_context()
    raw = socket.create_connection((ip, port), timeout=5)
    tls = ctx.wrap_socket(raw, server_hostname="speed.cloudflare.com")
    tls.sendall(f"GET /__down?bytes={total} HTTP/1.1\r\nHost: speed.cloudflare.com\r\n"
                "User-Agent: bestcf-video\r\nConnection: close\r\n\r\n".encode())
    got, t0, header_done = 0, time.perf_counter(), False
    buf = b""
    tls.settimeout(5)
    while time.perf_counter() - t0 < seconds:
        try:
            chunk = tls.recv(65536)
        except OSError:
            break
        if not chunk:
            break
        if not header_done:
            buf += chunk
            if b"\r\n\r\n" in buf:
                header_done = True
                got += len(buf.split(b"\r\n\r\n", 1)[1])
            continue
        got += len(chunk)
    dt = time.perf_counter() - t0
    tls.close()
    return (got * 8 / dt / 1e6) if dt > 0.5 and got > 100_000 else 0.0  # Mbps

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", default="ip/all.txt")
    ap.add_argument("--top", type=int, default=30, help="测速候选数(取文件前 N 个)")
    ap.add_argument("--seconds", type=float, default=8)
    ap.add_argument("--out", default="ip/video-local.txt")
    a = ap.parse_args()
    cands = []
    for line in Path(a.input).read_text(encoding="utf-8", errors="ignore").splitlines():
        m = LINE.match(line)
        if m and (m.group(1), int(m.group(2))) not in cands:
            cands.append((m.group(1), int(m.group(2))))
    cands = cands[:a.top]
    print(f"候选 {len(cands)} 个, 串行测速中(晚高峰测最准)…")
    results = []
    for ip, port in cands:
        lat = tcp_latency(ip, port)
        if lat is None:
            print(f"{ip}:{port} 不通, 跳过"); continue
        try:
            mbps = download_mbps(ip, port, a.seconds)
        except Exception as e:
            print(f"{ip}:{port} 测速失败 {e}"); continue
        print(f"{ip}:{port}  延迟 {lat:.0f}ms  带宽 {mbps:.1f} Mbps")
        results.append((mbps, lat, ip, port))
    results.sort(key=lambda x: (-x[0], x[1]))
    lines = [f"{ip}:{port}#本地实测 | {lat:.0f}ms | {mbps:.1f}Mbps"
             for mbps, lat, ip, port in results if mbps > 0]
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"\n已写入 {a.out} ({len(lines)} 条), 前 3 名填进订阅优选 IP 即可。")
    print("参考: 25Mbps≈4K流畅, 10Mbps≈1080p流畅, <5Mbps 容易缓冲。")

if __name__ == "__main__":
    main()
