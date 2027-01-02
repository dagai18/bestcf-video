#!/usr/bin/env python3
"""Fetch dated nominations. Only the Windows probe can qualify an entry."""
import argparse
import html
import ipaddress
import json
import os
import re
import sys
import tempfile
import time
import unittest
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CFG = json.loads((ROOT / "sources.json").read_text(encoding="utf-8-sig"))
P = CFG["policy"]
PIN = tuple(ipaddress.IPv4Network(x) for x in CFG["pinned_ipv4"])
TAGS = ("wet", "hub", "template", "worker")
FILES = ("ip/fresh.txt", "ip/panel.txt", "ip/video.txt", "ip/cf.txt", "ip/proxy.txt",
         "ip/all.txt", "ip/unicom.txt", "ip/proxy-stable.txt", "domain/all.txt")
HIST, QUEUE = "ip/fresh-history.json", "ip/candidates.json"
TTL = P["valid_hours"] * 3600
UA = "bestcf-video/2 (+https://github.com/dagai18/bestcf-video)"


def valid_ip(ip, nets=PIN):
    try:
        addr = ipaddress.IPv4Address(ip)
        return str(addr) == ip and addr.is_global and any(addr in n for n in PIN) and any(addr in n for n in nets)
    except (ValueError, TypeError):
        return False


def fetch(url, limit=1200000, timeout=12):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Cache-Control": "no-cache"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        b = resp.read(limit + 1)
        if resp.status != 200 or not resp.url.startswith("https://") or len(b) > limit:
            raise ValueError("invalid HTTPS response")
        return b.decode("utf-8-sig")


def networks(get=fetch):
    nets = tuple(ipaddress.IPv4Network(s.strip()) for s in get(CFG["ranges_url"]).splitlines() if s.strip())
    if len(set(nets)) < 10 or any(n.prefixlen < 12 for n in nets):
        raise ValueError("unexpected ips-v4")
    return nets


def fresh(src, ts, now):
    return type(ts) is int and -180 <= now - ts <= 60 * CFG[src]["max_age_minutes"]


def parse_wet(text):
    tz = timezone(timedelta(hours=CFG["wet"]["timezone_offset"]))
    for row in re.findall(r"(?is)<tr\b[^>]*>(.*?)</tr>", text):
        cells = {k: html.unescape(re.sub(r"<[^>]*>", "", v)).strip()
                 for k, v in re.findall(r"""(?is)<td\b[^>]*?data-label=['"]([^'"]+)['"][^>]*>(.*?)</td>""", row)}
        if cells.get("线路名称") == "联通":
            try:
                dt = datetime.strptime(cells["更新时间"], "%Y-%m-%d %H:%M:%S")
                yield cells["优选地址"], int(dt.replace(tzinfo=tz).timestamp())
            except (KeyError, ValueError):
                continue


def parse_hub(text):
    data = json.loads(text)
    for pool in data["pools"]:
        if pool.get("isp") == "unicom" and pool.get("family") == 4 and pool.get("published") is True:
            for item in pool["ips"]:
                yield item["ip"], data["updated_at"]


def collect(now, nets, get=fetch):
    def source(src):
        try:
            parser = parse_hub if src == "hub" else parse_wet
            rows = list(parser(get(CFG[src]["url"])))
            entries = sorted({(ip, ts) for ip, ts in rows if valid_ip(ip, nets) and fresh(src, ts, now)})
            newest = max((ts for _, ts in rows if type(ts) is int), default=0)
            stamp = time.strftime("%Y-%m-%d %H:%M:%SZ", time.gmtime(newest)) if newest else "missing"
            print(f"{src} rows={len(rows)} eligible={len(entries)} latest={stamp}")
            return [{"ip": ip, "src": src, "at": ts} for ip, ts in entries]
        except Exception as exc:
            print(f"::warning::source {src} unavailable ({type(exc).__name__})")
            return []

    pool = {}
    with ThreadPoolExecutor(2) as ex:
        for group in ex.map(source, ("wet", "hub")):
            for item in group:
                pool.setdefault(item["ip"], item)
    return list(pool.values())[:60]


def blank():
    return {"version": 2, "seen": 0, "profile": "", "records": {}, "order": [],
            "challenger": "", "started": False}


def integer(n, low, high):
    return type(n) is int and low <= n <= high


def quality(row):
    # Worst cold start, worst complete block, worst read pause, warm block.
    if row.get("passes") != 2 or type(row.get("passes")) is not int:
        return None
    keys = ("start", "block", "gap", "warm")
    caps = [P["max_" + k + "_ms"] for k in keys]
    if any(not integer(row.get(k), 1, limit) for k, limit in zip(keys, caps)):
        return None
    if row["warm"] > row["block"] or row["gap"] > row["block"]:
        return None
    parts = [row[k] / limit for k, limit in zip(keys, caps)]
    return round(100 - sum(w * x for w, x in zip((32, 16, 30, 22), parts)), 2)


def ingest(h, report, now, nets):
    if (not isinstance(report, dict) or report.get("v") != 2
            or not integer(report.get("at"), now - 3600, now + 180)
            or not re.fullmatch(r"[0-9a-f]{12}", str(report.get("profile", "")))
            or not isinstance(report.get("items"), list)
            or not 1 <= len(report["items"]) <= P["max_candidates"]):
        raise ValueError("invalid or expired local report")
    ts = report["at"]
    validated = {}
    for row in report["items"]:
        if not isinstance(row, dict):
            raise ValueError("malformed observation")
        ip, src = row.get("ip"), row.get("src")
        if not valid_ip(ip, nets) or src not in TAGS or ip in validated:
            raise ValueError("invalid or duplicate candidate")
        validated[ip] = (src, quality(row))
    if ts <= h["seen"]:
        print("duplicate/older local report ignored")
        return False
    if report["profile"] != h["profile"]:
        started = h["started"]
        h.update(blank())
        h.update(profile=report["profile"], started=started)
    h["seen"] = ts
    records = h["records"]
    for ip, (src, q) in validated.items():
        if q is None:
            records.pop(ip, None)
            continue
        old = records.get(ip, {})
        if ts - old.get("at", 0) > TTL:
            old = {}
        records[ip] = {"src": old.get("src", src), "at": ts, "n": min(old.get("n", 0)+1, 12),
                       "ema": round(0.62*q + 0.38*old.get("ema", q), 2)}
        h["started"] = True
    print("report tested=%d qualified=%d" % (len(validated), sum(q is not None for _, q in validated.values())))
    return True


def rank(h, now, nets, new):
    rec = h["records"] = {ip: v for ip, v in h["records"].items()
                          if valid_ip(ip, nets) and -180 <= now-v["at"] <= TTL and v["src"] in TAGS}
    # Keep EMA for other addresses, but never promote a stale reserve.
    active = [ip for ip, r in rec.items() if r["at"] == h["seen"]]
    last = h["order"][0] if h["order"] else None
    if not active:
        h.update(order=[], challenger="")
        return []
    def score(ip):
        r = rec[ip]
        return r["ema"] + min(4, r["n"]-1)

    ranked = sorted(active, key=lambda ip: (-score(ip), ip))
    top = ranked[0]
    if last in active:
        top = last
        if new:
            best = ranked[0]
            stronger = (best != last and rec[best]["at"] == h["seen"]
                        and score(best) >= score(last) + P["switch_margin"])
            if stronger and h["challenger"] == best:
                top = best
                h["challenger"] = ""
            else:
                h["challenger"] = best if stronger else ""
    else:
        h["challenger"] = ""
    result = [top]
    # One /24 per published node. Prefer a distinct /16 and source for #2.
    while len(result) < P["max_nodes"]:
        rest = [ip for ip in ranked if all(ip.rsplit(".", 1)[0] != x.rsplit(".", 1)[0] for x in result)]
        if not rest:
            break
        def diversity(ip):
            group = ip.split(".")[:2]
            diff = all(group != x.split(".")[:2] for x in result)
            other = all(rec[ip]["src"] != rec[x]["src"] for x in result)
            return (int(diff) + int(other), diff, score(ip))
        result.append(max(rest, key=diversity))
    h["order"] = result
    return result


def render(h):
    return "".join(f"{ip}:443#CFv4-{CFG[h['records'][ip]['src']]['label']}-本机双测-{ip}\n" for ip in h["order"])


def save(path, s):
    if path.exists() and path.read_bytes() == s.encode("utf-8"):
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(s.encode("utf-8"))
    try:
        os.replace(f.name, path)
    finally:
        Path(f.name).unlink(missing_ok=True)


def dumps(x):
    return json.dumps(x, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def read(root, name, default):
    path = root / name
    return json.loads(path.read_text(encoding="utf-8-sig")) if path.exists() else default


def verify(root, now):
    h = read(root, HIST, blank())
    if h.get("version") != 2 or not h.get("started"):
        print("WAITING_LOCAL | legacy lists untouched, no v2 recommendation")
        return
    order = h["order"]
    if (len(order) > P["max_nodes"] or len({ip.rsplit(".", 1)[0] for ip in order}) != len(order)
            or any(not valid_ip(ip) or h["records"][ip]["at"] != h["seen"]
                   or not -180 <= now-h["records"][ip]["at"] <= TTL for ip in order)):
        raise ValueError("invalid publication state")
    for name in FILES:
        if (root/name).read_text(encoding="utf-8") != render(h):
            raise ValueError("inconsistent output " + name)
    print(f"verified paths={len(FILES)} nodes={len(order)}")


def run(root, now, report=None, dry=False, get=fetch, scheduled=False):
    h = read(root, HIST, blank())
    if h.get("version") == 1:
        h = blank()
    if h.get("version") != 2:
        raise ValueError("unknown history version")
    queue = read(root, QUEUE, {})
    recent = 0 <= now - queue.get("at", 0) < 20*60
    # Even a duplicate trigger must enforce expiry and ingest a pending observation.
    if recent and (scheduled or report):
        nets = tuple(ipaddress.IPv4Network(n) for n in queue["ranges"] if n in CFG["pinned_ipv4"])
        if len(nets) < 10:
            raise ValueError("invalid cached ranges")
        print("using recent source snapshot")
    else:
        try:
            nets = tuple(n for n in networks(get) if n in PIN)
            if len(nets) < 10:
                raise ValueError("insufficient overlap with pinned ranges")
        except Exception as exc:
            print(f"::warning::ips-v4 unavailable ({type(exc).__name__}), pinned ranges only")
            nets = PIN
        rows = collect(now, nets, get)
        if rows:
            queue = {"at": now, "ranges": [str(n) for n in nets], "items": rows}
        else:
            print("::warning::no new public candidates; previous queue dates unchanged")
    new = ingest(h, report, now, nets) if report else False
    order = rank(h, now, nets, new)
    active = sum(r["at"] == h["seen"] for r in h["records"].values())
    print(f"queue={len(queue.get('items', []))} valid={active} publish={len(order)}")
    if not h["started"]:
        print("WAITING_LOCAL | legacy lists untouched, no v2 recommendation")
    elif not order:
        print("::warning::NO_VALID_NODES | no stale or untested fallback")
    else:
        print(render(h).strip())
    if dry:
        print("dry-run: no writes")
        return
    if queue:
        save(root / QUEUE, dumps(queue))
    if h["started"]:
        for path in FILES:
            save(root / path, render(h))
    if h["seen"] or h["started"]:
        save(root / HIST, dumps(h))
    verify(root, now)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        suite = unittest.defaultTestLoader.discover(str(ROOT / "scripts"), pattern="test_*.py")
        result = unittest.TextTestRunner(verbosity=1).run(suite)
        if not result.wasSuccessful() or not result.testsRun:
            raise SystemExit(1)
        print("self-test ok")
        return
    now = int(time.time())
    if args.verify:
        verify(ROOT, now)
        return
    msg = os.environ.get("LOCAL_REPORT", "")
    if len(msg) > 5000:
        raise ValueError("oversized local report")
    run(ROOT, now, json.loads(msg) if msg else None, args.dry_run,
        scheduled=os.environ.get("GITHUB_ACTIONS") == "true")


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    main()
