#!/usr/bin/env python3
"""Hybrid publisher.

Local Windows probe results (fresh, <=12h) rank first (max 4), followed
by cloud-checked backup entries (remark 云端备份) filling the list to
max 8, so a single local winner dying never leaves the user with no
alternative.  Without a fresh local pass, a cloud list is published
from dated Unicom candidate pools
after a TLS + /cdn-cgi/trace liveness gate on the runner.  The cloud list
never ranks by runner latency/speed and never replaces a known local
failure batch.  A previously published list is never cleared: if every
source/check fails, the last list stays.

Sources are managed, not fixed: seed sources (WeTest/CFHub), vetted
backup sources and auto-discovered sources go through health tracking,
trial caps, mirror detection, promotion/demotion and cooldowns, with
state persisted in ip/source-state.json.
"""
import argparse
import hashlib
import html
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import tempfile
import time
import unittest
import urllib.parse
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
HIST, QUEUE, SRC_STATE = "ip/fresh-history.json", "ip/candidates.json", "ip/source-state.json"
TTL = P["valid_hours"] * 3600
UA = "bestcf-video/3 (+https://github.com/dagai18/bestcf-video)"
ALLOWED_HOSTS = {"www.wetest.vip", "cfhub.1molchuan.top", "www.cloudflare.com",
                 "bestcf.tools12345.com", "raw.githubusercontent.com", "api.github.com"}
TIER_SCORE = {"seed": 30, "active": 24, "trial": 10}


def valid_ip(ip, nets=PIN):
    try:
        addr = ipaddress.IPv4Address(ip)
        return str(addr) == ip and addr.is_global and any(addr in n for n in PIN) and any(addr in n for n in nets)
    except (ValueError, TypeError):
        return False


def fetch(url, limit=1200000, timeout=12):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Cache-Control": "no-cache",
                                               "Accept": "application/vnd.github+json, text/plain, */*"})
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


# ---------------------------------------------------------------- sources
def seed_defs():
    defs = {}
    for src in ("wet", "hub"):
        defs[src] = {"id": src, "label": CFG[src]["label"], "url": CFG[src]["url"],
                     "kind": src, "tier": "seed", "max_age_minutes": CFG[src]["max_age_minutes"]}
    for item in CFG.get("backup_sources", []):
        defs[item["id"]] = {**item, "tier": "trial"}
    return defs


def blank_state():
    return {"version": 1, "sources": {}, "last_discovery": 0, "discovery_cooldown_until": 0}


def registry(state):
    """Config seeds/backups merged with persisted discovered sources."""
    defs = seed_defs()
    for sid, rec in (state or {}).get("sources", {}).items():
        if sid not in defs and rec.get("url") and rec.get("kind"):
            defs[sid] = {"id": sid, "label": rec.get("label", sid), "url": rec["url"],
                         "kind": rec["kind"], "tier": rec.get("tier", "trial"),
                         "max_age_minutes": rec.get("max_age_minutes", 360)}
    return defs


def source_rec(state, sdef):
    rec = state["sources"].setdefault(sdef["id"], {
        "label": sdef["label"], "url": sdef["url"], "kind": sdef["kind"],
        "tier": sdef["tier"], "status": sdef["tier"], "ok_rounds": 0, "fail_rounds": 0,
        "checked": 0, "passed": 0, "overlap": 0, "last_ok": 0, "last_newest": 0,
        "cooldown_until": 0, "hash": "", "hash_since": 0})
    rec.update(label=sdef["label"], url=sdef["url"], kind=sdef["kind"])
    if sdef["tier"] == "seed":
        rec["tier"] = "seed"
    return rec


def fresh(src, ts, now, defs=None):
    max_age = 360
    if defs and src in defs:
        max_age = defs[src].get("max_age_minutes", 360)
    elif src in CFG and isinstance(CFG[src], dict):
        max_age = CFG[src].get("max_age_minutes", 360)
    else:
        for item in CFG.get("backup_sources", []):
            if item["id"] == src:
                max_age = item.get("max_age_minutes", 360)
    return type(ts) is int and -180 <= now - ts <= 60 * max_age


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


def header_ts(text, now):
    """Timestamp evidence from a list header, Beijing time. None if absent."""
    head = "\n".join(text.splitlines()[:5])
    tz = timezone(timedelta(hours=8))
    m = re.search(r"Upd(\d{4})(\d{2})(\d{2})_(\d{2}):(\d{2})", head)
    if m:
        dt = datetime(*map(int, m.groups()), tzinfo=tz)
        return int(dt.timestamp())
    m = re.search(r"(20\d{2})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2})", head)
    if m:
        dt = datetime(*map(int, m.groups()), tzinfo=tz)
        return int(dt.timestamp())
    m = re.search(r"\b(\d{2})-(\d{2}) (\d{2}):(\d{2})\b", head)
    if m:
        year = datetime.fromtimestamp(now, tz).year
        dt = datetime(year, *map(int, m.groups()), tzinfo=tz)
        ts = int(dt.timestamp())
        if ts - now > 86400:  # header from late December read in January
            ts = int(dt.replace(year=year - 1).timestamp())
        return ts
    return None


IP_LINE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{2,5}))?(?:#(.*))?$")


def parse_labeled(text, now):
    """`IP:443#name | 联通 | ...` lists (CFYes style). Carrier-filtered."""
    ts = header_ts(text, now)
    if ts is None:
        return
    for line in text.splitlines():
        m = IP_LINE.match(line.strip())
        if not m or (m.group(2) and m.group(2) != "443"):
            continue
        remark = m.group(3) or ""
        if "联通" in remark or "多线" in remark:
            yield m.group(1), ts


def parse_plain(text, now):
    """Plain `IP[:443][#remark]` lists. Header timestamp if present."""
    ts = header_ts(text, now)
    for line in text.splitlines():
        m = IP_LINE.match(line.strip())
        if m and (not m.group(2) or m.group(2) == "443"):
            yield m.group(1), ts


PARSERS = {"wet": lambda t, now: parse_wet(t), "hub": lambda t, now: parse_hub(t),
           "labeled": parse_labeled, "plain": parse_plain}


def parse_source(sdef, text, now, nets):
    rows = list(PARSERS[sdef["kind"]](text, now))
    seen, eligible = set(), []
    for rank, (ip, ts) in enumerate(rows):
        if ip in seen or not valid_ip(ip, nets):
            continue
        seen.add(ip)
        if ts is not None and not fresh(sdef["id"], ts, now, {sdef["id"]: sdef}):
            continue
        eligible.append({"ip": ip, "src": sdef["id"], "at": ts if ts is not None else now,
                         "rank": rank, "tier": sdef["tier"], "evidence": ts is not None})
    newest = max((ts for _, ts in rows if type(ts) is int), default=0)
    return rows, eligible, newest


def collect(now, nets, get=fetch, state=None):
    """Fetch every managed source; update health; return merged candidates."""
    if state is None:
        state = blank_state()
    defs = registry(state)

    def one(sdef):
        rec = source_rec(state, sdef)
        if rec.get("status") in ("disabled", "mirror") and now < rec.get("cooldown_until", 0):
            print(f"source {sdef['id']} status={rec['status']} cooldown")
            return sdef, [], 0, "cooldown"
        host = urllib.parse.urlparse(sdef["url"]).hostname
        if host not in ALLOWED_HOSTS or not sdef["url"].startswith("https://"):
            return sdef, [], 0, "bad-url"
        try:
            text = get(sdef["url"])
            rows, eligible, newest = parse_source(sdef, text, now, nets)
            digest = hashlib.sha256(text.encode()).hexdigest()[:16]
            if rec.get("hash") != digest:
                rec["hash"], rec["hash_since"] = digest, now
            stamp = time.strftime("%Y-%m-%d %H:%M:%SZ", time.gmtime(newest)) if newest else "none"
            print(f"{sdef['id']} rows={len(rows)} eligible={len(eligible)} latest={stamp} tier={sdef['tier']}")
            if not eligible:
                return sdef, [], newest, "too-few-or-stale"
            cap = 10 if sdef["tier"] == "trial" else 20
            return sdef, eligible[:cap], newest, ""
        except Exception as exc:
            print(f"::warning::source {sdef['id']} unavailable ({type(exc).__name__})")
            return sdef, [], 0, type(exc).__name__

    with ThreadPoolExecutor(6) as ex:
        results = list(ex.map(one, defs.values()))

    seed_ips = {i["ip"] for sdef, items, _, err in results if sdef["tier"] == "seed" for i in items}
    pool = {}
    for sdef, items, newest, err in results:
        rec = source_rec(state, sdef)
        if err == "cooldown":
            continue
        overlap = (len({i["ip"] for i in items} & seed_ips) / len(items)) if items and sdef["tier"] != "seed" else 0
        rec["overlap"] = round(overlap, 3)
        if err or not items:
            rec["fail_rounds"] = rec.get("fail_rounds", 0) + 1
            if rec["fail_rounds"] >= P.get("source_fail_limit", 3):
                rec["status"] = "disabled"
                rec["cooldown_until"] = now + (2 * 3600 if sdef["tier"] == "seed" else 24 * 3600)
                print(f"source {sdef['id']} disabled after {rec['fail_rounds']} fails ({err})")
            else:
                rec["status"] = "degraded"
                print(f"source {sdef['id']} degraded fails={rec['fail_rounds']} ({err})")
            continue
        if overlap > 0.8:
            rec["status"] = "mirror"
            rec["cooldown_until"] = now + 24 * 3600
            print(f"source {sdef['id']} rejected as mirror overlap={overlap:.2f}")
            continue
        rec["fail_rounds"] = 0
        rec["ok_rounds"] = rec.get("ok_rounds", 0) + 1
        rec["last_ok"] = now
        rec["last_newest"] = newest
        if rec.get("status") in ("disabled", "mirror", "degraded"):
            rec["status"] = sdef["tier"]
        # Promotion / demotion by observed cloud pass rate.
        checked, passed = rec.get("checked", 0), rec.get("passed", 0)
        rate = passed / checked if checked else None
        if sdef["tier"] == "trial" and rec["ok_rounds"] >= 3 and rate is not None and rate >= 0.5:
            rec["tier"] = rec["status"] = "active"
            sdef = {**sdef, "tier": "active"}
            print(f"source {sdef['id']} promoted to active pass_rate={rate:.2f}")
        elif sdef["tier"] == "active" and checked >= 5 and rate is not None and rate < 0.3:
            rec["tier"] = rec["status"] = "trial"
            sdef = {**sdef, "tier": "trial"}
            print(f"source {sdef['id']} demoted to trial pass_rate={rate:.2f}")
        for item in items:
            item = {**item, "tier": sdef["tier"]}
            old = pool.get(item["ip"])
            if old is None:
                pool[item["ip"]] = {**item, "srcs": [item["src"]]}
            else:
                if item["src"] not in old["srcs"]:
                    old["srcs"].append(item["src"])
                if TIER_SCORE[item["tier"]] > TIER_SCORE[old["tier"]]:
                    keep = old["srcs"]
                    pool[item["ip"]] = {**item, "srcs": keep}
                old["at"] = max(old["at"], item["at"])
    items = sorted(pool.values(),
                   key=lambda i: (-TIER_SCORE[i["tier"]], -len(i["srcs"]), -i["at"], i["rank"], i["ip"]))
    return items[:80]


# ------------------------------------------------------------- discovery
DISCOVERY_QUERIES = ("cloudflare 优选IP 联通", "bestcf unicom ip", "cloudflare preferred ip china unicom")
DISCOVERY_PATHS = ("cucc-ip.txt", "unicom.txt", "cu.txt", "ipv4.txt", "best_ips.txt", "ip.txt")


def try_new_source(state, sid, label, url, kind, now, nets, get, seed_ips):
    defs = registry(state)
    if sid in defs or any(d["url"] == url for d in defs.values()):
        return False
    host = urllib.parse.urlparse(url).hostname
    if host not in ALLOWED_HOSTS:
        return False
    sdef = {"id": sid, "label": label[:40], "url": url, "kind": kind,
            "tier": "trial", "max_age_minutes": 720}
    try:
        rows, eligible, newest = parse_source(sdef, get(url), now, nets)
    except Exception:
        return False
    if len(eligible) < 3:
        return False
    overlap = len({i["ip"] for i in eligible} & seed_ips) / len(eligible)
    if overlap > 0.8:
        print(f"discovery rejected mirror {sid} overlap={overlap:.2f}")
        return False
    rec = source_rec(state, sdef)
    rec.update(status="trial", discovered_at=now, overlap=round(overlap, 3), last_newest=newest)
    print(f"discovery added trial source {sid} eligible={len(eligible)} overlap={overlap:.2f}")
    return True


def discover(state, now, nets, get=fetch, seed_ips=()):
    """Unauthenticated GitHub search + aggregator index. Never blocks a round."""
    if now - state.get("last_discovery", 0) < P.get("discovery_hours", 6) * 3600:
        return 0
    if now < state.get("discovery_cooldown_until", 0):
        print("discovery in cooldown")
        return 0
    state["last_discovery"] = now
    added = 0
    try:
        query = DISCOVERY_QUERIES[(now // 86400) % len(DISCOVERY_QUERIES)]
        url = ("https://api.github.com/search/repositories?q=" +
               urllib.parse.quote(query) + "&sort=updated&order=desc&per_page=10")
        data = json.loads(get(url))
        attempts = 0
        for repo in data.get("items", []):
            if added >= 3 or attempts >= 12:
                break
            full = repo.get("full_name", "")
            pushed = repo.get("pushed_at", "")
            if not re.fullmatch(r"[\w.-]+/[\w.-]+", full) or full == "dagai18/bestcf-video":
                continue
            try:
                pushed_ts = int(datetime.strptime(pushed, "%Y-%m-%dT%H:%M:%SZ")
                                .replace(tzinfo=timezone.utc).timestamp())
            except ValueError:
                continue
            if now - pushed_ts > 45 * 86400:
                continue
            for path in DISCOVERY_PATHS:
                if added >= 3 or attempts >= 12:
                    break
                attempts += 1
                sid = re.sub(r"[^a-z0-9_-]", "-", f"gh-{full}-{path}".lower())[:32].strip("-")
                if try_new_source(state, sid, full, f"https://raw.githubusercontent.com/{full}/HEAD/{path}",
                                  "plain", now, nets, get, seed_ips):
                    added += 1
                    break
    except Exception as exc:
        # Unauthenticated search rate limit (403/429) etc: cool down, keep going.
        state["discovery_cooldown_until"] = now + 6 * 3600
        print(f"::warning::discovery search unavailable ({type(exc).__name__}), cooldown 6h")
    if added < 3:
        try:
            index = get("https://raw.githubusercontent.com/free-nodes/bestcf/main/README.md")
            urls = []
            for u in re.findall(r"https://[^\s)\"'<>]+\.txt", index):
                if urllib.parse.urlparse(u).hostname in ALLOWED_HOSTS and u not in urls:
                    urls.append(u)
            for u in urls[:8]:
                if added >= 3:
                    break
                sid = re.sub(r"[^a-z0-9_-]", "-",
                             "idx-" + urllib.parse.urlparse(u).path.strip("/").lower())[:32].strip("-")
                kind = "labeled" if "bestcf.tools12345.com" in u else "plain"
                if try_new_source(state, sid, sid, u, kind, now, nets, get, seed_ips):
                    added += 1
        except Exception as exc:
            print(f"::warning::discovery index unavailable ({type(exc).__name__})")
    print(f"discovery added={added}")
    return added


# ------------------------------------------------------------ cloud check
def cloud_check(ip, timeout=4):
    """TLS handshake + /cdn-cgi/trace liveness. Failure is never published."""
    for host in ("www.cloudflare.com", "speed.cloudflare.com"):
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((ip, 443), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as tls:
                    tls.settimeout(timeout)
                    tls.sendall(f"GET /cdn-cgi/trace HTTP/1.1\r\nHost: {host}\r\n"
                                f"User-Agent: {UA}\r\nConnection: close\r\n\r\n".encode())
                    data = b""
                    while len(data) < 8192:
                        chunk = tls.recv(4096)
                        if not chunk:
                            break
                        data += chunk
            text = data.decode("utf-8", "replace")
            if "colo=" in text or "server: cloudflare" in text.lower():
                return True
        except Exception:
            continue
    return False


def cloud_rank(h, state, items, now, nets, check=cloud_check, limit=None,
               exclude=(), reserve_prefixes=()):
    """Score by tier/consensus/freshness/stickiness; gate by cloud_check.

    limit caps how many entries to pick (backup fill behind local entries
    passes the remaining slots).  exclude drops IPs already published as
    local entries; reserve_prefixes holds their /24s so backups stay
    diverse from the local entries too.  Locally failed IPs (12h) are
    always excluded.
    """
    if limit is None:
        limit = P.get("cloud_max_nodes", 8)
    failed = {ip for ip, at in h.get("failed", {}).items() if now - at <= TTL}
    failed |= set(exclude)
    prev = h.get("cloud_order", [])
    records = h.get("cloud_records", {})

    def score(item):
        age_h = max(0, now - item["at"]) / 3600
        value = TIER_SCORE[item["tier"]]
        value += min(16, 8 * (len(item.get("srcs", [item["src"]])) - 1))
        value += max(0, 10 - 2 * age_h)
        value += max(0, 5 - item.get("rank", 5))
        if prev and item["ip"] == prev[0]:
            value += 12
        elif item["ip"] in prev:
            value += 6
        value += min(4, records.get(item["ip"], {}).get("n", 0))
        return value

    defs = registry(state)
    candidates = [i for i in items if valid_ip(i["ip"], nets) and i["ip"] not in failed
                  and fresh(i["src"], i.get("at"), now, defs)]
    candidates.sort(key=lambda i: (-score(i), i["ip"]))
    passed = []
    checked = 0
    with ThreadPoolExecutor(10) as ex:
        # Check in score order, in batches, until enough pass or budget ends.
        idx = 0
        while idx < len(candidates) and checked < 40 and len(passed) < limit + 4:
            batch = candidates[idx:idx + 10]
            idx += len(batch)
            for item, ok in zip(batch, ex.map(check, [i["ip"] for i in batch])):
                checked += 1
                rec = state["sources"].get(item["src"])
                if rec is not None:
                    rec["checked"] = rec.get("checked", 0) + 1
                    rec["passed"] = rec.get("passed", 0) + int(bool(ok))
                if ok:
                    passed.append(item)
    result, trial = [], 0
    taken24 = set(reserve_prefixes)
    while passed and len(result) < limit:
        rest = [i for i in passed if i not in result
                and i["ip"].rsplit(".", 1)[0] not in taken24
                and all(i["ip"].rsplit(".", 1)[0] != x["ip"].rsplit(".", 1)[0] for x in result)
                and not (i["tier"] == "trial" and trial >= P.get("trial_cloud_cap", 2))]
        if not rest:
            break

        def pick(item):
            diff16 = all(item["ip"].split(".")[:2] != x["ip"].split(".")[:2] for x in result)
            diffsrc = all(item["src"] != x["src"] for x in result)
            return (score(item) + (4 if result and diff16 else 0) + (3 if result and diffsrc else 0),)

        chosen = max(rest, key=pick)
        result.append(chosen)
        trial += chosen["tier"] == "trial"
    print(f"cloud checked={checked} passed={len(passed)} publish={len(result)} trial={trial}")
    return result


def label_of(state, src):
    if src in CFG and isinstance(CFG[src], dict) and "label" in CFG[src]:
        return CFG[src]["label"]
    for item in CFG.get("backup_sources", []):
        if item["id"] == src:
            return item["label"]
    rec = (state or {}).get("sources", {}).get(src, {})
    return re.sub(r"[^\w\u4e00-\u9fff-]", "", rec.get("label", src))[:40] or src


def render_cloud(state, items, tag="云端"):
    return "".join(f"{i['ip']}:443#CFv4-{label_of(state, i['src'])}-{tag}-{i['ip']}\n" for i in items)


# ------------------------------------------------------------------ local
def blank():
    return {"version": 2, "seen": 0, "profile": "", "records": {}, "order": [],
            "challenger": "", "started": False, "mode": "", "published": "",
            "published_at": 0, "cloud_order": [], "cloud_records": {},
            "failed": {}, "local_failed_at": 0}


def integer(n, low, high):
    return type(n) is int and low <= n <= high


def quality(row):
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


def ingest(h, report, now, nets, state=None):
    if (not isinstance(report, dict) or report.get("v") != 2
            or not integer(report.get("at"), now - 3600, now + 180)
            or not re.fullmatch(r"[0-9a-f]{12}", str(report.get("profile", "")))
            or not isinstance(report.get("items"), list)
            or not 1 <= len(report["items"]) <= P["max_candidates"]):
        raise ValueError("invalid or expired local report")
    known = set(TAGS) | set(registry(state or blank_state()))
    ts = report["at"]
    validated = {}
    for row in report["items"]:
        if not isinstance(row, dict):
            raise ValueError("malformed observation")
        ip, src = row.get("ip"), row.get("src")
        if not valid_ip(ip, nets) or src not in known or ip in validated:
            raise ValueError("invalid or duplicate candidate")
        validated[ip] = (src, quality(row))
    if ts <= h["seen"]:
        print("duplicate/older local report ignored")
        return False
    if report["profile"] != h["profile"]:
        keep = {k: h.get(k) for k in ("started", "mode", "published", "published_at",
                                       "cloud_order", "cloud_records")}
        h.update(blank())
        h.update(profile=report["profile"], **keep)
    h["seen"] = ts
    records = h["records"]
    qualified = 0
    for ip, (src, q) in validated.items():
        if q is None:
            records.pop(ip, None)
            h.setdefault("failed", {})[ip] = ts
            continue
        qualified += 1
        h.get("failed", {}).pop(ip, None)
        old = records.get(ip, {})
        if ts - old.get("at", 0) > TTL:
            old = {}
        records[ip] = {"src": old.get("src", src), "at": ts, "n": min(old.get("n", 0) + 1, 12),
                       "ema": round(0.62 * q + 0.38 * old.get("ema", q), 2)}
        h["started"] = True
    h["local_failed_at"] = ts if qualified == 0 else 0
    print("report tested=%d qualified=%d" % (len(validated), qualified))
    return True


def rank(h, now, nets, new):
    rec = h["records"] = {ip: v for ip, v in h["records"].items()
                          if valid_ip(ip, nets) and -180 <= now - v["at"] <= TTL}
    active = [ip for ip, r in rec.items() if r["at"] == h["seen"]]
    last = h["order"][0] if h["order"] else None
    if not active:
        h.update(order=[], challenger="")
        return []
    def score(ip):
        r = rec[ip]
        return r["ema"] + min(4, r["n"] - 1)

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


def render(h, state=None):
    return "".join(f"{ip}:443#CFv4-{label_of(state, h['records'][ip]['src'])}-本机双测-{ip}\n"
                   for ip in h["order"])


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
    published = h.get("published", "") if h.get("version") == 2 else ""
    if not published:
        # Legacy list before hybrid history existed: it must at least be
        # present and identical across paths; never treat empty as verified.
        texts = [(root / name).read_text(encoding="utf-8") if (root / name).exists() else ""
                 for name in FILES]
        if not texts[0].strip() or len(set(texts)) != 1:
            raise ValueError("no published list to verify")
        print(f"verified paths={len(FILES)} nodes={len(texts[0].strip().splitlines())} mode=legacy")
        return
    for name in FILES:
        if not (root / name).exists() or (root / name).read_text(encoding="utf-8") != published:
            raise ValueError("inconsistent output " + name)
    nodes = len([line for line in published.splitlines() if line.strip()])
    if not nodes:
        raise ValueError("published list is empty")
    print(f"verified paths={len(FILES)} nodes={nodes} mode={h.get('mode', '?')}")


def run(root, now, report=None, dry=False, get=fetch, scheduled=False,
        check=cloud_check, discover_sources=True):
    h = read(root, HIST, blank())
    if h.get("version") == 1:
        h = blank()
    if h.get("version") != 2:
        raise ValueError("unknown history version")
    for key, value in blank().items():
        h.setdefault(key, value)
    state = read(root, SRC_STATE, blank_state())
    if state.get("version") != 1:
        state = blank_state()
    queue = read(root, QUEUE, {})
    recent = 0 <= now - queue.get("at", 0) < 20 * 60
    items = None
    if recent and (scheduled or report):
        nets = tuple(ipaddress.IPv4Network(n) for n in queue["ranges"] if n in CFG["pinned_ipv4"])
        if len(nets) < 10:
            raise ValueError("invalid cached ranges")
        print("using recent source snapshot")
        items = queue.get("items", [])
    else:
        try:
            nets = tuple(n for n in networks(get) if n in PIN)
            if len(nets) < 10:
                raise ValueError("insufficient overlap with pinned ranges")
        except Exception as exc:
            print(f"::warning::ips-v4 unavailable ({type(exc).__name__}), pinned ranges only")
            nets = PIN
        items = collect(now, nets, get, state)
        if items:
            queue = {"at": now, "ranges": [str(n) for n in nets], "items": items}
        else:
            print("::warning::no new public candidates; previous queue dates unchanged")
            items = queue.get("items", [])
        if discover_sources and not dry:
            seed_ips = {i["ip"] for i in items if i.get("tier") == "seed"}
            discover(state, now, nets, get, seed_ips)
    # Normalize queue items from older snapshots.
    for item in items:
        item.setdefault("tier", "seed" if item.get("src") in ("wet", "hub") else "trial")
        item.setdefault("srcs", [item.get("src")])
        item.setdefault("rank", 5)

    new = ingest(h, report, now, nets, state) if report else False
    local_order = rank(h, now, nets, new)
    h["failed"] = {ip: at for ip, at in h.get("failed", {}).items() if now - at <= TTL}
    active = sum(r["at"] == h["seen"] for r in h["records"].values())
    local_fresh = bool(local_order) and -180 <= now - h["seen"] <= TTL
    print(f"queue={len(queue.get('items', []))} valid={active} local_publish={len(local_order)}")

    mode = ""
    if local_fresh:
        mode = "local"
        # Local winners first, then cloud-checked backups fill to the
        # cloud cap.  A lone local entry died within the hour on
        # 2027-01-02 while the PC was off; never publish it alone again.
        # The 12h local validity stays: with backups behind it, shortening
        # it would only discard the best evidence sooner and hand the top
        # slot to an unverified cloud entry.
        slots = P.get("cloud_max_nodes", 8) - len(local_order)
        backup = []
        if slots > 0:
            backup = cloud_rank(h, state, items, now, nets, check, limit=slots,
                                exclude=set(local_order),
                                reserve_prefixes={ip.rsplit(".", 1)[0] for ip in local_order})
            if backup:
                h["cloud_order"] = [i["ip"] for i in backup]
                for i in backup:
                    rec = h["cloud_records"].setdefault(i["ip"], {"n": 0})
                    rec["n"] = min(rec.get("n", 0) + 1, 12)
                    rec["at"] = now
                    rec["src"] = i["src"]
            else:
                print("::warning::no cloud backup passed; local entries only this round")
        print(f"local={len(local_order)} cloud_backup={len(backup)}")
        h["published"] = render(h, state) + render_cloud(state, backup, tag="云端备份")
        h["published_at"] = now
    elif h.get("local_failed_at") and now - h["local_failed_at"] <= TTL:
        mode = "local-all-fail-retain"
    else:
        cloud_items = cloud_rank(h, state, items, now, nets, check)
        if cloud_items:
            mode = "cloud"
            h["cloud_order"] = [i["ip"] for i in cloud_items]
            for i in cloud_items:
                rec = h["cloud_records"].setdefault(i["ip"], {"n": 0})
                rec["n"] = min(rec.get("n", 0) + 1, 12)
                rec["at"] = now
                rec["src"] = i["src"]
            h["published"] = render_cloud(state, cloud_items)
            h["published_at"] = now
        else:
            mode = "cloud-all-fail-retain"
    if not h.get("published"):
        legacy = root / FILES[0]
        if legacy.exists() and legacy.read_text(encoding="utf-8").strip():
            h["published"] = legacy.read_text(encoding="utf-8")
            h["published_at"] = h.get("published_at") or now
            if mode.endswith("retain"):
                mode = "legacy-retain"
    h["mode"] = mode
    nodes = len([line for line in h.get("published", "").splitlines() if line.strip()])
    print(f"mode={mode} publish={nodes}")
    if h.get("published"):
        print(h["published"].strip())
    else:
        print("::warning::NO_VALID_NODES | nothing published yet, lists untouched")
    if dry:
        print("dry-run: no writes")
        return
    if queue:
        save(root / QUEUE, dumps(queue))
    save(root / SRC_STATE, dumps(state))
    if h.get("published"):
        for path in FILES:
            save(root / path, h["published"])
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
