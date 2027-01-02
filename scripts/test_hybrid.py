"""Hybrid mode tests: local-first, cloud fallback, source management."""
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timezone, timedelta
from pathlib import Path

import aggregate as a

NOW = 1798857600  # 2027-01-02 10:40 Beijing
A, B, C, D = "104.16.1.1", "104.16.2.1", "172.64.2.1", "162.159.4.1"
E, F, G, H = "141.101.65.1", "198.41.129.1", "104.24.7.1", "104.20.8.1"
GOOD = dict(start=650, gap=75, block=650, warm=350)
BJ = timezone(timedelta(hours=8))


def row(ip=A, src="wet", **kw):
    return {"ip": ip, "src": src, "passes": 2, **GOOD, **kw}


def msg(items, ts=NOW):
    return {"v": 2, "at": ts, "profile": "ea0000112211", "items": items}


def feed_at(ts=NOW, cfyes_ips=(E, F, G)):
    dt = datetime.fromtimestamp(ts, BJ)
    wet = ('<tr><td data-label="线路名称">联通</td><td data-label="优选地址">' + A +
           '</td><td data-label="更新时间">' + dt.strftime("%Y-%m-%d %H:%M:%S") + '</td></tr>'
           '<tr><td data-label="线路名称">联通</td><td data-label="优选地址">' + B +
           '</td><td data-label="更新时间">' + dt.strftime("%Y-%m-%d %H:%M:%S") + '</td></tr>')
    hub = json.dumps({"updated_at": ts, "pools": [{"isp": "unicom", "family": 4,
                      "published": True, "ips": [{"ip": C}, {"ip": D}]}]})
    cfyes = f"162.159.198.1:443#CFYes | {dt.strftime('%m-%d %H:%M')} | x\n" + "".join(
        f"{ip}:443#CFYes优选 | 联通 | {ip}\n" for ip in cfyes_ips)
    zhixuan = H + "\n"
    joname = f"ipv4.list.updated.at#Upd{dt.strftime('%Y%m%d_%H:%M')}\n104.20.9.1:443#US-x\n"
    table = {a.CFG["wet"]["url"]: wet, a.CFG["hub"]["url"]: hub,
             a.CFG["ranges_url"]: "\n".join(a.CFG["pinned_ipv4"])}
    for item in a.CFG["backup_sources"]:
        table[item["url"]] = {"cfyes": cfyes, "zhixuan": zhixuan, "joname": joname}[item["id"]]
    return lambda url: table[url]


class TestHybrid(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        ctx = redirect_stdout(io.StringIO())
        ctx.__enter__()
        self.addCleanup(ctx.__exit__, None, None, None)

    def runat(self, report=None, ts=NOW, get=None, check=lambda ip: True, discover=False):
        a.run(self.root, ts, report, get=get or feed_at(ts), check=check,
              discover_sources=discover)
        return a.read(self.root, a.HIST, a.blank())

    def text(self):
        return (self.root / a.FILES[0]).read_text(encoding="utf-8")

    def test_no_local_publishes_cloud(self):
        h = self.runat()
        self.assertEqual(h["mode"], "cloud")
        self.assertIn("-云端-", self.text())
        self.assertNotIn("本机双测", self.text())
        self.assertLessEqual(len(self.text().strip().splitlines()), 8)
        self.assertEqual(len({(self.root / n).read_bytes() for n in a.FILES}), 1)

    def test_tls_failure_never_published(self):
        self.runat(check=lambda ip: ip != A)
        self.assertNotIn(A + ":443", self.text())
        self.assertIn(C + ":443", self.text())

    def test_local_fresh_overrides_cloud(self):
        self.runat()
        h = self.runat(msg([row(A), row(C, "hub")], NOW + 60), NOW + 60)
        self.assertEqual(h["mode"], "local")
        self.assertIn("-本机双测-", self.text())
        self.assertNotIn("-云端-", self.text())


    def feed_many(self, ts=NOW):
        """Seed pool big enough to fill backups: hub carries 12 extra IPs."""
        base = feed_at(ts)
        extra = ["104.17.3.1", "104.18.4.1", "172.65.5.1", "172.66.6.1",
                 "162.158.7.1", "141.101.66.1", "198.41.130.1", "103.21.244.1",
                 "103.22.200.1", "104.24.10.1", "172.68.11.1", "162.159.12.1"]
        hub = json.dumps({"updated_at": ts, "pools": [{"isp": "unicom", "family": 4,
                          "published": True,
                          "ips": [{"ip": ip} for ip in [C, D] + extra]}]})
        return lambda url: hub if url == a.CFG["hub"]["url"] else base(url)

    def test_local_one_filled_with_cloud_backup(self):
        h = self.runat(msg([row(A)]), get=self.feed_many())
        lines = self.text().strip().splitlines()
        self.assertEqual(h["mode"], "local")
        self.assertEqual(len(lines), 8)
        self.assertIn("-本机双测-", lines[0])
        self.assertTrue(all("-云端备份-" in line for line in lines[1:]))
        self.assertEqual(sum(line.startswith(A + ":443") for line in lines), 1)
        self.assertEqual(len({(self.root / n).read_bytes() for n in a.FILES}), 1)

    def test_local_four_still_filled_to_eight(self):
        h = self.runat(msg([row(A), row(B), row(C, "hub"), row(D, "hub")]),
                       get=self.feed_many())
        lines = self.text().strip().splitlines()
        self.assertEqual(len(h["order"]), 4)
        self.assertEqual(len(lines), 8)
        self.assertTrue(all("-本机双测-" in line for line in lines[:4]))
        self.assertTrue(all("-云端备份-" in line for line in lines[4:]))

    def test_backup_excludes_local_failed(self):
        failed_ip = "104.17.3.1"  # in the hub pool, failed locally this round
        self.runat(msg([row(A), row(failed_ip, "hub", passes=0)]),
                   get=self.feed_many())
        self.assertNotIn(failed_ip + ":443", self.text())
        self.assertIn("-云端备份-", self.text())

    def test_local_expired_falls_back_to_cloud(self):
        self.runat(msg([row(A)]))
        later = NOW + a.TTL + 3600
        h = self.runat(None, later)
        self.assertEqual(h["mode"], "cloud")
        self.assertIn("-云端-", self.text())

    def test_local_all_fail_retains_previous(self):
        self.runat()
        before = self.text()
        h = self.runat(msg([row(A, passes=0), row(C, "hub", passes=0)], NOW + 60), NOW + 60)
        self.assertEqual(h["mode"], "local-all-fail-retain")
        self.assertEqual(self.text(), before)

    def test_cloud_all_fail_retains_legacy(self):
        for name in a.FILES:
            a.save(self.root / name, "legacy.example:443#old\n")
        h = self.runat(check=lambda ip: False)
        self.assertIn("retain", h["mode"])
        self.assertEqual(self.text(), "legacy.example:443#old\n")

    def test_trial_cap_in_cloud_list(self):
        state = a.blank_state()
        items = [{"ip": ip, "src": "zhixuan", "at": NOW, "rank": i, "tier": "trial",
                  "srcs": ["zhixuan"]}
                 for i, ip in enumerate([E, F, G, H, "104.20.9.1", "172.68.10.1"])]
        items += [{"ip": A, "src": "wet", "at": NOW, "rank": 0, "tier": "seed", "srcs": ["wet"]},
                  {"ip": C, "src": "hub", "at": NOW, "rank": 0, "tier": "seed", "srcs": ["hub"]}]
        result = a.cloud_rank(a.blank(), state, items, NOW, a.PIN, check=lambda ip: True)
        self.assertLessEqual(sum(i["tier"] == "trial" for i in result), 2)

    def test_dead_source_disabled(self):
        state = a.blank_state()
        base = feed_at()
        calls = []

        def get(url):
            if "cfyes" in url:
                calls.append(url)
                raise TimeoutError()
            return base(url)

        for _ in range(3):
            a.collect(NOW, a.PIN, get, state)
        self.assertEqual(state["sources"]["cfyes"]["status"], "disabled")
        before = len(calls)
        a.collect(NOW + 60, a.PIN, get, state)  # cooldown: not fetched again
        self.assertEqual(len(calls), before)

    def test_mirror_source_rejected(self):
        state = a.blank_state()
        items = a.collect(NOW, a.PIN, feed_at(cfyes_ips=(A, B, C)), state)
        self.assertEqual(state["sources"]["cfyes"]["status"], "mirror")
        self.assertFalse(any(i["src"] == "cfyes" for i in items))

    def test_discovery_rate_limit_does_not_block(self):
        h = self.runat(discover=True)  # fake feed has no search/index URLs
        self.assertEqual(h["mode"], "cloud")
        state = a.read(self.root, a.SRC_STATE, {})
        self.assertGreater(state["discovery_cooldown_until"], NOW)

    def test_discovery_adds_trial_source(self):
        state = a.blank_state()
        search = json.dumps({"items": [{"full_name": "someone/cf-unicom",
                                         "pushed_at": "2027-01-02T02:00:00Z"}]})
        dt = datetime.fromtimestamp(NOW, BJ)
        listing = (f"ipv4.list.updated.at#Upd{dt.strftime('%Y%m%d_%H:%M')}\n"
                   "104.20.11.1:443#x\n172.68.12.1:443#x\n162.158.13.1:443#x\n")

        def get(url):
            if "api.github.com/search" in url:
                return search
            if url.endswith("/ipv4.txt"):
                return listing
            raise TimeoutError()

        added = a.discover(state, NOW, a.PIN, get, seed_ips={A, C})
        self.assertEqual(added, 1)
        trial = [r for r in state["sources"].values() if r.get("status") == "trial"]
        self.assertEqual(len(trial), 1)


if __name__ == "__main__":
    unittest.main()
