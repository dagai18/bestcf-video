"""Offline tests with simulated observations. No live subscription or credentials."""
import io
import json
import unittest
import tempfile
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch
import aggregate as a
import local_speedtest as p

NOW = 1798857600
A, B, C, D = "104.16.1.1", "104.16.1.2", "172.64.2.1", "162.159.4.1"
GOOD = dict(start=650, gap=75, block=650, warm=350)
SLOW = dict(start=3000, gap=1050, block=1900, warm=800)
LINK = "vless://00000000-0000-4000-8000-000000000001@example.net:443?security=tls&type=ws&host=edge.example.org&sni=edge.example.org&path=%2Fa%3Fed%3D2560&fp=chrome"


def row(ip=A, src="wet", **metrics):
    return {"ip": ip, "src": src, "passes": 2, **GOOD, **metrics}


def msg(items, ts=NOW):
    return {"v": 2, "at": ts, "profile": "ea0000112211", "items": items}


def hub(ts=NOW):
    return json.dumps({"updated_at": ts, "pools": [{"isp": "unicom", "family": 4, "published": True,
                      "ips": [{"ip": C}, {"ip": A}, {"ip": "127.0.0.1"}]}]})


def wet():
    return ('<tr><td data-label="线路名称">联通</td><td data-label="优选地址">'+A+
            '</td><td data-label="更新时间">2027-01-02 10:40:00</td></tr>')


def feed(url):
    return {a.CFG["wet"]["url"]: wet(), a.CFG["hub"]["url"]: hub(),
            a.CFG["ranges_url"]: "\n".join(a.CFG["pinned_ipv4"])}[url]


def offline(*args):
    raise TimeoutError()


class TestVideo(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        ctx = redirect_stdout(io.StringIO())
        ctx.__enter__()
        self.addCleanup(ctx.__exit__, None, None, None)

    def runat(self, report=None, ts=NOW, get=feed, dry=False):
        a.run(self.root, ts, report, dry, get=get, check=lambda ip: True,
              discover_sources=False)
        return a.read(self.root, a.HIST, a.blank())

    def text(self):
        return (self.root/a.FILES[0]).read_text(encoding="utf-8")

    def test_network_intersection(self):
        self.assertTrue(a.valid_ip(A))
        for ip in ("127.0.0.1", "198.18.2.1", "104.016.1.1", "8.8.8.8", "192.168.1.1", "::1", "104.16.1.1:443"):
            self.assertFalse(a.valid_ip(ip))
        self.assertFalse(a.valid_ip(A, []))

    def test_feed_fields(self):
        self.assertEqual(list(a.parse_wet(wet())), [(A, NOW)])
        self.assertFalse(list(a.parse_wet(wet().replace("联通", "电信"))))
        for change in (("true", "false"), ("unicom", "mobile"), ('"family": 4', '"family": 6')):
            self.assertFalse(list(a.parse_hub(hub().replace(*change))))

    def test_age(self):
        self.assertFalse(a.fresh("wet", NOW-7201, NOW))
        self.assertFalse(a.fresh("hub", NOW+1000, NOW))
        self.assertFalse(a.fresh("hub", "today", NOW))
        self.assertFalse(a.collect(NOW+7201, a.PIN, feed))

    def test_duplicate_no_extra_votes(self):
        rows = a.collect(NOW, a.PIN, feed)
        self.assertEqual([r["ip"] for r in rows], [A,C])
        self.assertNotIn("score", rows[0])

    def test_dry_run(self):
        self.runat(msg([row()]), dry=True)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_first_migration(self):
        a.save(self.root/a.HIST, '{"version":1,"last_top":"old"}')
        a.save(self.root/a.FILES[0], "old\n")
        self.runat()  # hybrid: no local report yet -> cloud list replaces legacy
        self.assertIn("-云端-", self.text())
        cloud = self.text()
        self.runat(msg([row(passes=0)]))  # local all-fail retains previous list
        self.assertEqual(self.text(), cloud)
        self.runat(msg([row()],NOW+1), NOW+1)
        self.assertNotIn("old", self.text())
        self.assertTrue(self.text().startswith(A+":443#CFv4-"))
        self.assertEqual(len({(self.root/n).read_bytes() for n in a.FILES}),1)
        self.assertEqual(len(a.FILES),9)

    def test_fail_closed(self):
        for r in (row(passes=1),row(passes=0),row(start=0),row(gap=True),row(block=2401),
                  row(start=3501),row(warm=851),row(gap=1201, block=1500),row(warm=800,block=640),{}):
            self.assertIsNone(a.quality(r))

    def test_no_repeat_and_no_injection(self):
        self.runat(msg([row()]))
        h = self.runat(msg([row(passes=0)]))
        self.assertEqual(h["records"][A]["n"], 1)
        for r in (msg([row(A),row(A)]),msg([row("127.0.0.1")]),msg([row(src="x\nbad")]),
                  msg([row()],NOW-3700),msg([row()],NOW+300)):
            with self.assertRaises(ValueError):
                self.runat(r)
        self.assertIn(A, self.text())

    def test_sticky_qualified_and_changed(self):
        self.runat(msg([row(A,**SLOW)]))
        h = self.runat(msg([row(A,**SLOW),row(C,"hub")], NOW+1800),NOW+1800)
        self.assertEqual(h["order"][0],A)
        h = self.runat(None, NOW+1900)
        self.assertEqual(h["order"][0],A)
        h = self.runat(msg([row(A,**SLOW),row(C,"hub")], NOW+3600),NOW+3600)
        self.assertEqual(h["order"][0],C)
        h = self.runat(msg([row(A),row(C,"hub",passes=1)],NOW+5400),NOW+5400)
        self.assertEqual(h["order"],[A])

    def test_diverse_second(self):
        h = self.runat(msg([row(A),row(B),row(C,"hub",**SLOW),row(D)]))
        self.assertEqual(h["order"][:2],[A,C])
        self.assertNotIn(B,h["order"])

    def test_sources_outage_and_ttl(self):
        self.runat(msg([row()]))
        self.runat(None,NOW+3600,offline)
        self.assertIn(A,self.text())
        self.runat(None,NOW+a.TTL+1,offline)  # expired + sources down: never clear
        self.assertIn(A,self.text())
        self.assertEqual(a.read(self.root,a.QUEUE,{})["at"],NOW)

    def test_all_measured_failures_cannot_receive_credit(self):
        self.runat(msg([row()]))
        h=self.runat(msg([row(passes=0)],NOW+1800),NOW+1800)
        self.assertFalse(h["order"])
        self.assertIn(A,self.text())  # retained, not cleared

    def test_report_age_cannot_revalidate_expired(self):
        self.runat(msg([row()]))
        with self.assertRaises(ValueError):
            self.runat(msg([row()]), NOW+7200)
        self.assertEqual(a.read(self.root,a.HIST,{})["seen"],NOW)

    def test_no_promoting_old_reserve(self):
        self.runat(msg([row(A),row(B),row(C,"hub")]))
        h=self.runat(msg([row(A,passes=0),row(C,"hub",passes=1)],NOW+1800),NOW+1800)
        self.assertIn(B,h["records"])
        self.assertFalse(h["order"])
        self.assertIn(A,self.text())  # retained, not cleared

    def test_profile_change_replaces_history(self):
        self.runat(msg([row(A)]))
        h=self.runat(dict(msg([row(C)],NOW+30),profile="ffffffffffff"),NOW+30)
        self.assertNotIn(A,h["records"])
        self.assertEqual(h["order"],[C])

    def test_gaps_and_warm_blocks(self):
        from contextlib import nullcontext
        with patch.object(p,"start_core",return_value=nullcontext(None)), patch.object(p,"youtube",return_value=700), \
             patch.object(p,"tunnel"),patch.object(p.time,"sleep"), \
             patch.object(p,"block",side_effect=[(1000,100),(400,30),(540,40),(690,250),(405,99)]) as blk:
            metrics=p.sample(None,None,A,2)
            self.assertEqual(blk.call_count,5)
            self.assertEqual(metrics,dict(start=700,gap=250,block=1000,warm=690))

    def test_template(self):
        out,address,host=p.parse_node(LINK)
        cfg=p.build(out,C,30000,"test")
        v=cfg["outbounds"][0]
        self.assertEqual(v["settings"]["vnext"][0]["address"],C)
        self.assertEqual(v["streamSettings"]["wsSettings"],{"host":host,"path":"/a?ed=2560"})
        self.assertEqual(v["streamSettings"]["tlsSettings"]["serverName"],host)
        self.assertFalse(v["streamSettings"]["tlsSettings"]["allowInsecure"])
        self.assertEqual(address,"example.net")
        self.assertEqual(cfg["inbounds"][0]["listen"],"127.0.0.1")
        with self.assertRaises(p.ProbeError):
            p.build(out,"10.0.0.1",30000,"test")

    def test_template_mismatch(self):
        for bad in (LINK.replace("host=edge","host=bad"),LINK+"&allowInsecure=1",LINK+"&ech=invalid",
                    LINK.replace("type=ws","type=tcp"),"https://example.org"):
            with self.assertRaises(p.ProbeError):
                p.parse_node(bad)

    def test_loop_metrics(self):
        def fake(exe,out,ip,stage):
            if ip==A and stage==2:
                raise TimeoutError()
            return GOOD
        rows=p.measure("",{},[(A,"wet"),(C,"hub")],test=fake,pause=lambda s:None)
        self.assertEqual([r["passes"] for r in rows],[1,2])
        data=json.dumps(rows)
        self.assertNotIn("uuid",data)
        self.assertNotIn("host",data)
        h=self.runat(msg(rows))
        self.assertEqual(h["order"],[C])

    def test_pool_limits(self):
        q={"items":a.collect(NOW,a.PIN,feed)}
        result=p.choose(NOW,q,[row(D)],"a","b",lambda host:[A,B,"10.1.1.1"])
        self.assertEqual(result[0][0],D)
        self.assertEqual(len(result),4)
        self.assertFalse(p.choose(NOW+8100,q,[],"a","b",lambda h:[]))

    def test_hijacked_or_truncated_range(self):
        conn=Mock()
        r=conn.getresponse.return_value
        r.status=200
        with self.assertRaises(p.ProbeError):
            p.block(conn,0)
        r.status=206
        r.getheader.side_effect=lambda h,d="": {"Content-Range":f"bytes 0-{p.BLOCK-1}/900000",
                                                  "Content-Length":str(p.BLOCK)}[h]
        r.read1.return_value=b""
        with self.assertRaises(p.ProbeError):
            p.block(conn,0)

    def test_dispatch_contract(self):
        with patch("urllib.request.build_opener") as make:
            obj=make.return_value.open.return_value.__enter__.return_value
            obj.status=204
            payload=msg([row()])
            p.dispatch("unit-test-placeholder",payload)
            req=make.return_value.open.call_args.args[0]
            self.assertNotIn("unit-test-placeholder",req.data.decode())
            self.assertEqual(json.loads(json.loads(req.data)["inputs"]["report"]),payload)
            self.assertTrue(req.full_url.endswith("/actions/workflows/update.yml/dispatches"))

    def test_corrupt_alias(self):
        self.runat(msg([row()]))
        a.save(self.root/"ip/panel.txt","bad")
        with self.assertRaises(ValueError):
            a.verify(self.root,NOW)


if __name__=="__main__":
    unittest.main()
