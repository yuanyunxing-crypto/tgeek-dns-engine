import pathlib,sys,unittest,tempfile,contextlib
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).parents[1]/"root/usr/libexec/tgeek-dns-v21"))
import native as n, engine as e, ads_v3 as a
class V3(unittest.TestCase):
    def test_apple_ali_only_all_entries(self):
        sample={"plugins":[e.plugin(t,"domain_set",{"files":["/etc/mosdns/"+t+".txt"]}) for t in ("geosite_cn","geosite_apple","adlist")]}
        cfg=n.build_config(sample,n.settings({"domestic_dns":"tencent"}),"/etc/tgeek-dns-engine/v22/rules",apple=True)
        tags={p["tag"]:p for p in cfg["plugins"]}
        self.assertEqual(tags["tg30_apple_upstream"]["args"]["upstreams"],e.DOMESTIC[:1])
        for k in ("tg22_bypass","tg22_proxy"):self.assertIn("goto tg30_apple",str(tags[k]))
        self.assertIn("goto tg30_apple",str(tags["tg22_direct"]))
        self.assertNotIn("114.114.",str(cfg))
        self.assertNotIn("tg22_nikki_upstream",str(tags["tg30_apple"]))
    def test_conversions(self):
        rows=a.normalize("0.0.0.0 a.example\n||b.example^\npayload:\n - '+.c.example'\n - 'DOMAIN,d.example'\n",n.canonical_domains)
        self.assertEqual(rows,["domain:b.example","domain:c.example","full:a.example","full:d.example"])
        for text in ("@@||x.example^","||example.com^$script","http://example.com","DOMAIN-KEYWORD,abc"):
            with self.assertRaises((ValueError,e.Blocked)):a.normalize(text,n.canonical_domains)
        self.assertEqual(a.normalize("googlevideo.com\ns.youtube.com\nrr1.googlevideo.com",n.canonical_domains,youtube=True),["full:rr1.googlevideo.com"])
    def test_failure_isolated_and_rollback(self):
        old=["full:a%d.example"%i for i in range(12)]
        new=["full:b%d.example"%i for i in range(12)]
        configured=[("awa","https://example.com/a",True),("youtube","https://example.com/y",True)]
        state={"awa":{"rows":old},"youtube":{"rows":old}}
        def fetch(url,key):
            if key=="youtube":raise ValueError
            return new
        result,merged,reports=a.evolve(state,configured,fetch)
        self.assertTrue(reports["awa"]["ok"]);self.assertFalse(reports["youtube"]["ok"])
        self.assertEqual(set(merged),set(old+new))
        rolled,merged,reports=a.evolve(result,configured,fetch,target="awa",rollback=True)
        self.assertEqual(rolled["awa"]["rows"],old)
        self.assertEqual(rolled["youtube"]["rows"],old)
    def test_source_metrics_attribution(self):
        rows=[("tg30_total",8),("tg30_total_proxy",12),("tg30_ad_native",2),("tg30_ad_awa_proxy",3),("tg30_ad_awa_redirect",1)]
        raw="\n".join('mosdns_metrics_collector_query_total{name="%s"} %s'%r for r in rows)
        result=n.ad_metrics(raw)
        self.assertEqual(result["ad_hits"],6)
        self.assertEqual(result["ad_hit_rate"],30.0)
        self.assertEqual(result["ad_hits_by_slot"]["awa"],4)
        self.assertIsNone(n.ad_metrics("")["ad_hits"])
    def test_slot_disabled_is_empty(self):
        opts=n.settings({"awa":False,"youtube":True,"subscriptions":["https://example.com/ads"]})
        key=a.sources(opts)[2][0]
        state={"awa":{"rows":["full:a.example"]},"youtube":{"rows":["full:y.example"]},key:{"rows":["full:c.example"]}}
        files,mapping=n.source_files(opts,state)
        self.assertEqual(files["awa"],n.SENTINEL+"\n")
        self.assertEqual(files["youtube"],"full:y.example\n")
        self.assertEqual(mapping["custom0"],key)
    def test_fetch_outside_mutation_lock_and_reject_stale(self):
        with tempfile.TemporaryDirectory() as td:
            d=pathlib.Path(td);old=n.settings({});new=n.settings({"awa":False})
            held=[]
            @contextlib.contextmanager
            def lock(wait=0,name="lock"):
                held.append(name)
                try:yield
                finally:held.remove(name)
            def fetch(*args):
                self.assertEqual(held,["ads-lock"])
                return {},[],{}
            with patch.object(e,"locked",side_effect=lock),patch.object(n,"private"),patch.object(n,"STATE",d),patch.object(n,"UPDATE",d/"update.json"),patch.object(n,"JOURNAL",d/"journal.json"),patch.object(n,"rule_dir",return_value=d),patch.object(n,"settings",side_effect=[old,new]),patch.object(n,"refresh_ads",side_effect=fetch):
                with self.assertRaisesRegex(e.Blocked,"配置已变化"):n.update_ads()
            self.assertFalse((d/"ads.txt").exists())
    def test_standalone_no_nikki_dependencies(self):
        sample={"plugins":[e.plugin(t,"domain_set",{"files":["/etc/mosdns/"+t+".txt"]}) for t in ("geosite_cn","adlist")]}
        for enabled in (False,True):
            opts=n.settings({"run_mode":"standalone","standalone_foreign":enabled})
            tags={p["tag"]:p for p in n.build_config(sample,opts,"/etc/tgeek-dns-engine/v22/rules")["plugins"]}
            self.assertNotIn("tg22_nikki_upstream",tags)
            self.assertNotIn("127.0.0.1:1053",str(tags))
            if enabled:self.assertNotIn("socks5",str(tags["tg31_real_upstream"]))
            else:self.assertEqual(tags["tg31_real_foreign"]["args"],[e.step("reject 2")])
            keys,new=n.prepare_uci({},opts)
            self.assertFalse(new)
            self.assertFalse(any(k.startswith("nikki.") for k in keys))
            self.assertNotIn("1053",n.firewall_text([],True))
    def test_direct_real_path_and_cdn_priority(self):
        sample={"plugins":[e.plugin(t,"domain_set",{"files":["/etc/mosdns/"+t+".txt"]}) for t in ("geosite_cn","adlist")]}
        for mode in ("cdn","protected"):
            tags={p["tag"]:p for p in n.build_config(sample,n.settings({"direct_mode":mode}),"/etc/tgeek-dns-engine/v22/rules")["plugins"]}
            seq=tags["tg22_direct"]["args"]
            self.assertNotIn("1053",str(seq))
            self.assertIn("qname $tg22_cdn",str(seq))
            self.assertEqual(seq[-1]["exec"],"goto tg22_cn" if mode=="cdn" else "goto tg31_real_foreign")
            self.assertEqual(tags["tg31_real_upstream"]["args"]["upstreams"][0]["socks5"],"127.0.0.1:7890")
            self.assertIn(e.step("goto tg31_real_foreign","qname $tg22_foreign"),seq)
    def test_presets(self):
        self.assertTrue(n.settings({})["awa"]);self.assertFalse(n.settings({})["youtube"])
        self.assertEqual(a.sources(n.settings({}))[0][1],a.AWA)
if __name__=="__main__":unittest.main()
