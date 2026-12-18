import pathlib,sys,unittest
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
        self.assertIn("goto tg22_bypass",str(tags["tg22_direct"]))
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
    def test_presets(self):
        self.assertTrue(n.settings({})["awa"]);self.assertFalse(n.settings({})["youtube"])
        self.assertEqual(a.sources(n.settings({}))[0][1],a.AWA)
if __name__=="__main__":unittest.main()
