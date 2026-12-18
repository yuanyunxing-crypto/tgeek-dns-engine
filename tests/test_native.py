import copy
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import patch

LIB=pathlib.Path(__file__).parents[1]/"root/usr/libexec/tgeek-dns-v21"
sys.path.insert(0,str(LIB))
import engine as e
import native as n
import rpc

class NativeTest(unittest.TestCase):
    def sample(self):
        return {"plugins":[e.plugin(t,"domain_set",{"files":["/etc/mosdns/rule/"+t+".txt"]})
                for t in ("geosite_cn","geosite_apple","whitelist","blocklist","greylist","ddnslist","adlist")]}
    def test_native_one_config_three_ports(self):
        cfg=n.build_config(self.sample(),n.settings({}),"/etc/tgeek-dns-engine/v22/rules")
        tags={p["tag"]:p for p in cfg["plugins"]}
        self.assertEqual(tags["tg22_main_udp"]["args"]["entry"],"tg22_bypass")
        self.assertEqual(tags["tg22_proxy_udp"]["args"]["entry"],"tg22_proxy")
        self.assertEqual(tags["tg22_direct_v4_tcp"]["args"]["entry"],"tg22_bypass")
        self.assertEqual(tags["tg22_direct_v4_tcp"]["args"]["listen"],"127.0.0.1:5335")
        self.assertEqual(tags["lazy_cache"]["args"]["size"],16000)
        self.assertNotIn("tg22_foreign_path",str(tags["tg22_bypass"]))
        self.assertNotIn("tg22_foreign_path",str(tags["tg22_cn"]))
        self.assertNotIn("cache",str(tags["tg22_foreign_path"]))
    def test_ads_before_cache_and_nikki(self):
        cfg=n.build_config(self.sample(),n.settings({}),"/etc/tgeek-dns-engine/v22/rules")
        tags={p["tag"]:p for p in cfg["plugins"]}
        for name in ("tg22_bypass","tg22_proxy"):
            a=tags[name]["args"]
            self.assertEqual(a[0]["exec"],"reject 3")
            self.assertIn("qname $tg22_block",str(a[0]))
            self.assertLess(next(i for i,x in enumerate(a) if "qname $adlist" in str(x)),next(i for i,x in enumerate(a) if x["exec"]=="goto tg22_cn"))
        self.assertIn("!qname $tg22_allow",str(tags["tg22_proxy"]))
    def test_no_duplicate_tags(self):
        cfg=n.build_config(self.sample(),n.settings({}),"/etc/tgeek-dns-engine/v22/rules")
        self.assertEqual(len({p["tag"] for p in cfg["plugins"]}),len(cfg["plugins"]))
    def test_rules_strict_and_dedup(self):
        self.assertEqual(n.canonical_domains("A.com\ndomain:a.com\nfull:x.a.com\n# comment"),["domain:a.com","full:x.a.com"])
        self.assertEqual(n.canonical_domains("keyword:-ad.example.com",ads=True),["keyword:-ad.example.com"])
        for v in ("regexp:.*","https://example.com/","0.0.0.0","domain:","keyword:ad","*.example.com"):
            with self.assertRaises(e.Blocked):n.canonical_domains(v)
        d=copy.deepcopy(n.DEFAULTS);d["rules"]["domestic"]=["example.com"];d["rules"]["foreign"]=["full:example.com"]
        with self.assertRaises(e.Blocked):n.settings(d)
    def test_subscriptions_validation(self):
        self.assertEqual(n.validate_url(n.AWA),n.AWA)
        for url in ("http://example.com/a","https://root:pass@example.com/a","https://localhost/a","https://example.com:8080/a"):
            with self.assertRaises(e.Blocked):n.validate_url(url)
    def test_acl_live_exact_allow_bypass(self):
        txt="""table inet nikki {
          chain lan_tproxy {
            meta nfproto @proxy_nfproto meta l4proto { tcp, udp } ether saddr { 00:e0:4c:68:00:d4, b2:54:79:ff:7a:ba } meta mark set meta mark & 0xffffff00 | 0x00000080 tproxy to :7893 counter packets 2 bytes 200 accept
            meta nfproto @proxy_nfproto meta l4proto { tcp, udp } counter packets 7 bytes 700 return
          }
        }"""
        self.assertEqual(n.live_chain_macs(txt,"tproxy"),{"00:e0:4c:68:00:d4","b2:54:79:ff:7a:ba"})
        with self.assertRaises(e.Blocked):n.live_chain_macs(txt.replace("counter packets 7 bytes 700 return","counter packets 7 bytes 700 accept"),"tproxy")
        with self.assertRaises(e.Blocked):n.live_chain_macs(txt.replace("ether saddr","ip saddr"),"tproxy")
    def test_sync_timed_and_dns_only(self):
        with patch.object(n,"nft_batch") as batch:
            n.sync_sets({"families":["ipv4"],"interfaces":["br-lan"],"macs":["00:e0:4c:68:00:d4"]})
            text=batch.call_args.args[0]
            self.assertIn('flush set inet fw4 tdge22_v6',text)
            self.assertIn('"br-lan" . 00:e0:4c:68:00:d4 timeout 15s',text)
            self.assertNotIn('add element inet fw4 tdge22_v6',text)
        self.assertIn("fib daddr type local",n.FW_TEXT)
        self.assertIn("th dport 53",n.FW_TEXT)
        self.assertIn("ct status dnat",n.FW_TEXT)
        self.assertNotIn("meta mark set",n.FW_TEXT)
    def test_only_dns_params_no_device_writes(self):
        with patch.object(n.legacy,"section_names",return_value=["@nameserver[0]"]),patch.object(n.legacy,"local_suffixes",return_value=["lan"]):
            keys,new=n.prepare_uci({"dns":{"fake-ip-filter":[]}},n.settings({}))
        self.assertFalse(any("access_control" in k or ".proxy." in k or ".rule" in k for k in keys))
        self.assertEqual(new["nikki."+n.PREFIX+"direct"]["fields"]["nameserver"][0],["udp://127.0.0.1:5335#DIRECT"])
        self.assertEqual(n.dns_policy(["lan"]),{"+.lan":["udp://127.0.0.1:5354#DIRECT"]})
    def test_update_failure_preserves_rule(self):
        with tempfile.TemporaryDirectory() as td:
            d=pathlib.Path(td);p=d/"ads.txt";p.write_text("domain:old.example\n")
            with patch.object(n,"private"),patch.object(n,"STATE",d),patch.object(n,"rule_dir",return_value=d),patch.object(n,"UPDATE",d/"update.json"),patch.object(n,"JOURNAL",d/"journal.json"),patch.object(n,"settings",return_value=n.settings({})),patch.object(n,"refresh_ads",side_effect=e.Blocked("download failed")):
                with self.assertRaises(e.Blocked):n.update_ads()
            self.assertEqual(p.read_text(),"domain:old.example\n")
    def test_native_rpc_mutations_require_confirmation(self):
        for action in ("native-apply","native-stop","native-confirm","native-update","native-settings","native-ads-rollback"):
            self.assertFalse(rpc.start({"action":action,"confirm":False})["ok"])
    def test_no_native_dns_process_in_init(self):
        txt=(LIB.parents[2]/"etc/init.d/tgeek-dns-engine").read_text()
        self.assertIn("integration-monitor",txt)
        self.assertNotIn("/usr/bin/mosdns",txt)

if __name__=="__main__":unittest.main()
