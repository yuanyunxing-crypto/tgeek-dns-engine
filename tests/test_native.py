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
    def test_r15_native_plugins_preserved(self):
        sample=self.sample()
        for row in sample["plugins"]:
            if row["tag"] in ("blocklist","adlist"):row["type"]="adblock_set"
        sample["plugins"].insert(0,e.plugin("stats_collector","stats_api",{"capacity":2000,"dump_file":"/etc/mosdns/stats.dump","dump_interval":600}))
        cfg=n.build_config(sample,n.settings({}),"/etc/tgeek-dns-engine/v22/rules")
        tags={p["tag"]:p for p in cfg["plugins"]}
        for tag in ("blocklist","adlist","stats_collector"):
            self.assertEqual(tags[tag],next(p for p in sample["plugins"] if p["tag"]==tag))
        for seq in ("tg22_bypass","tg22_proxy"):
            self.assertEqual(tags[seq]["args"][1]["exec"],"$stats_collector")
        cfg_off=n.build_config(sample,n.settings({}),"/etc/tgeek-dns-engine/v22/rules",adblock=False)
        self.assertIn("blocklist",{p["tag"] for p in cfg_off["plugins"]})
        self.assertNotIn("adlist",{p["tag"] for p in cfg_off["plugins"]})
        sample["plugins"].append(copy.deepcopy(sample["plugins"][0]))
        with self.assertRaises(e.Blocked):n.build_config(sample,n.settings({}),"/etc/tgeek-dns-engine/v22/rules")
    def test_custom_mode_requires_apple_only_when_enabled(self):
        original=self.sample()
        original["plugins"]=[p for p in original["plugins"] if p["tag"]!="geosite_apple"]
        cfg=n.build_config(original,n.settings({}),"/etc/tgeek-dns-engine/v22/rules",apple=False)
        self.assertNotIn("geosite_apple",{p["tag"] for p in cfg["plugins"]})
        self.assertIn("tg30_apple_base",{p["tag"] for p in n.build_config(original,n.settings({}),"/etc/tgeek-dns-engine/v22/rules",apple=True)["plugins"]})

    def test_native_geo_dependencies_and_original_type(self):
        files=["/var/mosdns/geosite_cn.txt","/var/mosdns/geosite_apple.txt","/var/mosdns/geosite_category-ads-all.txt","/etc/mosdns/rule/adlist/test.txt"]
        self.assertEqual(n.geo_export_tags(files),["apple","category-ads-all"])
        for bad in ("/var/mosdns/disable-ads.txt","/var/mosdns/geosite_a';x.txt","/var/mosdns/sub/geosite_apple.txt"):
            with self.assertRaises(e.Blocked):n.geo_export_tags([bad])
        self.assertIsNone(n.geo_original_kind("config mosdns 'config'\n"))
        self.assertIs(n.geo_original_kind("config mosdns 'config'\n option geosite_tags 'a b'\n"),False)
        self.assertIs(n.geo_original_kind("config mosdns 'config'\n list geosite_tags 'a'\n"),True)
        with self.assertRaises(e.Blocked):n.geo_original_kind("config mosdns 'config'\n list geosite_tags 'a'\n option geosite_tags 'b'\n")

    def test_native_rule_files_reject_missing_geosite_before_apply(self):
        with tempfile.TemporaryDirectory() as td:
            d=pathlib.Path(td)
            cn=d/"geosite_cn.txt";cn.write_text("domain:baidu.com\n")
            apple=d/"geosite_apple.txt"
            cfg={"plugins":[e.plugin("geosite_cn","domain_set",{"files":[str(cn)]}),
                            e.plugin("geosite_apple","domain_set",{"files":[str(apple)]})]}
            with self.assertRaisesRegex(e.Blocked,"geosite_apple.txt"):n.native_rule_files(cfg,roots=(td+"/",))
            apple.write_text("")
            with self.assertRaisesRegex(e.Blocked,"规则为空"):n.native_rule_files(cfg,roots=(td+"/",))
            apple.write_text("domain:apple.com.cn\n")
            self.assertEqual(n.native_rule_files(cfg,roots=(td+"/",)),sorted(map(str,(cn,apple))))
        with patch.object(n,"tun_dns_plan",return_value={"overwrite":False}),patch.object(n.legacy,"section_names",return_value=[]),patch.object(n.legacy,"local_suffixes",return_value=["lan"]):
            updates,_=n.prepare_uci({"dns":{}},n.settings({}),{"update":True,"desired":["existing","apple","category-ads-all"]})
            self.assertEqual(updates[n.GEO_KEY],(["existing","apple","category-ads-all"],True))

    def test_health_reports_actual_dns_status(self):
        with patch.object(e,"query",return_value={"status":"SERVFAIL","answers":[]}),patch.object(e,"run",return_value="running"),patch.object(n.time,"sleep"):
            with self.assertRaisesRegex(e.Blocked,"53.*SERVFAIL.*running"):n.health()

    def company_tun(self):
        return {"tun":{"enable":True,"stack":"mixed","dns-hijack":["any:53","tcp://any:53"],"auto-route":False,"auto-redirect":False,"auto-detect-interface":False,"device":"nikki","disable-icmp-forwarding":True},"dns":{"fake-ip-filter":[]}}
    def test_nikki_native_override_source_guard(self):
        txt="""config_get_bool overwrite_tun_dns_hijack "mixin" "tun_dns_hijack" 0
        if [ "$overwrite_tun_dns_hijack" = 1 ]; then
            yq -M -i 'del(.tun.dns-hijack)' "$RUN_PROFILE_PATH"
        fi
        yq -M -i '...' "$RUN_PROFILE_PATH" "$MIXIN_FILE_PATH" -
        """
        with tempfile.TemporaryDirectory() as td:
            f=pathlib.Path(td)/"nikki";f.write_text(txt)
            inc=pathlib.Path(td)/"include.sh";inc.write_text('HOME_DIR="/etc/nikki"\nMIXIN_FILE_PATH="$HOME_DIR/mixin.yaml"\n')
            self.assertTrue(n.tun_override_supported(f,inc))
            f.write_text(txt.replace("del(.tun.dns-hijack)","del(.tun)"))
            self.assertFalse(n.tun_override_supported(f,inc))
    def test_company_tun_native_overwrite_and_validation(self):
        runtime=self.company_tun()
        with patch.object(n.legacy,"get",return_value="0"),patch.object(n,"tun_override_supported",return_value=True),patch.object(n,"empty_mixin",return_value=""),patch.object(n.legacy,"section_names",return_value=[]),patch.object(n.legacy,"local_suffixes",return_value=["lan"]):
            plan=n.tun_dns_plan(runtime,allow_inherited=True)
            self.assertTrue(plan["overwrite"] and plan["inherited"])
            keys,_=n.prepare_uci(runtime,n.settings({}))
            self.assertEqual(keys["nikki.mixin.tun_dns_hijack"],(["1"],False))
            self.assertEqual(keys["nikki.mixin.tun_dns_hijacks"],(None,True))
            self.assertEqual(keys["nikki.mixin.mixin_file_content"],(["1"],False))
            self.assertFalse(any(k=="nikki.mixin.tun_enabled" or ".proxy." in k or "access_control" in k for k in keys))
            with self.assertRaises(e.Blocked):n.tun_dns_plan(runtime,allow_inherited=False)
            clean=copy.deepcopy(runtime);del clean["tun"]["dns-hijack"]
            with self.assertRaises(e.Blocked):n.tun_dns_plan(clean,allow_inherited=False)
            clean["tun"]["dns-hijack"]=[]
            n.tun_dns_plan(clean,allow_inherited=False)
            self.assertEqual(n.tun_routing_hash(runtime),n.tun_routing_hash(clean))
            clean["tun"]["stack"]="system"
            self.assertNotEqual(n.tun_routing_hash(runtime),n.tun_routing_hash(clean))
    def test_tun_unrecognized_hijack_or_auto_route_blocked(self):
        with patch.object(n.legacy,"get",return_value="0"),patch.object(n,"tun_override_supported",return_value=True):
            for key,value in (("auto-route",True),("auto-redirect",True),("dns-mode","native"),("dns-hijack",["any:853"]),("dns-hijack","any:53")):
                runtime=self.company_tun();runtime["tun"][key]=value
                with self.assertRaises(e.Blocked):n.tun_dns_plan(runtime,allow_inherited=True)
            runtime=self.company_tun();runtime["listeners"]=[{"type":"tun","name":"custom"}]
            with self.assertRaises(e.Blocked):n.tun_dns_plan(runtime,allow_inherited=True)
        with patch.object(n.legacy,"get",return_value="0"),patch.object(n,"tun_override_supported",return_value=False):
            with self.assertRaises(e.Blocked):n.tun_dns_plan(self.company_tun(),allow_inherited=True)
    def test_dormant_mixin_guard_and_rollback_path(self):
        with tempfile.TemporaryDirectory() as td:
            p=pathlib.Path(td)/"mixin.yaml";p.write_text("# original default\n")
            self.assertEqual(n.empty_mixin(p),"# original default\n")
            p.write_text("rules:\n  - MATCH,DIRECT\n")
            with self.assertRaises(e.Blocked):n.empty_mixin(p)
            with patch.object(n,"NIKKI_MIXIN",p):
                self.assertNotIn(p,n.owned_paths({"manifest":{}}))
                self.assertIn(p,n.owned_paths({"manifest":{str(p):None}}))
    def test_tun_delete_list_and_restore(self):
        with patch.object(n.legacy,"uci_del") as delete,patch.object(n.legacy,"uci_add") as add:
            key="nikki.mixin.tun_dns_hijacks"
            n.set_value(key,None,True)
            delete.assert_called_once_with(key);add.assert_not_called()
            n.set_value(key,["tcp://any:53","udp://any:53"],True)
            self.assertEqual([c.args for c in add.call_args_list],[(key,"tcp://any:53"),(key,"udp://any:53")])
    def test_native_one_config_three_ports(self):
        cfg=n.build_config(self.sample(),n.settings({}),"/etc/tgeek-dns-engine/v22/rules")
        tags={p["tag"]:p for p in cfg["plugins"]}
        self.assertEqual(tags["tg22_main_udp"]["args"]["entry"],"tg22_bypass")
        self.assertEqual(tags["tg22_proxy_udp"]["args"]["entry"],"tg22_proxy")
        self.assertEqual(tags["tg22_direct_v4_tcp"]["args"]["entry"],"tg22_direct")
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
            self.assertEqual(a[1]["exec"],"reject 3")
            self.assertIn("qname $tg22_block",str(a[1]))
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
            n.sync_sets({"families":["ipv4","ipv6"],"interfaces":["br-lan"],"macs":["00:e0:4c:68:00:d4"]})
            text=batch.call_args.args[0]
            self.assertIn('flush set inet fw4 tdge22_v6',text)
            self.assertIn('"br-lan" . 00:e0:4c:68:00:d4 timeout 20s',text)
            self.assertIn('add element inet fw4 tdge22_v6',text)
            self.assertIn('add element inet fw4 tdge22_ready',text)
            self.assertIn('flush set inet fw4 tdge22_ready',text)
        self.assertIn("fib daddr type local",n.FW_TEXT)
        self.assertIn("th dport 53",n.FW_TEXT)
        self.assertIn("ct status dnat",n.FW_TEXT)
        self.assertNotIn("meta mark set",n.FW_TEXT)
    def test_guard_scope_and_expiry(self):
        fw=n.firewall_text(["br-lan"])
        self.assertIn('elements = { "br-lan" }',fw)
        self.assertIn('fib daddr type != local',fw)
        self.assertIn('th dport { 853, 1053, 5335, 5354, 5533 }',fw)
        self.assertIn('ip daddr { 1.1.1.1, 8.8.8.8 }',fw)
        with patch.object(n,"nft_batch") as batch:
            n.pause()
            self.assertIn("flush set inet fw4 tdge22_ready",batch.call_args.args[0])
            self.assertNotIn("flush set inet fw4 tdge22_scope",batch.call_args.args[0])
            with self.assertRaises(e.Blocked):n.sync_sets({"families":["ipv4"],"interfaces":["br-lan"],"macs":[]})
        for bad in ([],["lo"],['a"; drop']):
            with self.assertRaises(e.Blocked):n.firewall_text(bad)
    def test_only_dns_params_no_device_writes(self):
        with patch.object(n.legacy,"section_names",return_value=["@nameserver[0]"]),patch.object(n.legacy,"local_suffixes",return_value=["lan"]):
            keys,new=n.prepare_uci({"dns":{"fake-ip-filter":[]}},n.settings({}))
        self.assertFalse(any("access_control" in k or ".proxy." in k or ".rule" in k for k in keys))
        self.assertEqual(new["nikki."+n.PREFIX+"direct"]["fields"]["nameserver"][0],["udp://127.0.0.1:5335#DIRECT"])
        self.assertEqual(n.dns_policy(["lan"]),{"+.lan":["udp://127.0.0.1:5354#DIRECT"]})
    def test_update_failure_preserves_rule(self):
        with tempfile.TemporaryDirectory() as td:
            d=pathlib.Path(td);p=d/"ads.txt";p.write_text("domain:old.example\n")
            with patch.object(n.e,"locked",side_effect=lambda **kw:__import__("contextlib").nullcontext()),patch.object(n,"private"),patch.object(n,"STATE",d),patch.object(n,"rule_dir",return_value=d),patch.object(n,"UPDATE",d/"update.json"),patch.object(n,"JOURNAL",d/"journal.json"),patch.object(n,"settings",return_value=n.settings({})),patch.object(n,"refresh_ads",side_effect=e.Blocked("download failed")):
                with self.assertRaises(e.Blocked):n.update_ads()
            self.assertEqual(p.read_text(),"domain:old.example\n")
    def test_rpc_exposes_current_plan_version_and_tun_summary(self):
        plan={"version":e.VERSION,"plan_id":"test","tun_dns_plan":{"overwrite":True,"message":"explicit empty list"},"hashes":{"secret":"not exposed"},"blockers":[]}
        with patch.object(rpc,"ensure_base"),patch.object(rpc,"job_state",return_value={}),patch.object(rpc.native,"status",return_value={}),patch.object(rpc,"get",side_effect=lambda p,*a:plan if p.name=="native-plan.json" else None):
            status=rpc.status()
        self.assertEqual(status["version"],status["integration_plan"]["version"])
        self.assertEqual(status["integration_plan"]["tun_dns_plan"],plan["tun_dns_plan"])
        self.assertNotIn("hashes",status["integration_plan"])
    def test_native_rpc_mutations_require_confirmation(self):
        for action in ("native-apply","native-stop","native-confirm","native-update","native-settings","native-ads-rollback"):
            self.assertFalse(rpc.start({"action":action,"confirm":False})["ok"])
    def test_no_native_dns_process_in_init(self):
        txt=(LIB.parents[2]/"etc/init.d/tgeek-dns-engine").read_text()
        self.assertIn("integration-monitor",txt)
        self.assertNotIn("/usr/bin/mosdns",txt)

if __name__=="__main__":unittest.main()
