import io
import json
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import patch

LIB=pathlib.Path(__file__).parents[1]/"root/usr/libexec/tgeek-dns-v21"
sys.path.insert(0,str(LIB))
import engine as e
import production as p
import rpc

class ProductionTest(unittest.TestCase):
    def test_bypass_never_forwards_to_nikki(self):
        cfg=p.build_config("private.txt")
        tags={v["tag"]:v for v in cfg["plugins"]}
        self.assertNotIn("1053",str(cfg))
        self.assertEqual(tags["tg_main_udp"]["args"]["entry"],"tg_direct")
        self.assertEqual(tags["tg_direct_tcp_v4"]["args"]["entry"],"tg_direct")
        self.assertEqual(tags["tg_cn_cache"]["args"]["size"],16000)
    def test_local_routing_before_cache(self):
        cfg=p.build_config("private.txt")
        seq=next(v["args"] for v in cfg["plugins"] if v["tag"]=="tg_direct")
        self.assertEqual(seq[:2],[e.step("goto tg_local","qname $tg_private_domains"),e.step("goto tg_local","qtype 12")])
    def test_direct_listener_loopback_only(self):
        cfg=p.build_config("private.txt")
        for v in cfg["plugins"]:
            if v["tag"].startswith("tg_direct_"):
                self.assertIn(v["args"]["listen"],("127.0.0.1:5335","[::1]:5335"))
    def test_proxy_choice_rejects_direct_and_cycle(self):
        rec={"g":{"type":"Selector","now":"DIRECT","all":["DIRECT","x"]},"DIRECT":{"type":"Direct"},"x":{"type":"Shadowsocks"}}
        self.assertFalse(p.proxy_leaf_ok(rec,"g"))
        rec["g"]["now"]="x";self.assertTrue(p.proxy_leaf_ok(rec,"g"))
        rec["g"]["now"]="g";self.assertFalse(p.proxy_leaf_ok(rec,"g"))
    def test_loadbalance_rejects_direct(self):
        rec={"g":{"type":"LoadBalance","all":["x","DIRECT"]},"DIRECT":{"type":"Direct"},"x":{"type":"Vless"}}
        self.assertFalse(p.proxy_leaf_ok(rec,"g"))
    def provider_fixture(self):
        g="🚀 默认代理"; f="🔯 香港故转"; u="🇭🇰 香港多宝"; n="🇭🇰香港05-hkt-流媒体"
        records={g:{"type":"Selector","now":f,"all":[f]},f:{"type":"Fallback","now":u,"all":[u]},
                 u:{"type":"URLTest","now":n,"all":[n]}}
        payload={"providers":{"subscription":{"proxies":[{"name":n,"type":"Shadowsocks"}]},
                              "empty":{"proxies":None}}}
        return g,n,records,payload
    def test_company_nested_provider_selection(self):
        g,n,records,payload=self.provider_fixture()
        self.assertFalse(p.proxy_leaf_ok(records,g))
        report=p.proxy_report(records,g,p.provider_index(payload))
        self.assertTrue(report["ok"])
        self.assertEqual(report["chain"][-1],{"name":n,"type":"Shadowsocks","source":"provider"})
    def test_provider_duplicates_safe_only_for_equivalent_proxy_types(self):
        g,n,records,payload=self.provider_fixture()
        payload["providers"]["copy"]={"proxies":[{"name":n,"type":"Shadowsocks"}]}
        self.assertTrue(p.proxy_report(records,g,p.provider_index(payload))["ok"])
        payload["providers"]["copy"]["proxies"][0]["type"]="Direct"
        self.assertEqual(p.proxy_report(records,g,p.provider_index(payload))["reason"],"ambiguous")
        records[n]={"type":"Shadowsocks"}
        self.assertFalse(p.proxy_report(records,g,p.provider_index(payload))["ok"])
    def test_provider_direct_unknown_missing_blocked(self):
        g,n,records,payload=self.provider_fixture()
        for typ,reason in (("Direct","non_proxy"),("Reject","non_proxy"),("SomethingNew","unknown_type")):
            payload["providers"]["subscription"]["proxies"][0]["type"]=typ
            self.assertEqual(p.proxy_report(records,g,p.provider_index(payload))["reason"],reason)
        self.assertEqual(p.proxy_report(records,g,{})["reason"],"missing")
    def test_provider_loadbalance_all_candidates_verified(self):
        records={"g":{"type":"LoadBalance","all":["node","DIRECT"]}}
        nodes={"node":[{"name":"node","type":"Vless"}],"DIRECT":[{"name":"DIRECT","type":"Direct"}]}
        self.assertFalse(p.proxy_report(records,"g",nodes)["ok"])
        records["g"]["all"]=["node"]
        self.assertTrue(p.proxy_report(records,"g",nodes)["ok"])
    def test_provider_api_and_bearer(self):
        g,n,records,payload=self.provider_fixture()
        with patch.object(p,"local_controller",return_value="http://[::1]:9090"),patch.object(p.urllib.request,"build_opener") as make:
            op=make.return_value
            requests=[]
            def get(req,timeout):
                requests.append((req.full_url,req.headers))
                obj={"proxies":records} if req.full_url.endswith("/proxies") and "/providers/" not in req.full_url else payload
                return io.BytesIO(json.dumps(obj).encode())
            op.open.side_effect=get
            report=p.group_report({"secret":"test-only"},g)
            self.assertTrue(report["ok"])
            self.assertEqual([a for a,b in requests],["http://[::1]:9090/proxies","http://[::1]:9090/providers/proxies"])
            self.assertTrue(all(h["Authorization"]=="Bearer test-only" for a,h in requests))
            self.assertNotIn("test-only",json.dumps(report))
            op.open.side_effect=[io.BytesIO(json.dumps({"proxies":records}).encode()),OSError("unavailable")]
            self.assertEqual(p.group_report({},g)["reason"],"providers_error")
    def test_malformed_provider_refused(self):
        for malformed in ({},{ "providers":{"p":{"proxies":{}}}},{ "providers":{"p":{"proxies":[{"type":"Direct"}]}}}):
            with self.assertRaises(ValueError):p.provider_index(malformed)
    def test_group_names_and_foreign_endpoints(self):
        self.assertEqual(p.foreign_servers("🚀 默认代理"),["https://1.1.1.1/dns-query#🚀 默认代理","https://8.8.8.8/dns-query#🚀 默认代理"])
        for n in ("","a#DIRECT","x\ny","a&skip-cert-verify=true"):
            self.assertFalse(p.group_valid(n))
    def test_local_controller_rejects_remote(self):
        with patch.object(e,"local_addresses",return_value={"127.0.0.1","::1"}):
            self.assertEqual(p.local_controller({"external-controller":"[::]:9090"}),"http://[::1]:9090")
            with self.assertRaises(e.Blocked):p.local_controller({"external-controller":"203.0.113.1:9090"})
    def test_acl_dns_flags_only(self):
        calls=[]
        lan=[{"section":"@lan_access_control[0]","proxy":"1"},{"section":"@lan_access_control[1]","proxy":"0"}]
        router=[{"section":"@router_access_control[0]","proxy":"1"}]
        with patch.object(p,"acl_data",return_value=(lan,router)),patch.object(p,"section_names",return_value=[]),patch.object(p,"uci_set",side_effect=lambda a,b:calls.append((a,b))),patch.object(p,"uci_add"),patch.object(p,"uci_del"),patch.object(e,"run"):
            p.update_nikki({},"🚀 默认代理",["lan"],True)
        self.assertIn(("nikki.@lan_access_control[0].dns","1"),calls)
        self.assertIn(("nikki.@lan_access_control[1].dns","0"),calls)
        self.assertIn(("nikki.@router_access_control[0].dns","0"),calls)
        self.assertFalse(any(k.endswith(".proxy") for k,v in calls))
    def test_production_requires_confirmation(self):
        for action in ("prod-start","prod-confirm","prod-stop","prod-group"):
            self.assertFalse(rpc.start({"action":action,"confirm":False})["ok"])
    def test_trial_rollback_refuses_drift(self):
        j={"state":"trial","post_hash":{}}
        with tempfile.TemporaryDirectory() as td,patch.object(p.m,"config_changes",return_value=["nikki"]):
            with self.assertRaises(e.Blocked):p.rollback(pathlib.Path(td),j)
        self.assertEqual(j["state"],"trial")
    def test_trial_rollback_restores_only_changed_config(self):
        with tempfile.TemporaryDirectory() as td:
            d=pathlib.Path(td)
            path="/etc/config/dhcp"; saved=d/"files"/path.lstrip("/")
            saved.parent.mkdir(parents=True);saved.write_text("old")
            j={"state":"applying","entries":{path:{"sha256":e.sha(saved)}},"changed":[path],"native_enabled":True}
            with patch.object(p,"svc") as svc,patch.object(p.m,"restore_one") as restore,patch.object(p.m,"health"),patch.object(e,"run"),patch.object(p,"CONFIG",d/"prod.json"),patch.object(p,"STATE",d),patch.object(p,"save"):
                p.rollback(d,j,force_partial=True)
            restore.assert_called_once_with(d,path,j["entries"][path])
            self.assertIn(unittest.mock.call("mosdns","enable"),svc.call_args_list)
            self.assertEqual(j["state"],"rolled_back")
    def test_expired_trial_not_confirmed(self):
        j={"state":"trial","deadline":1}
        with patch.object(p,"latest",return_value=(pathlib.Path("/tmp/example"),j)),patch.object(p,"rollback") as back:
            with self.assertRaises(e.Blocked):p.confirm()
            back.assert_called_once()
        self.assertEqual(j["state"],"trial")

if __name__=="__main__":unittest.main()
