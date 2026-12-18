"""Actual MosDNS core loopback tests for the generated native three-entry configuration."""
import pathlib
import sys
import tempfile
import socketserver
import urllib.request
from smoke_mosdns import e, dns_server, UDP, TCP, mosdns
import native as n

def main():
    with tempfile.TemporaryDirectory() as td, dns_server(socketserver.ThreadingUDPServer,UDP,"192.0.2.10") as cn, dns_server(socketserver.ThreadingTCPServer,TCP,"198.18.0.10") as nik, dns_server(socketserver.ThreadingTCPServer,TCP,"192.0.2.20") as lan:
        stage=pathlib.Path(td)
        files={"geosite_cn":"domain:baidu.com\n","geosite_apple":"domain:apple.com.cn\n","whitelist":"domain:original-white.example\n","blocklist":"domain:original-block.example\n","greylist":"domain:original-grey.example\n","ddnslist":"domain:ddns.example\n","adlist":"domain:ad.example\ndomain:allow.example\n",
               "allow":"domain:allow.example\n","block":"domain:manual-block.example\n","domestic":"domain:force-cn.example\n","foreign":"domain:foreign.baidu.com\n","ads":"domain:extra-ad.example\n","presets":"full:captive.apple.com\n","private":"domain:lan\ndomain:in-addr.arpa\nregexp:^[^.]+\\.?$\n"}
        patched="--patched" in sys.argv[2:]
        if patched:
            files["adlist"]+="||ad-format.example^\n||ad-allowed.example^\n@@||ad-allowed.example^\n"
            files["blocklist"]+="||block-format.example^\n"
        files["apple"]="domain:apple.com\n"
        files["cdn"]="domain:cdn.example\n"
        for slot in n.AD_SLOTS:files["ads-"+slot]=n.SENTINEL+"\n"
        files["ads-awa"]="domain:awa.example\n"
        for k,v in files.items():(stage/(k+".txt")).write_text(v)
        volatile=stage/"var-mosdns";volatile.mkdir()
        geo_sources={}
        for tag,name in (("geosite_cn","geosite_cn.txt"),("geosite_apple","geosite_apple.txt"),("adlist","geosite_category-ads-all.txt")):
            path=volatile/name;path.write_text(files[tag]);geo_sources[tag]=path
        orig={"log":{"level":"warn"},"plugins":[e.plugin(k,"adblock_set" if patched and k in ("blocklist","adlist") else "domain_set",{"files":[str(geo_sources.get(k,stage/(k+".txt")))]}) for k in ("geosite_cn","geosite_apple","whitelist","blocklist","greylist","ddnslist","adlist")]}
        if patched:orig["plugins"].insert(0,e.plugin("stats_collector","stats_api",{"capacity":2000}))
        cfg=n.build_config(orig,n.settings({"ttl_min":30,"ttl_max":600}),stage,main=15530,proxy=15533,direct=15535,local=15534,api=e.API,apple=True,trusted_roots=(str(stage)+"/",))
        imports=n.native_rule_files(cfg,roots=(str(stage)+"/",))
        needed=n.geo_export_tags(imports,volatile=str(volatile)+"/")
        assert needed==["apple","category-ads-all"],needed
        # Reproduce native v2dat_dump removing old rules on switch to custom mode.
        # Actual native exporter source signature is separately verified in CI.
        old_geo={p.name:p.read_text() for p in volatile.glob("geo*.txt")}
        for p in volatile.glob("geo*.txt"):p.unlink()
        (volatile/"geosite_cn.txt").write_text(old_geo["geosite_cn.txt"])
        try:
            n.native_rule_files(cfg,roots=(str(stage)+"/",))
            raise AssertionError("Missing Apple/ads file not detected")
        except e.Blocked:pass
        for tag in needed:
            name="geosite_"+tag+".txt"
            (volatile/name).write_text(old_geo[name])
        assert n.native_rule_files(cfg,roots=(str(stage)+"/",))==imports
        for p in cfg["plugins"]:
            if p["tag"] in ("tg22_cn_upstream","tg30_apple_upstream"):p["args"]={"concurrent":1,"upstreams":[{"addr":f"udp://127.0.0.1:{cn.server_address[1]}"}]}
            if p["tag"]=="tg22_nikki_upstream":p["args"]={"concurrent":1,"upstreams":[{"addr":f"tcp://127.0.0.1:{nik.server_address[1]}"}]}
            if p["tag"]=="tg31_real_upstream":p["args"]={"concurrent":1,"upstreams":[{"addr":f"tcp://127.0.0.1:{lan.server_address[1]}"}]}
            if p["tag"]=="tg22_lan_upstream":p["args"]={"concurrent":1,"upstreams":[{"addr":f"tcp://127.0.0.1:{lan.server_address[1]}"}]}
        with mosdns(sys.argv[1],cfg,stage):
            def q(p,d,host="127.0.0.1",tcp=False):return e.query(p,host,d,tcp=tcp)
            assert q(15530,"www.baidu.com")["answers"]==["192.0.2.10"]
            count=cn.count
            assert q(15535,"www.baidu.com",tcp=True)["answers"]==["192.0.2.10"]
            assert q(15533,"www.baidu.com")["answers"]==["192.0.2.10"] and cn.count==count
            assert q(15533,"www.google.com")["answers"]==["198.18.0.10"]
            before=nik.count
            assert q(15530,"www.google.com")["answers"]==["192.0.2.10"]
            assert q(15535,"www.google.com")["answers"]==["192.0.2.10"] and nik.count==before
            for domain in ("ad.example","extra-ad.example","awa.example","manual-block.example","original-block.example"):
                for port in (15530,15533,15535):
                    assert q(port,domain)["status"]=="NXDOMAIN",(port,domain)
            if patched:
                for domain in ("ad-format.example","sub.ad-format.example","block-format.example"):
                    for port in (15530,15533,15535):assert q(port,domain)["status"]=="NXDOMAIN",(port,domain)
                assert q(15533,"ad-allowed.example")["answers"]==["198.18.0.10"]
            assert q(15533,"allow.example")["answers"]==["198.18.0.10"]
            assert q(15530,"allow.example")["answers"]==["192.0.2.10"]
            assert q(15533,"force-cn.example")["answers"]==["192.0.2.10"]
            assert q(15533,"foreign.baidu.com")["answers"]==["198.18.0.10"]
            assert q(15535,"foreign.baidu.com")["answers"]==["192.0.2.20"]
            assert q(15533,"cdn.example")["answers"]==["192.0.2.10"]
            assert q(15535,"cdn.example")["answers"]==["192.0.2.10"]
            assert q(15533,"original-white.example")["answers"]==["192.0.2.10"]
            assert q(15533,"original-grey.example")["answers"]==["198.18.0.10"]
            assert q(15533,"apple.com.cn")["answers"]==["192.0.2.10"]
            for port in (15530,15533,15535):
                assert q(port,"nas.lan")["answers"]==["192.0.2.20"]
                assert q(port,"www.baidu.com",host="::1",tcp=True)["answers"]==["192.0.2.10"]
            with urllib.request.urlopen("http://127.0.0.1:%d/metrics"%e.API,timeout=3) as r:
                raw=r.read().decode();metrics=n.path_metrics(raw);ads=n.ad_metrics(raw)
            assert ads["ad_hits_by_slot"]["awa"]==3 and ads["ad_hits_by_slot"]["aggregate"]==3,ads
            assert all(metrics[k] is not None and metrics[k]>0 for k in ("domestic_queries","foreign_queries","direct_queries")),metrics
        # Prove standalone can start with no 1053 upstream: domestic and local work,
        # unauthorized foreign returns SERVFAIL; authorized mock DoH returns real record.
        for allow in (False,True):
            standalone=n.build_config(orig,n.settings({"run_mode":"standalone","standalone_foreign":allow}),stage,main=15530,proxy=15533,direct=15535,local=15534,api=e.API,apple=True,trusted_roots=(str(stage)+"/",))
            for p in standalone["plugins"]:
                if p["tag"] in ("tg22_cn_upstream","tg30_apple_upstream"):p["args"]={"concurrent":1,"upstreams":[{"addr":f"udp://127.0.0.1:{cn.server_address[1]}"}]}
                if p["tag"]=="tg31_real_upstream":p["args"]={"concurrent":1,"upstreams":[{"addr":f"tcp://127.0.0.1:{lan.server_address[1]}"}]}
                if p["tag"]=="tg22_lan_upstream":p["args"]={"concurrent":1,"upstreams":[{"addr":f"tcp://127.0.0.1:{lan.server_address[1]}"}]}
            before=nik.count
            with mosdns(sys.argv[1],standalone,stage):
                assert e.query(15530,"127.0.0.1","www.baidu.com")["answers"]==["192.0.2.10"]
                assert e.query(15530,"127.0.0.1","nas.lan")["answers"]==["192.0.2.20"]
                q=e.query(15530,"127.0.0.1","www.google.com")
                assert (q["answers"]==["192.0.2.20"] if allow else q["status"]=="SERVFAIL"),q
            assert nik.count==before
        print("PASS: GeoSite custom-mode deletion/regeneration fixture, native config, shared domestic cache, independent fake IP, three-entry ads, DNS exceptions, IPv6 TCP and private zone")

if __name__=="__main__":main()
