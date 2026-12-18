import hashlib
import json
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import patch
from contextlib import ExitStack

LIB=pathlib.Path(__file__).parents[1]/"root/usr/libexec/tgeek-dns-v21"
sys.path.insert(0,str(LIB))
import migration as m
import engine as e
import rpc

GUARD='''# TGEEK DNS Guard managed by tgeek-mosdns
chain tgeek_dns_guard {
    type nat hook prerouting priority -160; policy accept;
    iifname != "br-lan" return
    fib daddr type local return
    meta nfproto ipv4 udp dport 53 counter redirect to :53 comment "TGEEK IPv4 UDP"
    meta nfproto ipv4 tcp dport 53 counter redirect to :53 comment "TGEEK IPv4 TCP"
    meta nfproto ipv6 udp dport 53 counter redirect to :53 comment "TGEEK IPv6 UDP"
    meta nfproto ipv6 tcp dport 53 counter redirect to :53 comment "TGEEK IPv6 TCP"
}
'''

class MigrationTest(unittest.TestCase):
    def test_whitelist_exact_section(self):
        data="a.example\n"+m.START+"\nold.example\n"+m.END+"\nb.example\n"
        self.assertEqual(m.clean_white(data),("a.example\nb.example\n",3))
    def test_multiple_or_broken_markers_refused(self):
        for txt in (m.START+"\n", m.END+"\n"+m.START, m.START+"\n"+m.START+"\n"+m.END,
                    "# TGEEK-MOSDNS-MANAGED RULES malformed\n"):
            with self.assertRaises(e.Blocked):m.clean_white(txt)
    def test_cron_preserves_other_jobs(self):
        data="0 * * * * /usr/bin/other\n# TGEEK-MOSDNS-V21-WEEKLY\n17 4 * * 0 /usr/bin/tgeek-mosdns update >/tmp/test 2>&1\n0 1 * * * /usr/share/mosdns/mosdns.uc update\n"
        self.assertEqual(m.clean_cron(data),("0 * * * * /usr/bin/other\n0 1 * * * /usr/share/mosdns/mosdns.uc update\n",2))
    def test_remove_only_exact_local_ads(self):
        s="geosite.dat file:///etc/mosdns/rule/awavenue.txt https://example/youtubelist.txt /etc/mosdns/rule/youtubelist.txt"
        self.assertEqual(m.source_removals(s),["/etc/mosdns/rule/youtubelist.txt","file:///etc/mosdns/rule/awavenue.txt"])
    def test_guard_exact(self):
        self.assertTrue(m.guard_valid(GUARD,file=True))
        self.assertTrue(m.guard_valid("table inet fw4 {\n"+GUARD.replace("priority -160","priority mangle - 10").replace("counter redirect","counter packets 1 bytes 2 redirect")+"}\n"))
        self.assertFalse(m.guard_valid(GUARD.replace("iifname","oifname"),file=True))
        self.assertFalse(m.guard_valid(GUARD.replace("fib daddr type local return","fib daddr type local return\n drop"),file=True))
        self.assertFalse(m.guard_valid(GUARD.replace("# TGEEK DNS Guard managed by tgeek-mosdns",""),file=True))
    def test_manifest_sha256_160(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t)/"f";p.write_bytes(b"native")
            d=hashlib.sha256(b"native").hexdigest()[:40]
            manifest=m.parse_manifest(f"sha256-160:{d} etc/init.d/mosdns\n")
            self.assertTrue(m.matches(p,manifest[m.INIT]))
            self.assertFalse(m.matches(p,"sha256-160:"+"0"*40))
    def test_rom_version_metadata(self):
        self.assertEqual(m.package_stanza("Package: other\nVersion: 1\n\nPackage: luci-app-mosdns\nVersion: 1.7.15-r1\nStatus: install ok installed\n",m.PKG)["Version"],"1.7.15-r1")
    def test_nikki_hash_excludes_only_owned_ads(self):
        a={"rules":["DOMAIN,example.com,DIRECT",m.N_RULE],"rule-providers":{m.NNAME:{"type":"file"},"keep":{"type":"http"}},"proxy-groups":[{"name":"HK"}],"dns":{"enable":True}}
        b={"rules":["DOMAIN,example.com,DIRECT"],"rule-providers":{"keep":{"type":"http"}},"proxy-groups":[{"name":"HK"}],"dns":{"enable":True}}
        self.assertEqual(m.nikki_other(a),m.nikki_other(b))
        b["proxy-groups"]=[{"name":"US"}]
        self.assertNotEqual(m.nikki_other(a),m.nikki_other(b))
    def test_backup_corruption_refused(self):
        with tempfile.TemporaryDirectory() as t:
            d=pathlib.Path(t);p=d/"live";p.write_text("changed")
            f=d/"files"/str(p).lstrip("/");f.parent.mkdir(parents=True);f.write_text("bad")
            with self.assertRaises(e.Blocked):m.restore_one(d,str(p),{"sha256":"0"*64,"uid":0,"gid":0,"mode":0o600})
            self.assertEqual(p.read_text(),"changed")
    def test_rollback_restores_only_marked_path(self):
        with tempfile.TemporaryDirectory() as t:
            d=pathlib.Path(t);p=d/"live";p.write_text("changed");other=d/"other";other.write_text("untouched")
            f=d/"files"/str(p).lstrip("/");f.parent.mkdir(parents=True);f.write_text("original"); st=f.stat()
            meta={"mutated":[str(p)],"entries":{str(p):{"sha256":e.sha(f),"uid":st.st_uid,"gid":st.st_gid,"mode":0o600}},
                  "plan":{"guard_running":False},"protected":{}}
            with patch.object(m,"health"),patch.object(m,"PROTECT",()):
                self.assertEqual(m.rollback(d,meta),[])
            self.assertEqual(p.read_text(),"original")
            self.assertEqual(other.read_text(),"untouched")
            self.assertEqual(meta["state"],"rolled_back")
    def test_apply_failure_rolls_back_modified_file(self):
        with tempfile.TemporaryDirectory() as t:
            d=pathlib.Path(t); live=d/"live"; live.write_text("old")
            native=d/"original"; native.write_text("native")
            saved=d/"files"/str(live).lstrip("/"); saved.parent.mkdir(parents=True);saved.write_text("old")
            st=saved.stat(); p=str(live)
            plan={"blockers":[],"no_changes":False,"paths":[p],"pre_hash":{p:e.sha(live)},
                  "restore":{p:{"source":str(native),"sha256":e.sha(native)}},
                  "cron_rows":0,"whitelist_rows":0,"ad_sources":[],"delete_direct_flag":False,
                  "remove_nikki_ads":False,"restart_nikki":False,"restart_mosdns":False,"guard":False,
                  "guard_running":False,"remove_files":[],"actions":["restore"]}
            meta={"state":"prepared","backup":str(d),"entries":{p:{"sha256":e.sha(saved),"uid":st.st_uid,"gid":st.st_gid,"mode":0o600}},
                  "protected":{},"mutated":[],"plan":plan}
            with patch.object(m,"LATEST",d/"latest"),patch.object(m,"RESULT",d/"result.json"),patch.object(m,"PROTECT",()),patch.object(m,"snapshot",return_value=(d,meta)),patch.object(m,"health",side_effect=[None,e.Blocked("injected DNS failure"),None]):
                with self.assertRaises(e.Blocked):m.apply(plan)
            self.assertEqual(live.read_text(),"old")
            self.assertEqual(meta["state"],"rolled_back")
            self.assertEqual(json.loads((d/"result.json").read_text())["state"],"rolled_back")
    def test_manual_rollback_rejects_post_migration_drift(self):
        with tempfile.TemporaryDirectory() as t:
            back=pathlib.Path(t);d=back/"transaction";d.mkdir()
            live=back/"live";live.write_text("user edit")
            latest=back/"latest.json";latest.write_text(json.dumps({"backup":str(d)}))
            (d/"journal.json").write_text(json.dumps({"state":"committed","post_hash":{str(live):"not-current"}}))
            with patch.object(m,"BACK",back),patch.object(m,"LATEST",latest),patch.object(m,"config_changes",return_value=[]):
                with self.assertRaises(e.Blocked):m.manual_rollback()
            self.assertEqual(live.read_text(),"user edit")
    def test_rpc_rejects_arbitrary_action(self):
        self.assertFalse(rpc.start({"action":"shell","confirm":True})["ok"])
        self.assertFalse(rpc.start({"action":"apply","confirm":False})["ok"])
        self.assertFalse(rpc.start({"action":"rollback","confirm":"true"})["ok"])
    def test_rpc_status_rejects_symlink_base(self):
        with tempfile.TemporaryDirectory() as t:
            base=pathlib.Path(t)/"state";base.symlink_to(t,target_is_directory=True)
            with patch.object(rpc,"BASE",base):
                with self.assertRaises((e.Blocked,OSError)):rpc.status()
    def test_rpc_get_rejects_symlink(self):
        with tempfile.TemporaryDirectory() as t:
            target=pathlib.Path(t)/"private";target.write_text('{"secret":true}')
            link=pathlib.Path(t)/"link";link.symlink_to(target)
            self.assertIsNone(rpc.get(link))
    def test_luci_acl_has_no_wildcard_access(self):
        root=LIB.parents[2]
        acl=json.loads((root/"usr/share/rpcd/acl.d/luci-app-tgeek-dns-engine.json").read_text())
        group=acl["luci-app-tgeek-dns-engine"]
        self.assertEqual(group["read"]["ubus"],{"tgeek-dns":["status"]})
        self.assertEqual(group["write"]["ubus"],{"tgeek-dns":["start"]})
        self.assertNotIn("file",group["write"])

if __name__=="__main__":unittest.main()
