import pathlib,sys,unittest,struct
from unittest.mock import patch,MagicMock
sys.path.insert(0,str(pathlib.Path(__file__).parents[1]/"root/usr/libexec/tgeek-dns-v21"))
import native as n,engine as e,audit

class R6(unittest.TestCase):
    def test_dns_presets(self):
        self.assertEqual(n.domestic_servers(n.settings({"domestic_dns":"ali"})),e.DOMESTIC[:1])
        self.assertEqual(n.domestic_servers(n.settings({"domestic_dns":"tencent"})),e.DOMESTIC[1:])
        self.assertEqual(n.foreign_servers(n.settings({"foreign_dns":"google"})),n.legacy.foreign_servers(n.DEFAULTS["group"])[1:])
        for invalid in ({"ttl_min":100,"ttl_max":50},{"concurrency":3},{"prefer_ipv4":1},{"log_level":"none"}):
            with self.assertRaises(e.Blocked):n.settings(invalid)
    def test_bootstrap_strict(self):
        response=MagicMock()
        response.status=200
        response.getheader.return_value="application/dns-message"
        response.read.return_value=struct.pack("!HHHHHH",0x7622,0x8180,1,1,0,0)+b"test"
        with patch.object(n.http.client,"HTTPSConnection") as connect:
            connect.return_value.getresponse.return_value=response
            self.assertTrue(all(x["ok"] for x in n.bootstrap_check()))
            self.assertEqual(connect.call_count,2)
            response.status=502
            self.assertFalse(any(x["ok"] for x in n.bootstrap_check()))
    def test_bootstrap_only_https(self):
        with patch.object(n.legacy,"section_names",return_value=[]),patch.object(n.legacy,"local_suffixes",return_value=["lan"]):
            _,sections=n.prepare_uci({"dns":{"fake-ip-filter":[]}},n.settings({}))
        for label in ("bootstrap","nodes"):
            self.assertTrue(all(x.startswith("https://") for x in sections["nikki."+n.PREFIX+label]["fields"]["nameserver"][0]))
    def test_metrics(self):
        s='\n'.join('mosdns_metrics_collector_query_total{name="%s"} %s'%x for x in [("tg22_cn",4),("tg22_ddns",2),("tg22_foreign",3),("tg22_direct",1)])
        self.assertEqual(n.path_metrics(s),{"domestic_queries":6,"foreign_queries":3,"direct_queries":1})
        self.assertIsNone(n.path_metrics("")["direct_queries"])
    def test_audit_counts(self):
        c,u=audit.counts("12:01:00 IP 10.0.0.2.1000 > 223.5.5.5.443: tcp 0\n12:01:01 IP6 2001:db8::2.1000 > 2606:4700:4700::1111.443: UDP, length 0\n12:01:02 IP 10.0.0.2.12345 > 8.8.8.8.53: UDP, length 40")
        self.assertEqual(u,0);self.assertEqual(c["4"]["domestic443"],1);self.assertEqual(c["4"]["plain53"],1);self.assertEqual(c["6"]["foreign443"],1)
    def test_no_capture_tool(self):
        with patch.object(audit.shutil,"which",return_value=None):
            self.assertEqual(audit.inspect()["state"],"unknown")
    def test_restore_inactive_no_writes(self):
        self.assertFalse(n.restore_check({})["safe"])
if __name__=="__main__":unittest.main()
