import importlib.util
import pathlib
import unittest
from unittest.mock import patch

P = pathlib.Path(__file__).parents[1] / "root/usr/libexec/tgeek-dns-v21/engine.py"
spec = importlib.util.spec_from_file_location("engine", P)
e = importlib.util.module_from_spec(spec)
spec.loader.exec_module(e)

class ConfigTest(unittest.TestCase):
    def setUp(self):
        self.cfg = e.build_config("/tmp/cn", "/tmp/private")
        self.plugins = {p["tag"]:p for p in self.cfg["plugins"]}
    def test_unique_tags(self):
        self.assertEqual(len(self.plugins), len(self.cfg["plugins"]))
    def test_only_loopback_listeners(self):
        servers = [p for p in self.plugins.values() if p["type"].endswith("_server")]
        self.assertEqual(len(servers), 8)
        self.assertEqual({p["args"]["listen"] for p in servers},
                         {"127.0.0.1:5533","[::1]:5533","127.0.0.1:5535","[::1]:5535"})
        self.assertEqual(self.cfg["api"]["http"], "127.0.0.1:9092")
    def test_single_shared_cache(self):
        cache = [p for p in self.plugins.values() if p["type"]=="cache"]
        self.assertEqual(len(cache), 1)
        self.assertEqual(cache[0]["args"], {"size":16000,"lazy_cache_ttl":0})
        main = self.plugins["tg_main"]["args"]
        self.assertIn({"exec":"goto tg_direct","matches":"qname $tg_cn_domains"},main)
        self.assertIn({"exec":"$tg_cn_cache"},self.plugins["tg_direct"]["args"])
        self.assertNotIn({"exec":"$tg_cn_cache"},main)
    def test_terminal_domestic(self):
        direct = str(self.plugins["tg_direct"])
        self.assertNotIn("nikki",direct)
        upstream = self.plugins["tg_cn_upstream"]["args"]["upstreams"]
        for u in upstream:
            self.assertTrue(u["addr"].startswith("https://"))
            self.assertFalse(u["insecure_skip_verify"])
            self.assertIsNotNone(u["dial_addr"])
            self.assertNotIn("bootstrap", u)
    def test_foreign_delegates_without_cache(self):
        self.assertEqual(self.plugins["tg_nikki_upstream"]["args"]["upstreams"],
                         [{"tag":"nikki","addr":"tcp://127.0.0.1:1053"}])
        self.assertNotIn("tg_cn_cache", str(self.plugins["tg_main"]))
    def test_private_rejected_before_upstream(self):
        for tag in ("tg_main","tg_direct"):
            self.assertEqual(self.plugins[tag]["args"][:2],[
                {"exec":"reject 5","matches":"qname $tg_private_domains"},
                {"exec":"reject 5","matches":"qtype 12"}])
    def test_cache_limits(self):
        for value in (0, -1, 100001, "16000"):
            with self.assertRaises(e.Blocked):
                e.build_config("cn","private",value)
    def test_suffix(self):
        for v in ("lan","home.arpa","test-lan"):
            self.assertTrue(e.valid_suffix(v))
        for v in ("","bad..lan","-foo","foo bar","foo\nexec:"):
            self.assertFalse(e.valid_suffix(v))

class GraphTest(unittest.TestCase):
    def graph(self, native, dns):
        return e.graph_report(native,dns,{"localhost","127.0.0.1","::1","192.168.5.1"})
    def test_public_ignored(self):
        self.assertEqual(self.graph({}, {"nameserver":["https://8.8.8.8/dns-query#group"]})["blockers"],[])
    def test_cycle(self):
        native={"plugins":[{"type":"forward","args":{"upstreams":[{"addr":"tcp://127.0.0.1:1053"}]}}]}
        self.assertTrue(self.graph(native,{"nameserver":["127.0.0.1:53"]})["blockers"])
    def test_self_cycle(self):
        self.assertTrue(self.graph({},{"nameserver":["127.0.0.1:1053"]})["blockers"])
    def test_reject_preview_reference(self):
        self.assertTrue(self.graph({},{"direct-nameserver":["127.0.0.1:5535"]})["blockers"])
    def test_policy_values_and_local_lan_address(self):
        r=self.graph({},{"nameserver-policy":{"example":["192.168.5.1:53","https://1.1.1.1/dns-query"]}})
        self.assertEqual(r["nikki_local_ports_by_field"]["nameserver-policy"],[53])
    def test_ipv6(self):
        self.assertEqual(e.local_port("tcp://[::1]:1053",set()),1053)
        self.assertIsNone(e.local_port("tls://[2001:4860:4860::8888]",set()))
    def test_does_not_emit_secrets(self):
        r=self.graph({},{"nameserver":["https://user:secret@1.1.1.1/dns-query?key=secret"]})
        self.assertNotIn("secret",str(r))
    def test_fake_ip(self):
        self.assertTrue(e.fake("198.18.1.2"))
        self.assertFalse(e.fake("1.2.3.4"))
        self.assertFalse(e.fake("2001:db8::1"))

class QueryTest(unittest.TestCase):
    def test_dig_answer(self):
        with patch.object(e,"run",return_value=";; status: NOERROR, id: 123\nwww.baidu.com. 60 IN CNAME abc.com.\nabc.com. 30 IN A 180.101.49.44"):
            self.assertEqual(e.query(5533,"127.0.0.1","www.baidu.com"),{"status":"NOERROR","answers":["180.101.49.44"]})
    def test_refused(self):
        with patch.object(e,"run",return_value=";; status: REFUSED, id: 123"):
            self.assertEqual(e.query(5533,"127.0.0.1","x.home.arpa")["status"],"REFUSED")

if __name__ == "__main__":
    unittest.main()
