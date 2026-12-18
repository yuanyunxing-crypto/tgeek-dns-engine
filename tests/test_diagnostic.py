import json
import pathlib
import sys
import unittest
from unittest.mock import patch, Mock

sys.path.insert(0, str(pathlib.Path(__file__).parents[1]/"root/usr/libexec/tgeek-dns-v21"))
import engine as e
import native as n
import diagnostic as d


class DiagnosticTest(unittest.TestCase):
    def cfg(self):
        original={"plugins":[e.plugin("geosite_cn","domain_set",{"files":["/etc/mosdns/rule/cn.txt"]})]}
        return n.build_config(original,n.settings({}),"/etc/tgeek-dns-engine/v22/rules",adblock=False)

    def test_graph_separates_same_process_ports(self):
        graph=d.topology(self.cfg(),{"direct-nameserver":["udp://127.0.0.1:5335#DIRECT"],
                       "nameserver":["https://1.1.1.1/dns-query#proxy"]},
                       {"127.0.0.1","::1"},True)
        self.assertEqual(graph["edges"]["53"],[5354])
        self.assertEqual(graph["edges"]["5533"],[1053,5354])
        self.assertEqual(graph["edges"]["5335"],[5354])
        self.assertEqual(graph["edges"]["1053"],[5335])
        self.assertEqual(graph["cycles"],[])

    def test_detect_reentry_to_proxy_path(self):
        graph=d.topology(self.cfg(),{"direct-nameserver":["udp://127.0.0.1:5533#DIRECT"]},
                         {"127.0.0.1"},True)
        self.assertTrue(graph["cycles"])

    def test_direct_real_not_fake_or_reserved(self):
        self.assertTrue(d.real_addresses(["1.1.1.1"]))
        for x in (["198.18.0.1"],["fc00::1"],["127.0.0.1"],[],["not ip"],["1.1.1.1","198.19.0.1"]):
            self.assertFalse(d.real_addresses(x))

    def test_fw_objects_detect_orphan_set(self):
        data={"nftables":[{"table":{"name":"fw4","family":"inet"}},
                         {"set":{"name":n.SET4}}]}
        with patch.object(e,"run",return_value=json.dumps(data)):
            self.assertEqual(n.fw_objects(),[n.SET4])
        with patch.object(e,"run",return_value="{}"):
            with self.assertRaises(e.Blocked):n.fw_objects()

    def test_cleanup_only_empty_owned_rules(self):
        journal={"manifest":{str(n.INCLUDE):None}}
        def run(args,**kwargs):
            if args[0]=="fw4":return "table inet fw4 {}"
            name=args[-1]
            if "chain" in args:return json.dumps({"nftables":[{"chain":{"name":name}}]})
            return json.dumps({"nftables":[{"set":{"name":name,"type":["ifname","ether_addr"] if name in (n.SET4,n.SET6) else "ifname","flags":[] if name==n.SCOPE else ["timeout"]}}]})
        with patch.object(n,"fw_objects",side_effect=[list(n.FW_NAMES),[]]),patch.object(n,"INCLUDE",pathlib.Path("/nonexistent/55-tgeek-dns-v22.nft")),patch.object(e,"run",side_effect=run),patch.object(n.subprocess,"run",return_value=Mock(returncode=0)),patch.object(n,"nft_batch") as batch:
            journal={"manifest":{str(n.INCLUDE):None}}
            n.cleanup_fw_residue(journal)
            batch.assert_called_once()
            self.assertEqual(batch.call_args.args[0].count("delete "),len(n.FW_NAMES))
            self.assertNotIn("flush",batch.call_args.args[0])

    def test_cleanup_refuses_nonempty_chain(self):
        def run(args,**kwargs):
            if args[0]=="fw4":return "table inet fw4 {}"
            return json.dumps({"nftables":[{"chain":{"name":n.FW_CHAINS[0]}},{"rule":{}}]})
        with patch.object(n,"fw_objects",return_value=[n.FW_CHAINS[0]]),patch.object(n,"INCLUDE",pathlib.Path("/nonexistent/55-tgeek-dns-v22.nft")),patch.object(e,"run",side_effect=run),patch.object(n,"nft_batch") as batch:
            with self.assertRaises(e.Blocked):
                n.cleanup_fw_residue({"manifest":{str(n.INCLUDE):None}})
            batch.assert_not_called()

    def test_cleanup_no_residue_no_mutation(self):
        with patch.object(n,"fw_objects",return_value=[]),patch.object(n,"nft_batch") as batch:
            n.cleanup_fw_residue({})
            batch.assert_not_called()
