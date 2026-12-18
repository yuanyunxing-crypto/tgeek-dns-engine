"""Run the same yq merge shape as Nikki; ensure empty list survives trimming."""
import json
import pathlib
import subprocess
import tempfile
import sys
sys.path.insert(0,str(pathlib.Path(__file__).parents[1]/"root/usr/libexec/tgeek-dns-v21"))
import native as n

def main():
    with tempfile.TemporaryDirectory() as td:
        d=pathlib.Path(td)
        profile=d/"profile.yaml";mix=d/"mixin.yaml"
        orig={"tun":{"enable":True,"stack":"mixed","dns-hijack":["any:53","tcp://any:53"],"auto-route":False,"auto-redirect":False,"device":"nikki"},"rules":["DOMAIN,example.com,DIRECT","MATCH,PROXY"],"proxy-groups":[{"name":"PROXY","type":"select","proxies":["DIRECT"]}],"dns":{"enable":True}}
        profile.write_text(json.dumps(orig));mix.write_text(n.TUN_DNS_MIXIN)
        subprocess.run(["yq","-M","-i","del(.tun.dns-hijack)",str(profile)],check=True)
        # UCI's empty list is trimmed; the native YAML file supplies explicit [].
        subprocess.run(["yq","-M","-i","eval-all",'... comments="" | . as $item ireduce ({}; . * $item ) | .proxies = .nikki-proxies + .proxies | del(.nikki-proxies) | .proxy-groups = .nikki-proxy-groups + .proxy-groups | del(.nikki-proxy-groups) | .rules = .nikki-rules + .rules | del(.nikki-rules) | explode(.)',str(profile),str(mix),"-"],input="tun:\n  enable: true\n  stack: mixed\n",text=True,check=True)
        raw=json.loads(subprocess.check_output(["yq","-M","-o=json",".",str(profile)],text=True))
        assert raw["tun"]["dns-hijack"]==[],raw
        assert raw["rules"]==orig["rules"] and raw["proxy-groups"]==orig["proxy-groups"],raw
        assert n.tun_routing_hash(raw)==n.tun_routing_hash(orig),raw
        n.tun_dns_plan(raw,allow_inherited=False)
    print("PASS: native Nikki yq merge preserves explicit [] and original routing")

if __name__=="__main__":main()
