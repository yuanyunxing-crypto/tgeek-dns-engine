#!/usr/bin/env python3
"""V2.2 native-service configuration coordinator. Never launches a DNS process."""
import contextlib
import copy
import ipaddress
import http.client
import ssl
import struct
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from pathlib import Path

import engine as e
import migration as m
import production as legacy
import ads_v3

STATE=Path("/etc/tgeek-dns-engine/v22")
BACKUPS=Path("/root/tgeek-dns-integration")
CUSTOM=Path("/etc/mosdns/config_custom.yaml")
DUMP_SCRIPT=Path("/usr/share/mosdns/mosdns.uc")
GEO_KEY="mosdns.config.geosite_tags"
GEO_TAG=re.compile(r"[A-Za-z0-9_!.@-]{1,128}")
NIKKI_MIXIN=Path("/etc/nikki/mixin.yaml")
NIKKI_INCLUDE=Path("/etc/nikki/scripts/include.sh")
TUN_DNS_MIXIN="\n# TGEEK DNS Engine: explicit empty list; Mihomo defaults to 0.0.0.0:53 if omitted.\ntun:\n  dns-hijack: []\n"
INCLUDE=Path("/etc/nftables.d/55-tgeek-dns-v22.nft")
CONFIG=STATE/"settings.json"
JOURNAL=STATE/"journal.json"
PLAN=e.BASE/"native-plan.json"
SYNC=e.BASE/"native-sync.json"
UPDATE=STATE/"update.json"
PREFIX="tgeek_dns_v22_"
MAIN=53
PROXY=5533
DIRECT=5335
LOCAL=5354
API=9091
AWA=ads_v3.AWA
YOUTUBE=ads_v3.YOUTUBE
SENTINEL="full:tgeek-empty-rule.invalid"
RULES=("allow","block","domestic","foreign")
BOOTSTRAP_DOH=["https://223.5.5.5/dns-query","https://223.6.6.6/dns-query"]
NODE_DOH=[x+"#DIRECT" for x in BOOTSTRAP_DOH]
NATIVE_SOURCE=("mosdns.config.adblock","mosdns.config.ad_source","mosdns.config.apple_optimization")
REAPPLY=("run_mode","standalone_foreign","direct_mode","apple_optimization","group","cache_size","persistent_cache","domestic_dns","foreign_dns","concurrency","ttl_min","ttl_max","prefer_ipv4","log_level")
DEFAULTS={"run_mode":"linked","standalone_foreign":False,"direct_mode":"cdn","cdn_domains":[],"apple_optimization":True,"prefer_ipv4":False,"log_level":"inherit","domestic_dns":"both","foreign_dns":"both","concurrency":2,"ttl_min":0,"ttl_max":0,"group":"🚀 默认代理","cache_size":16000,"persistent_cache":False,
          "awa":True,"youtube":False,"subscriptions":[],"auto_update":True,"download_mode":"auto",
          "rules":{k:[] for k in RULES}}
MAC=re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}",re.I)
IFACE=re.compile(r"[A-Za-z0-9_.:@-]{1,15}")
# All keys are managed DNS parameters; no proxy, rule, MAC, IP or routing options.
NIK_FIELDS={"dns_nameserver":"1","dns_nameserver_policy":"1","fake_ip_filter":"1",
            "fake_ip_filter_mode":"blacklist","dns_direct_nameserver_follow_policy":"0",
            "dns_respect_rules":"1","dns_doh_prefer_http3":"0"}
DH_FIELDS={"port":"5354","noresolv":"1","domainneeded":"1","boguspriv":"1"}
MOS_FIELDS={"configfile":str(CUSTOM),"listen_port":"53","redirect":"0","local_dns_redirect":"0"}
OWNED_PATHS=(CUSTOM,INCLUDE)
SET4="tdge22_v4"
SET6="tdge22_v6"
SCOPE="tdge22_scope"
READY="tdge22_ready"
FW_CHAINS=("tdge22_dns_classify","tdge22_dns_input","tdge22_dns_guard","tdge22_dns_output")
FW_SETS=(SET4,SET6,SCOPE,READY)
FW_NAMES=FW_CHAINS+FW_SETS
FW_TEXT='''# TGEEK DNS Engine V3.0 alpha.3: scoped foreign-only failure isolation; no proxy marks.
set tdge22_scope {
    type ifname
    # SCOPE_ELEMENTS
}
set tdge22_ready {
    type ifname
    flags timeout
    timeout 12s
    gc-interval 1s
}
# Guard before Nikki mangle/TUN and NAT, including established DNS flows.
chain tdge22_dns_guard {
    type filter hook prerouting priority -175; policy accept;
    iifname != "lo" fib daddr type local meta l4proto { tcp, udp } th dport { 1053, 5335, 5354, 5533 } counter drop comment "TGEEK DNS internal ports blocked pre-NAT"
    iifname @tdge22_scope meta l4proto { tcp, udp } th dport { 853, 1053, 5335, 5354, 5533 } counter drop comment "TGEEK DNS encrypted/alternate port blocked"
    iifname @tdge22_scope ip daddr { 1.1.1.1, 1.0.0.1, 8.8.8.8, 8.8.4.4 } meta l4proto { tcp, udp } th dport 443 counter drop comment "TGEEK DNS known IPv4 DoH blocked"
    iifname @tdge22_scope ip6 daddr { 2606:4700:4700::1111, 2606:4700:4700::1001, 2001:4860:4860::8888, 2001:4860:4860::8844 } meta l4proto { tcp, udp } th dport 443 counter drop comment "TGEEK DNS known IPv6 DoH blocked"
    iifname @tdge22_scope fib daddr type != local meta l4proto { tcp, udp } th dport 53 counter drop comment "TGEEK DNS external resolver blocked"

}
# Explicit foreign DoH must go through the selected Nikki proxy, never a local direct socket.
chain tdge22_dns_output {
    type filter hook output priority -175; policy accept;
    oifname "lo" ip daddr 127.0.0.1 meta l4proto { tcp, udp } th dport 1053 oifname @tdge22_ready return
    oifname "lo" ip daddr 127.0.0.1 meta l4proto { tcp, udp } th dport 1053 counter reject comment "TGEEK DNS foreign upstream unavailable"
    ip daddr { 1.1.1.1, 8.8.8.8 } meta l4proto { tcp, udp } th dport 443 counter drop comment "TGEEK DNS foreign DoH direct blocked"
}
set tdge22_v4 {
    type ifname . ether_addr
    flags timeout
    timeout 20s
    gc-interval 1s
}
set tdge22_v6 {
    type ifname . ether_addr
    flags timeout
    timeout 20s
    gc-interval 1s
}
chain tdge22_dns_classify {
    type nat hook prerouting priority dstnat - 2; policy accept;
    iifname @tdge22_ready fib daddr type local meta nfproto ipv4 iifname . ether saddr @tdge22_v4 meta l4proto { tcp, udp } th dport 53 counter redirect to :5533
    iifname @tdge22_ready fib daddr type local meta nfproto ipv6 iifname . ether saddr @tdge22_v6 meta l4proto { tcp, udp } th dport 53 counter redirect to :5533
    iifname @tdge22_ready return
    iifname @tdge22_scope fib daddr type local meta l4proto { tcp, udp } th dport 53 counter redirect to :5533 comment "TGEEK DNS degraded domestic/local only"
}
chain tdge22_dns_input {
    type filter hook input priority filter - 10; policy accept;
    iifname "lo" return
    meta nfproto ipv4 iifname @tdge22_ready iifname . ether saddr @tdge22_v4 meta l4proto { tcp, udp } th dport 5533 ct status dnat return
    meta nfproto ipv6 iifname @tdge22_ready iifname . ether saddr @tdge22_v6 meta l4proto { tcp, udp } th dport 5533 ct status dnat return
    iifname @tdge22_scope iifname != @tdge22_ready meta l4proto { tcp, udp } th dport 5533 ct status dnat return
    meta l4proto { tcp, udp } th dport { 1053, 5335, 5354, 5533 } counter drop
    iifname @tdge22_scope meta nfproto ipv4 iifname . ether saddr @tdge22_v4 meta l4proto { tcp, udp } th dport 53 counter drop comment "TGEEK DNS proxy wrong main port"
    iifname @tdge22_scope meta nfproto ipv6 iifname . ether saddr @tdge22_v6 meta l4proto { tcp, udp } th dport 53 counter drop comment "TGEEK DNS proxy wrong main port"
    iifname @tdge22_scope meta l4proto { tcp, udp } th dport 53 iifname @tdge22_ready return
    iifname @tdge22_scope meta l4proto { tcp, udp } th dport 53 counter drop
}
'''

def firewall_text(interfaces,standalone=False):
    if standalone:
        return """# TGEEK DNS Engine standalone; never restrict Nikki ports or proxy flows.
set tdge22_scope { type ifname; }
set tdge22_ready { type ifname; flags timeout; timeout 12s; }
set tdge22_v4 { type ifname . ether_addr; flags timeout; timeout 20s; }
set tdge22_v6 { type ifname . ether_addr; flags timeout; timeout 20s; }
chain tdge22_dns_guard {
    type filter hook prerouting priority -175; policy accept;
    iifname != "lo" fib daddr type local meta l4proto { tcp, udp } th dport { 5335, 5354, 5533 } counter drop
}
chain tdge22_dns_output { type filter hook output priority -175; policy accept; }
chain tdge22_dns_classify { type nat hook prerouting priority dstnat - 2; policy accept; }
chain tdge22_dns_input { type filter hook input priority filter - 10; policy accept; }
"""

    if not interfaces or len(interfaces)>32 or not all(IFACE.fullmatch(i) and i!="lo" for i in interfaces):
        raise e.Blocked("防泄露接口范围无效")
    return FW_TEXT.replace("# SCOPE_ELEMENTS", "elements = { "+", ".join(json.dumps(i) for i in sorted(set(interfaces)))+" }")

def private(p):
    p.mkdir(parents=True,mode=0o700,exist_ok=True)
    if p.is_symlink() or p.stat().st_uid!=0 or p.stat().st_mode&0o077:raise e.Blocked("状态目录不安全")

def read(p,default=None):
    if p.is_symlink():raise e.Blocked("拒绝符号链接")
    return e.load(p) if p.is_file() else default

def write(p,text,mode=0o600):
    if p.is_symlink():raise e.Blocked("拒绝覆盖符号链接")
    fd,name=tempfile.mkstemp(prefix=".tdge-",dir=p.parent)
    try:
        with os.fdopen(fd,"w") as f:f.write(text)
        os.chmod(name,mode);os.replace(name,p)
    finally:
        if os.path.exists(name):os.unlink(name)

def save(p,obj):
    write(p,json.dumps(obj,ensure_ascii=False,indent=2)+"\n")

def canonical_domains(text,*,ads=False,limit=25000):
    """Only supported domain-set syntax. No executable or regex data."""
    if not isinstance(text,str) or len(text)>3_000_000:raise e.Blocked("规则文本超出上限")
    items=set()
    for line in text.splitlines():
        value=line.strip()
        if not value or value.startswith("#"):continue
        typ,sep,name=value.partition(":")
        if not sep:typ,name="domain",typ
        typ=typ.lower();name=name.lower().rstrip(".")
        if typ=="keyword" and ads:
            if len(name)<5 or "." not in name or not re.fullmatch(r"[a-z0-9._-]{5,253}",name):raise e.Blocked("广告 keyword 格式无效")
        elif typ in ("full","domain"):
            try:name=name.encode("idna").decode("ascii")
            except UnicodeError:raise e.Blocked("域名无效")
            if "." not in name or not e.valid_suffix(name):raise e.Blocked("域名规则格式无效")
            try:ipaddress.ip_address(name)
            except ValueError:pass
            else:raise e.Blocked("域名规则不能填写 IP")
        else:raise e.Blocked("仅支持 domain/full；订阅额外支持受限 keyword")
        items.add(typ+":"+name)
        if len(items)>limit:raise e.Blocked("规则条数超过上限")
    return sorted(items)

def validate_url(url):
    if not isinstance(url,str) or len(url)>512:raise e.Blocked("订阅 URL 无效")
    try:u=urllib.parse.urlsplit(url)
    except ValueError:raise e.Blocked("订阅 URL 无效")
    if u.scheme!="https" or not u.hostname or u.username or u.password or u.fragment or u.port not in (None,443) or not u.path.startswith("/"):
        raise e.Blocked("订阅必须使用不含凭据的 HTTPS URL")
    if not e.valid_suffix(u.hostname) or "." not in u.hostname or any(ord(c)<=32 for c in url):
        raise e.Blocked("订阅域名无效")
    return url

def settings(obj=None):
    d=copy.deepcopy(DEFAULTS)
    if obj is None:obj=read(CONFIG,{})
    if not isinstance(obj,dict) or set(obj)-set(d):raise e.Blocked("配置字段无效")
    d.update(obj)
    if d["run_mode"] not in ("linked","standalone") or d["direct_mode"] not in ("cdn","protected"):raise e.Blocked("运行模式无效")
    if not isinstance(d["cdn_domains"],list) or not all(isinstance(x,str) for x in d["cdn_domains"]):raise e.Blocked("CDN 域名格式无效")
    d["cdn_domains"]=canonical_domains("\n".join(d["cdn_domains"]),limit=10000)
    if not legacy.group_valid(d["group"]):raise e.Blocked("代理组名称无效")
    if type(d["cache_size"])!=int or not 1000<=d["cache_size"]<=100000:raise e.Blocked("缓存容量必须为 1000–100000")
    for k,choices in (("domestic_dns",("both","ali","tencent")),("foreign_dns",("both","cloudflare","google"))):
        if d[k] not in choices:raise e.Blocked("无效 DNS 上游选项")
    if type(d["concurrency"])!=int or d["concurrency"] not in (1,2):raise e.Blocked("国内并发仅支持 1 或 2")
    for k in ("ttl_min","ttl_max"):
        if type(d[k])!=int or not 0<=d[k]<=86400:raise e.Blocked("TTL 范围 0–86400")
    if d["ttl_max"] and d["ttl_min"]>d["ttl_max"]:raise e.Blocked("最小 TTL 不得大于最大 TTL")
    if d["download_mode"] not in ("auto","direct","proxy"):raise e.Blocked("下载方式无效")
    if d["log_level"] not in ("inherit","error","warn","info","debug"):raise e.Blocked("日志级别无效")
    for k in ("standalone_foreign","apple_optimization","prefer_ipv4","persistent_cache","awa","youtube","auto_update"):
        if type(d[k])!=bool:raise e.Blocked("开关类型无效")
    if not isinstance(d["subscriptions"],list) or len(d["subscriptions"])>5:raise e.Blocked("最多五个自定义订阅")
    d["subscriptions"]=list(dict.fromkeys(validate_url(u) for u in d["subscriptions"]))
    if not isinstance(d["rules"],dict) or set(d["rules"])!=set(RULES):raise e.Blocked("规则分类无效")
    for k,v in d["rules"].items():
        if not isinstance(v,list) or not all(isinstance(x,str) for x in v):raise e.Blocked("规则格式无效")
        d["rules"][k]=canonical_domains("\n".join(v),limit=10000)
    def names(key):return {x.split(":",1)[1] for x in d["rules"][key]}
    if names("domestic") & names("foreign") or names("allow") & names("block"):raise e.Blocked("存在同名冲突规则，请先修正")
    return d

def domestic_servers(opts):
    mode=opts["domestic_dns"]
    return copy.deepcopy(e.DOMESTIC if mode=="both" else [e.DOMESTIC[0 if mode=="ali" else 1]])

def foreign_servers(opts):
    values=legacy.foreign_servers(opts["group"])
    mode=opts["foreign_dns"]
    return values if mode=="both" else [values[0 if mode=="cloudflare" else 1]]

def real_foreign_servers(opts,proxy):
    return [{"addr":url.split("#",1)[0],"insecure_skip_verify":False,**({"socks5":"127.0.0.1:7890"} if proxy else {})}
            for url in foreign_servers(opts)]

def bootstrap_check():
    # Fixed IP, system CA verification, no OS DNS resolver or plaintext fallback.
    result=[]
    query=struct.pack("!HHHHHH",0x7622,0x0100,1,0,0,0)+b"\x03www\x05baidu\x03com\x00"+struct.pack("!HH",1,1)
    for url in BOOTSTRAP_DOH:
        ip=urllib.parse.urlsplit(url).hostname
        conn=None
        try:
            conn=http.client.HTTPSConnection(ip,443,timeout=4,context=ssl.create_default_context())
            conn.request("POST","/dns-query",body=query,headers={"Content-Type":"application/dns-message","Accept":"application/dns-message"})
            reply=conn.getresponse()
            body=reply.read(65536)
            ident,flags,qd,an,_,_=struct.unpack("!HHHHHH",body[:12])
            ok=(reply.status==200 and reply.getheader("Content-Type","").split(";")[0].strip().lower()=="application/dns-message" and ident==0x7622 and flags&0x8000 and not flags&0x020f and qd==1 and an>0 and len(body)<65536)
            result.append({"endpoint":ip,"ok":bool(ok),"reason":"TLS/DoH verified" if ok else "invalid DoH response"})
        except (OSError,ValueError,http.client.HTTPException,struct.error) as ex:
            result.append({"endpoint":ip,"ok":False,"reason":type(ex).__name__})
        finally:
            if conn:conn.close()
    return result

def rule_dir():
    d=STATE/"rules";private(d);return d

APPLE_BASE=("apple.com","apple.com.cn","icloud.com","icloud.com.cn","mzstatic.com","itunes.com","apple-cloudkit.com")
AD_SLOTS=("awa","youtube",*("custom"+str(i) for i in range(5)))
def source_files(opts,state):
    configured=ads_v3.sources(opts)
    keys=[key for key,_,_ in configured if key.startswith("custom-")]
    mapping={"awa":"awa","youtube":"youtube",**dict(zip(AD_SLOTS[2:],keys))}
    enabled={key for key,_,on in configured if on}
    files={slot:"\n".join(state.get(mapping.get(slot),{}).get("rows",[]) or [SENTINEL])+"\n"
           if mapping.get(slot) in enabled else SENTINEL+"\n" for slot in AD_SLOTS}
    return files,mapping

def write_rules(opts):
    d=rule_dir()
    for k in RULES:write(d/(k+".txt"),"\n".join(opts["rules"][k] or [SENTINEL])+"\n")
    write(d/"cdn.txt","\n".join(opts["cdn_domains"] or [SENTINEL])+"\n")
    for k in ("ads","presets"):
        p=d/(k+".txt")
        if not p.exists():write(p,SENTINEL+"\n")
    write(d/"apple.txt","\n".join("domain:"+x for x in APPLE_BASE)+"\n")
    for slot in AD_SLOTS:
        p=d/("ads-"+slot+".txt")
        if not p.exists():write(p,SENTINEL+"\n")
    # Conservative exact exceptions; no broad Apple/Microsoft/Steam overrides.
    write(d/"presets.txt","full:captive.apple.com\nfull:www.msftconnecttest.com\nfull:dns.msftncsi.com\n")
    suffixes=legacy.local_suffixes()
    write(d/"private.txt","\n".join("domain:"+s for s in suffixes)+"\nregexp:^[^.]+\\.?$\n")

def native_tags(cfg,tag,typ):
    found=[p for p in cfg.get("plugins",[]) if p.get("tag")==tag]
    if not found:return None
    allowed=(typ,) if isinstance(typ,str) else typ
    if len(found)!=1 or found[0].get("type") not in allowed:raise e.Blocked("原版插件结构不支持："+tag)
    return copy.deepcopy(found[0])

def build_config(original,opts,rules,*,main=MAIN,proxy=PROXY,direct=DIRECT,local=LOCAL,api=API,bind="[::]",keep_stats=True,persistent_path=None,apple=False,adblock=True,trusted_roots=("/etc/mosdns/","/var/mosdns/")):
    """Build JSON (valid YAML) for the original /etc/init.d/mosdns custom-config mode."""
    P,S=e.plugin,e.step
    def ds(tag,p):return P(tag,"domain_set",{"files":[str(p)]})
    rules=Path(rules)
    plugins=[]
    for tag in ("geosite_cn","geosite_apple","whitelist","blocklist","greylist","ddnslist","adlist"):
        if (tag=="adlist" and not adblock) or (tag=="geosite_apple" and not apple):continue
        item=native_tags(original,tag,("domain_set","adblock_set") if tag in ("blocklist","adlist") else "domain_set")
        if item:
            files=item.get("args",{}).get("files")
            if not isinstance(files,list) or not files or not all(isinstance(x,str) and x.startswith(trusted_roots) for x in files):
                raise e.Blocked("原规则路径不受支持："+tag)
            plugins.append(item)
    if not any(p["tag"]=="geosite_cn" for p in plugins):raise e.Blocked("原版 geosite_cn 缺失")
    if adblock and not any(p["tag"]=="adlist" for p in plugins):raise e.Blocked("原版广告规则未加载")
    if apple:plugins.append(ds("tg30_apple_base",rules/"apple.txt"))
    for tag in ("hosts","redirect"):
        item=native_tags(original,tag,tag)
        if item:plugins.append(item)
    if keep_stats:
        item=native_tags(original,"stats_collector",("stats_api","stats_collector"))
        if item:plugins.append(item)
    for k in (*RULES,"ads","presets","private","cdn"):plugins.append(ds("tg22_"+k,rules/(k+".txt")))
    for slot in AD_SLOTS:plugins.append(ds("tg30_ad_"+slot,rules/("ads-"+slot+".txt")))
    cache={"size":opts["cache_size"],"lazy_cache_ttl":0}
    if opts["persistent_cache"]:cache.update(dump_file=str(persistent_path or STATE/"domestic-cache.dump"),dump_interval=600)
    plugins.extend([P("lazy_cache","cache",cache),
        P("tg22_cn_upstream","forward",{"concurrent":min(opts["concurrency"],len(domestic_servers(opts))),"upstreams":domestic_servers(opts)}),
        P("tg22_nikki_upstream","forward",{"concurrent":1,"upstreams":[{"addr":"tcp://127.0.0.1:1053"}]}),
        P("tg22_lan_upstream","forward",{"concurrent":1,"upstreams":[{"addr":f"tcp://127.0.0.1:{local}"}]})])
    standalone=opts["run_mode"]=="standalone"
    if standalone:
        plugins=[p for p in plugins if p["tag"]!="tg22_nikki_upstream"]
    if not standalone or opts["standalone_foreign"]:
        plugins.extend([P("tg31_real_upstream","forward",{"concurrent":1,"upstreams":real_foreign_servers(opts,not standalone)}),
                        P("tg31_real_cache","cache",{"size":4000,"lazy_cache_ttl":0}),
                        P("tg31_real_foreign","sequence",[S("metrics_collector tg31_real_foreign"),S("$tg31_real_cache"),S("reject 2","resp_ip 198.18.0.0/15 fc00::/7"),S("accept","has_resp"),S("$tg31_real_upstream"),S("reject 2","resp_ip 198.18.0.0/15 fc00::/7"),S("accept","has_resp"),S("reject 2")])])
    else:plugins.append(P("tg31_real_foreign","sequence",[S("reject 2")]))
    tags={p["tag"] for p in plugins}
    common=[S("metrics_collector tg30_total")]
    if "stats_collector" in tags:common.append(S("$stats_collector"))
    common.append(S("reject 3","qname $tg22_block"))
    if "blocklist" in tags:common.append(S("reject 3","qname $blocklist"))
    allowed=["!qname $tg22_allow","!qname $tg22_presets"]
    if "whitelist" in tags:allowed.append("!qname $whitelist")
    def append_ads(suffix=""):
        for ads,label in [("adlist","native")]+[("tg30_ad_"+slot,slot) for slot in AD_SLOTS]+[("tg22_ads","aggregate")]:
            if ads in tags:
                match=["qname $"+ads]+allowed
                common.extend([S("metrics_collector tg30_ad_"+label+suffix,match),S("reject 3",match)])
    append_ads()
    if "hosts" in tags:common.extend([S("$hosts"),S("accept","has_resp")])
    # Redirect rules change the qname; do not permit the replacement to evade ad rules.
    if "redirect" in tags:
        common.append(S("$redirect"))
        common.append(S("reject 3","qname $tg22_block"))
        if "blocklist" in tags:common.append(S("reject 3","qname $blocklist"))
        append_ads("_redirect")
        common.append(S("accept","has_resp"))
    common.extend([S("goto tg22_local","qname $tg22_private"),S("goto tg22_local","qtype 12")])
    ttl=[S("ttl %d-%d"%(opts["ttl_min"],opts["ttl_max"]),["has_wanted_ans","rcode 0"])] if opts["ttl_min"] or opts["ttl_max"] else []
    plugins.extend([
        P("tg22_local","sequence",[S("$tg22_lan_upstream"),S("accept","has_resp"),S("reject 2")]),
        P("tg22_cn","sequence",[S("metrics_collector tg22_cn")]+([S("prefer_ipv4")] if opts["prefer_ipv4"] else [])+[S("$lazy_cache"),S("reject 2","resp_ip 198.18.0.0/15 fc00::/7")]+ttl+[S("accept","has_resp"),S("$tg22_cn_upstream"),S("reject 2","resp_ip 198.18.0.0/15 fc00::/7")]+ttl+[S("accept","has_resp"),S("reject 2")]),
        P("tg22_uncached","sequence",[S("metrics_collector tg22_ddns"),S("$tg22_cn_upstream"),S("reject 2","resp_ip 198.18.0.0/15 fc00::/7"),S("accept","has_resp"),S("reject 2")]),
        P("tg22_foreign_path","sequence",[S("metrics_collector tg22_foreign")]+([S("goto tg31_real_foreign")] if standalone else [S("$tg22_nikki_upstream"),S("accept","has_resp"),S("reject 2")]))])
    if apple:
        # Dedicated Ali-only terminal sequence; separate cache prevents inherited foreign/Tencent answers.
        plugins.extend([P("tg30_apple_cache","cache",{"size":2000,"lazy_cache_ttl":0}),P("tg30_apple_upstream","forward",{"concurrent":1,"upstreams":copy.deepcopy(e.DOMESTIC[:1])}),P("tg30_apple","sequence",[S("metrics_collector tg30_apple"),S("$tg30_apple_cache"),S("accept","has_resp"),S("$tg30_apple_upstream"),S("reject 2","resp_ip 198.18.0.0/15 fc00::/7"),S("accept","has_resp"),S("reject 2")])])
    apple_route=([S("goto tg30_apple","qname $tg30_apple_base")]+([S("goto tg30_apple","qname $geosite_apple")] if "geosite_apple" in tags else [])) if apple else []
    uncached=[S("goto tg22_uncached","qname $ddnslist")] if "ddnslist" in tags else []
    # Service-specific rules override default GeoSite; explicit foreign wins over CDN.
    cn_route=[S("goto tg22_cn","qname $tg22_domestic")]
    foreign_route=[S("goto tg22_foreign_path","qname $tg22_foreign")]
    if "greylist" in tags:foreign_route.append(S("goto tg22_foreign_path","qname $greylist"))
    cdn_route=[S("goto tg22_cn","qname $tg22_cdn")]
    if "whitelist" in tags:cdn_route.append(S("goto tg22_cn","qname $whitelist"))
    domestic_route=cn_route+cdn_route+apple_route+[S("goto tg22_cn","qname $geosite_cn")]
    proxy_common=copy.deepcopy(common)
    for step in proxy_common:
        if step.get("exec","").startswith("metrics_collector tg30_"):step["exec"]+="_proxy"
    route=proxy_common+uncached+foreign_route+domestic_route+[S("goto tg22_foreign_path")]
    # Bypass devices retain domestic-only DNS in linked mode; standalone uses real split DNS.
    main_route=copy.deepcopy(common)+uncached+(foreign_route+domestic_route+[S("goto tg22_foreign_path")] if standalone else apple_route+[S("goto tg22_cn")])
    plugins.append(P("tg22_bypass","sequence",main_route))
    plugins.append(P("tg22_proxy","sequence",route))
    # DIRECT must return actual records, never send to 1053 Fake-IP. User-explicit foreign protected;
    # CDN mode allows unknown DIRECT domestic; protected mode defaults unknown to real protected DNS.
    direct_common=copy.deepcopy(common)
    for step in direct_common:
        if step.get("exec","").startswith("metrics_collector tg30_"):step["exec"]+="_direct"
    direct_foreign=[S("goto tg31_real_foreign","qname $tg22_foreign")]
    if "greylist" in tags:direct_foreign.append(S("goto tg31_real_foreign","qname $greylist"))
    plugins.append(P("tg22_direct","sequence",[S("metrics_collector tg22_direct")]+direct_common+uncached+direct_foreign+domestic_route+[S("goto tg22_cn" if opts["direct_mode"]=="cdn" else "goto tg31_real_foreign")]))
    for proto in ("udp","tcp"):
        for label,port,entry in (("main",main,"tg22_bypass"),("proxy",proxy,"tg22_proxy")):
            plugins.append(P(f"tg22_{label}_{proto}",proto+"_server",{"listen":f"{bind}:{port}","entry":entry}))
        for family,addr in (("v4","127.0.0.1"),("v6","[::1]")):
            plugins.append(P(f"tg22_direct_{family}_{proto}",proto+"_server",{"listen":f"{addr}:{direct}","entry":"tg22_direct"}))
    log=copy.deepcopy(original.get("log",{"level":"warn"}))
    if opts["log_level"]!="inherit":log["level"]=opts["log_level"]
    return {"log":log,"api":{"http":f"127.0.0.1:{api}"},"plugins":plugins}

def native_rule_files(cfg,*,roots=("/etc/mosdns/","/var/mosdns/")):
    """Only imported native rule files, not TGEEK-managed rule files created on apply."""
    files=[]
    for p in cfg.get("plugins",[]):
        if p.get("tag") not in ("geosite_cn","geosite_apple","whitelist","blocklist","greylist","ddnslist","adlist","hosts","redirect"):continue
        values=p.get("args",{}).get("files")
        if not isinstance(values,list) or not values:raise e.Blocked("原版规则文件配置异常："+p["tag"])
        for val in values:
            if not isinstance(val,str) or not any(val.startswith(r) for r in roots) or ".." in Path(val).parts:
                raise e.Blocked("原版规则文件路径不受支持："+p["tag"])
            if not Path(val).is_file() or not os.access(val,os.R_OK):
                raise e.Blocked("原版规则文件缺失或不可读："+val)
            # A generated GeoSite category must have real content, not an empty placeholder.
            if Path(val).name.startswith("geosite_") and not Path(val).stat().st_size:
                raise e.Blocked("原版 GeoSite 规则为空："+val)
            files.append(val)
    return sorted(set(files))

def geo_export_tags(files,*,volatile="/var/mosdns/"):
    """Derive custom-mode exporter tags from actual retained runtime dependencies."""
    tags=set()
    for val in files:
        if not val.startswith(volatile):continue
        x=Path(val).name
        match=re.fullmatch(r"geosite_(.+)\.txt",x)
        if not match or not GEO_TAG.fullmatch(match[1]) or str(Path(val).parent)+"/"!=volatile:
            raise e.Blocked("自定义模式无法保证生成临时规则："+val)
        if match[1] not in ("cn","geolocation-!cn"):tags.add(match[1])
    return sorted(tags)

def exporter_supported(text):
    # Native custom-mode exporter deletes prior geo*.txt then restores explicit geosite_tags.
    return all(t in text for t in ("function v2dat_dump()", "rm -f /var/mosdns/geo*.txt",
        'if (configfile === "/var/etc/mosdns.json")', "geo2txt geosite -f ${v2dat_dir}/geosite.dat -e cn -e 'geolocation-!cn' -o /var/mosdns",
        "to_array(uci_cursor.get('mosdns', 'config', 'geosite_tags'))",
        "geo2txt geosite -f ${v2dat_dir}/geosite.dat ${tags_str} -o /var/mosdns"))

def geo_original_kind(export):
    section=False;kinds=[]
    for line in export.splitlines():
        line=line.strip()
        if not line or line.startswith("#"):continue
        parts=shlex.split(line)
        if parts and parts[0]=="config":section=len(parts)>=3 and parts[2]=="config"
        elif section and len(parts)>=3 and parts[1]=="geosite_tags" and parts[0] in ("option","list"):kinds.append(parts[0])
    if not kinds:return None
    if set(kinds)=={"list"}:return True
    if kinds==["option"]:return False
    raise e.Blocked("原有 geosite_tags 类型异常")

def geo_export_plan(cfg,db):
    files=native_rule_files(cfg)
    extra=geo_export_tags(files)
    if not extra:return {"files":files,"tags":[],"update":False}
    if not shutil.which("geo2txt") or not m.matches(str(DUMP_SCRIPT),db.get(str(DUMP_SCRIPT))) or not exporter_supported(DUMP_SCRIPT.read_text()):
        raise e.Blocked("无法核验原版 MosDNS GeoSite 自定义标签导出机制")
    if not Path("/usr/share/v2ray/geosite.dat").is_file():raise e.Blocked("缺少原版 geosite.dat")
    old=read_key(GEO_KEY)
    kind=geo_original_kind(e.run(["uci","export","mosdns"]))
    if (old is None)!=(kind is None):raise e.Blocked("无法核验原有 geosite_tags 类型")
    prior=[x for v in (old or []) for x in v.split()]
    if not all(GEO_TAG.fullmatch(x) for x in prior):raise e.Blocked("原有 GeoSite 标签包含不支持的字符")
    merged=list(dict.fromkeys(prior+extra))
    return {"files":files,"tags":extra,"update":kind is not True or merged!=old,
            "desired":merged,"before":old,"before_list":kind if kind is not None else True}

def nft_text(kind,name):
    return e.run(["nft","list",kind,"inet","nikki",name],required=False)

def set_values(text,name):
    if not re.search(r"\bset\s+"+re.escape(name)+r"\s*\{",text):raise e.Blocked("Nikki 生效集合缺失："+name)
    match=re.search(r"elements\s*=\s*\{([^}]*)\}",text,re.S)
    if not match:return set()
    return {x.strip().strip('"').lower() for x in match[1].split(",") if x.strip()}

def mac_acl():
    """Supported v2.2 shape: enabled MAC allow rules, followed by one catch-all bypass."""
    lan,_=legacy.acl_data()
    if not lan or lan[-1]["proxy"]!="0" or any(lan[-1]["counts"].values()):raise e.Blocked("要求末尾为默认绕过设备规则")
    macs=set()
    for row in lan[:-1]:
        if row["proxy"]!="1" or row["counts"]["ip"] or row["counts"]["ip6"] or not row["counts"]["mac"]:
            raise e.Blocked("此预览仅支持 MAC 白名单 + 默认绕过")
        for v in legacy.get("nikki."+row["section"]+".mac").split():
            if not MAC.fullmatch(v):raise e.Blocked("MAC 格式无效")
            macs.add(v.lower())
    if not macs or len(macs)>1024:raise e.Blocked("MAC 白名单为空或超出上限")
    return macs

def live_chain_macs(text,mode):
    """Read effective Nikki ACL, require exact restricted structure and final bypass."""
    seen=set();fallback=False
    for line in text.splitlines():
        line=line.strip().split("#",1)[0].strip()
        if not line or re.match(r"^(table |chain |[{}]$)",line):continue
        # Nikki emits DNS exemption rules when ACL dns=1; effective DNS family set is verified empty.
        if "@dns_hijack_nfproto" in line:
            if "th dport 53" in line and line.endswith("return"):continue
            raise e.Blocked("Nikki DNS 劫持规则结构异常")
        if "@proxy_nfproto" not in line or fallback:raise e.Blocked("Nikki 生效规则结构不明")
        if "ether saddr" not in line:
            if re.fullmatch(r"meta nfproto @proxy_nfproto meta l4proto (?:tcp|\{\s*tcp,\s*udp\s*\}) counter(?: packets \d+ bytes \d+)? return",line):fallback=True;continue
            raise e.Blocked("Nikki ACL 非预期 MAC 规则")
        if mode=="redirect":ok=bool(re.search(r"\bredirect to :",line))
        elif mode=="tproxy":ok=bool(re.search(r"\btproxy\b",line)) and line.endswith("accept")
        else:ok="meta mark set" in line and line.endswith("accept")
        if not ok:raise e.Blocked("Nikki MAC 生效规则不是代理白名单")
        v=re.search(r"ether saddr\s+(\{[^}]+\}|(?:[0-9a-f]{2}:){5}[0-9a-f]{2})",line,re.I)
        if not v:raise e.Blocked("无法核验 Nikki MAC 集合")
        a={x.strip().lower() for x in v[1].strip("{}").split(",")}
        if not a or not all(MAC.fullmatch(x) for x in a):raise e.Blocked("无法核验 Nikki MAC 集合")
        seen|=a
    if not fallback or not seen:raise e.Blocked("Nikki 生效 ACL 缺少默认绕过或白名单")
    return seen

def tun_override_supported(path=Path("/etc/init.d/nikki"),include=NIKKI_INCLUDE):
    """Recognize Nikki's native UCI overwrite switch, not a patch to its source."""
    try:txt=path.read_text();inc=include.read_text()
    except (OSError,UnicodeError):return False
    return bool('HOME_DIR="/etc/nikki"' in inc and 'MIXIN_FILE_PATH="$HOME_DIR/mixin.yaml"' in inc and '"$RUN_PROFILE_PATH" "$MIXIN_FILE_PATH" -' in txt and re.search(r'config_get_bool\s+overwrite_tun_dns_hijack\s+["\']?mixin["\']?\s+["\']?tun_dns_hijack["\']?\s+0\b',txt) and
                re.search(r'if\s+\[\s*"\$overwrite_tun_dns_hijack"\s*=\s*1\s*\];\s*then\s+yq\s+-M\s+-i\s+\'del\(\.tun\.dns-hijack\)\'\s+"\$RUN_PROFILE_PATH"',txt))

def empty_mixin(path=None):
    """The previously disabled native mixin may contain user settings. Never enable them implicitly."""
    path=NIKKI_MIXIN if path is None else path
    if path.is_symlink() or (path.exists() and not path.is_file()):raise e.Blocked("Nikki Mixin 文件路径不安全")
    if not path.exists():return ""
    if path.stat().st_size>65536:raise e.Blocked("已有自定义 Nikki Mixin 文件，暂不自动覆盖")
    text=path.read_text()
    content=[line.strip() for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    if content and content!=["{}"]:raise e.Blocked("已有自定义 Nikki Mixin 内容，先现场核对；不会自动启用或覆盖")
    return text if not content else "" # exact original still backed up

def tun_dns_plan(runtime,*,allow_inherited):
    """Only the native top-level TUN with manual routing is supported.
    A nonempty DNS hijack is never accepted after apply. Preflight may plan
    a reversible native overwrite of ordinary inherited port-53 entries.
    """
    tun=runtime.get("tun") or {}
    if not isinstance(tun,dict):raise e.Blocked("Nikki TUN 配置格式异常")
    listeners=runtime.get("listeners") or []
    if not isinstance(listeners,list) or any(not isinstance(x,dict) or x.get("type")=="tun" for x in listeners):
        raise e.Blocked("存在自定义 TUN listener，暂不自动协调")
    if tun.get("dns-mode") not in (None,"","disabled"):
        raise e.Blocked("Nikki TUN 系统 DNS 模式冲突")
    if tun.get("enable") is True and (tun.get("auto-route") is not False or tun.get("auto-redirect") is not False):
        raise e.Blocked("Nikki TUN 自动路由/重定向冲突")
    hijack=tun.get("dns-hijack")
    if not allow_inherited and tun.get("enable") is True and hijack!=[]:
        # Mihomo 1.19.35 default is 0.0.0.0:53 if the field is absent.
        raise e.Blocked("Nikki TUN DNS 劫持必须显式为空列表（缺省仍会劫持）")
    if hijack not in (None,[]):
        ordinary={"any:53","udp://any:53","tcp://any:53"}
        if not allow_inherited or not isinstance(hijack,list) or not all(isinstance(x,str) and x in ordinary for x in hijack):
            raise e.Blocked("Nikki TUN DNS 劫持冲突（非标准或应用后仍存在）")
        # UCI 0 means keep the subscription, not disable actual TUN DNS hijack.
        if legacy.get("nikki.mixin.tun_dns_hijack")!="0":raise e.Blocked("Nikki 已有自定义 TUN DNS 劫持覆盖，请现场核对")
    if allow_inherited and (tun.get("enable") is True or hijack):
        if not tun_override_supported():raise e.Blocked("无法核验 Nikki 原生 TUN DNS 覆盖机制")
        if legacy.get("nikki.mixin.mixin_file_content")!="0":raise e.Blocked("Nikki 已启用自定义 Mixin，暂不自动协调")
        empty_mixin()
        return {"overwrite":True,"inherited":bool(hijack),"message":"应用时启用仅含显式 dns-hijack: [] 的原生 Mixin，并覆盖旧劫持；不关闭 TUN；回退恢复原文件及原值"}
    return {"overwrite":False,"inherited":False,"message":"没有待处理的 TUN DNS 劫持"}

def tun_routing_hash(runtime):
    tun=copy.deepcopy(runtime.get("tun") or {})
    tun.pop("dns-hijack",None)
    return m.canonical({"tun":tun,"listeners":runtime.get("listeners")})

def classify():
    if legacy.get("nikki.proxy.lan_proxy")!="1" or any(legacy.get(k)=="1" for k in (
        "nikki.proxy.ipv4_dns_hijack","nikki.proxy.ipv6_dns_hijack")) or (
        legacy.get("nikki.mixin.tun_dns_hijack")=="1" and read_key("nikki.mixin.tun_dns_hijacks") is not None):
        raise e.Blocked("Nikki LAN 代理未启用或已有 DNS 劫持")
    macs=mac_acl()
    interfaces=set_values(nft_text("set","lan_inbound_device"),"lan_inbound_device")
    if not interfaces or len(interfaces)>32 or not all(IFACE.fullmatch(x) and x!="lo" for x in interfaces):raise e.Blocked("Nikki 入站接口异常")
    # Confirm exact case-sensitive names against actual interface values.
    raw=nft_text("set","lan_inbound_device")
    match=re.search(r"elements\s*=\s*\{([^}]*)\}",raw,re.S)
    interfaces={x.strip().strip('"') for x in match[1].split(",")}
    fam=set_values(nft_text("set","proxy_nfproto"),"proxy_nfproto")
    want={f for f in ("ipv4","ipv6") if legacy.get("nikki.proxy."+f+"_proxy")=="1"}
    if fam!=want or fam!={"ipv4","ipv6"}:raise e.Blocked("严格防泄露预览要求 Nikki IPv4 与 IPv6 代理均启用并生效")
    dnsset=nft_text("set","dns_hijack_nfproto")
    if dnsset and set_values(dnsset,"dns_hijack_nfproto"):raise e.Blocked("发现生效 DNS 劫持")
    modes={legacy.get("nikki.proxy."+x+"_mode") for x in ("tcp","udp")}
    if not modes or not modes<= {"redirect","tproxy","tun"}:raise e.Blocked("未知 Nikki 透明代理模式")
    for mode in modes:
        if live_chain_macs(nft_text("chain","lan_"+mode),mode)!=macs:raise e.Blocked("Nikki 已保存 MAC 与生效 ACL 不一致")
    return {"macs":sorted(macs),"interfaces":sorted(interfaces),"families":sorted(fam)}

def nft_batch(text):
    try:
        p=subprocess.run(["nft","-f","-"],input=text,text=True,capture_output=True,timeout=8)
    except (OSError,subprocess.TimeoutExpired):raise e.Blocked("nft 分类更新失败")
    if p.returncode:raise e.Blocked("nft 分类更新失败")

def fw_rows():
    """Fail closed when nft cannot be read; do not confuse missing objects with command failure."""
    data=json.loads(e.run(["nft","-j","list","table","inet","fw4"],seconds=10))
    rows=data.get("nftables") if isinstance(data,dict) else None
    if not isinstance(rows,list) or not any(x.get("table",{}).get("name")=="fw4" and x.get("table",{}).get("family")=="inet" for x in rows):
        raise e.Blocked("无法确认 inet fw4")
    return rows

def fw_objects():
    rows=fw_rows()
    return [name for kind,names in (("chain",FW_CHAINS),("set",FW_SETS)) for name in names
            if any(x.get(kind,{}).get("name")==name for x in rows)]

def fw_fingerprint():
    """Hash live owned rules, hooks and static scope, excluding runtime counters/leases."""
    rows=fw_rows()
    names={r[k].get("name") for r in rows for k in ("chain","set") if k in r}
    if not set(FW_NAMES)<=names:raise e.Blocked("防泄露规则或集合缺失")
    def clean(x):
        if isinstance(x,list):return [clean(v) for v in x]
        if isinstance(x,dict):return {k:clean(v) for k,v in x.items() if k not in ("handle","index","packets","bytes")}
        return x
    owned=[]
    for row in rows:
        for kind in ("chain","set","rule"):
            obj=row.get(kind,{})
            if obj.get("name",obj.get("chain")) not in FW_NAMES:continue
            obj=copy.deepcopy(obj)
            if kind=="set" and obj["name"]!=SCOPE:obj.pop("elem",None)
            owned.append({kind:clean(obj)})
    return m.canonical(owned)

def ready_interfaces():
    rows=json.loads(e.run(["nft","-j","list","set","inet","fw4",READY],seconds=4)).get("nftables",[])
    obj=next((x["set"] for x in rows if x.get("set",{}).get("name")==READY),None)
    if obj is None:raise e.Blocked("DNS 分类租约集合缺失")
    result=set()
    for val in obj.get("elem",[]):
        elem=val.get("elem",{}) if isinstance(val,dict) else {}
        if isinstance(val,str):result.add(val)
        elif isinstance(elem,dict) and isinstance(elem.get("val"),str) and elem.get("expires",1)>0:
            result.add(elem["val"])
    return result-{"lo"}

def cleanup_fw_residue(j):
    """Rollback only: remove exact empty chains left by fw4 reload, never flush third-party rules."""
    names=fw_objects()
    if not names:return
    if INCLUDE.exists() or j.get("manifest",{}).get(str(INCLUDE),"missing") is not None:
        raise e.Blocked("联合 DNS 持久化文件或原始归属不明")
    text=e.run(["fw4","print"],seconds=30)
    if not text or any(re.search(r"\b"+name+r"\b",text) for name in FW_NAMES):
        raise e.Blocked("仍有持久化联合 DNS 规则，拒绝清理")
    # A nonempty chain is never automatically flushed, even with a reserved name.
    for name in FW_CHAINS:
        if name not in names:continue
        data=json.loads(e.run(["nft","-j","list","chain","inet","fw4",name]))
        rows=data.get("nftables") if isinstance(data,dict) else None
        if not isinstance(rows,list) or not any(x.get("chain",{}).get("name")==name for x in rows) or any("rule" in x for x in rows):
            raise e.Blocked("联合 DNS 残留链非空或无法核验："+name)
    for name in FW_SETS:
        if name not in names:continue
        data=json.loads(e.run(["nft","-j","list","set","inet","fw4",name]))
        rows=data.get("nftables") if isinstance(data,dict) else None
        if not isinstance(rows,list):raise e.Blocked("残留集合无法读取")
        sets=[x["set"] for x in rows if "set" in x and x["set"].get("name")==name]
        expected=(["ifname","ether_addr"],"ifname . ether_addr") if name in (SET4,SET6) else ("ifname",["ifname"])
        if len(sets)!=1 or sets[0].get("type") not in expected or (("timeout" in sets[0].get("flags",[])) != (name!=SCOPE)):
            raise e.Blocked("联合 DNS 残留集合结构异常："+name)
    batch="".join(f"delete {kind} inet fw4 {name}\n" for kind,objects in (("chain",FW_CHAINS),("set",FW_SETS)) for name in objects if name in names)
    # nft validates the entire transaction first; references from any other rule block deletion.
    try:
        chk=subprocess.run(["nft","-c","-f","-"],input=batch,text=True,capture_output=True,timeout=8)
    except (OSError,subprocess.TimeoutExpired):raise e.Blocked("残留规则校验失败")
    if chk.returncode:raise e.Blocked("残留规则被引用或校验失败")
    nft_batch(batch)
    if fw_objects():raise e.Blocked("联合 DNS 防火墙残留未清理干净")

def sync_sets(data=None):
    # Update both sets atomically. Kernel expires every member if the coordinator stops.
    lines=[f"flush set inet fw4 {s}" for s in (SET4,SET6,READY)]
    if data:
        if set(data["families"])!={"ipv4","ipv6"}:raise e.Blocked("防泄露需双栈分类")
        for family,tag in (("ipv4",SET4),("ipv6",SET6)):
            if family not in data["families"]:continue
            values=", ".join(f'"{i}" . {a} timeout 20s' for i in data["interfaces"] for a in data["macs"])
            if values:lines.append(f"add element inet fw4 {tag} {{ {values} }}")
        lines.append(f"add element inet fw4 {READY} {{ "+", ".join(f'{json.dumps(i)} timeout 12s' for i in [*data["interfaces"],"lo"])+" }")
    nft_batch("\n".join(lines)+"\n")

def pause():
    try:sync_sets()
    except e.Blocked:pass

def active(j=None):
    j=read(JOURNAL,{}) if j is None else j
    return j.get("state") in ("applying","trial","committed","rollback_failed","rolling_back")

def preflight():
    opts=settings()
    result={"version":e.VERSION,"group":opts["group"],"groups":[],"blockers":[],"warnings":[]}
    b=result["blockers"];standalone=opts["run_mode"]=="standalone";result["run_mode"]=opts["run_mode"]
    if active():b.append("已有联合配置事务，请先恢复或在运行状态修改规则");return result
    try:
        if legacy.active(legacy.latest()[1]):b.append("必须先回退 V2.1 旧接管事务")
        if legacy.enabled(legacy.SERVICE):b.append("旧独立服务仍启用，请先恢复")
        if not legacy.enabled("mosdns"):b.append("原版 MosDNS 未正常启用")
        if m.config_changes():b.append("有未提交的 UCI 修改")
        if legacy.get("dhcp.@dnsmasq[0].port")!="0" or legacy.get("mosdns.config.listen_port")!="53":
            b.append("预览版要求原版 MosDNS 53 / dnsmasq DNS 端口 0")
        if legacy.get("mosdns.config.configfile")!="/var/etc/mosdns.json":b.append("已有自定义 MosDNS 配置，不自动覆盖")
        if legacy.get("mosdns.config.enabled")!="1" or legacy.get("mosdns.config.redirect")=="1" or legacy.get("mosdns.config.local_dns_redirect")=="1" or Path("/etc/mosdns/redirect.lock").exists():
            b.append("MosDNS 原版接管/劫持状态不支持")
        if legacy.get("dhcp.@dnsmasq[0].server") or legacy.get("dhcp.@dnsmasq[0].serversfile") or legacy.get("dhcp.@dnsmasq[1]"):
            b.append("自定义 dnsmasq 上游或多实例不自动修改")
        if not standalone and (legacy.get("nikki.config.core_only")!="0" or legacy.get("nikki.mixin.mixin_file_content")!="0"):b.append("仅支持 Nikki 原生 UCI 混入")
        if not standalone and legacy.get("nikki.proxy.router_proxy")=="1" and legacy.get("nikki.proxy.bypass_china_mainland_ip")!="1":
            b.append("路由器代理启用时要求大陆 IP 绕过")
        if fw_objects():b.append("已有联合 DNS 分类链或集合，先恢复或清理残留")
        fw=e.run(["nft","list","table","inet","fw4"],required=False)
        if not fw:b.append("无法读取 OpenWrt fw4 规则")
        elif any(re.search(r"\bdport\s+(?:53|5533)\b",line) and re.search(r"\b(?:redirect|dnat)\b",line) for line in fw.splitlines()):
            b.append("fw4 已有 DNS NAT 重定向，先核对冲突")
        if INCLUDE.exists() or (Path("/etc/config/nikki").exists() and any(x.startswith(PREFIX) for k in ("nameserver","nameserver_policy") for x in legacy.section_names(k))):
            b.append("存在同名联合配置文件/节点，先恢复")
        if m.guard_live() or any(Path(p).exists() for p in m.OLD_FILES+(m.GUARD,)):b.append("仍有旧 DNS 补丁，请迁移")
        if legacy.listen_free((PROXY,DIRECT,LOCAL)):b.append("5533/5335/5354 有端口占用")
        _,db,rom=m.native_db()
        if not (m.matches(m.INIT,db.get(m.INIT)) or (m.INIT in rom and e.sha(m.INIT)==e.sha(rom[m.INIT]))):
            b.append("无法核验原版 MosDNS 初始化脚本")
        if standalone:
            result["scope"]=[];runtime={}
            # Do not touch Nikki; existing transparent DNS hijack must be disabled by user.
            if Path("/etc/config/nikki").exists() and any(legacy.get(k)=="1" for k in ("nikki.proxy.ipv4_dns_hijack","nikki.proxy.ipv6_dns_hijack")):
                b.append("独立模式要求 Nikki 不劫持 DNS 入口；请在 Nikki 自行关闭 DNS 劫持")
            if Path(e.NIKKI).is_file():
                live=legacy.rt()
                if (live.get("tun") or {}).get("enable") and (live.get("tun") or {}).get("dns-hijack"):
                    b.append("Nikki TUN DNS 劫持需由用户关闭；不自动修改 Nikki")
        else:
            runtime=legacy.rt()
            dns=runtime.get("dns") or {}
            result["groups"]=legacy.groups(runtime)
            if opts["group"] not in result["groups"]:b.append("选择的代理组不存在")
            else:
                v=legacy.group_report(runtime,opts["group"]);result["proxy_verification"]=v
                if not v["ok"]:b.append(v["message"])
            if dns.get("enable") is not True or dns.get("enhanced-mode")!="fake-ip" or dns.get("fake-ip-filter-mode","blacklist")!="blacklist":
                b.append("仅支持已启用的 Nikki Fake-IP blacklist 模式")
            if dns.get("listen","").rsplit(":",1)[-1]!="1053" or dns.get("proxy-server-nameserver-policy"):
                b.append("Nikki 1053 或节点解析策略不兼容")
            result["tun_dns_plan"]=tun_dns_plan(runtime,allow_inherited=True)
            acl=classify();result["scope"]=acl["interfaces"];result["acl"]={"mac_count":len(acl["macs"]),"interfaces":len(acl["interfaces"]),"families":acl["families"]}
            if runtime.get("mixed-port")!=7890 and runtime.get("socks-port")!=7890:
                b.append("受保护真实 DNS 路径要求 Nikki SOCKS5/mixed 7890")
        original=e.load(e.NATIVE)
        if str((original.get("api") or {}).get("http","")).rsplit(":",1)[-1]!="9091":b.append("本预览要求原生统计 API 9091")
        cfg=build_config(original,opts,STATE/"rules",apple=opts["apple_optimization"],adblock=legacy.get("mosdns.config.adblock")=="1")
        result["geo_export"]=geo_export_plan(cfg,db)
        result["native_source"]={k:read_key(k) for k in NATIVE_SOURCE}
        if not b:
            result["bootstrap"]=bootstrap_check()
            if not all(x["ok"] for x in result["bootstrap"]):b.append("固定 IP 加密引导 DNS 检测失败；不会回退明文 DNS")
        result["hashes"]=m.file_state(("/etc/config/dhcp","/etc/config/nikki","/etc/config/mosdns","/etc/config/firewall","/etc/config/network",str(CUSTOM),str(INCLUDE),str(e.NATIVE),"/etc/init.d/nikki",str(NIKKI_INCLUDE),str(NIKKI_MIXIN),str(DUMP_SCRIPT)))
        result["settings_hash"]=m.canonical(opts)
        if not standalone:
            result["routing_hash"]=legacy.runtime_fingerprint(runtime)
            result["tun_routing_hash"]=tun_routing_hash(runtime)
    except (OSError,ValueError,TypeError,KeyError,e.Blocked) as ex:
        b.append(str(ex) if isinstance(ex,e.Blocked) else "环境检查异常，未修改任何原生配置")
    result["warnings"]=(["独立模式不管理 Nikki 配置或代理规则；只限制内部 DNS 端口。国外 DNS 仅明确授权后直连 DoH；实际出口不保证隐藏。"] if standalone else ["只同步已核验 MAC/DNS 路径，不修改代理规则；其他 ACL 结构暂不支持。",
                        "切换原生 MosDNS 自定义配置后，自动同步所需原生 GeoSite 导出标签；回退恢复原标签及类型。部分原版预设控件隐藏。",
                        "严格保护 Nikki 已核验 LAN 接口：禁止外部 TCP/UDP 53、853、直访内部 DNS 端口及常见 Google/Cloudflare 固定 DoH IP:443；其他应用 DoH 无法通用识别。",
                        "分类租约失效时，新请求进入受限入口；国内/本地仍解析，国外上游锁定（旧连接需重试）；变更 Nikki ACL 最长约 15 秒同步窗口，新增接口须先恢复再部署。旧客户端缓存需刷新。",
                        "应用时短暂重启原版 MosDNS、Nikki、dnsmasq，需局域网现场操作。"])
    result["plan_id"]=m.canonical({k:v for k,v in result.items() if k!="proxy_verification"})
    return result

def dns_policy(suffixes):
    # MosDNS is the one domestic/foreign classifier. A forced-foreign CN exception
    # must not be overridden by a second geosite:cn DNS policy inside Nikki.
    return {"+."+s:["udp://127.0.0.1:5354#DIRECT"] for s in suffixes}

def read_key(key):
    raw=e.run(["uci","-q","show",key],required=False)
    if not raw:return None
    _,sep,val=raw.partition("=")
    if not sep:raise e.Blocked("无法读取 UCI DNS 参数")
    return shlex.split(val,posix=True)

def set_value(key,value,islist=False):
    legacy.uci_del(key)
    if value is None:return
    if islist:
        for v in value:legacy.uci_add(key,v)
    else:
        if len(value)!=1:raise e.Blocked("UCI 标量参数异常")
        legacy.uci_set(key,value[0])

def current_managed(j):
    return {k:read_key(k) for k in j["keys"]}

def prepare_uci(runtime,opts,geo=None):
    updates={}
    for k,v in DH_FIELDS.items():updates["dhcp.@dnsmasq[0]."+k]=([v],False)
    for k,v in MOS_FIELDS.items():updates["mosdns.config."+k]=([v],False)
    if geo and geo.get("update"):updates[GEO_KEY]=(geo["desired"],True)
    if opts["run_mode"]=="standalone":return updates,{}
    for k,v in NIK_FIELDS.items():updates["nikki.mixin."+k]=([v],False)
    if tun_dns_plan(runtime,allow_inherited=True)["overwrite"]:
        # Nikki init deletes the inherited key; its ucode trims an empty list.
        # Explicit YAML [] from the native Mixin prevents Mihomo defaults.
        # None is a deleted UCI option; journal preserves the original list.
        updates["nikki.mixin.tun_dns_hijack"] = (["1"],False)
        updates["nikki.mixin.tun_dns_hijacks"] = (None,True)
        updates["nikki.mixin.mixin_file_content"] = (["1"],False)
    filters=runtime["dns"].get("fake-ip-filter") or []
    if not isinstance(filters,list) or not all(isinstance(x,str) for x in filters):raise e.Blocked("原 Fake-IP 过滤格式无效")
    suffixes=legacy.local_suffixes()
    filters=list(dict.fromkeys(filters+["geosite:cn"]+["+."+s for s in suffixes]))
    updates["nikki.mixin.fake_ip_filters"]=(filters,True)
    for kind in ("nameserver","nameserver_policy"):
        for sec in legacy.section_names(kind):updates["nikki."+sec+".enabled"]=(["0"],False)
    new={}
    for tag,typ,v in (("bootstrap","default-nameserver",BOOTSTRAP_DOH),
                      ("nodes","proxy-server-nameserver",NODE_DOH),
                      ("direct","direct-nameserver",["udp://127.0.0.1:5335#DIRECT"]),
                      ("foreign","nameserver",foreign_servers(opts))):
        new["nikki."+PREFIX+tag]={"type":"nameserver","fields":{"enabled":(["1"],False),"type":([typ],False),"nameserver":(v,True)}}
    for i,(k,v) in enumerate(dns_policy(suffixes).items()):
        new["nikki."+PREFIX+"policy"+str(i)]={"type":"nameserver_policy","fields":{"enabled":(["1"],False),"matcher":([k],False),"nameserver":(v,True)}}
    return updates,new

def set_new_sections(new):
    for section,row in new.items():
        legacy.uci_set(section,row["type"])
        for k,(v,islist) in row["fields"].items():set_value(section+"."+k,v,islist)

def section_values(new):
    result={}
    for section,row in new.items():
        result[section]=read_key(section)
        for k in row["fields"]:result[section+"."+k]=read_key(section+"."+k)
    return result

def verify_dns(runtime,opts,suffixes):
    dns=runtime.get("dns") or {}
    expected={"nameserver":foreign_servers(opts),
              "direct-nameserver":["udp://127.0.0.1:5335#DIRECT"],
              "default-nameserver":BOOTSTRAP_DOH,"proxy-server-nameserver":NODE_DOH,
              "nameserver-policy":dns_policy(suffixes)}
    if any(dns.get(k)!=v for k,v in expected.items()) or dns.get("fallback") or dns.get("proxy-server-nameserver-policy"):
        raise e.Blocked("Nikki 生效 DNS 配置不匹配")
    if dns.get("direct-nameserver-follow-policy") is not False or dns.get("respect-rules") is not True or dns.get("enhanced-mode")!="fake-ip":
        raise e.Blocked("Nikki DIRECT / Fake-IP 设置不匹配")
    tun_dns_plan(runtime,allow_inherited=False)
    if dns.get("listen","").rsplit(":",1)[-1]!="1053":raise e.Blocked("Nikki 监听端口变化")
    if "geosite:cn" not in (dns.get("fake-ip-filter") or []):raise e.Blocked("Nikki Fake-IP 过滤不匹配")

def fw_reload():
    e.run(["fw4","check"],seconds=30)
    legacy.svc("firewall","reload")

def health(opts=None,check_foreign=True):
    opts=opts or settings()
    for port in (MAIN,DIRECT,PROXY):
        last="未收到应答"
        for _ in range(5):
            try:
                q=e.query(port,"127.0.0.1","www.baidu.com")
                last=str(q["status"])+" / "+str(len(q["answers"]))+" 条地址"
                if q["status"]=="NOERROR" and q["answers"] and not any(e.fake(x) for x in q["answers"]):break
            except (e.Blocked,OSError) as ex:last=str(ex) if isinstance(ex,e.Blocked) else type(ex).__name__
            time.sleep(1)
        else:
            state=e.run(["/etc/init.d/mosdns","status"],required=False)
            raise e.Blocked("原生 MosDNS 国内 DNS 健康检查失败："+str(port)+"（"+last+"；服务 "+(state or "未知")+"）")
    if check_foreign and (opts["run_mode"]=="linked" or opts["standalone_foreign"]):
        health_foreign(opts)
    name="tgeek-local-probe."+str(legacy.get("dhcp.@dnsmasq[0].domain") or "lan")
    if e.query(LOCAL,"127.0.0.1",name)!=e.query(MAIN,"127.0.0.1",name):
        raise e.Blocked("局域网名称转发未通过")

def health_foreign(opts):
    if not legacy.query_ok(PROXY,"127.0.0.1","www.google.com",real=opts["run_mode"]=="standalone"):
        raise e.Blocked("Nikki 国外 DNS 转发未通过")
    txt=e.run(["dig","@127.0.0.1","-p",str(PROXY),"google.com","TXT","+tcp","+time=5","+tries=1","+noall","+comments","+answer"],seconds=9,required=False)
    if not re.search(r"status:\s*NOERROR\b",txt or "") or not re.search(r"(?m)^google\.com\.\s+\d+\s+IN\s+TXT\s+",txt or "",re.I):
        raise e.Blocked("Nikki 国外真实 TXT 解析未通过；不以 Fake-IP 代替健康验收")

def capture_failure(j):
    """Preserve bounded native startup errors before rollback erases service state."""
    try:
        d=Path(j["backup"])
        if d.parent!=BACKUPS or not d.is_dir() or d.is_symlink():return
        logs=e.run(["logread","-e","mosdns"],seconds=5,required=False)
        lines=[x for x in logs.splitlines() if re.search(r"failed to init plugin|main config loaded|working directory changed|FATAL|address already in use|failed to (?:load|listen|bind)",x,re.I)]
        if lines:
            write(d/"mosdns-failure.log","\n".join(lines[-60:])[-24000:]+"\n")
            j["failure_log"]=str(d/"mosdns-failure.log")
    except (OSError,ValueError,e.Blocked):
        pass

def backup(plan,updates,new):
    private(STATE);private(BACKUPS)
    d=Path(tempfile.mkdtemp(prefix=time.strftime("%Y%m%d-%H%M%S")+"-",dir=BACKUPS))
    paths=("/etc/config/dhcp","/etc/config/mosdns",str(CUSTOM),str(INCLUDE))
    if plan.get("run_mode","linked")=="linked":paths+=("/etc/config/nikki",)
    if plan.get("tun_dns_plan",{}).get("overwrite"):paths+=(str(NIKKI_MIXIN),)
    manifest={}
    for f in paths:
        p=Path(f)
        if p.is_symlink():raise e.Blocked("拒绝备份符号链接")
        if p.exists():
            dest=d/"files"/f.lstrip("/");dest.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(p,dest)
            manifest[f]={"sha256":e.sha(dest),"uid":p.stat().st_uid,"gid":p.stat().st_gid,"mode":p.stat().st_mode&0o7777}
        else:manifest[f]=None
    e.run(["sysupgrade","-b",str(d/"system-config.tar.gz")],seconds=150)
    if not (d/"system-config.tar.gz").is_file() or not (d/"system-config.tar.gz").stat().st_size:raise e.Blocked("完整系统备份失败")
    j={"state":"applying","backup":str(d),"created":int(time.time()),"deadline":int(time.time())+600,
       "manifest":manifest,"keys":{k:{"before":read_key(k),"desired":v,"list":l} for k,(v,l) in updates.items()},
       "new":new,"files_after":{},"plan":plan,"suffixes":legacy.local_suffixes(),"error":None,"rollback_errors":[]}
    if GEO_KEY in j["keys"]:j["keys"][GEO_KEY]["before_list"]=plan["geo_export"]["before_list"]
    save(JOURNAL,j);save(d/"journal.initial.json",j);return j

def journal(j):
    save(JOURNAL,j)
    d=Path(j["backup"])
    if d.parent==BACKUPS and d.is_dir():save(d/"journal.latest.json",j)

def owned_paths(j):
    return OWNED_PATHS+((NIKKI_MIXIN,) if str(NIKKI_MIXIN) in j.get("manifest",{}) else ())

def restore_check(j,partial=False):
    conflicts=[]
    if not active(j):return {"safe":False,"conflicts":["没有活动联合配置"],"backup":j.get("backup")}
    d=Path(j["backup"])
    if d.parent!=BACKUPS or not d.is_dir() or d.is_symlink():
        return {"safe":False,"conflicts":["联合配置备份目录无效"],"backup":str(d)}
    for f,entry in j["manifest"].items():
        p=d/"files"/f.lstrip("/")
        if entry and (p.is_symlink() or e.sha(p)!=entry["sha256"]):conflicts.append("备份摘要不匹配："+f)
    if not partial:
        if m.config_changes():conflicts.append("存在未提交 UCI 修改")
        cur=current_managed(j)
        for k,row in j["keys"].items():
            if cur[k] not in (row["before"],row["desired"]):conflicts.append("管理的 DNS 字段被修改："+k)
        for f in owned_paths(j):
            if e.sha(f)!=j["files_after"].get(str(f)) and e.sha(f)!=(j["manifest"][str(f)] or {}).get("sha256"):
                conflicts.append("管理文件被修改："+str(f))
        cur=section_values(j["new"]);expected=j.get("new_after",{})
        for k,v in cur.items():
            if v is not None and v!=expected.get(k):conflicts.append("管理的 Nikki DNS 节点被修改："+k)
    return {"safe":not conflicts,"conflicts":conflicts,"backup":str(d)}

def restore(j,partial=False):
    # Preserve r5 fail-closed rollback, never overwrite unrelated settings.
    pause()
    check=restore_check(j,partial)
    if not check["safe"]:
        j["error"]="；".join(check["conflicts"])+"；已暂停 DNS 分类"
        journal(j);raise e.Blocked(j["error"])
    d=Path(j["backup"])
    j["state"]="rolling_back";j["rollback_errors"]=[];journal(j)
    errors=[]
    def attempt(label,fn):
        try:fn()
        except (e.Blocked,OSError,ValueError) as ex:errors.append(label+": "+(str(ex) if isinstance(ex,e.Blocked) else type(ex).__name__))
    # Restore precise fields; no full Nikki/dhcp overwrite during rollback.
    def revert_fields():
        for k,row in j["keys"].items():set_value(k,row["before"],row.get("before_list",row["list"]))
        for sec in j["new"]:legacy.uci_del(sec)
        for c in (("dhcp","mosdns","nikki") if j.get("plan",{}).get("run_mode","linked")=="linked" else ("dhcp","mosdns")):e.run(["uci","commit",c])
    attempt("恢复原生 DNS 参数",revert_fields)
    for p in owned_paths(j):attempt("恢复 "+str(p),lambda p=p:m.restore_one(d,str(p),j["manifest"][str(p)]))
    attempt("恢复原版 dnsmasq",lambda:legacy.svc("dnsmasq","restart"))
    attempt("恢复原版 MosDNS",lambda:legacy.svc("mosdns","restart"))
    if j.get("plan",{}).get("run_mode","linked")=="linked" and (partial or e.run(["/etc/init.d/nikki","status"],required=False)=="running"):attempt("恢复 Nikki",lambda:legacy.svc("nikki","restart"))
    attempt("恢复防火墙",fw_reload)
    attempt("核验并清理联合 DNS 防火墙残留",lambda:cleanup_fw_residue(j))
    # Validate local DNS, not foreign availability on bypass-only networks.
    def basic():
        if not legacy.query_ok(53,"127.0.0.1","www.baidu.com"):raise e.Blocked("原版 53 DNS 未通过")
    attempt("恢复验收",basic)
    j["rollback_errors"]=errors;j["state"]="rollback_failed" if errors else "rolled_back"
    if not errors:
        if j.get("error"):j["last_failure"]=j["error"]
        j["error"]=None
    journal(j)
    if not errors:
        attempt("停用协调器开机启动",lambda:legacy.svc(legacy.SERVICE,"disable"))
        # Avoid self-stop when invoked from the monitor; it will exit on state.
    if errors:raise e.Blocked("回退未完整完成；配置分类已暂停，请现场检查备份")

def apply():
    plan=read(PLAN,{})
    fresh=preflight()
    if fresh["blockers"] or plan.get("plan_id")!=fresh.get("plan_id"):
        save(PLAN,fresh);raise e.Blocked("预检有阻断项或环境变化，请重新确认")
    opts=settings();standalone=opts["run_mode"]=="standalone";runtime={} if standalone else legacy.rt()
    original=e.load(e.NATIVE)
    updates,new=prepare_uci(runtime,opts,fresh["geo_export"])
    j=backup(fresh,updates,new)
    try:
        private(STATE);write_rules(opts)
        old_ad_state=read(STATE/"ad-sources.json",{})
        if old_ad_state and not read(UPDATE,{}).get("migration_pending"):
            effective=set((rule_dir()/"ads.txt").read_text().splitlines())
            filtered={key:dict(v,rows=[row for row in v.get("rows",[]) if row in effective]) for key,v in old_ad_state.items()}
            files,mapping=source_files(opts,filtered)
            for slot,value in files.items():write(rule_dir()/("ads-"+slot+".txt"),value)
            save(STATE/"ad-slots.json",mapping)
        cfg=build_config(original,opts,STATE/"rules",apple=opts["apple_optimization"],adblock=legacy.get("mosdns.config.adblock")=="1")
        # Repeat source verification immediately before modification; no missing rule is silently skipped.
        if native_rule_files(cfg)!=fresh["geo_export"]["files"]:raise e.Blocked("原版规则依赖发生变化，请重新预检")
        # Keep original config for regeneration and native rule source references.
        save(STATE/"native-base.json",original)
        write(CUSTOM,json.dumps(cfg,ensure_ascii=False,indent=2)+"\n")
        if str(NIKKI_MIXIN) in j["manifest"]:write(NIKKI_MIXIN,empty_mixin()+TUN_DNS_MIXIN)
        write(INCLUDE,firewall_text(fresh["scope"],standalone),0o644);fw_reload()
        j["fw_hash"]=fw_fingerprint();journal(j)
        # Ensure coordinator is enabled before any native service configuration changes.
        legacy.svc(legacy.SERVICE,"enable")
        legacy.svc(legacy.SERVICE,"start")
        for k,(v,l) in updates.items():set_value(k,v,l)
        set_new_sections(new)
        for c in (("dhcp","mosdns","nikki") if j.get("plan",{}).get("run_mode","linked")=="linked" else ("dhcp","mosdns")):e.run(["uci","commit",c])
        legacy.svc("dnsmasq","restart")
        # Native MosDNS init/procd is retained. No independent core is spawned.
        legacy.svc("mosdns","restart")
        # Native v2dat_dump removes GeoSite files each restart. Check they were regenerated.
        if native_rule_files(cfg)!=fresh["geo_export"]["files"]:raise e.Blocked("原版规则重新生成未通过")
        acl=None
        if not standalone:
            legacy.svc("nikki","restart")
            last_error="Nikki 生效 DNS 或 ACL 未通过核验"
            for _ in range(15):
                try:
                    r=legacy.rt();verify_dns(r,opts,j["suffixes"])
                    if legacy.runtime_fingerprint(r)!=fresh["routing_hash"] or tun_routing_hash(r)!=fresh["tun_routing_hash"]:raise e.Blocked("Nikki 流量规则或 TUN 非 DNS 参数改变")
                    acl=classify()
                    if acl["interfaces"]!=fresh["scope"]:raise e.Blocked("Nikki 入站接口已改变")
                    if not legacy.group_ok(r,opts["group"]):raise e.Blocked("国外代理组出口未核验")
                    break
                except (e.Blocked,OSError,ValueError) as ex:
                    last_error=str(ex) if isinstance(ex,e.Blocked) else "Nikki 生效配置读取失败"
                    time.sleep(2)
            else:raise e.Blocked("Nikki 生效配置未通过："+last_error)
            sync_sets(acl)
        health(opts)
        if fw_fingerprint()!=j["fw_hash"]:raise e.Blocked("防泄露规则发生变化")
        j["files_after"]={str(p):e.sha(p) for p in owned_paths(j)}
        j["new_after"]=section_values(new)
        j["state"]="trial";j["deadline"]=int(time.time())+300;journal(j)
        if not standalone:sync_sets(acl)
    except (Exception,KeyboardInterrupt) as ex:
        j["error"]=str(ex) if isinstance(ex,e.Blocked) else type(ex).__name__;capture_failure(j);journal(j)
        # Exception before full post-state can only restore our original managed fields.
        restore(j,partial=True)
        raise e.Blocked("联合配置未通过，已恢复原版服务："+(str(ex) if isinstance(ex,e.Blocked) else type(ex).__name__))

def verify_owned(j,opts):
    if j.get("state") not in ("trial","committed"):raise e.Blocked("未启用联合配置")
    if any(e.sha(p)!=j["files_after"].get(str(p)) for p in owned_paths(j)):raise e.Blocked("联合配置文件发生变化")
    for k,row in j["keys"].items():
        if read_key(k)!=row["desired"]:raise e.Blocked("DNS 配置发生变化："+k)
    if section_values(j["new"])!=j["new_after"]:raise e.Blocked("Nikki DNS 节点配置发生变化")
    standalone=opts["run_mode"]=="standalone"
    if any(e.run(["uci","changes",k],required=False) for k in ("mosdns","dhcp","nikki")):raise e.Blocked("存在未提交的 DNS 相关 UCI 修改")
    for k,v in j.get("plan",{}).get("native_source",{}).items():
        if read_key(k)!=v:raise e.Blocked("原版规则源参数已改变："+k+"；请先恢复再部署")
    if fw_fingerprint()!=j.get("fw_hash"):raise e.Blocked("防泄露规则缺失或发生变化")

def verify_active(j,opts):
    verify_owned(j,opts)
    if opts["run_mode"]=="standalone":return None
    verify_dns(legacy.rt(),opts,j["suffixes"])
    acl=classify()
    if acl["interfaces"]!=j.get("plan",{}).get("scope"):raise e.Blocked("Nikki 入站接口改变，请恢复后重新部署")
    return acl

def confirm(j):
    if j.get("state")!="trial" or int(time.time())>=j["deadline"]:raise e.Blocked("没有有效的试运行，请安全恢复")
    opts=settings();acl=verify_active(j,opts)
    if acl is not None:
        if not legacy.group_ok(legacy.rt(),opts["group"]):raise e.Blocked("代理出口核验失败")
        sync_sets(acl)
    health(opts)
    if int(time.time())>=j["deadline"]:raise e.Blocked("确认超时")
    if acl is not None:sync_sets(acl)
    j["state"]="committed";j["error"]=None;journal(j)

def download_direct(url,source=None):
    url=validate_url(url);u=urllib.parse.urlsplit(url)
    if not shutil.which("curl"):raise e.Blocked("订阅更新需 curl")
    try:addresses={a[4][0] for a in socket.getaddrinfo(u.hostname,443,type=socket.SOCK_STREAM)}
    except OSError:raise e.Blocked("订阅域名解析失败")
    good=[]
    for addr in addresses:
        ip=ipaddress.ip_address(addr)
        if not ip.is_global or ip.is_multicast or getattr(ip,"ipv4_mapped",None):raise e.Blocked("拒绝订阅非公网地址")
        good.append(ip)
    if not good:raise e.Blocked("订阅没有公网地址")
    ip=sorted(good,key=lambda a:(a.version,str(a)))[0]
    dial=str(ip) if ip.version==4 else "["+str(ip)+"]"
    with tempfile.TemporaryDirectory(prefix="tgeek-ad-") as td:
        p=Path(td)/"source"
        e.run(["curl","-fSs","--noproxy","*","--proto","=https","--max-redirs","0","--connect-timeout","10",
               "--max-time","30","--max-filesize","3000000","--resolve",f"{u.hostname}:443:{dial}","-o",str(p),"--",url],seconds=35)
        if p.stat().st_size>3_000_000:raise e.Blocked("订阅过大")
        return ads_v3.normalize(p.read_text(encoding="utf-8-sig"),canonical_domains,youtube=source=="youtube")

def download(url,source=None,mode="auto"):
    # Proxy fallback is restricted to exact trusted preset URLs; custom feeds retain pinned public-IP validation.
    if mode!="proxy":
        try:return download_direct(url,source)
        except e.Blocked:
            if mode!="auto" or url not in (AWA,YOUTUBE):raise
    if url not in (AWA,YOUTUBE):raise e.Blocked("代理下载仅支持预设可信订阅")
    with tempfile.TemporaryDirectory(prefix="tgeek-ad-") as td:
        p=Path(td)/"source"
        e.run(["curl","-fSs","--noproxy","","--proxy","http://127.0.0.1:7890","--proto","=https","--max-redirs","0",
               "--connect-timeout","8","--max-time","20","--max-filesize","3000000","-o",str(p),"--",url],seconds=25)
        if p.stat().st_size>3_000_000:raise e.Blocked("订阅过大")
        return ads_v3.normalize(p.read_text(encoding="utf-8-sig"),canonical_domains,youtube=source=="youtube")

def refresh_ads(opts, target=None, rollback=False):
    state=read(STATE/"ad-sources.json",{})
    return ads_v3.evolve(state,ads_v3.sources(opts),lambda url,key:download(url,key,opts["download_mode"]),target=target,rollback=rollback)

def restart_rules(j):
    if not active(j):return
    if j["state"]!="committed":raise e.Blocked("试运行中不修改规则，请先确认")
    pause()
    legacy.svc("mosdns","restart");native_rule_files(e.load(CUSTOM))
    opts=settings();verify_owned(j,opts)
    try:
        acl=verify_active(j,opts)
        if acl is not None and legacy.group_ok(legacy.rt(),opts["group"]):sync_sets(acl)
    except (e.Blocked,OSError,ValueError):pass
    health(opts,check_foreign=False)

def update_ads(target=None,rollback=False):
    # Source downloads may take minutes; never hold the coordinator lease lock during I/O.
    with e.locked(wait=0,name="ads-lock"):
        with e.locked(wait=30):
            private(STATE);opts=settings();d=rule_dir();p=d/"ads.txt"
            j=read(JOURNAL,{})
            if active(j) and j["state"]!="committed":raise e.Blocked("试运行/回退中不更新规则")
            last=read(UPDATE,{})
            old=p.read_text() if p.is_file() else SENTINEL+"\n"
            old_state=read(STATE/"ad-sources.json",{})
        try:
            state,rows,reports=refresh_ads(opts,target,rollback)
            failure=None
        except (e.Blocked,OSError,ValueError,UnicodeError) as ex:
            failure=str(ex) if isinstance(ex,e.Blocked) else "订阅下载或规则校验失败"
        with e.locked(wait=30):
            # Discard stale download if settings or ownership changed while fetching.
            if settings()!=opts or read(JOURNAL,{})!=j or read(STATE/"ad-sources.json",{})!=old_state or (p.read_text() if p.is_file() else SENTINEL+"\n")!=old:
                raise e.Blocked("下载期间配置已变化，请重新更新；未修改有效规则")
            if active(j):verify_owned(j,opts)
            if failure:
                report=dict(last,ok=False,error=failure,attempted=int(time.time()))
            else:
                configured=ads_v3.sources(opts)
                missing=[key for key,url,on in configured if on and not state.get(key,{}).get("rows")]
                unattributed=not old_state and any(x and x!=SENTINEL for x in old.splitlines())
                pending=bool(missing and (unattributed or last.get("migration_pending")))
                if not pending:
                    files,mapping=source_files(opts,state)
                    changes={p:"\n".join(rows or [SENTINEL])+"\n",**{d/("ads-"+slot+".txt"):value for slot,value in files.items()}}
                    prior={q:q.read_text() if q.is_file() else SENTINEL+"\n" for q in changes}
                    try:
                        for q,value in changes.items():write(q,value)
                        if changes!=prior:restart_rules(j)
                        save(STATE/"ad-slots.json",mapping)
                    except (e.Blocked,OSError):
                        for q,value in prior.items():write(q,value)
                        if active(j):legacy.svc("mosdns","restart")
                        raise
                save(STATE/"ad-sources.json",state)
                failed=[key for key,report in reports.items() if not report["ok"]]
                prior_reports={x["id"]:x.get("last") for x in last.get("sources",[]) if x.get("last")}
                prior_reports.update(reports)
                report={"ok":not failed and not pending,"partial":bool(failed),"migration_pending":pending,
                        "attempted":int(time.time()),"updated":int(time.time()) if not pending else last.get("updated",0),
                        "count":len(rows) if not pending else len([x for x in old.splitlines() if x and x!=SENTINEL]),
                        "sources":ads_v3.public_status(state,configured,prior_reports),"error":"部分订阅未成功；保留各源有效版本" if failed or pending else None}
            save(UPDATE,report)
            if not report["ok"]:raise e.Blocked(report["error"])
            return report

def rollback_ads(target=None):
    if not target:raise e.Blocked("请选择需要回退的广告源")
    return update_ads(target,rollback=True)

def save_settings(obj):
    private(STATE)
    old=settings();new=settings(obj);j=read(JOURNAL,{})
    if active(j):
        if j["state"]!="committed":raise e.Blocked("试运行或回退中不能调整配置")
        if any(old[k]!=new[k] for k in REAPPLY):
            raise e.Blocked("调整 DNS / 高级参数需先安全恢复，再应用联合配置")
        verify_owned(j,old)
    write_rules(new)
    try:
        if old["rules"]!=new["rules"] or old["cdn_domains"]!=new["cdn_domains"]:restart_rules(j)
        save(CONFIG,new)
    except (OSError,e.Blocked):
        write_rules(old)
        if active(j):legacy.svc("mosdns","restart")
        raise
    if PLAN.exists():PLAN.unlink()
    return status()

def path_metrics(s):
    values={}
    for line in s.splitlines():
        found=re.match(r'^mosdns_metrics_collector_query_total\{([^}]+)\}\s+([0-9.eE+-]+)$',line)
        if found:
            tag=re.search(r'(?:^|,)name="(tg22_(?:cn|ddns|foreign|direct))"(?:,|$)',found[1])
            if tag:values[tag[1]]=float(found[2])
    cn=values.get("tg22_cn")
    ddns=values.get("tg22_ddns")
    return {"domestic_queries":cn+(ddns or 0) if cn is not None else None,
            "foreign_queries":values.get("tg22_foreign"),"direct_queries":values.get("tg22_direct")}

def ad_metrics(s):
    values={}
    for line in s.splitlines():
        found=re.match(r'^mosdns_metrics_collector_query_total\{([^}]+)\}\s+([0-9.eE+-]+)$',line)
        if found:
            tag=re.search(r'(?:^|,)name="(tg30_[a-z0-9_]+)"(?:,|$)',found[1])
            if tag:values[tag[1]]=float(found[2])
    def count(name):
        return sum(values.get(name+suffix,0) for suffix in ("","_proxy","_redirect","_redirect_proxy","_direct","_redirect_direct"))
    total=count("tg30_total")
    if not total:return {"ad_queries":None,"ad_hits":None,"ad_hit_rate":None,"ad_hits_by_slot":{}}
    slots={k:count("tg30_ad_"+k) for k in ("native",*AD_SLOTS,"aggregate")}
    hits=sum(slots.values())
    return {"ad_queries":total,"ad_hits":hits,"ad_hit_rate":round(hits/total*100,2) if hits<=total else None,"ad_hits_by_slot":slots,
            "apple_queries":values.get("tg30_apple",0)}

def metrics():
    try:
        op=urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with op.open("http://127.0.0.1:9091/metrics",timeout=1) as r:s=r.read(1_000_000).decode()
        hits=sum(float(x) for x in re.findall(r"(?m)^[A-Za-z_:]*cache_hit_total(?:\{[^\n]*\})?\s+([0-9.eE+-]+)",s))
        queries=sum(float(x) for x in re.findall(r"(?m)^[A-Za-z_:]*cache_query_total(?:\{[^\n]*\})?\s+([0-9.eE+-]+)",s))
        return {"cache_hits":hits,"cache_queries":queries or None,"hit_rate":round(hits/queries*100,2) if queries and hits<=queries else None,**path_metrics(s),**ad_metrics(s)}
    except (OSError,ValueError):return {}

def status():
    opts=settings();j=read(JOURNAL,{})
    state=j.get("state","inactive")
    sync=read(SYNC,{})
    try:native=legacy.active(legacy.latest()[1])
    except (e.Blocked,OSError):native=True
    result={"version":e.VERSION,"state":state,"active":state in ("trial","committed"),
            "old_production_active":native,"group":opts["group"],"settings":opts,"backup":j.get("backup"),
            "error":j.get("error") if state!="rolled_back" else None,"rollback_errors":j.get("rollback_errors",[]),"last_failure":j.get("last_failure"),"failure_log":j.get("failure_log"),
            "trial_until":j.get("deadline") if state=="trial" else None,"sync":sync,"ad_update":read(UPDATE,{}),
            "native_mosdns":e.run(["/etc/init.d/mosdns","status"],required=False),
            "ad_sources":ads_v3.public_status(read(STATE/"ad-sources.json",{}),ads_v3.sources(opts)),
            "native_options":{"adblock":legacy.get("mosdns.config.adblock")=="1","apple":legacy.get("mosdns.config.apple_optimization")=="1"}}
    # Avoid stale success after a monitor failure/window.
    result["run_mode"]=opts["run_mode"]
    if not result["active"]:result["sync"]={"ok":False,"reason":"联合配置尚未启用"}
    elif time.time()-sync.get("at",0)>=12:result["sync"]={"ok":False,"reason":"分类未同步或超时"}
    if result["active"]:
        result["metrics"]=metrics()
        result["ad_slot_mapping"]=read(STATE/"ad-slots.json",{})
        try:
            intact=fw_fingerprint()==j.get("fw_hash")
            scope=j.get("plan",{}).get("scope",[])
            ready=opts["run_mode"]=="standalone" or (bool(scope) and ready_interfaces()==set(scope))
            result["guard"]={"intact":intact,"ready":intact and ready and result["sync"].get("ok") is True,"scope":scope,"mode":opts["run_mode"],"foreign_direct_allowed":opts["run_mode"]=="standalone" and opts["standalone_foreign"]}
        except (e.Blocked,OSError,ValueError,TypeError):
            result["guard"]={"intact":False,"ready":False}
    else:result["guard"]={"intact":False,"ready":False}
    return result

def monitor():
    """Only a coordinator. The original service owns all DNS sockets."""
    last_update_date=None
    update_process=None
    while True:
        try:
            j=read(JOURNAL,{})
            if j.get("state") in ("rolled_back","inactive","rollback_failed","rolling_back",None):
                pause();return
            if j["state"]=="applying":
                if time.time()>=j["deadline"]:
                    with e.locked():
                        cur=read(JOURNAL,{})
                        if cur.get("state")=="applying":restore(cur,partial=True);return
                    continue
                time.sleep(2);continue
            if j["state"]=="trial" and time.time()>=j["deadline"]:
                with e.locked():
                    cur=read(JOURNAL,{})
                    if cur.get("state")=="trial":pause();restore(cur);return
                continue
            with e.locked():
                j=read(JOURNAL,{})
                opts=settings()
                acl=verify_active(j,opts)
                if acl is not None:
                    if not legacy.group_ok(legacy.rt(),opts["group"]):raise e.Blocked("未能核验有效国外 DNS 代理组")
                    sync_sets(acl)
                    save(SYNC,{"ok":True,"at":int(time.time()),"mac_count":len(acl["macs"]),"families":acl["families"],"interfaces":len(acl["interfaces"])})
                else:save(SYNC,{"ok":True,"at":int(time.time()),"mode":"standalone","reason":"MosDNS 独立运行，不依赖 Nikki"})
            if update_process is not None and update_process.poll() is not None:update_process=None
            today=time.strftime("%Y-%m-%d")
            if j["state"]=="committed" and opts["auto_update"] and (opts["awa"] or opts["youtube"] or opts["subscriptions"]) and time.strftime("%H:%M")>="04:30" and today!=last_update_date:
                ad=read(UPDATE,{})
                last_update_date=today
                if time.strftime("%Y-%m-%d",time.localtime(max(ad.get("updated",0),ad.get("attempted",0))))!=today:
                    if update_process is None:
                        try:
                            update_process=subprocess.Popen([sys.executable,str(Path(e.__file__).resolve()),"integration-update"],
                                stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
                        except OSError:pass

        except e.Busy:
            # Contention is not a classification failure; let the existing lease expire naturally.
            pass
        except (OSError,ValueError,KeyError,TypeError,e.Blocked) as ex:
            pause()
            try:save(SYNC,{"ok":False,"at":int(time.time()),"reason":str(ex) if isinstance(ex,e.Blocked) else "配置协调失败"})
            except OSError:pass
        time.sleep(3)

def main(action,payload=None):
    if action=="status":return status()
    if action=="monitor":monitor();return {}
    if action in ("audit","restore-check"):
        if os.geteuid()!=0:raise e.Blocked("请使用 root 执行检测")
        private(e.BASE)
        if action=="audit":
            import audit
            result=audit.inspect()
        else:
            result=restore_check(read(JOURNAL,{}))
            result.update(version=e.VERSION,timestamp=int(time.time()))
        save(e.BASE/("native-"+action+".json"),result);return result
    if action=="diagnose":
        # Do not hold the mutation lock during probes: otherwise live MAC sets
        # could expire during a slow DNS query and bypass the proxy DNS path.
        if os.geteuid()!=0:raise e.Blocked("请使用 root 执行检测")
        private(e.BASE)
        import diagnostic
        result=diagnostic.inspect();save(e.BASE/"native-diagnostic.json",result);return result
    if action=="boot-recover":
        with e.locked():
            j=read(JOURNAL,{})
            if j.get("state") in ("applying","trial","rolling_back"):
                restore(j,partial=j["state"]=="applying")
        return {}
    if action=="update":return update_ads(payload)
    if action=="ads-rollback":return rollback_ads(payload)
    with e.locked(wait=30):
        private(STATE)
        if action=="check":
            result=preflight();save(PLAN,result);return result
        if action=="apply":apply()
        elif action=="confirm":confirm(read(JOURNAL,{}))
        elif action=="stop":
            j=read(JOURNAL,{})
            if not active(j):raise e.Blocked("没有活动联合配置")
            restore(j,partial=False)
        elif action=="settings":return save_settings(payload)
        else:raise e.Blocked("未知联合配置操作")
        return status()
