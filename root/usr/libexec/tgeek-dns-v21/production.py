#!/usr/bin/env python3
"""Explicit dual-path takeover, using Nikki's native per-device DNS ACL."""
import argparse
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request

import engine as e
import migration as m

ROOT = Path("/root/tgeek-dns-production")
STATE = Path("/etc/tgeek-dns-engine")
LATEST = ROOT / "latest.json"
CONFIG = STATE / "production.json"
GROUP = STATE / "group.json"
PLAN = e.BASE / "production-plan.json"
RESULT = e.BASE / "production-result.json"
SERVICE = "tgeek-dns-engine"
DEFAULT_GROUP = "🚀 默认代理"
FILES = ("/etc/config/dhcp", "/etc/config/nikki")
PROTECTED = ("/etc/config/mosdns", "/etc/config/tgeek_nikki", "/etc/config/network",
             "/etc/config/firewall", "/etc/init.d/mosdns", "/etc/init.d/nikki")
LOCAL = "udp://127.0.0.1:5335#DIRECT"
DEFAULT_DNS = ["223.5.5.5", "119.29.29.29"]
BOOTSTRAP = ["udp://223.5.5.5#DIRECT", "udp://119.29.29.29#DIRECT"]
TRIAL_SECONDS = 300
APPLY_SECONDS = 600
PREFIX = "tgeek_dns_v3_"

def private_dir(p, create=False):
    if create:
        p.mkdir(mode=0o700, exist_ok=True)
    if not p.exists() and not p.is_symlink():
        return False
    s=p.lstat()
    if not p.is_dir() or p.is_symlink() or s.st_uid!=0 or s.st_mode&0o077:
        raise e.Blocked("状态/备份目录权限不安全")
    return True

def read_json(p, default=None):
    if p.is_symlink():
        raise e.Blocked("拒绝符号链接状态文件")
    return e.load(p) if p.is_file() else default

def group_valid(name):
    return isinstance(name,str) and 0<len(name)<=120 and name==name.strip() and not any(
        ord(c)<32 or c in "#&?%\\" for c in name)

def group_name():
    if not private_dir(STATE):return DEFAULT_GROUP
    group=(read_json(GROUP,{}) or {}).get("group",DEFAULT_GROUP)
    if not group_valid(group):raise e.Blocked("代理组名称无效")
    return group

def latest():
    if not private_dir(ROOT):return None,None
    r=read_json(LATEST)
    if not r:return None,None
    d=Path(r["backup"])
    if d.parent!=ROOT or not private_dir(d):raise e.Blocked("事务备份路径无效")
    return d,read_json(d/"journal.json")

def active(j):
    return bool(j and j.get("state") in ("applying","trial","committed","rollback_failed","rolling_back"))

def save(d,j):
    e.atomic_json(d/"journal.json",j)

def status():
    d,j=latest()
    state=(j or {}).get("state","inactive")
    out={"state":state,"active":state in ("trial","committed"),"group":group_name(),
         "backup":str(d) if d else None,"trial_until":(j or {}).get("deadline") if state=="trial" else None,
         "error":(j or {}).get("error"),"rollback_errors":(j or {}).get("rollback_errors",[])}
    if out["active"]:
        out["cache_hits"]=None
        try:out["cache_hits"]=e.cache_hits()
        except (e.Blocked,OSError,ValueError):pass
        out["engine_metrics_ready"]=out["cache_hits"] is not None
        out["configuration_changed"]=changes(j,FILES+PROTECTED)
        if out["configuration_changed"]:out["warning"]="接管后配置发生变化；先现场核对，回退不会覆盖后续编辑"
    return out

def rt():
    return m.nikki_runtime()

def groups(runtime):
    return [v["name"] for v in runtime.get("proxy-groups",[]) if isinstance(v,dict) and group_valid(v.get("name"))]

def configured_group():
    return group_name()

def section_names(kind, txt=None):
    txt=e.run(["uci","show","nikki"]) if txt is None else txt
    return [a for a in re.findall(r"(?m)^nikki\.([A-Za-z0-9_@\[\]-]+)="+re.escape(kind)+r"$",txt)]

def get(key):
    return e.uci(key)

def acl_data():
    def collect(kind):
        out=[]
        for sec in section_names(kind):
            p="nikki."+sec+"."
            flags={k:get(p+k) for k in ("enabled","proxy","dns")}
            if flags["enabled"] not in ("1","true"):continue
            if flags["proxy"] not in ("0","1"):raise e.Blocked("Nikki ACL proxy 标记不明确")
            fields=("ip","ip6","mac") if kind=="lan_access_control" else ("user","group","cgroup")
            counts={k:len(get(p+k).split()) for k in fields}
            out.append({"section":sec,"proxy":flags["proxy"],"dns":flags["dns"],"counts":counts})
        return out
    return collect("lan_access_control"),collect("router_access_control")

def enabled(service):
    return subprocess.run(["/etc/init.d/"+service,"enabled"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0

def svc(service,action,timeout=110):
    e.run(["/etc/init.d/"+service,action],seconds=timeout)

def listen_free(ports):
    busy=[]
    for port in ports:
        for family,host in ((socket.AF_INET,"127.0.0.1"),(socket.AF_INET6,"::1")):
            for typ in (socket.SOCK_STREAM,socket.SOCK_DGRAM):
                try:
                    with socket.socket(family,typ) as s:
                        if family==socket.AF_INET6:s.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,1)
                        s.bind((host,port))
                except OSError:busy.append(str(port)+"/"+str(family)+"/"+str(typ))
    return busy

def foreign_servers(group):
    if not group_valid(group):raise e.Blocked("代理组名称格式不支持")
    return ["https://1.1.1.1/dns-query#"+group,"https://8.8.8.8/dns-query#"+group]

def local_suffixes():
    suffix=get("dhcp.@dnsmasq[0].domain") or "lan"
    if not e.valid_suffix(suffix):raise e.Blocked("局域网域名格式不支持")
    return sorted({"lan","local","localhost","home.arpa","in-addr.arpa","ip6.arpa",suffix.lower()})

def policy(suffixes):
    return {k:[LOCAL] for k in ["geosite:cn"]+["+."+s for s in suffixes]}

PROXY_TYPES = frozenset(("shadowsocks","shadowsocksr","ss","ssr","vmess","vless","trojan",
                         "hysteria","hysteria2","tuic","socks5","http","wireguard","ssh","snell",
                         "anytls","mieru","masque","juicity","shadowtls"))
GROUP_TYPES = frozenset(("selector","fallback","urltest","loadbalance"))
DENIED = frozenset(("direct","reject","rejectdrop","pass","compatible","relay","unknown",""))

def proxy_type(obj):
    return str(obj.get("type","")).lower().replace("-","") if isinstance(obj,dict) else ""

def provider_index(payload):
    """Index exact names, retaining duplicates instead of silently overriding them."""
    providers=payload.get("providers")
    if not isinstance(providers,dict):raise ValueError("invalid provider API")
    nodes={}
    for provider in providers.values():
        if not isinstance(provider,dict) or "proxies" not in provider:
            raise ValueError("invalid provider record")
        entries=provider["proxies"]
        # A nil Go slice can serialize to null for an empty/unloaded provider.
        if entries is None:continue
        if not isinstance(entries,list):raise ValueError("invalid provider record")
        for node in entries:
            if not isinstance(node,dict) or not isinstance(node.get("name"),str) or not node["name"]:
                raise ValueError("invalid provider node")
            nodes.setdefault(node["name"],[]).append(node)
    return nodes

def proxy_report(records,name,providers=None):
    """Resolve selected group paths; unknown, conflicting or non-proxy leaves fail closed."""
    if not isinstance(records,dict):raise ValueError("invalid proxy API")
    chain=[]; providers=providers or {}; budget=4096
    def walk(n,seen):
        nonlocal budget
        budget-=1
        if not isinstance(n,str) or not n:return "invalid_selection"
        if n in seen:return "cycle"
        if budget<0 or len(seen)>=32:return "limit"
        current=records.get(n)
        candidates=providers.get(n,[])
        source="controller" if current is not None else "provider"
        if current is None:
            if not candidates:
                if len(chain)<32:chain.append({"name":n[:160],"type":"未找到","source":"missing"})
                return "missing"
            current=candidates[0]
        typ=proxy_type(current)
        # Some providers expose compatible copies of static nodes. Permit only equivalent
        # known protocol leaves (all safe), never overwrite a static group with a provider node.
        if candidates and (any(proxy_type(c)!=typ for c in candidates) or
                           (typ in PROXY_TYPES and any(c.get("now") or c.get("all") for c in candidates))):
            return "ambiguous"
        if len(chain)<32:chain.append({"name":n[:160],"type":str(current.get("type",""))[:64] if isinstance(current,dict) else "",
                                       "source":source})
        if typ in DENIED or n.upper() in ("DIRECT","REJECT","REJECT-DROP","PASS","COMPATIBLE"):return "non_proxy"
        if not isinstance(current,dict):return "unknown_type"
        if typ in GROUP_TYPES:
            if source!="controller":return "unknown_type"
            if typ=="loadbalance":
                options=current.get("all")
                if not isinstance(options,list) or not options:return "invalid_selection"
                for option in options:
                    err=walk(option,seen|{n})
                    if err:return err
                return None
            selected=current.get("now")
            if not isinstance(selected,str) or not selected:return "invalid_selection"
            return walk(selected,seen|{n})
        if typ not in PROXY_TYPES or current.get("now") or current.get("all"):return "unknown_type"
        return None
    reason=walk(name,set())
    return {"ok":reason is None,"reason":reason or "verified","chain":chain}

def proxy_leaf_ok(records,name,seen=None):
    # Retain the original helper's interface for diagnostics.
    return False if seen and name in seen else proxy_report(records,name)["ok"]

def local_controller(runtime):
    raw=runtime.get("external-controller")
    if not isinstance(raw,str):raise e.Blocked("Nikki 没有可检查的本机 HTTP 控制器")
    try:
        u=urllib.parse.urlsplit("//"+raw)
        port=u.port
        host=u.hostname
    except ValueError:raise e.Blocked("Nikki 控制器地址格式不支持")
    if not port or not host or u.username or u.password or u.path or u.query or u.fragment:
        raise e.Blocked("Nikki 控制器地址格式不支持")
    if host in ("0.0.0.0","::"):host="127.0.0.1" if host=="0.0.0.0" else "::1"
    if host not in e.local_addresses():raise e.Blocked("Nikki 控制器不是已确认的路由器本机地址")
    return ("http://["+host+"]" if ":" in host else "http://"+host)+":"+str(port)

VERIFY_MESSAGES = {
    "verified":"已核验所选代理组的节点类型（不代表实际 WAN 出口已验证）",
    "missing":"当前选择的节点不在普通代理或订阅提供者列表中",
    "ambiguous":"同名代理节点的类型冲突，无法安全确定实际出口",
    "non_proxy":"当前选择含 DIRECT、REJECT 或其他非代理出口",
    "unknown_type":"当前选择的节点或代理组类型未知/不受支持",
    "invalid_selection":"代理组当前选择为空或格式异常",
    "cycle":"代理组选择链存在循环",
    "limit":"代理选择链超过安全检查上限",
    "controller_error":"无法读取本机 Mihomo 控制器代理列表（检查地址、认证及服务）",
    "providers_error":"无法读取本机 Mihomo 订阅提供者列表（检查控制器及订阅状态）",
}

def group_report(runtime,group):
    stage="controller_error"
    try:
        base=local_controller(runtime)
        h={}
        secret=runtime.get("secret")
        if secret:h["Authorization"]="Bearer "+str(secret)
        # Never use environment proxies or follow redirects with controller credentials.
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self,*args,**kwargs):return None
        op=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
        def read_api(path):
            with op.open(urllib.request.Request(base+path,headers=h),timeout=4) as response:
                raw=response.read(16_000_001)
            if len(raw)>16_000_000:raise ValueError("controller response too large")
            data=json.loads(raw)
            if not isinstance(data,dict):raise ValueError("invalid controller response")
            return data
        records=read_api("/proxies").get("proxies")
        if not isinstance(records,dict):raise ValueError("invalid proxy API")
        # The provider API also includes compatible copies of static nodes. Inspect it
        # even when the ordinary list resolves, so conflicting names cannot pass.
        stage="providers_error"
        providers=provider_index(read_api("/providers/proxies"))
        report=proxy_report(records,group,providers)
    except (OSError,ValueError,e.Blocked,AttributeError,TypeError,http.client.HTTPException):
        report={"ok":False,"reason":stage,"chain":[]}
    report["message"]=VERIFY_MESSAGES[report["reason"]]
    return report

def group_ok(runtime,group):
    return group_report(runtime,group)["ok"]

def runtime_fingerprint(runtime):
    return m.canonical({k:runtime.get(k) for k in ("rules","rule-providers","proxy-groups","proxies","proxy-providers")})

def preflight():
    out={"version":e.VERSION,"blockers":[],"warnings":[],"groups":[],"group":group_name(),
         "actions":["备份 DHCP/Nikki 及系统配置","建立 dnsmasq 本地 DNS 5354",
                    "启动独立 MosDNS 53/5335","通过 Nikki 原生 ACL 劫持代理设备 DNS",
                    "路由器自身不劫持 DNS；五分钟试运行，未确认自动回退"]}
    b=out["blockers"]; w=out["warnings"]
    d,j=latest()
    if active(j):b.append("已有生产事务，请先停止/恢复");return out
    chk=e.check()
    b.extend(chk["blockers"])
    if get("dhcp.@dnsmasq[0].port")!="0" or get("mosdns.config.listen_port")!="53":b.append("仅支持原版 MosDNS 53，dnsmasq DNS 端口 0 的迁移布局")
    if get("mosdns.config.redirect")=="1" or Path("/etc/mosdns/redirect.lock").exists():b.append("原版 MosDNS DNS 接管开关/锁存在")
    if get("dhcp.@dnsmasq[0].server") or get("dhcp.@dnsmasq[0].serversfile"):b.append("dnsmasq 有自定义上游，需人工核对本地解析边界")
    if get("dhcp.@dnsmasq[1]"):b.append("检测到多个 dnsmasq 实例，暂不自动切换")
    if m.config_changes():b.append("有未提交 UCI 配置")
    if not enabled("mosdns"):b.append("原版 MosDNS 未设为开机启动")
    if enabled(SERVICE):b.append("独立服务已启用，先完成恢复")
    if get("nikki.config.core_only")!="0" or get("nikki.mixin.mixin_file_content")!="0":b.append("仅支持 Nikki 原生 UCI 混入；自定义 mixin 启用时拒绝覆盖")
    if get("nikki.proxy.lan_proxy")!="1" or get("nikki.proxy.ipv4_proxy")!="1":b.append("Nikki LAN IPv4 代理未启用")
    if get("nikki.proxy.bypass_china_mainland_ip")!="1" and get("nikki.proxy.router_proxy")=="1":b.append("路由器代理启用但未绕过大陆 IP；不能假定国内 DoH 直连")
    if any(get(k)=="1" for k in ("nikki.proxy.ipv4_dns_hijack","nikki.proxy.ipv6_dns_hijack","nikki.mixin.tun_dns_hijack")):b.append("现有 Nikki DNS 劫持未关闭")
    template=Path("/etc/nikki/ucode/hijack.ut")
    mix=Path("/etc/nikki/ucode/mixin.uc")
    try:
        txt=template.read_text()
        if not all(v in txt for v in ("lan_dns_hijack","access_control['dns']","lan_access_control","router_dns_hijack")):b.append("本机 Nikki 不支持可验证的独立 DNS ACL")
        txt=mix.read_text()
        if not all(k in txt for k in ("dns_nameserver","dns_nameserver_policy","dns_direct_nameserver_follow_policy","fake_ip_filters")):b.append("不支持此 Nikki DNS 混入版本")
    except OSError:b.append("无法识别本机 Nikki 原生混入/ACL 模板")
    ports=listen_free((5335,5354))
    if ports:b.append("正式 DNS 端口占用：" + ", ".join(ports))
    try:
        _,db,rom=m.native_db()
        if not (m.matches(m.INIT,db.get(m.INIT)) or (m.INIT in rom and e.sha(m.INIT)==e.sha(rom[m.INIT]))):
            b.append("原版 MosDNS 初始化脚本无法验证")
    except (OSError,e.Blocked,ValueError):b.append("无法验证原版 MosDNS 包归属")
    if m.guard_live() or any(Path(p).exists() for p in m.OLD_FILES+(m.GUARD,)):b.append("仍检测到旧 DNS 补丁，先迁移清理")
    try:
        suffixes=local_suffixes()
        if get("dhcp.@dnsmasq[0].local") not in ("","/"+(get("dhcp.@dnsmasq[0].domain") or "lan")+"/"):
            b.append("dnsmasq 自定义 local 区域，暂不自动接管")
        runtime=rt(); dns=runtime.get("dns") or {}
        out["groups"]=groups(runtime)
        if out["group"] not in out["groups"]:b.append("选择的代理组不存在")
        else:
            verification=group_report(runtime,out["group"])
            out["proxy_verification"]=verification
            if not verification["ok"]:b.append("代理出口核验失败："+verification["message"])
        if dns.get("enhanced-mode")!="fake-ip":b.append("仅支持 Nikki Fake-IP 模式")
        if dns.get("fake-ip-filter-mode","blacklist")!="blacklist":b.append("非 blacklist Fake-IP 过滤模式，拒绝覆盖")
        if dns.get("proxy-server-nameserver-policy"):b.append("已有节点域名专用解析规则，需要人工核对，避免覆盖")
        if dns.get("fake-ip-filter") and not isinstance(dns["fake-ip-filter"],list):b.append("Fake-IP 过滤格式不支持")
        if any(not isinstance(x,str) for x in dns.get("fake-ip-filter",[]) or []):b.append("Fake-IP 过滤条目格式不支持")
        lan,router=acl_data()
        out["acl"]={"lan_proxy_rules":sum(x["proxy"]=="1" for x in lan),"lan_bypass_rules":sum(x["proxy"]=="0" for x in lan)}
        if not lan or not out["acl"]["lan_proxy_rules"] or not out["acl"]["lan_bypass_rules"]:b.append("未发现已启用的代理和绕过设备规则，双路径试验不启用")
        # Fail closed: an unconditional allow ahead of a deny would turn bypass into fake-IP.
        if not lan or lan[-1]["proxy"]!="0" or any(lan[-1]["counts"].values()) or any(not any(x["counts"].values()) for x in lan[:-1]):
            b.append("仅支持显式代理规则后跟全量绕过的 ACL 顺序")
        if not router and get("nikki.proxy.router_proxy")=="1":b.append("无法识别路由器 DNS 绕过规则")
        if any(s.startswith(PREFIX) for kind in ("nameserver","nameserver_policy") for s in section_names(kind)):b.append("已有同名生产 UCI 节点，先恢复原配置")
        out["ipv6_hijack"]=get("nikki.proxy.ipv6_proxy")=="1"
        if not out["ipv6_hijack"]:w.append("IPv6 代理未启用，IPv6 DNS 不劫持；需测试 IPv6 客户端行为")
        out["hashes"]=m.file_state(FILES+PROTECTED)
        out["routing_hash"]=runtime_fingerprint(runtime)
        out["suffixes"]=suffixes
    except (OSError,ValueError,TypeError,KeyError,e.Blocked):b.append("读取生效配置或设备访问控制失败")
    w.extend(["国内 DoH 的实际 WAN 出口仍需现场核验；本版要求国内 IP 绕过。",
              "绕过设备的国外域名也走国内 DNS，不使用代理 DNS。代理设备的 DNS 由 Nikki 原生劫持进入 1053。",
              "原 MosDNS 自定义白/灰/黑名单、广告规则与 TTL 改写不自动导入；原始配置保留供恢复。",
              "接管期间请勿调整 Nikki、DHCP、DNS 或网络配置；试运行须使用两类真实终端验证。"])
    # Auto-selection may change to another valid proxy between check and start.
    # The new preflight still must pass; keep transient choice-chain data out of the plan ID.
    out["plan_id"]=m.canonical({k:v for k,v in out.items() if k!="proxy_verification"})
    return out

def build_config(privacy,main=53,direct=5335,localport=5354,api=9092,host="[::]"):
    p=e.plugin; s=e.step
    plugins=[p("tg_private_domains","domain_set",{"files":[str(privacy)]}),
             p("tg_cn_cache","cache",{"size":16000,"lazy_cache_ttl":0}),
             p("tg_cn_upstream","forward",{"concurrent":2,"upstreams":e.DOMESTIC}),
             p("tg_local_upstream","forward",{"concurrent":1,"upstreams":[{"addr":f"tcp://127.0.0.1:{localport}"}]}),
             p("tg_local","sequence",[s("$tg_local_upstream"),s("accept","has_resp"),s("reject 2")]),
             p("tg_direct","sequence",[s("goto tg_local","qname $tg_private_domains"),s("goto tg_local","qtype 12"),
              s("$tg_cn_cache"),s("accept","has_resp"),s("$tg_cn_upstream"),s("accept","has_resp"),s("reject 2")])]
    for proto in ("udp","tcp"):
        plugins.append(p("tg_main_"+proto,proto+"_server",{"listen":f"{host}:{main}","entry":"tg_direct"}))
        for family,addr in (("v4","127.0.0.1"),("v6","[::1]")):
            plugins.append(p("tg_direct_"+proto+"_"+family,proto+"_server",{"listen":f"{addr}:{direct}","entry":"tg_direct"}))
    return {"log":{"level":"warn"},"api":{"http":f"127.0.0.1:{api}"},"plugins":plugins}

def uci_set(key,value):e.run(["uci","set",key+"="+str(value)])
def uci_add(key,value):e.run(["uci","add_list",key+"="+str(value)])
def uci_del(key):e.run(["uci","-q","delete",key],required=False)

def update_nikki(prior,group,suffixes,ipv6):
    lan,router=acl_data()
    for key,value in {"dns_nameserver":"1","dns_nameserver_policy":"1","fake_ip_filter":"1",
                      "fake_ip_filter_mode":"blacklist","dns_direct_nameserver_follow_policy":"0",
                      "dns_respect_rules":"1","dns_doh_prefer_http3":"0"}.items():
        uci_set("nikki.mixin."+key,value)
    # Disable only DNS override sections; leave all other UCI sections intact.
    for kind in ("nameserver","nameserver_policy"):
        for sec in section_names(kind):uci_set("nikki."+sec+".enabled","0")
    for tag,typ,values in (("bootstrap","default-nameserver",DEFAULT_DNS),
                           ("nodes","proxy-server-nameserver",BOOTSTRAP),
                           ("direct","direct-nameserver",[LOCAL]),
                           ("foreign","nameserver",foreign_servers(group))):
        p="nikki."+PREFIX+tag
        uci_set(p,"nameserver");uci_set(p+".enabled","1");uci_set(p+".type",typ)
        for v in values:uci_add(p+".nameserver",v)
    for i,(matcher,values) in enumerate(policy(suffixes).items()):
        p="nikki."+PREFIX+"policy"+str(i)
        uci_set(p,"nameserver_policy");uci_set(p+".enabled","1");uci_set(p+".matcher",matcher)
        for v in values:uci_add(p+".nameserver",v)
    filters=list(dict.fromkeys((prior.get("fake-ip-filter") or [])+["geosite:cn"]+["+."+s for s in suffixes]))
    uci_del("nikki.mixin.fake_ip_filters")
    for v in filters:uci_add("nikki.mixin.fake_ip_filters",v)
    for acl in lan:uci_set("nikki."+acl["section"]+".dns",acl["proxy"])
    for acl in router:uci_set("nikki."+acl["section"]+".dns","0")
    uci_set("nikki.proxy.ipv4_dns_hijack","1");uci_set("nikki.proxy.ipv6_dns_hijack","1" if ipv6 else "0")
    e.run(["uci","commit","nikki"])

def verify_runtime(runtime,group,suffixes,routing_hash):
    dns=runtime.get("dns") or {}
    if routing_hash!=runtime_fingerprint(runtime):raise e.Blocked("Nikki 代理组/规则/节点配置改变")
    expected={"nameserver":foreign_servers(group),"direct-nameserver":[LOCAL],
              "default-nameserver":DEFAULT_DNS,"proxy-server-nameserver":BOOTSTRAP,
              "nameserver-policy":policy(suffixes)}
    for k,v in expected.items():
        if dns.get(k)!=v:raise e.Blocked("Nikki 实际 DNS 配置没有按预期生成："+k)
    if dns.get("direct-nameserver-follow-policy") is not False or dns.get("fallback"):
        raise e.Blocked("DIRECT 跟随策略或 fallback 未正确关闭")
    if dns.get("enhanced-mode")!="fake-ip" or dns.get("enable") is not True or "geosite:cn" not in (dns.get("fake-ip-filter") or []):
        raise e.Blocked("Fake-IP 过滤未正确生成")
    lan,router=acl_data()
    if any(x["proxy"]!=x["dns"] for x in lan) or any(x["dns"]!="0" for x in router):
        raise e.Blocked("Nikki 原生代理/DNS ACL 不一致")
    chain=e.run(["nft","list","chain","inet","nikki","lan_dns_hijack"],required=False)
    if "redirect to :1053" not in chain or " return" not in chain:
        raise e.Blocked("未发现有效的 Nikki 原生 LAN DNS 劫持/绕过规则")
    router_chain=e.run(["nft","list","chain","inet","nikki","router_dns_hijack"],required=False)
    if "redirect" in router_chain:
        raise e.Blocked("发现路由器自身 DNS 被 Nikki 重定向")
    if not group_ok(runtime,group):raise e.Blocked("代理组当前没有可确认的真实代理出口")

def query_ok(port,host,name,real=True):
    q=e.query(port,host,name)
    return q["status"]=="NOERROR" and bool(q["answers"]) and (not real or not any(e.fake(x) for x in q["answers"]))

def dns_health():
    # Bypass clients must retain real DNS; do not require a blocked foreign name to resolve locally.
    for port,name in [(53,"www.baidu.com"),(5335,"www.baidu.com"),(1053,"www.baidu.com")]:
        for _ in range(4):
            try:
                if query_ok(port,"127.0.0.1",name):break
            except (OSError,e.Blocked):pass
            time.sleep(2)
        else:raise e.Blocked("DNS 实机检查失败："+str(port))
    if not query_ok(1053,"127.0.0.1","www.google.com",real=False):raise e.Blocked("Nikki 国外 DNS 查询失败")
    # Check local forwarding equality (may legitimately be NXDOMAIN).
    name="tgeek-local-probe."+str(get("dhcp.@dnsmasq[0].domain") or "lan")
    local=e.query(5354,"127.0.0.1",name)
    main=e.query(53,"127.0.0.1",name)
    if local!=main or local["status"] not in ("NOERROR","NXDOMAIN","REFUSED"):
        raise e.Blocked("本地 DNS 转发未通过")
    try:e.cache_hits()
    except (OSError,ValueError,e.Blocked):raise e.Blocked("独立 DNS API 未启动")

def config_dump(d):
    privacy=STATE/"private.txt"
    # Single-label names must stay local. Domain sets accept regexp: matchers.
    privacy.write_text("\n".join("domain:"+s for s in d["suffixes"])+"\nregexp:^[^.]+\\.?$\n")
    e.atomic_json(CONFIG,build_config(privacy))

def snapshot(plan):
    private_dir(ROOT,True);private_dir(STATE,True)
    if shutil.disk_usage(ROOT).free<64*1024*1024:raise e.Blocked("持久存储不足 64 MiB")
    d=Path(tempfile.mkdtemp(prefix=time.strftime("%Y%m%d-%H%M%S")+"-",dir=ROOT))
    entries={}
    for name in FILES:
        p=Path(name)
        if not p.is_file() or p.is_symlink():raise e.Blocked("不能备份非普通配置文件")
        tgt=d/"files"/name.lstrip("/");tgt.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(p,tgt)
        st=p.stat();entries[name]={"sha256":e.sha(tgt),"uid":st.st_uid,"gid":st.st_gid,"mode":st.st_mode&0o7777}
    e.run(["sysupgrade","-b",str(d/"system-config.tar.gz")],seconds=150)
    if not (d/"system-config.tar.gz").is_file() or not (d/"system-config.tar.gz").stat().st_size:raise e.Blocked("系统备份失败")
    j={"state":"prepared","backup":str(d),"entries":entries,"before":plan["hashes"],"plan":plan,
       "native_enabled":enabled("mosdns"),"changed":[],"deadline":0}
    save(d,j);e.atomic_json(LATEST,{"backup":str(d)})
    return d,j

def changes(j,paths):
    return any(m.file_state(paths).get(p)!=j.get("post_hash",{}).get(p) for p in paths)

def rollback(d,j,force_partial=False):
    # A completed trial must not silently undo later edits to the live router.
    if not force_partial and (m.config_changes() or changes(j,FILES+PROTECTED)):
        j["error"]="接管后配置已改变，拒绝覆盖；请现场核对备份"
        save(d,j);raise e.Blocked(j["error"])
    for path,entry in j["entries"].items():
        if e.sha(d/"files"/path.lstrip("/"))!=entry["sha256"]:raise e.Blocked("生产备份摘要不匹配")
    errors=[]
    def attempt(label,f):
        try:f()
        except (OSError,e.Blocked,ValueError) as ex:errors.append(label+": "+str(ex))
    j["state"]="rolling_back";save(d,j)
    attempt("停止独立引擎",lambda:svc(SERVICE,"stop"))
    # Keep recovery init enabled until the entire restoration has passed.
    for path in j.get("changed",[]):
        attempt("撤销 UCI 暂存",lambda p=path:e.run(["uci","revert",Path(p).name],required=False))
        attempt("恢复 "+path,lambda p=path:m.restore_one(d,p,j["entries"][p]))
    attempt("恢复 DHCP",lambda:svc("dnsmasq","restart"))
    if j.get("native_enabled"):attempt("恢复原版开机启动",lambda:svc("mosdns","enable"))
    attempt("恢复原版 MosDNS",lambda:svc("mosdns","restart"))
    if "/etc/config/nikki" in j.get("changed",[]):attempt("恢复 Nikki",lambda:svc("nikki","restart"))
    attempt("原版 DNS 验收",m.health)
    if not errors:attempt("停用独立开机服务",lambda:svc(SERVICE,"disable"))
    j["state"]="rollback_failed" if errors else "rolled_back"
    j["rollback_errors"]=errors;save(d,j)
    if not errors:
        CONFIG.unlink(missing_ok=True);(STATE/"private.txt").unlink(missing_ok=True)
    if errors:raise e.Blocked("回退不完整，请现场核对备份")

def start():
    if not PLAN.is_file():raise e.Blocked("先运行正式接管预检")
    old=e.load(PLAN);new=preflight()
    if new["blockers"] or old.get("plan_id")!=new.get("plan_id"):
        e.atomic_json(PLAN,new);raise e.Blocked("预检有阻断项或配置已变化，请重新确认")
    m.health()
    d,j=snapshot(new)
    if m.file_state(FILES+PROTECTED)!=new["hashes"]:raise e.Blocked("备份过程中配置变化")
    prior=rt()["dns"]
    config_dump(new)
    j["deadline"]=int(time.time())+APPLY_SECONDS;j["state"]="applying";save(d,j)
    # Independent process survives the LuCI request and rolls back an unconfirmed trial.
    subprocess.Popen([sys.executable,str(Path(__file__).resolve()),"watchdog",str(d)],
        stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True,close_fds=True)
    old_handlers={}
    def interrupt(*a):raise KeyboardInterrupt
    for s in (signal.SIGTERM,signal.SIGINT,signal.SIGHUP):old_handlers[s]=signal.signal(s,interrupt)
    try:
        svc(SERVICE,"enable")
        j["changed"].append("/etc/config/dhcp");save(d,j)
        for k,v in {"port":"5354","noresolv":"1","domainneeded":"1","boguspriv":"1"}.items():uci_set("dhcp.@dnsmasq[0]."+k,v)
        e.run(["uci","commit","dhcp"])
        svc("dnsmasq","restart")
        svc("mosdns","stop");svc("mosdns","disable")
        svc(SERVICE,"start")
        # Local listeners must be healthy before relinking Nikki.
        for _ in range(15):
            try:
                if query_ok(53,"127.0.0.1","www.baidu.com") and query_ok(5335,"127.0.0.1","www.baidu.com"):break
            except (OSError,e.Blocked):pass
            time.sleep(1)
        else:raise e.Blocked("独立 DNS 未能接管 53/5335")
        j["changed"].append("/etc/config/nikki");save(d,j)
        update_nikki(prior,new["group"],new["suffixes"],new["ipv6_hijack"])
        svc("nikki","restart")
        for _ in range(15):
            try:
                verify_runtime(rt(),new["group"],new["suffixes"],new["routing_hash"]);break
            except (e.Blocked,OSError,ValueError):time.sleep(2)
        else:raise e.Blocked("Nikki 实际 DNS/ACL 未能通过验收")
        dns_health()
        if m.file_state(PROTECTED)!={k:new["hashes"][k] for k in PROTECTED}:raise e.Blocked("受保护网络配置变化")
        j["post_hash"]=m.file_state(FILES+PROTECTED);j["state"]="trial"
        j["deadline"]=int(time.time())+TRIAL_SECONDS;save(d,j)
    except (Exception,KeyboardInterrupt) as exc:
        for s in old_handlers:signal.signal(s,signal.SIG_IGN)
        j["error"]=str(exc) if isinstance(exc,e.Blocked) else type(exc).__name__;save(d,j)
        rollback(d,j,force_partial=True);raise e.Blocked("接管失败，已回退原版 DNS")
    finally:
        for s,h in old_handlers.items():signal.signal(s,h)

def confirm():
    d,j=latest()
    if not j or j.get("state")!="trial":raise e.Blocked("没有等待确认的试运行")
    if int(time.time())>=j["deadline"]:rollback(d,j);raise e.Blocked("试运行已超时")
    if m.config_changes() or changes(j,FILES+PROTECTED):raise e.Blocked("试运行配置已变更")
    p=j["plan"];verify_runtime(rt(),p["group"],p["suffixes"],p["routing_hash"]);dns_health()
    if int(time.time())>=j["deadline"]:rollback(d,j);raise e.Blocked("试运行确认超时")
    j["state"]="committed";j["confirmed_at"]=int(time.time());save(d,j)

def stop():
    d,j=latest()
    if not active(j):raise e.Blocked("没有需要停止的生产事务")
    if j["state"] not in ("trial","committed"):raise e.Blocked("事务中断或回退异常，请现场核对")
    rollback(d,j)

def watchdog(d):
    # Shared operation lock ensures a rollback cannot race an apply/confirm.
    while True:
        try:
            j=read_json(d/"journal.json",{})
            if j.get("state") not in ("applying","trial"):return
            if int(time.time())>=j.get("deadline",0):
                with e.locked():
                    current,now=latest()
                    if current==d and now["state"] in ("applying","trial") and int(time.time())>=now["deadline"]:
                        now["error"]="试运行未确认或接管进程超时"
                        rollback(d,now,force_partial=now["state"]=="applying")
                return
        except (OSError,ValueError,e.Blocked):return
        time.sleep(3)

def boot_recover():
    with e.locked():
        d,j=latest()
        if j and j.get("state") in ("applying","trial","rolling_back"):
            j["error"]="未确认事务期间路由器重启，恢复原版 DNS"
            rollback(d,j,force_partial=j["state"]!="trial")

def main(action,group=None):
    if action=="status":return status()
    with e.locked():
        d,j=latest()
        if action=="group":
            if active(j):raise e.Blocked("先停止生产接管再修改代理组")
            if not group_valid(group) or group not in groups(rt()):raise e.Blocked("仅可选择 Nikki 中已存在的代理组")
            private_dir(STATE,True);e.atomic_json(GROUP,{"group":group});PLAN.unlink(missing_ok=True)
        elif action=="check":
            p=preflight();e.atomic_json(PLAN,p);return p
        elif action=="start":start()
        elif action=="confirm":confirm()
        elif action=="stop":stop()
        else:raise e.Blocked("未知正式接管命令")
        return status()

if __name__=="__main__":
    os.umask(0o077)
    if len(sys.argv)==3 and sys.argv[1]=="watchdog":watchdog(Path(sys.argv[2]))
    elif len(sys.argv)==2 and sys.argv[1]=="boot-recover":boot_recover()
    elif len(sys.argv)==2 and sys.argv[1]=="boot-state":
        _,j=latest()
        print((j or {}).get("state","inactive"))
