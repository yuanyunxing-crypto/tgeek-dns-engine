"""Read-only DNS checks. No configuration changes, no restart, no packet capture."""
import ipaddress
import re
import time
import shutil
import socket

import engine as e
import native as n

PORTS = (53, 5533, 5335, 1053, 5354)
FOREIGN = "www.google.com"
DOMESTIC = "www.baidu.com"


def topology(config, dns, addresses, local_terminal=False):
    """Over-approximate explicit local edges, per listening entry (not per process)."""
    by = {p["tag"]: p for p in config.get("plugins", []) if isinstance(p, dict) and p.get("tag")}
    edges = {}
    uncertain = set()

    def sources(tag, visited):
        if tag in visited or tag not in by:
            uncertain.add("插件引用无法完整核验")
            return set()
        p = by[tag]
        args = p.get("args")
        found = set()
        seen = visited | {tag}
        if p.get("type") == "forward" and isinstance(args, dict):
            for upstream in args.get("upstreams", []):
                for k in ("addr", "dial_addr", "bootstrap"):
                    v = upstream.get(k)
                    if isinstance(v, str):
                        port = e.local_port(v, addresses)
                        if port is not None:
                            found.add(port)
            # An explicit global bootstrap also participates in resolution.
            v = args.get("bootstrap")
            if isinstance(v, str):
                port = e.local_port(v, addresses)
                if port is not None:
                    found.add(port)
        elif p.get("type") == "sequence" and isinstance(args, list):
            for step in args:
                cmd = str(step.get("exec", "")).split()
                if not cmd:
                    continue
                if cmd[0].startswith("$"):
                    found |= sources(cmd[0][1:], seen)
                elif cmd[0] in ("goto", "jump") and len(cmd) == 2:
                    found |= sources(cmd[1].lstrip("$"), seen)
                elif cmd[0] in ("forward", "forward_local", "forward_remote"):
                    uncertain.add("存在内联转发，无法完整分析")
        elif p.get("type") == "fallback" and isinstance(args, dict):
            for k in ("primary", "secondary"):
                if isinstance(args.get(k), str):
                    found |= sources(args[k].lstrip("$"), seen)
        return found

    for p in by.values():
        if p.get("type") not in ("udp_server", "tcp_server"):
            continue
        args = p.get("args") or {}
        try:
            port = int(str(args["listen"]).rsplit(":", 1)[1])
            edges.setdefault(port, set()).update(sources(args["entry"], set()))
        except (KeyError, ValueError, TypeError, IndexError):
            uncertain.add("MosDNS 监听入口无法识别")
    edges[1053] = {port for key in e.DNS_KEYS for v in e.flatten(dns.get(key))
                   if (port := e.local_port(v, addresses)) is not None}
    if local_terminal:
        edges.setdefault(5354, set())
    cycles = set()

    def walk(port, path):
        if port in path:
            c = path[path.index(port):] + [port]
            cycles.add(tuple(c))
            return
        for peer in edges.get(port, ()):
            walk(peer, path + [port])
    for port in edges:
        walk(port, [])
    return {"edges": {str(p): sorted(v) for p, v in sorted(edges.items())},
            "cycles": [list(c) for c in sorted(cycles)],
            "uncertain": sorted(uncertain)}


def real_addresses(answers):
    """Reject synthetic benchmarking range and ULA answers for public probes."""
    try:
        ips = [ipaddress.ip_address(x) for x in answers]
        return bool(ips) and all(ip.is_global and not e.fake(str(ip)) for ip in ips)
    except ValueError:
        return False


def inspect():
    j = n.read(n.JOURNAL, {})
    configured = j.get("state") in ("trial", "committed")
    opts=n.settings();standalone=configured and opts["run_mode"]=="standalone"
    rows = []
    observed = (n.JOURNAL,e.NIKKI,e.NATIVE,n.CUSTOM,"/etc/config/nikki","/etc/config/mosdns","/etc/config/dhcp")
    before={str(p):e.sha(p) for p in observed}

    def row(key, label, state, detail):
        rows.append({"id": key, "label": label, "state": state, "detail": detail})

    alive = e.run(["/etc/init.d/mosdns", "status"], required=False)
    row("service", "原版 MosDNS 服务", "pass" if alive == "running" else "fail",
        "原版服务正在运行" if alive == "running" else "原版服务未确认运行")
    try:
        residual = n.fw_objects()
        if configured:
            complete = set(residual) == set(n.FW_NAMES) and n.INCLUDE.is_file()
            row("nft", "联合 DNS 分类对象", "pass" if complete else "fail",
                "全部防泄露链和集合均存在；继续核验规则及租约" if complete else "分类对象不完整")
        else:
            row("nft", "卸载/回退残留", "fail" if residual or n.INCLUDE.exists() else "pass",
                "检测到：" + "、".join(residual + (["持久化文件"] if n.INCLUDE.exists() else []))
                if residual or n.INCLUDE.exists() else "未发现 V2.2 分类链、集合或持久化文件")
    except (OSError, ValueError, e.Blocked):
        row("nft", "联合 DNS 分类对象", "unknown", "无法读取实际 nftables 状态")
    try:
        runtime = {} if standalone else n.legacy.rt()
        dns = runtime.get("dns") or {}
    except (OSError, ValueError, e.Blocked, TypeError):
        runtime, dns = None, {}
    cfg = None
    try:
        path = n.legacy.get("mosdns.config.configfile")
        # Only read recognized config locations; never dump config or credentials.
        if path not in (str(e.NATIVE), str(n.CUSTOM)):
            raise e.Blocked("未识别的自定义配置")
        cfg = e.load(path)
        if runtime is None:
            raise e.Blocked("Nikki 生效配置无法读取")
        graph = topology(cfg, dns, e.local_addresses(), configured and
                         n.legacy.get("dhcp.@dnsmasq[0].noresolv") == "1")
        row("loop", "显式 DNS 环路", "fail" if graph["cycles"] else
            ("unknown" if graph["uncertain"] else "pass"),
            "检测到潜在环路：" + str(graph["cycles"]) if graph["cycles"] else
            ("；".join(graph["uncertain"]) if graph["uncertain"] else "未见已知本地监听端口构成环路；不代表隐式路由已核验"))
    except (OSError, ValueError, KeyError, TypeError, e.Blocked):
        graph = {}
        row("loop", "显式 DNS 环路", "unknown", "无法完整读取生效配置")
    if configured and not standalone:
        sync=n.read(n.SYNC,{})
        try:fresh=sync.get("ok") is True and 0<=time.time()-sync.get("at",0)<12 and bool(j.get("plan",{}).get("scope")) and n.ready_interfaces()==set(j["plan"]["scope"])
        except (OSError,ValueError,TypeError,e.Blocked):fresh=False
        row("sync","代理设备 DNS 分类同步","pass" if fresh else "fail",
            "协调器近期已同步；仍须验证实际终端" if fresh else
            "分类同步超时或失败：若保护链完整，新 DNS 请求进入受限入口，国内 / 局域网可解析，国外 1053 停止")
    if configured and not standalone:
        try:
            intact=n.fw_fingerprint()==j.get("fw_hash")
            row("guard","严格防泄露规则","pass" if intact else "fail",
                "已核验运行中的保护规则：外部53/853、备用入口、失效租约拦截及指定国外DoH直出限制" if intact else "防泄露规则与部署指纹不一致")
        except (OSError,ValueError,TypeError,e.Blocked):
            row("guard","严格防泄露规则","fail","无法确认防泄露规则完整性")
    if standalone:
        try:
            n.verify_owned(j,opts)
            row("managed","MosDNS 独立配置","pass","未管理 Nikki 配置；内部 DNS 端口防护完整")
        except (OSError,ValueError,KeyError,TypeError,e.Blocked):
            row("managed","MosDNS 独立配置","fail","配置或内部端口防护不匹配")
        row("standalone_foreign","独立国外 DNS","unknown","已授权国外 DoH 直接解析；不能隐藏 DNS 出口" if opts["standalone_foreign"] else "未授权国外直接解析；未知/国外查询返回失败")
    elif configured and runtime is not None and cfg is not None:
        try:
            acl = n.verify_active(j, n.settings())
            row("managed", "联合配置与 Nikki 原有 ACL", "pass",
                "管理参数和生效 DNS 匹配；MAC 数量 " + str(len(acl["macs"])))
        except (OSError, ValueError, KeyError, TypeError, e.Blocked):
            row("managed", "联合配置与 Nikki 原有 ACL", "fail", "管理配置或设备分类与事务不一致")
        by = {p.get("tag"):p for p in cfg.get("plugins", [])}
        local = by.get("tg22_cn_upstream",{}).get("args",{}).get("upstreams",[])
        foreign = by.get("tg22_nikki_upstream",{}).get("args",{}).get("upstreams",[])
        row("local_upstream", "国内 / DIRECT 上游", "pass" if local == n.domestic_servers(n.settings()) else "fail",
            "所选国内 DoH（固定 dial_addr，验证 TLS）" if local == n.domestic_servers(n.settings()) else "国内上游与预期不一致")
        exact = (len(foreign)==1 and foreign[0].get("addr")=="tcp://127.0.0.1:1053"
                 and not any(foreign[0].get(k) for k in ("socks5","bootstrap","dial_addr")))
        try:
            group=n.settings()["group"]
            expected=n.foreign_servers(n.settings())
            proxy_ok=n.legacy.group_report(runtime,group)["ok"]
        except (OSError, ValueError, KeyError, TypeError, e.Blocked):
            expected=[];proxy_ok=False
        foreign_ok=exact and dns.get("nameserver")==expected and bool(expected)
        row("foreign_upstream", "国外上游 / 配置代理组", "pass" if foreign_ok and proxy_ok else "fail",
            "MosDNS → Nikki 1053 → 指定国外 DoH / 已核验节点类型；非实际出口证明" if foreign_ok and proxy_ok
            else "国外转发或代理组配置无法核验")
        # Read-only fallback strategy risk: only covers the terminal simple MATCH rule.
        try:
            rules=runtime.get("rules") or []
            last=rules[-1].split(",") if rules and isinstance(rules[-1],str) else []
            if len(last)==2 and last[0].strip().upper()=="MATCH":
                target=last[1].strip()
                if target.upper()=="DIRECT":detail="MATCH → DIRECT：未知网站可能暴露真实公网 IP"
                else:
                    report=n.legacy.group_report(runtime,target)
                    detail="MATCH → "+target+"："+report["message"]
                row("fallback","Nikki 兜底策略风险","unknown",detail+"；不会修改规则")
            else:row("fallback","Nikki 兜底策略风险","unknown","非简单 MATCH 规则；需现场核对")
        except (OSError,ValueError,KeyError,TypeError,e.Blocked):
            row("fallback","Nikki 兜底策略风险","unknown","无法核验策略")
        direct_ok=(dns.get("direct-nameserver")==["udp://127.0.0.1:5335#DIRECT"]
                   and dns.get("direct-nameserver-follow-policy") is False)
        encrypted=dns.get("default-nameserver")==n.BOOTSTRAP_DOH and dns.get("proxy-server-nameserver")==n.NODE_DOH
        row("bootstrap","加密引导 DNS","pass" if encrypted else "fail","固定 IP HTTPS 引导及节点域名解析，无明文回退配置" if encrypted else "引导 DNS 不匹配")
        row("direct_config","Nikki DIRECT 回流配置","pass" if direct_ok else "fail",
            "DIRECT 重解析进入 5335；禁止跟随国外 DNS 策略" if direct_ok else "DIRECT 回流参数不匹配")
    else:
        row("managed", "联合 DNS 路径配置", "unknown", "尚未部署联合配置；仅执行原版环境检测")
        if cfg is not None:
            by={p.get("tag"):p for p in cfg.get("plugins",[])}
            fwd=by.get("forward_remote",{}).get("args",{}).get("upstreams",[])
            ports={e.local_port(x.get("addr",""),e.local_addresses()) for x in fwd if isinstance(x,dict)}
            row("baseline_remote","原版 MosDNS 国外上游","unknown",
                "原版国外转发包含本机 1053，尚需核对其他上游" if 1053 in ports else
                "未检测到原版 forward_remote 显式转发至 Nikki 1053")
        if runtime is not None:
            row("baseline_direct","当前 Nikki DIRECT 配置","unknown",
                "当前 DIRECT 指向 5335" if any(e.local_port(v,e.local_addresses())==5335 for v in e.flatten(dns.get("direct-nameserver")))
                else "当前未配置 5335 回流；保留原版策略")
    def probe(key,label,port,domain,expect_real,tcp=False,typ="A",host="127.0.0.1"):
        try:
            q=e.query(port,host,domain,typ,tcp=tcp)
            ok=q["status"]=="NOERROR" and (real_addresses(q["answers"]) if expect_real else bool(q["answers"]))
            detail=f"{domain} · {port}/{('TCP' if tcp else 'UDP')} · {q['status']} · {len(q['answers'])} 条地址"
            if not expect_real and any(e.fake(x) for x in q["answers"]):detail+="（Fake-IP，仅证明答复）"
            row(key,label,"pass" if ok else "fail",detail)
        except (OSError, ValueError, KeyError, TypeError, e.Blocked):
            row(key,label,"fail","DNS 请求超时或无法获取有效答复")
    if shutil.which("dig"):
        probe("main_cn","国内 DNS 53 实测",53,DOMESTIC,True)
        probe("v6_dns","IPv6 DNS 本机入口",53,DOMESTIC,True,host="::1")
        if standalone:
            if opts["standalone_foreign"]:probe("foreign","独立国外真实记录",53,FOREIGN,True)
        elif configured:
            probe("v6_proxy","IPv6 代理 DNS 入口",5533,FOREIGN,False,host="::1")
            probe("v6_direct","IPv6 DIRECT 入口",5335,DOMESTIC,True,True,host="::1")
            probe("proxy_cn","代理设备国内入口 5533 实测",5533,DOMESTIC,True)
            probe("direct","DIRECT 5335 实测",5335,DOMESTIC,True,True)
            probe("foreign","国外转发入口 5533 实测",5533,FOREIGN,False)
            probe("nikki","Nikki 1053 实测",1053,FOREIGN,False,True)
            # TXT is not a Fake-IP A response. Only count actual TXT records;
            # never expose returned contents or infer the WAN transport.
            try:
                txt=e.run(["dig","@127.0.0.1","-p","5533","google.com","TXT",
                           "+tcp","+time=4","+tries=1","+noall","+comments","+answer"],seconds=7)
                ok=bool(re.search(r"status:\s*NOERROR\b",txt) and re.search(r"(?m)^google\.com\.\s+\d+\s+IN\s+TXT\s+",txt,re.I))
                row("foreign_txt","国外真实记录探测（非 Fake-IP）","pass" if ok else "fail",
                    "google.com TXT 获得有效记录；可能来自缓存，不能推断 WAN 出口" if ok else "未获得预期 TXT 答复")
            except (OSError,ValueError,e.Blocked):
                row("foreign_txt","国外真实记录探测（非 Fake-IP）","fail","TXT 查询失败或超时")
    else:
        row("probe_tool","DNS 实测","unknown","dig 不可用；未执行解析测试")
    try:
        import audit
        routes=audit.interfaces()
        v6=[dev for dev,families in routes.items() if 6 in families]
        row("v6_route","IPv6 默认出口","pass" if v6 else "unknown"," / ".join(v6) or "无主路由表 IPv6 默认路由")
        # Actual TCP handshake from the router to a real domestic AAAA answer.
        if v6 and shutil.which("dig"):
            q=e.query(53,"::1",DOMESTIC,"AAAA")
            ips=[x for x in q["answers"] if ":" in x and real_addresses([x])]
            if not ips:row("v6_tcp","路由器 IPv6 连通性","unknown","未获得有效国内 AAAA；不代表客户端泄露")
            else:
                try:
                    with socket.socket(socket.AF_INET6,socket.SOCK_STREAM) as sock:
                        sock.settimeout(4);sock.connect((ips[0],443,0,0))
                    row("v6_tcp","路由器 IPv6 连通性","pass","国内真实 AAAA 的 TCP 443 握手成功；不代表终端代理出口")
                except OSError:row("v6_tcp","路由器 IPv6 连通性","unknown","国内 AAAA TCP 握手失败；需实测终端")
        else:row("v6_tcp","路由器 IPv6 连通性","unknown","没有可验证的 IPv6 默认路由或 dig")
    except (OSError,ValueError,KeyError,TypeError,e.Blocked):
        row("v6_tcp","路由器 IPv6 连通性","unknown","IPv6 探测失败")
    if before!={str(p):e.sha(p) for p in observed}:
        row("changed","检测期间配置稳定性","fail","检测时配置发生变化，结果不可作为验收，请重测")
    if not standalone:row("direct_live","真实 DIRECT 连接回流","unknown","入口探测不能证明真实网站规则命中；在代理终端发起已知 DIRECT 网站连接后核验")
    row("wan","实际 WAN DNS 出口","unknown","不从 Fake-IP、配置或代理节点类型推断 WAN 出口；需真实终端与实际连接验证")
    row("clients","代理 / 绕过终端泄露验证","unknown","需分别从两类终端执行 DNS 泄露测试，并核对浏览器 DoH、IPv6 与外部 DNS")
    return {"version":e.VERSION,"timestamp":int(time.time()),"configured":configured,"checks":rows,
            "graph":graph,"blockers":[r["label"] for r in rows if r["state"]=="fail"],
            "verified_no_leak":False}
