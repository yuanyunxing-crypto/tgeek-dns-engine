"""Bounded on-demand WAN DNS metadata observation. No packet contents retained."""
import concurrent.futures
import ipaddress
import re
import shutil
import signal
import subprocess
import time
import engine as e

DOMESTIC={"223.5.5.5","223.6.6.6","1.12.12.12"}
FOREIGN={"1.1.1.1","1.0.0.1","8.8.8.8","8.8.4.4","2606:4700:4700::1111","2606:4700:4700::1001","2001:4860:4860::8888","2001:4860:4860::8844"}
BPF="(tcp or udp) and (dst port 53 or dst port 853 or (dst port 443 and ("+" or ".join("dst host "+x for x in sorted(DOMESTIC|FOREIGN))+")))"
DURATION=25
CAP=2000

def interfaces():
    result={}
    for family in (4,6):
        raw=e.run(["ip","-"+str(family),"route","show","default"],required=False)
        for dev in re.findall(r"\bdev\s+([A-Za-z0-9_.:@-]{1,15})(?:\s|$)",raw or ""):
            if dev!="lo":result.setdefault(dev,[]).append(family)
    return result

def counts(raw):
    values={str(f):{k:0 for k in ("plain53","encrypted853","domestic443","foreign443")} for f in (4,6)}
    unknown=0
    for line in raw.splitlines():
        m=re.search(r"\bIP(6)?\s+\S+\s+>\s+(\S+)\.(\d+):",line)
        if not m:unknown+=1;continue
        try:ip=str(ipaddress.ip_address(m[2]))
        except ValueError:unknown+=1;continue
        port=int(m[3]);family="6" if m[1] else "4"
        key={53:"plain53",853:"encrypted853"}.get(port)
        if port==443:key="domestic443" if ip in DOMESTIC else "foreign443" if ip in FOREIGN else None
        if key:values[family][key]+=1
        else:unknown+=1
    return values,unknown

def capture(dev,families):
    row={"interface":dev,"default_route_families":families,"state":"unknown"}
    try:
        p=subprocess.Popen(["tcpdump","-i",dev,"-Q","out","-nn","-q","-l","-s","96","-c",str(CAP),BPF],
                           stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,errors="replace")
        try:raw,err=p.communicate(timeout=DURATION)
        except subprocess.TimeoutExpired:
            p.send_signal(signal.SIGINT)
            try:raw,err=p.communicate(timeout=3)
            except subprocess.TimeoutExpired:p.kill();raw,err=p.communicate()
        values,unknown=counts(raw)
        total=sum(sum(v.values()) for v in values.values())
        drops=re.search(r"(\d+) packets dropped by kernel",err)
        limited=(p.returncode!=0 or "listening on" not in err or total+unknown>=CAP or unknown or not drops or int(drops[1])>0)
        suspicious=sum(v["plain53"]+v["encrypted853"]+v["foreign443"] for v in values.values())
        state="anomaly" if suspicious else "unknown" if limited or not total else "observed"
        return dict(row,state=state,counts=values,unparsed=unknown,limited=bool(limited),packets=total)
    except (OSError,ValueError):return row

def inspect():
    report={"version":e.VERSION,"timestamp":int(time.time()),"duration":DURATION,"rows":[],
            "verified_no_leak":False,"scope":"仅主路由表默认接口出站、已知 DNS 端口和固定 DoH IP；不能证明任意应用 DoH/VPN 或代理内 DNS，无查询名及原始包存储。"}
    if not shutil.which("tcpdump"):
        return dict(report,state="unknown",message="未安装 tcpdump；请通过软件包管理器任选安装后重测，不自动安装。")
    devs=interfaces()
    if not devs or len(devs)>4:return dict(report,state="unknown",message="默认出口接口无法完整识别；需现场指定/检查多 WAN。")
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        report["rows"]=list(pool.map(lambda x:capture(*x),devs.items()))
    states={r["state"] for r in report["rows"]}
    report["state"]="anomaly" if "anomaly" in states else "unknown" if "unknown" in states else "observed"
    report["message"]={"anomaly":"观察到明文 53、直出 853 或已知国外 DoH 443；需核对来源，不能仅凭包认定网站泄露。","unknown":"采样无流量、不完整或失败，不能判断。","observed":"本次观察窗口未见指定异常；不代表零泄露。"}[report["state"]]
    return report
