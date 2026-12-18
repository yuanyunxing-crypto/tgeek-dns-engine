"""Packet-level regression inside a fresh, isolated network namespace. No Internet."""
import json
import pathlib
import socket
import subprocess as sp
import sys
import threading
import time

sys.path.insert(0,str(pathlib.Path(__file__).parents[1]/"root/usr/libexec/tgeek-dns-v21"))
import native as n

assert sys.argv[1:]==["--isolated-netns"]
def cmd(*a,**kw):return sp.run(a,check=True,text=True,capture_output=True,**kw).stdout
def nft(txt):cmd("nft","-f","-",input=txt)
assert sp.run(["nft","list","table","inet","fw4"],capture_output=True).returncode!=0
assert not [r for r in json.loads(cmd("ip","-j","link")) if r["ifname"]!="lo"]
cmd("ip","link","set","lo","up")
# Two client MAC categories, one router interface. Change test client's MAC between cases.
child=sp.Popen(["unshare","--net","sleep","120"])
sockets=[]
try:
    time.sleep(.2)
    cmd("ip","link","add","testlan","type","veth","peer","name","client0")
    cmd("ip","link","set","client0","netns",str(child.pid))
    def client(*a):return cmd("nsenter","-t",str(child.pid),"-n",*a)
    cmd("ip","addr","add","192.0.2.1/24","dev","testlan")
    cmd("ip","-6","addr","add","2001:db8:1::1/64","dev","testlan","nodad")
    cmd("ip","link","set","testlan","up")
    client("ip","link","set","lo","up")
    proxy="02:00:00:00:00:01";bypass="02:00:00:00:00:02"
    client("ip","link","set","client0","address",proxy)
    client("ip","addr","add","192.0.2.2/24","dev","client0")
    client("ip","-6","addr","add","2001:db8:1::2/64","dev","client0","nodad")
    client("ip","link","set","client0","up")
    client("ip","route","add","default","via","192.0.2.1")
    client("ip","-6","route","add","default","via","2001:db8:1::1")
    # Local echo servers model native DNS sockets, no external DNS is used.
    def listen(af,typ,port):
        sock=socket.socket(af,typ)
        if af==socket.AF_INET6:sock.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,1)
        sock.bind(("0.0.0.0" if af==socket.AF_INET else "::",port))
        sockets.append(sock)
        if typ==socket.SOCK_STREAM:sock.listen()
        def serve():
            while True:
                try:
                    if typ==socket.SOCK_DGRAM:
                        data,addr=sock.recvfrom(1024);sock.sendto(str(port).encode(),addr)
                    else:
                        c,_=sock.accept()
                        with c:c.recv(1024);c.sendall(str(port).encode())
                except OSError:return
        threading.Thread(target=serve,daemon=True).start()
    for af in (socket.AF_INET,socket.AF_INET6):
        for typ in (socket.SOCK_DGRAM,socket.SOCK_STREAM):
            for port in (53,5533,1053,5335,5354,853):listen(af,typ,port)
    nft("table inet fw4 {\n"+n.firewall_text(["testlan"])+"}\n")
    before=n.fw_fingerprint()
    # DNS fixture: a successful reply returns port marker 53 or 5533.
    code="""import socket,sys
af=socket.AF_INET6 if ':' in sys.argv[1] else socket.AF_INET
typ=socket.SOCK_STREAM if sys.argv[3]=='tcp' else socket.SOCK_DGRAM
s=socket.socket(af,typ);s.settimeout(.65)
try:
 s.connect((sys.argv[1],int(sys.argv[2])));s.sendall(b'test');print(s.recv(100).decode())
except OSError:print('blocked')
"""
    def probe(addr,port,typ,expected):
        actual=client("python3","-c",code,addr,str(port),typ).strip()
        assert actual==expected,(addr,port,typ,actual,expected)
    addresses=("192.0.2.1","2001:db8:1::1")
    def check_main(expected):
        for addr in addresses:
            for typ in ("udp","tcp"):probe(addr,53,typ,expected)
    check_main("5533") # degraded path preserves domestic/local via same entry; 1053 gated
    data={"interfaces":["testlan"],"families":["ipv4","ipv6"],"macs":[proxy]}
    n.sync_sets(data)
    assert n.fw_fingerprint()==before
    assert n.ready_interfaces()=={"testlan"}
    check_main("5533")
    assert cmd("python3","-c",code,"127.0.0.1","1053","tcp").strip()=="1053"
    for addr in addresses:
        for typ in ("udp","tcp"):
            for port in (853,1053,5335,5354,5533):probe(addr,port,typ,"blocked")
    # Refresh after long negative tests.
    n.sync_sets(data)
    for addr in ("203.0.113.53","2001:db8:2::53"):
        for typ in ("udp","tcp"):
            probe(addr,53,typ,"blocked")
    rules=json.loads(cmd("nft","-j","list","chain","inet","fw4","tdge22_dns_guard"))
    counter=next(x for x in rules["nftables"] if "TGEEK DNS external resolver blocked" in str(x.get("rule",{})))["rule"]
    assert any(x.get("counter",{}).get("packets",0)>=4 for x in counter["expr"]),counter
    for addr in ("1.1.1.1","2606:4700:4700::1111"):
        for typ in ("udp","tcp"):probe(addr,443,typ,"blocked")
    for name in ("TGEEK DNS known IPv4 DoH blocked","TGEEK DNS known IPv6 DoH blocked"):
        rules=json.loads(cmd("nft","-j","list","chain","inet","fw4","tdge22_dns_guard"))
        # nft versions may report comment on rule or expression. Inspect counters by rule text.
        counter=next(x["rule"] for x in rules["nftables"] if name in str(x.get("rule",{})))
        assert any(x.get("counter",{}).get("packets",0)>=2 for x in counter["expr"]),counter
    client("ip","link","set","client0","address",bypass)
    cmd("ip","neigh","flush","dev","testlan")
    n.sync_sets(data)
    check_main("53")
    n.pause();check_main("5533")
    assert cmd("python3","-c",code,"127.0.0.1","1053","tcp").strip()=="blocked"
    n.sync_sets(data)
    # Force readiness to expire while MAC leases remain; test both device types.
    nft('flush set inet fw4 tdge22_ready\nadd element inet fw4 tdge22_ready { "testlan" timeout 1s }\n')
    time.sleep(2)
    check_main("5533")
    client("ip","link","set","client0","address",proxy)
    cmd("ip","neigh","flush","dev","testlan")
    check_main("5533")
    assert n.fw_fingerprint()==before
    # Block even a direct locally-routed foreign DoH socket on the exact configured IP.
    cmd("ip","addr","add","1.1.1.1/32","dev","lo")
    listen(socket.AF_INET,socket.SOCK_DGRAM,443)
    assert cmd("python3","-c",code,"1.1.1.1","443","udp").strip()=="blocked"
    print("PASS: IPv4/IPv6 TCP/UDP proxy/bypass, external DNS, alternate ports, pause, lease expiry, output guard and rule integrity")
finally:
    for s in sockets:s.close()
    child.terminate();child.wait()
