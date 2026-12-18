"""Live upstream MosDNS v5 smoke with loopback DNS fixtures, no production or WAN."""
import contextlib
import importlib.util
import ipaddress
import json
import pathlib
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time

P = pathlib.Path(__file__).parents[1] / "root/usr/libexec/tgeek-dns-v21/engine.py"
spec = importlib.util.spec_from_file_location("engine", P)
e = importlib.util.module_from_spec(spec)
spec.loader.exec_module(e)
sys.modules["engine"]=e
sys.path.insert(0,str(P.parent))
import production as prod

def answer(q, address):
    if len(q) < 12:
        raise ValueError("short query")
    i = 12
    while q[i]:
        i += 1 + q[i]
    i += 1
    qt, qc = struct.unpack("!HH", q[i:i+4])
    question = q[12:i+4]
    if qt == 1:
        ip = ipaddress.IPv4Address(address).packed
    elif qt == 28:
        ip = ipaddress.IPv6Address("2001:db8::10").packed
    else:
        ip = b""
    return q[:2]+struct.pack("!HHHHH",0x8180,1,int(bool(ip)),0,0)+question+(
        b"\xc0\x0c"+struct.pack("!HHIH",qt,qc,120,len(ip))+ip if ip else b"")

class UDP(socketserver.BaseRequestHandler):
    def handle(self):
        q, sock = self.request
        self.server.count += 1
        sock.sendto(answer(q,self.server.address),self.client_address)

class TCP(socketserver.StreamRequestHandler):
    def handle(self):
        while True:
            size=self.rfile.read(2)
            if len(size)!=2:
                return
            req=self.rfile.read(struct.unpack("!H",size)[0])
            if not req:
                return
            self.server.count+=1
            resp=answer(req,self.server.address)
            self.wfile.write(struct.pack("!H",len(resp))+resp)
            self.wfile.flush()

@contextlib.contextmanager
def dns_server(typ, handler, address):
    s=typ(("127.0.0.1",0),handler)
    s.address=address; s.count=0
    t=threading.Thread(target=s.serve_forever,daemon=True)
    t.start()
    try:
        yield s
    finally:
        s.shutdown(); s.server_close(); t.join(2)

@contextlib.contextmanager
def mosdns(binpath, cfg, stage):
    path=stage/"config.json";path.write_text(json.dumps(cfg))
    with (stage/"smoke.log").open("w+") as log:
        p=subprocess.Popen([binpath,"start","-c",str(path),"-d",str(stage)],stdout=log,stderr=subprocess.STDOUT)
        try:
            for _ in range(40):
                if p.poll() is not None:
                    raise RuntimeError("MosDNS exited")
                try:
                    e.cache_hits()
                    break
                except (OSError,ValueError,e.Blocked):
                    time.sleep(.25)
            else:
                raise RuntimeError("metrics unavailable")
            yield
        except Exception:
            log.seek(0); print(log.read(),file=sys.stderr)
            raise
        finally:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    p.kill(); p.wait()

def main():
    assert not e.probe_ports(), "preview ports occupied"
    with tempfile.TemporaryDirectory() as td, dns_server(socketserver.ThreadingUDPServer, UDP, "192.0.2.10") as cnserver, dns_server(socketserver.ThreadingTCPServer, TCP, "198.18.0.10") as nikki:
        stage=pathlib.Path(td)
        cn=stage/"cn.txt";cn.write_text("domain:baidu.com\n")
        private=stage/"private.txt";private.write_text("domain:home.arpa\ndomain:in-addr.arpa\n")
        cfg=e.build_config(cn,private)
        # Exact production-like generated upstream settings must at least initialize.
        # Only a locally-refused query is sent; no external DNS is required.
        with mosdns(sys.argv[1],cfg,stage):
            assert e.query(e.MAIN,"127.0.0.1","x.home.arpa")["status"]=="REFUSED"
        for p in cfg["plugins"]:
            if p["tag"]=="tg_cn_upstream":
                p["args"]={"concurrent":1,"upstreams":[{"addr":f"udp://127.0.0.1:{cnserver.server_address[1]}"}]}
            if p["tag"]=="tg_nikki_upstream":
                p["args"]={"concurrent":1,"upstreams":[{"addr":f"tcp://127.0.0.1:{nikki.server_address[1]}"}]}
        with mosdns(sys.argv[1],cfg,stage):
            assert e.query(e.MAIN,"127.0.0.1","www.baidu.com")["answers"]==["192.0.2.10"]
            n=cnserver.count; h=e.cache_hits()
            assert e.query(e.DIRECT,"127.0.0.1","www.baidu.com",tcp=True)["answers"]==["192.0.2.10"]
            assert cnserver.count==n and e.cache_hits()>h, "cache not shared"
            assert e.query(e.MAIN,"127.0.0.1","www.google.com",tcp=True)["answers"]==["198.18.0.10"]
            assert nikki.count==1 and cnserver.count==n, "foreign branch leaked into CN"
            assert e.query(e.DIRECT,"127.0.0.1","www.google.com")["answers"]==["192.0.2.10"]
            assert nikki.count==1, "direct branch forwarded to Nikki"
            assert e.query(e.MAIN,"::1","www.baidu.com","AAAA",tcp=True)["answers"]==["2001:db8::10"]
            assert e.query(e.DIRECT,"::1","www.baidu.com")["answers"]==["192.0.2.10"]
            for port in (e.MAIN,e.DIRECT):
                assert e.query(port,"127.0.0.1","x.home.arpa")["status"]=="REFUSED"
                assert e.query(port,"127.0.0.1","1.0.0.127.in-addr.arpa","PTR")["status"]=="REFUSED"
        assert not e.probe_ports(), "preview sockets not released"
    with tempfile.TemporaryDirectory() as td, dns_server(socketserver.ThreadingUDPServer, UDP, "192.0.2.10") as cnserver, dns_server(socketserver.ThreadingTCPServer, TCP, "192.0.2.20") as local:
        stage=pathlib.Path(td)
        private=stage/"private.txt";private.write_text("domain:lan\ndomain:in-addr.arpa\nregexp:^[^.]+\\.?$\n")
        cfg=prod.build_config(private,main=e.MAIN,direct=e.DIRECT,localport=local.server_address[1])
        # Exact production config initializes with a local-only fixture and no external queries.
        with mosdns(sys.argv[1],cfg,stage):
            assert e.query(e.MAIN,"127.0.0.1","host.lan")["answers"]==["192.0.2.20"]
        for plugin in cfg["plugins"]:
            if plugin["tag"]=="tg_cn_upstream":
                plugin["args"]={"concurrent":1,"upstreams":[{"addr":f"udp://127.0.0.1:{cnserver.server_address[1]}"}]}
        with mosdns(sys.argv[1],cfg,stage):
            assert e.query(e.MAIN,"127.0.0.1","www.google.com")["answers"]==["192.0.2.10"], "bypass must receive real-IP"
            n=cnserver.count;h=e.cache_hits()
            assert e.query(e.DIRECT,"127.0.0.1","www.google.com",tcp=True)["answers"]==["192.0.2.10"]
            assert cnserver.count==n and e.cache_hits()>h
            assert e.query(e.MAIN,"127.0.0.1","host.lan")["answers"]==["192.0.2.20"]
            assert e.query(e.DIRECT,"127.0.0.1","single")["answers"]==["192.0.2.20"]
            assert e.query(e.MAIN,"::1","www.baidu.com")["answers"]==["192.0.2.10"]
    print("PASS: production config bypass real-IP, shared direct cache, IPv6 and local forwarding")
    print("PASS: MosDNS v5.3.4 exact config startup, loopback UDP/TCP/IPv6, shared cache, terminal direct, foreign delegation and private refusal")

if __name__=="__main__":
    main()
