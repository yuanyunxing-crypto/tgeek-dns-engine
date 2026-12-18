#!/usr/bin/env python3
"""TGEEK DNS Engine 2.2.0-r6 — native MosDNS/Nikki configuration coordinator."""
import argparse
import contextlib
import fcntl
import hashlib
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

VERSION = "3.0.0-alpha.2"
BASE = Path("/tmp/tgeek-dns-v21")
NATIVE = Path("/var/etc/mosdns.json")
NIKKI = Path("/etc/nikki/run/config.yaml")
CN = Path("/var/mosdns/geosite_cn.txt")
MAIN, DIRECT, API, NIKKI_PORT = 5533, 5535, 9092, 1053
CACHE_SIZE = 16000
PROTECTED = (
    "/etc/config/nikki", "/etc/config/tgeek_nikki", "/etc/config/dhcp",
    "/etc/config/mosdns", "/etc/config/firewall", "/etc/config/network",
    "/etc/init.d/mosdns", "/etc/init.d/nikki", "/etc/crontabs/root",
    "/usr/libexec/rpcd/tgeek-nikki",
)
DNS_KEYS = ("default-nameserver", "nameserver", "fallback", "nameserver-policy",
            "proxy-server-nameserver", "proxy-server-nameserver-policy", "direct-nameserver")
DOMESTIC = [
    {"tag": "alidns", "addr": "https://dns.alidns.com/dns-query",
     "dial_addr": "223.5.5.5:443", "insecure_skip_verify": False},
    {"tag": "dnspod", "addr": "https://doh.pub/dns-query",
     "dial_addr": "1.12.12.12:443", "insecure_skip_verify": False},
]

class Blocked(Exception):
    pass

class Busy(Blocked):
    pass

def run(args, seconds=12, required=True):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=seconds)
    except (OSError, subprocess.TimeoutExpired):
        if required:
            raise Blocked(f"{args[0]} unavailable or timed out")
        return ""
    if required and p.returncode:
        raise Blocked(f"{args[0]} returned {p.returncode}")
    return p.stdout.strip() if p.returncode == 0 else ""

def uci(key):
    return run(["uci", "-q", "get", key], required=False)

def sha(p):
    p = Path(p)
    if not p.is_file():
        return None
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def fingerprint():
    return {p: sha(p) for p in PROTECTED}

def atomic_json(path, data):
    tmp = path.with_suffix(".tmp")
    with tmp.open("w") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
        f.write("\n")
    os.replace(tmp, path)

def load(path):
    return json.loads(Path(path).read_text())

def flatten(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for v in value:
            yield from flatten(v)
    elif isinstance(value, dict):
        for v in value.values():
            yield from flatten(v)

def local_addresses():
    found = {"127.0.0.1", "::1", "localhost"}
    for a in re.findall(r"\binet6?\s+([^/\s]+)", run(["ip", "addr", "show"], required=False)):
        found.add(a.split("%")[0])
    return found

def local_port(value, addresses):
    """Only discover definite local transports, never disclose URL credentials."""
    raw = value.split("#", 1)[0].strip()
    if not raw:
        return None
    try:
        a = ipaddress.ip_address(raw.split("%")[0])
        return 53 if a.is_loopback or str(a) in addresses else None
    except ValueError:
        pass
    try:
        parsed = urllib.parse.urlsplit(raw if "://" in raw else "//" + raw)
        host = parsed.hostname
        if not host:
            return None
        host = host.split("%")[0]
        local = host in addresses or host == "localhost"
        try:
            local = local or ipaddress.ip_address(host).is_loopback
        except ValueError:
            pass
        if not local:
            return None
        return parsed.port or {"https": 443, "tls": 853, "quic": 853}.get(parsed.scheme, 53)
    except (ValueError, TypeError):
        return None

def graph_report(native, dns, addresses):
    upstreams = []
    for p in native.get("plugins", []):
        if p.get("type") == "forward":
            for up in (p.get("args") or {}).get("upstreams", []):
                for key in ("addr", "dial_addr", "bootstrap"):
                    if isinstance(up.get(key), str):
                        port = local_port(up[key], addresses)
                        if port is not None:
                            upstreams.append(port)
    local_by_key = {}
    for key in DNS_KEYS:
        local_by_key[key] = sorted(set(p for v in flatten(dns.get(key))
                                       if (p := local_port(v, addresses)) is not None))
    edges = {MAIN: [NIKKI_PORT], DIRECT: [],
             53: sorted(set(upstreams)),
             NIKKI_PORT: sorted({p for vs in local_by_key.values() for p in vs})}
    def cycle():
        def walk(n, active, done):
            if n in active:
                return True
            if n in done or n not in edges:
                return False
            active.add(n)
            if any(walk(v, active, done) for v in edges[n]):
                return True
            active.remove(n)
            done.add(n)
            return False
        return any(walk(n, set(), set()) for n in (MAIN, NIKKI_PORT, 53))
    blockers = []
    if cycle():
        blockers.append("detected potential DNS cycle among known local listeners")
    if MAIN in edges[NIKKI_PORT] or DIRECT in edges[NIKKI_PORT]:
        blockers.append("current Nikki DNS references a reserved preview listener")
    return {"local_edges": edges, "nikki_local_ports_by_field": local_by_key,
            "blockers": blockers,
            "limitations": ["only explicit local IP/localhost endpoints are detected",
                            "system resolver, host aliases, TUN, marks and actual egress need router validation"]}

def plugin(tag, typ, args):
    return {"tag": tag, "type": typ, "args": args}

def step(do, match=None):
    return {"exec": do, **({"matches": match} if match else {})}

def valid_suffix(s):
    return len(s) <= 253 and all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", part) for part in s.split("."))

def build_config(cn, privacy, cache_size=CACHE_SIZE):
    """Only own preview listeners; never accept arbitrary network endpoints."""
    if not isinstance(cache_size, int) or not 100 <= cache_size <= 100000:
        raise Blocked("cache size outside supported bounds")
    plugins = [
        plugin("tg_cn_domains", "domain_set", {"files": [str(cn)]}),
        plugin("tg_private_domains", "domain_set", {"files": [str(privacy)]}),
        plugin("tg_cn_cache", "cache", {"size": cache_size, "lazy_cache_ttl": 0}),
        plugin("tg_cn_upstream", "forward", {"concurrent": 2, "upstreams": DOMESTIC}),
        plugin("tg_nikki_upstream", "forward", {"concurrent": 1, "upstreams": [
            {"tag": "nikki", "addr": "tcp://127.0.0.1:1053"}]}),
        plugin("tg_direct", "sequence", [
            step("reject 5", "qname $tg_private_domains"),
            step("reject 5", "qtype 12"),
            step("$tg_cn_cache"), step("accept", "has_resp"),
            step("$tg_cn_upstream"), step("accept", "has_resp"), step("reject 2")]),
        plugin("tg_main", "sequence", [
            step("reject 5", "qname $tg_private_domains"),
            step("reject 5", "qtype 12"),
            step("goto tg_direct", "qname $tg_cn_domains"),
            step("$tg_nikki_upstream"), step("accept", "has_resp"), step("reject 2")]),
    ]
    for tag, port, entry in (("main", MAIN, "tg_main"), ("direct", DIRECT, "tg_direct")):
        for proto in ("udp", "tcp"):
            for family, host in (("v4", "127.0.0.1"), ("v6", "[::1]")):
                plugins.append(plugin(f"tg_{tag}_{proto}_{family}", proto + "_server",
                                      {"listen": f"{host}:{port}", "entry": entry}))
    return {"log": {"level": "warn"}, "api": {"http": f"127.0.0.1:{API}"}, "plugins": plugins}

def probe_ports():
    busy = []
    for port in (MAIN, DIRECT, API):
        for family, host in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
            if port == API and family == socket.AF_INET6:
                continue
            for typ in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                if port == API and typ == socket.SOCK_DGRAM:
                    continue
                try:
                    with socket.socket(family, typ) as s:
                        if family == socket.AF_INET6:
                            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                        if typ == socket.SOCK_STREAM:
                            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                        s.bind((host, port))
                except OSError:
                    busy.append(f"{host}:{port}/{'tcp' if typ == socket.SOCK_STREAM else 'udp'}")
    return busy

def check():
    release = Path("/etc/openwrt_release")
    rel = release.read_text() if release.is_file() else ""
    match = re.search(r"DISTRIB_RELEASE=['\"]?([^'\"\n]+)", rel)
    version = match.group(1) if match else "unknown"
    report = {"version": VERSION, "mode": "preview-only", "openwrt": version,
              "tools": {t: bool(shutil.which(t)) for t in ("mosdns", "mihomo", "uci", "yq", "dig", "ip")},
              "preview_ports_unavailable": probe_ports(), "blockers": [], "warnings": []}
    if not version.startswith(("24.10.", "25.12.")):
        report["blockers"].append("untested OpenWrt series")
    if not all(report["tools"].values()):
        report["blockers"].append("missing required tools")
    if report["preview_ports_unavailable"]:
        report["blockers"].append("preview sockets unavailable")
    if not CN.is_file() or CN.stat().st_size < 100:
        report["blockers"].append("native geosite_cn file missing/too small")
    report["rule_sha256"] = sha(CN)
    try:
        v = run(["mosdns", "version"])
        report["mosdns"] = v[:80]
        if not re.search(r"\bv?5\.", v):
            report["blockers"].append("MosDNS v5 required")
        dns = json.loads(run(["yq", "-o=json", "-I=0", ".dns // {}", str(NIKKI)]))
        native = load(NATIVE)
        report["graph"] = graph_report(native, dns, local_addresses())
        report["blockers"] += report["graph"]["blockers"]
        report["nikki_dns"] = {"enable": dns.get("enable"), "enhanced_mode": dns.get("enhanced-mode"),
                               "respect_rules": dns.get("respect-rules", False),
                               "direct_nameserver_follow_policy": dns.get("direct-nameserver-follow-policy", False),
                               "proxy_server_nameserver_configured": bool(dns.get("proxy-server-nameserver"))}
        if dns.get("enable") is not True:
            report["blockers"].append("Nikki DNS disabled")
        if dns.get("enhanced-mode") != "fake-ip":
            report["warnings"].append("Nikki not in fake-ip mode; final DIRECT re-resolution needs validation")
        if not dns.get("proxy-server-nameserver"):
            report["warnings"].append("proxy node bootstrap not independently configured")
    except (OSError, ValueError, Blocked, AttributeError, TypeError):
        report["blockers"].append("could not inspect active MosDNS/Nikki DNS configuration")
    if not run(["pidof", "mihomo"], required=False):
        report["blockers"].append("Nikki core not running")
    else:
        try:
            with socket.create_connection(("127.0.0.1", NIKKI_PORT), timeout=2):
                pass
        except OSError:
            report["blockers"].append("Nikki TCP DNS 1053 not reachable")
    if any(uci("nikki." + s) for s in ("tgeek_youtube_rule", "tgeek_youtube_provider")):
        report["warnings"].append("legacy Nikki ads sections still present; preview does not change them")
    report["warnings"].append("preview never proves WAN egress or bypass-device DNS behavior")
    return report

@contextlib.contextmanager
def locked(wait=0, name="lock"):
    if os.geteuid() != 0:
        raise Blocked("run prepare/test as root")
    BASE.mkdir(mode=0o700, exist_ok=True)
    st = BASE.lstat()
    if BASE.is_symlink() or st.st_uid != 0 or st.st_mode & 0o077:
        raise Blocked("preview state directory ownership/mode is unsafe")
    if name not in ("lock","ads-lock"):raise Blocked("invalid lock name")
    deadline=time.monotonic()+wait
    with (BASE / name).open("a+") as f:
        while True:
            try:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic()>=deadline:raise Busy("其他配置任务正在运行，请稍后重试")
                time.sleep(0.15)
        yield

def prepare():
    report = check()
    if report["blockers"]:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        raise Blocked("preflight blocked; production unchanged")
    stage = Path(tempfile.mkdtemp(prefix="stage-", dir=BASE))
    cn, privacy = stage / "cn.txt", stage / "private.txt"
    shutil.copyfile(CN, cn)
    if sha(cn) != report["rule_sha256"]:
        raise Blocked("CN rules changed during snapshot; retry")
    suffix = uci("dhcp.@dnsmasq[0].domain") or "lan"
    if not valid_suffix(suffix):
        raise Blocked("unsupported LAN DNS suffix")
    privacy.write_text("\n".join("domain:" + d for d in sorted(
        {"lan", "local", "localhost", "home.arpa", "in-addr.arpa", "ip6.arpa", suffix.lower()})) + "\n")
    config = stage / "preview.json"
    atomic_json(config, build_config(cn, privacy))
    meta = {"version": VERSION, "stage": str(stage), "config_sha256": sha(config),
            "native_cn_sha256": sha(cn), "protected": fingerprint(),
            "preflight": report, "production_active": False}
    atomic_json(BASE / "latest.json", meta)
    return stage, meta

def query(port, host, domain, typ="A", tcp=False):
    args = ["dig", f"@{host}", "-p", str(port), domain, typ, "+time=4", "+tries=1",
            "+noall", "+comments", "+answer"]
    if ":" in host:
        args.insert(1, "-6")
    if tcp:
        args.append("+tcp")
    txt = run(args, seconds=7)
    m = re.search(r"status:\s*(\w+)", txt)
    status = m.group(1) if m else "UNKNOWN"
    addrs = []
    for line in txt.splitlines():
        fields = line.split()
        if len(fields) >= 5 and fields[-2] == typ and typ in ("A", "AAAA"):
            try:
                addrs.append(str(ipaddress.ip_address(fields[-1])))
            except ValueError:
                pass
    return {"status": status, "answers": addrs}

def cache_hits():
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(f"http://127.0.0.1:{API}/metrics", timeout=2) as r:
        payload = r.read(2_000_000).decode()
    values = re.findall(r"(?m)^[A-Za-z_:]*cache_hit_total(?:\{[^\n]*\})?\s+([0-9.eE+-]+)(?:\s|$)", payload)
    if not values:
        raise Blocked("cache hit metric unavailable")
    return sum(map(float, values))

def fake(v):
    a = ipaddress.ip_address(v)
    return a.version == 4 and a in ipaddress.ip_network("198.18.0.0/15")

def verify(stage, meta):
    result = {"version": VERSION, "stage": str(stage), "tested_at_epoch": int(time.time()), "production_active": False, "tests": [],
              "limitations": ["no WAN egress proof; inspect Nikki connections/marks",
                              "no actual DIRECT re-resolution, DHCP, bypass clients or production activation",
                              "private zone/PTR intentionally REFUSED in preview"]}
    tests = result["tests"]
    proc = None
    def record(name, passed, **details):
        tests.append({"test": name, "passed": bool(passed), **details})
        if not passed:
            raise Blocked(name + " failed")
    def stop(signum, frame):
        raise KeyboardInterrupt
    old = {s: signal.signal(s, stop) for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}
    try:
        if fingerprint() != meta["protected"] or probe_ports():
            raise Blocked("production config changed or preview port busy")
        if sha(stage/"preview.json") != meta["config_sha256"] or sha(stage/"cn.txt") != meta["native_cn_sha256"]:
            raise Blocked("stage digest mismatch")
        with (stage/"mosdns.log").open("w") as log:
            proc = subprocess.Popen(["mosdns", "start", "-c", str(stage/"preview.json"),
                                     "-d", str(stage)], stdout=log, stderr=subprocess.STDOUT)
            for _ in range(24):
                if proc.poll() is not None:
                    raise Blocked("preview MosDNS failed to start; see private log")
                try:
                    cache_hits()
                    break
                except (OSError, ValueError, Blocked):
                    time.sleep(0.5)
            else:
                raise Blocked("preview API/metrics not ready")
            a = query(MAIN, "127.0.0.1", "www.baidu.com")
            record("CN main A/UDP", a["status"] == "NOERROR" and a["answers"] and not any(map(fake,a["answers"])), answer_count=len(a["answers"]))
            before = cache_hits()
            b = query(DIRECT, "127.0.0.1", "www.baidu.com", tcp=True)
            after = cache_hits()
            record("shared CN cache via direct/TCP", b["status"]=="NOERROR" and b["answers"] and after > before,
                   hit_delta=after-before)
            a6 = query(MAIN, "::1", "www.baidu.com", "AAAA", tcp=True)
            record("IPv6 loopback TCP / AAAA", a6["status"]=="NOERROR", answer_count=len(a6["answers"]))
            d6 = query(DIRECT, "::1", "www.baidu.com")
            record("IPv6 loopback UDP/direct", d6["status"]=="NOERROR" and d6["answers"], answer_count=len(d6["answers"]))
            pre = query(NIKKI_PORT, "127.0.0.1", "www.google.com", tcp=True)
            foreign = query(MAIN, "127.0.0.1", "www.google.com", tcp=True)
            record("foreign via Nikki 1053", pre["status"]=="NOERROR" and pre["answers"] and
                   foreign["status"]=="NOERROR" and foreign["answers"] and
                   any(map(fake,pre["answers"])) == any(map(fake,foreign["answers"])),
                   nikki_fakeip=any(map(fake,pre["answers"])), preview_fakeip=any(map(fake,foreign["answers"])))
            for port in (MAIN, DIRECT):
                q = query(port, "127.0.0.1", "tgeek-private-check.home.arpa")
                record(f"private zone REFUSED {port}", q["status"]=="REFUSED")
                ptr = query(port, "127.0.0.1", "1.0.0.127.in-addr.arpa", "PTR")
                record(f"PTR REFUSED {port}", ptr["status"]=="REFUSED")
    except (Blocked, OSError, ValueError, KeyboardInterrupt) as e:
        result["error"] = str(e) or "interrupted"
    finally:
        if proc is not None:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
        for s, h in old.items():
            signal.signal(s,h)
        result["production_unchanged"] = fingerprint() == meta["protected"]
        result["preview_ports_released"] = not probe_ports()
        result["passed"] = ("error" not in result and all(t["passed"] for t in tests)
                            and bool(tests) and result["production_unchanged"] and result["preview_ports_released"])
        atomic_json(BASE/"test-result.json", result)
        print(json.dumps(result, ensure_ascii=False, indent=2))
    return result["passed"]

def main():
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("command", choices=("version","check","prepare","test","status","plan","enable","migrate","production-check","production-start","production-confirm","production-stop","production-status","production-group","integration-check","integration-diagnose","integration-audit","integration-restore-check","integration-apply","integration-confirm","integration-stop","integration-status","integration-settings","integration-update","integration-ads-rollback","integration-monitor","integration-boot-recover"))
    m = p.add_mutually_exclusive_group()
    m.add_argument("--dry-run", dest="migration", action="store_const", const="dry-run")
    m.add_argument("--apply", dest="migration", action="store_const", const="apply")
    m.add_argument("--rollback", dest="migration", action="store_const", const="rollback")
    p.add_argument("--group", default=None)
    p.add_argument("--settings-file",default=None)
    p.add_argument("--source",default=None)
    args = p.parse_args()
    try:
        if args.command.startswith("integration-"):
            import native
            if args.migration or args.group is not None:raise Blocked("invalid integration arguments")
            payload=None
            if args.source is not None:
                if args.command not in ("integration-update","integration-ads-rollback"):raise Blocked("invalid source argument")
                payload=args.source
            if args.command=="integration-settings":
                if not args.settings_file:raise Blocked("use --settings-file JSON")
                path=Path(args.settings_file)
                if not path.is_file() or path.stat().st_size>262144:raise Blocked("invalid settings file")
                payload=load(path)
            elif args.settings_file:raise Blocked("--settings-file only for integration-settings")
            result=native.main(args.command.removeprefix("integration-"),payload)
            print(json.dumps(result,ensure_ascii=False,indent=2))
            return int(bool(result.get("blockers")))
        if args.command.startswith("production-"):
            import production
            if args.command not in ("production-status","production-stop"):
                raise Blocked("V2.1 独立接管已停用；请使用 integration-check / integration-apply")
            import native
            if native.active():raise Blocked("当前使用 V2.2 联合配置，请使用 integration-status / integration-stop")
            if args.migration:raise Blocked("migration options are not production options")
            result=production.main(args.command.removeprefix("production-"),args.group)
            print(json.dumps(result,ensure_ascii=False,indent=2))
            return int(bool(result.get("blockers")))
        if args.group is not None:raise Blocked("--group requires production-group")
        if args.command in ("prepare","test"):
            raise Blocked("V2.2 不启动隔离 DNS 实例；使用 integration-check")
        if args.command=="check":
            import native
            result=native.main("check")
            print(json.dumps(result,ensure_ascii=False,indent=2))
            return int(bool(result.get("blockers")))
        if args.command in ("migrate",):
            import production
            import native
            if production.active(production.latest()[1]) or native.active():raise Blocked("停止生产接管后再执行隔离测试或旧补丁迁移")
        if args.command == "migrate":
            if not args.migration: raise Blocked("use migrate --dry-run, --apply, or --rollback")
            import migration
            return migration.main(args.migration)
        elif args.migration:
            raise Blocked("migration options require migrate")
        elif args.command == "version":
            print(VERSION)
        elif args.command == "check":
            r=check()
            print(json.dumps(r, ensure_ascii=False, indent=2))
            return int(bool(r["blockers"]))
        elif args.command == "plan":
            print(json.dumps({"production_active":False, "planned_ports":{"main":53,"domestic":5335,
                "nikki":1053,"local_dns":5354}, "nikki_target":{"direct-nameserver":["127.0.0.1:5335"],
                "direct-nameserver-follow-policy":False},
                "must_validate":["Nikki nameserver transport via explicit chosen proxy group",
                    "node bootstrap without dependency on 53/1053", "domestic WAN egress",
                    "bypass devices must receive real-IP DNS", "local DHCP names/PTR",
                    "firewall owner and IPv6 RA", "persistent cache and rollback"]}, ensure_ascii=False, indent=2))
        elif args.command == "status":
            if (BASE/"test-result.json").is_file():
                print((BASE/"test-result.json").read_text())
            else:
                print("No preview test result yet.")
            import native
            print(json.dumps(native.status(),ensure_ascii=False,indent=2))
        elif args.command == "enable":
            raise Blocked("Use integration-check then integration-apply; explicit trial confirmation required")
        else:
            with locked():
                if args.command == "test":
                    (BASE/"test-result.json").unlink(missing_ok=True)
                stage, meta = prepare()
                if args.command == "prepare":
                    print(json.dumps({"stage":str(stage), "production_active":False}, indent=2))
                else:
                    return 0 if verify(stage, meta) else 1
        return 0
    except (Blocked, OSError, ValueError, KeyError) as e:
        if args.command.startswith("integration-"):
            print(json.dumps({"error":str(e) if isinstance(e,Blocked) else "联合配置系统或数据错误；请现场检查"},ensure_ascii=False,indent=2))
        else:print("STOP:", str(e), file=sys.stderr)
        return 1

if __name__ == "__main__":
    sys.modules["engine"] = sys.modules[__name__]
    sys.exit(main())
