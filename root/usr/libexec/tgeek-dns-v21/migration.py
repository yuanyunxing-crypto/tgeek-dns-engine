"""Conservative, explicit migration of known TGEEK DNS patches. Never run legacy uninstallers."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time

import engine as e

PLAN = e.BASE / "migration-plan.json"
RESULT = e.BASE / "migration-result.json"
BACK = Path("/root/tgeek-dns-migration")
LATEST = BACK / "latest.json"
PKG = "luci-app-mosdns"
INIT = "/etc/init.d/mosdns"
RULES = "/www/luci-static/resources/view/mosdns/rules.js"
ACL = "/usr/share/rpcd/acl.d/luci-app-mosdns.json"
WHITE = "/etc/mosdns/rule/whitelist.txt"
CRON = "/etc/crontabs/root"
MOSCFG = "/etc/config/mosdns"
NICFG = "/etc/config/nikki"
GUARD = "/etc/nftables.d/40-tgeek-dns-guard.nft"
PROVIDER = "/etc/nikki/run/providers/rule/tgeek-youtube-ads.txt"
NNAME = "tgeek-youtube-ads"
N_RULE = "RULE-SET,tgeek-youtube-ads,REJECT"
N_SECTIONS = ("tgeek_youtube_rule", "tgeek_youtube_provider")
LOCK = "/var/lock/tgeek-mosdns-v21.lock"
OLD_FILES = (
    "/usr/bin/tgeek-mosdns", "/usr/bin/tgeek-mosdns-ports",
    "/usr/bin/tgeek-mosdns-custom-local", "/usr/bin/update-awa-mosdns-rule.sh",
    "/usr/libexec/tgeek-mosdns-luci-integration.py",
    "/usr/share/tgeek-mosdns/direct-generator.inc",
)
OLD_RULES = tuple("/etc/mosdns/rule/" + f for f in (
    "awavenue.txt", "youtubelist.txt", "tgeek-force-local-custom.txt", "tgeek-youtube-exclude.txt"))
START = "# >>> TGEEK-MOSDNS-MANAGED RULES >>>"
END = "# <<< TGEEK-MOSDNS-MANAGED RULES <<<"
GUARD_MARKERS = {"# TGEEK DNS Guard managed by tgeek-mosdns", "# TGEEK DNS Guard V1.0"}
PROTECT = tuple(p for p in e.PROTECTED if p not in (INIT, MOSCFG, NICFG, CRON))
GUARD_CMD = "flush chain inet fw4 tgeek_dns_guard\ndelete chain inet fw4 tgeek_dns_guard\n"

def read(p):
    return Path(p).read_text(errors="strict")

def digest(p, alg):
    if not Path(p).is_file() or Path(p).is_symlink():
        return None
    if alg not in ("sha256-160","sha256","sha1","md5"):
        return None
    h = hashlib.new("sha256" if alg=="sha256-160" else alg)
    with open(p,"rb") as f:
        for chunk in iter(lambda:f.read(65536),b""):
            h.update(chunk)
    v=h.hexdigest()
    return v[:40] if alg=="sha256-160" else v

def matches(p, value):
    if not value or ":" not in value:
        return False
    alg,want=value.split(":",1)
    return digest(p,alg)==want.lower()

def parse_manifest(txt):
    out={}
    for line in txt.splitlines():
        fields=line.split()
        if len(fields)==2 and ":" in fields[0]:
            out["/"+fields[1].lstrip("./")]=fields[0]
    return out

def package_stanza(text, pkg):
    for block in re.split(r"\n\s*\n", text):
        m=dict((a,b.strip()) for a,b in re.findall(r"^([A-Za-z-]+):\s*(.*)$", block,re.M))
        if m.get("Package")==pkg:
            return m
    return {}

def native_db():
    """Trust installed records; no historical backup accepted merely by its name."""
    if shutil.which("apk"):
        values=parse_manifest(e.run(["apk","manifest",PKG],required=False))
        return "apk",values,{}
    if shutil.which("opkg"):
        info=Path("/usr/lib/opkg/info")/(PKG+".md5sums")
        values={}
        if info.is_file():
            for line in read(info).splitlines():
                parts=line.split()
                if len(parts)==2 and re.fullmatch(r"[0-9a-fA-F]{32}",parts[0]):
                    values["/"+parts[1].lstrip("./*")]="md5:"+parts[0].lower()
        rom={}
        status=Path("/usr/lib/opkg/status")
        rs=Path("/rom/usr/lib/opkg/status")
        if status.is_file() and rs.is_file():
            a=package_stanza(read(status),PKG);b=package_stanza(read(rs),PKG)
            if a.get("Version") and a.get("Version")==b.get("Version") and "installed" in a.get("Status",""):
                for p in (INIT,RULES,ACL):
                    f=Path("/rom"+p)
                    if f.is_file() and not f.is_symlink():
                        rom[p]=str(f)
        return "opkg",values,rom
    raise e.Blocked("unsupported package manager")

def owns(p, manager):
    if manager=="apk":
        return "is owned by" in e.run(["apk","info","--who-owns",p],required=False)
    for f in Path("/usr/lib/opkg/info").glob("*.list"):
        try:
            if p in read(f).splitlines():
                return True
        except (OSError,UnicodeError):
            continue
    return False

def candidate_paths(p):
    key=p.replace("/","_")
    root=Path("/etc/mosdns")
    for folder in ("tgeek-v22-safe-backup","tgeek-layout-backup","tgeek-custom-local-backup","tgeek-luci-backup"):
        base=root/folder
        if not base.is_dir() or base.is_symlink():
            continue
        names=[key]
        if p==RULES: names.append("rules.js.original")
        if p==ACL: names.append("acl.json.original")
        for name in names:
            for f in sorted(base.rglob(name)):
                if f.is_file() and not f.is_symlink():
                    yield str(f)
        # Some older backup formats mirror absolute paths.
        for d in sorted(base.iterdir()):
            if not d.is_dir() or d.is_symlink(): continue
            for rel in (p.lstrip("/"),"files/"+p.lstrip("/"),"root/"+p.lstrip("/")):
                f=d/rel
                if f.is_file() and not f.is_symlink(): yield str(f)

def clean_white(txt):
    rows=txt.splitlines(keepends=True)
    count_a=sum(l.rstrip("\r\n")==START for l in rows)
    count_b=sum(l.rstrip("\r\n")==END for l in rows)
    if count_a==0 and count_b==0:
        if any("TGEEK-MOSDNS-MANAGED RULES" in l for l in rows):
            raise e.Blocked("unrecognized whitelist marker")
        return txt,0
    if count_a!=1 or count_b!=1:
        raise e.Blocked("ambiguous whitelist markers")
    a=next(i for i,l in enumerate(rows) if l.rstrip("\r\n")==START)
    b=next(i for i,l in enumerate(rows) if l.rstrip("\r\n")==END)
    if a>=b: raise e.Blocked("reversed whitelist markers")
    return "".join(rows[:a]+rows[b+1:]), b-a+1

def clean_cron(txt):
    kept=[]; count=0
    for line in txt.splitlines(keepends=True):
        s=line.strip()
        # Known TGEEK-owned markers or executable paths only; preserve every other line.
        if (s in ("# TGEEK-MOSDNS-AUTO-UPDATE","# TGEEK-MOSDNS-V21-WEEKLY")
            or re.search(r"(?:^|\s)/usr/bin/tgeek-mosdns\s+update(?:\s|$)",s)
            or re.search(r"(?:^|\s)/usr/bin/update-awa-mosdns-rule\.sh(?:\s|$)",s)):
            count+=1
        else:
            kept.append(line)
    return "".join(kept),count

def guard_valid(txt, file=False):
    rows=[l.strip() for l in txt.splitlines() if l.strip() and not l.lstrip().startswith("#")]
    if file and not any(l.strip() in GUARD_MARKERS for l in txt.splitlines()):
        return False
    chain=0;header=0;returns=set();labels=set()
    for l in rows:
        if re.fullmatch(r"table inet fw4\s*\{",l) or l=="}": continue
        if re.fullmatch(r"chain tgeek_dns_guard\s*\{",l): chain+=1;continue
        if re.fullmatch(r"type nat hook prerouting priority (?:-160|mangle\s*-\s*10); policy accept;",l): header+=1;continue
        if re.fullmatch(r'iifname != "[A-Za-z0-9_.:-]+" return',l):
            if "iif" in returns:return False
            returns.add("iif");continue
        if l=="fib daddr type local return":
            if "fib" in returns:return False
            returns.add("fib");continue
        m=re.fullmatch(r'meta nfproto ipv([46]) (udp|tcp) dport 53 counter(?: packets \d+ bytes \d+)? redirect to :53 comment "TGEEK IPv([46]) (UDP|TCP)"',l)
        if m and m[1]==m[3] and m[2].upper()==m[4]:
            k=m[1]+m[2]
            if k in labels:return False
            labels.add(k);continue
        return False
    return chain==1 and header==1 and returns=={"iif","fib"} and labels=={"4udp","4tcp","6udp","6tcp"}

def source_removals(s):
    allowed={v for p in OLD_RULES for v in (p,"file://"+p)}
    return sorted(set(s.split()) & allowed)

def nikki_runtime():
    return json.loads(e.run(["yq","-o=json","-I=0",".",str(e.NIKKI)],seconds=30))

def nikki_other(rt):
    """Hash all protected routing inputs, excluding exactly our owned REJECT rule/provider."""
    rules=rt.get("rules",[])
    providers=dict(rt.get("rule-providers") or {})
    providers.pop(NNAME,None)
    return {"rules":[x for x in rules if x!=N_RULE],"rule-providers":providers,
            **{k:rt.get(k) for k in ("proxy-groups","proxies","proxy-providers","dns")}}

def config_changes():
    return [n for n in ("mosdns","nikki","dhcp","firewall","network","tgeek_nikki") if e.run(["uci","changes",n],required=False)]

def guard_live():
    return e.run(["nft","list","chain","inet","fw4","tgeek_dns_guard"],required=False)

def file_state(paths):
    return {p: e.sha(p) for p in sorted(set(paths))}

def canonical(obj):
    return hashlib.sha256(json.dumps(obj,sort_keys=True,ensure_ascii=False,separators=(",",":")).encode()).hexdigest()

def scan():
    report={"version":e.VERSION,"operation":"scan","actions":[],"warnings":[],"blockers":[],"restore":{},
            "remove_files":[],"ad_sources":[],"delete_direct_flag":False,"remove_nikki_ads":False,
            "clear_mixin":[],"guard":False,"guard_running":False,"cron_rows":0,"whitelist_rows":0}
    def block(s): report["blockers"].append(s)
    def action(s): report["actions"].append(s)
    if os.geteuid()!=0: block("需要 root 权限")
    if config_changes(): block("存在未提交 UCI 配置，先在 LuCI 保存或放弃修改")
    if Path(LOCK).exists(): block("旧 TGEEK 更新任务正在运行或锁未释放")
    try:
        m, db, rom=native_db()
        report["package_manager"]=m
    except (e.Blocked,OSError,UnicodeError):
        block("不能读取软件包原始摘要");return report
    files=[p for p in OLD_FILES+OLD_RULES if Path(p).exists() or Path(p).is_symlink()]
    files+=sorted(str(p) for p in Path("/usr/bin").glob("update-awa-mosdns-rule.sh.bak-*") if p.is_file())
    for p in files:
        if Path(p).is_symlink() or not Path(p).is_file():
            block("非普通历史文件，拒绝处理："+p)
        elif owns(p,m):
            block("历史文件属于软件包，请先确认包归属："+p)
        else:
            report["remove_files"].append(p)
    try:
        white=read(WHITE) if Path(WHITE).is_file() else ""
        _,n=clean_white(white);report["whitelist_rows"]=n
        cron=read(CRON) if Path(CRON).is_file() else ""
        _,n=clean_cron(cron);report["cron_rows"]=n
    except (e.Blocked,OSError,UnicodeError):
        block("旧白名单或定时任务格式无法安全识别")
    report["ad_sources"]=source_removals(e.uci("mosdns.config.ad_source"))
    report["delete_direct_flag"]=bool(e.uci("mosdns.config.tgeek_direct_dns"))
    guard=guard_live()
    report["guard_running"]=bool(guard)
    if Path(GUARD).exists() or guard:
        if not shutil.which("nft") or not shutil.which("fw4"):block("缺少 nft/fw4，无法验证 DNS Guard")
        if not Path(GUARD).is_file() or not guard_valid(read(GUARD),file=True) or (guard and not guard_valid(guard)):
            block("DNS Guard 非已知规则结构，保留并停止")
        else:
            report["guard"]=True
            if owns(GUARD,m):block("DNS Guard 文件属于软件包，拒绝直接移除")
    if e.run(["nft","list","table","inet","tgeek_dns_guard"],required=False):
        block("发现旧独立 DNS Guard 表，当前自动迁移仅支持已验证 fw4 链")
    ns=[e.uci("nikki."+s) for s in N_SECTIONS]
    if any(ns):
        if (ns!=["rule","rule_provider"] or e.uci("nikki.tgeek_youtube_rule.matcher")!=NNAME
            or e.uci("nikki.tgeek_youtube_rule.type")!="RULE-SET"
            or e.uci("nikki.tgeek_youtube_rule.node")!="REJECT"
            or e.uci("nikki.tgeek_youtube_provider.name")!=NNAME
            or e.uci("nikki.tgeek_youtube_provider.file_path")!=PROVIDER):
            block("Nikki 同名广告配置非已知 TGEEK 结构")
        else:
            report["remove_nikki_ads"]=True
            all_uci=e.run(["uci","show","nikki"],required=False)
            if not all_uci: block("无法核验 Nikki UCI 所有追加规则")
            for sw in ("rule","rule_provider"):
                if e.uci("nikki.tgeek_youtube_rule.orig_"+sw)=="0":
                    others=[l for l in all_uci.splitlines()
                        if re.fullmatch(r"nikki\.[^.]+="+sw,l) and not l.startswith("nikki.tgeek_youtube_")]
                    if not others:
                        report["clear_mixin"].append(sw)
    legacy=bool(files or report["whitelist_rows"] or report["cron_rows"] or report["guard"] or report["remove_nikki_ads"]
                or report["delete_direct_flag"] or report["ad_sources"])
    # Restore APK exactly; opkg can use recorded checksum or immutable ROM of identical package version.
    for p in (INIT,RULES,ACL):
        current=Path(p)
        marker=False
        if current.is_file() and not current.is_symlink():
            marker="tgeek" in read(p).lower()
        if not current.exists() and p not in db and p not in rom:
            if p==INIT:block("MosDNS 初始化脚本缺失")
            continue
        if current.is_symlink():
            block("原版文件为符号链接，停止："+p);continue
        if p in db and matches(p,db[p]):continue
        if p in rom and e.sha(p)==e.sha(rom[p]):continue
        if not marker and current.exists():
            # Do not replace unrelated modifications even if another legacy patch exists.
            if legacy or p in db or p in rom:
                block("文件与软件包不一致，且没有可识别 TGEEK 标记："+p)
            continue
        source=None
        if p in rom:
            source=rom[p]
        elif p in db:
            source=next((f for f in candidate_paths(p) if matches(f,db[p])),None)
        if not source:
            block("缺少匹配软件包摘要/同版本 ROM 的原始备份："+p)
        else:
            report["restore"][p]={"source":source,"sha256":e.sha(source)}
            action("恢复原版："+p)
    if report["restore"] or report["ad_sources"] or report["delete_direct_flag"]:
        if e.uci("mosdns.config.configfile") not in ("","/var/etc/mosdns.json"):
            block("MosDNS 自定义配置模式，不自动迁移")
        if e.uci("mosdns.config.redirect")=="1" or e.uci("mosdns.config.local_dns_redirect")=="1" or Path("/etc/mosdns/redirect.lock").exists():
            block("MosDNS 原生 DNS 接管锁/重定向开启，先保留并人工确认 DHCP")
    try:
        rt=nikki_runtime()
        if report["remove_nikki_ads"]:
            if not isinstance(rt.get("rules"),list):
                block("无法核对 Nikki 原有规则")
            if any(NNAME in str(x) and x!=N_RULE for x in rt.get("rules",[])):
                block("还有其他 Nikki 规则引用旧广告规则集")
            if e.uci("nikki.config.core_only")=="1" or e.uci("nikki.mixin.mixin_file_content")=="1":
                block("Nikki core-only/YAML 混入模式需人工确认")
        # Removing patched direct server must not break any existing client of that local server.
        if INIT in report["restore"]:
            native=e.load(e.NATIVE)
            old_direct=(e.uci("mosdns.config.tgeek_direct_dns")=="1" or any(str(p.get("tag","")).startswith("tgeek_direct_") for p in native.get("plugins",[])))
            g=e.graph_report(native,rt.get("dns") or {},e.local_addresses())
            if old_direct and 5335 in g["local_edges"].get(e.NIKKI_PORT,[]):
                block("Nikki 仍依赖旧 5335 国内端口；先将 direct-nameserver 改为独立国内 DNS 并验证，不能直接移除")
    except (e.Blocked,OSError,ValueError,TypeError):
        if report["remove_nikki_ads"] or INIT in report["restore"]:
            block("无法读取 Nikki 当前运行配置，不能保证分流")
    if report["whitelist_rows"]:action("清理旧托管白名单区段，保留区段外规则")
    if report["cron_rows"]:action("精确移除历史 DNS 更新定时任务")
    if report["guard"]:action("移除已识别 DNS Guard 链及持久化文件")
    if report["ad_sources"]:action("移除旧广告名单 ad_source 引用")
    if report["delete_direct_flag"]:action("删除旧 tgeek_direct_dns 标志")
    if report["remove_nikki_ads"]:action("移除两个 Nikki 广告扩展，保护其他策略、节点和规则")
    for p in report["remove_files"]:action("隔离备份："+p)
    report["restart_mosdns"]=bool(INIT in report["restore"] or report["whitelist_rows"] or report["ad_sources"] or report["delete_direct_flag"])
    report["restart_nikki"]=report["remove_nikki_ads"]
    if report["restart_mosdns"] or report["restart_nikki"]:
        report["warnings"].append("应用时短暂重启对应 DNS/代理服务；请使用局域网 IP 或现场控制台，不要远程跨代理执行")
    if report["guard"]:report["warnings"].append("撤除旧 DNS 劫持后，手动指定外部 DNS 的客户端暂时不受该旧规则约束")
    explicit=list(report["restore"])+report["remove_files"]
    if report["whitelist_rows"]:explicit.append(WHITE)
    if report["cron_rows"] or report["restart_mosdns"]:explicit.append(CRON)
    if report["restart_mosdns"]:explicit.append("/etc/config/dhcp")
    if report["ad_sources"] or report["delete_direct_flag"]:explicit.append(MOSCFG)
    if report["restart_nikki"]:explicit.append(NICFG)
    if report["guard"]:explicit.append(GUARD)
    if report["remove_nikki_ads"] and Path(PROVIDER).is_file() and not Path(PROVIDER).is_symlink():
        explicit.append(PROVIDER)
    report["paths"]=sorted(set(explicit))
    for p in report["paths"]:
        if Path(p).is_symlink() or (Path(p).exists() and not Path(p).is_file()):
            block("拒绝修改特殊文件："+p)
    report["pre_hash"]=file_state(report["paths"]+list(e.PROTECTED))
    report["no_changes"]=not bool(report["actions"])
    if report["no_changes"]:report["warnings"].append("未检测到需要自动迁移的已知补丁")
    # No sensitive configuration values are persisted in this plan.
    report["plan_id"]=canonical(report)
    return report

def print_json(obj):
    print(json.dumps(obj,ensure_ascii=False,indent=2))

def copy_atomic(src,dst):
    src=Path(src);dst=Path(dst)
    dst.parent.mkdir(parents=True,exist_ok=True)
    fd,tmp=tempfile.mkstemp(prefix=".tgeek-dns-",dir=dst.parent)
    os.close(fd)
    try:
        shutil.copy2(src,tmp)
        st=src.stat();os.chown(tmp,st.st_uid,st.st_gid)
        os.replace(tmp,dst)
    finally:
        if Path(tmp).exists():Path(tmp).unlink()

def write_atomic(dst,data):
    dst=Path(dst)
    fd,tmp=tempfile.mkstemp(prefix=".tgeek-dns-",dir=dst.parent)
    try:
        with os.fdopen(fd,"w") as f:f.write(data)
        if dst.exists():
            st=dst.stat();os.chmod(tmp,st.st_mode & 0o7777);os.chown(tmp,st.st_uid,st.st_gid)
        os.replace(tmp,dst)
    finally:
        if Path(tmp).exists():Path(tmp).unlink()

def cron_install(text, work):
    p=work/"cron.new";p.write_text(text)
    e.run(["crontab",str(p)],seconds=15)

def health():
    for name in ("www.baidu.com","www.google.com"):
        ok=False
        for _ in range(3):
            try:
                q=e.query(53,"127.0.0.1",name)
                if q["status"]=="NOERROR" and q["answers"]:
                    ok=True;break
            except (e.Blocked,OSError):pass
            time.sleep(2)
        if not ok:raise e.Blocked("DNS 基线/恢复验收失败："+name)

def restart(service):
    e.run(["/etc/init.d/"+service,"restart"],seconds=100)
    time.sleep(3)

def nft_batch(text,work,check_only=False):
    p=work/"nft.batch";p.write_text(text)
    e.run(["nft","-c","-f",str(p)],seconds=15)
    if not check_only:e.run(["nft","-f",str(p)],seconds=15)

def backup_root():
    BACK.mkdir(mode=0o700,exist_ok=True)
    st=BACK.lstat()
    if BACK.is_symlink() or st.st_uid!=0 or st.st_mode & 0o077:
        raise e.Blocked("迁移备份目录权限不安全")
    if shutil.disk_usage(BACK).free < 64*1024*1024:
        raise e.Blocked("持久存储剩余不足 64 MiB")

def snapshot(plan):
    backup_root()
    d=Path(tempfile.mkdtemp(prefix=time.strftime("%Y%m%d-%H%M%S")+"-",dir=BACK))
    saved=d/"files";saved.mkdir()
    entries={}
    for p in plan["paths"]:
        src=Path(p); target=saved/p.lstrip("/")
        if src.is_file():
            target.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(src,target)
            st=src.stat()
            entries[p]={"sha256":e.sha(target),"uid":st.st_uid,"gid":st.st_gid,"mode":st.st_mode&0o7777}
        else:entries[p]=None
    if plan["guard_running"]:
        text=guard_live()
        if not guard_valid(text):raise e.Blocked("DNS Guard 运行规则在扫描后改变")
        (d/"guard.before.nft").write_text(text+"\n")
    # Full backup is for human recovery only, never automatically restore it.
    e.run(["sysupgrade","-b",str(d/"system-config.tar.gz")],seconds=150)
    if not (d/"system-config.tar.gz").is_file() or (d/"system-config.tar.gz").stat().st_size==0:
        raise e.Blocked("完整配置备份失败")
    meta={"state":"prepared","backup":str(d),"entries":entries,"plan":plan,
          "protected":file_state(PROTECT),"started":int(time.time()),"mutated":[]}
    e.atomic_json(d/"journal.json",meta)
    e.atomic_json(LATEST,{"backup":str(d)})
    return d,meta

def journal(d,meta):
    e.atomic_json(d/"journal.json",meta)

def mark(d,meta,p):
    if p not in meta["mutated"]:
        meta["mutated"].append(p)
        journal(d,meta)

def restore_one(d,p,entry):
    src=d/"files"/p.lstrip("/")
    if entry is None:
        if Path(p).is_symlink():raise e.Blocked("恢复目标出现符号链接："+p)
        if Path(p).is_file():Path(p).unlink()
    else:
        if e.sha(src)!=entry["sha256"]:raise e.Blocked("备份损坏："+p)
        copy_atomic(src,p);os.chown(p,entry["uid"],entry["gid"]);os.chmod(p,entry["mode"])

def rollback(d,meta,manual=False):
    errors=[]
    def attempt(name,f):
        try:f()
        except (e.Blocked,OSError,ValueError) as exc:errors.append(name+": "+str(exc))
    # Recover only the files marked as modified by this transaction.
    for p in reversed(meta["mutated"]):
        if p in (MOSCFG,NICFG):
            attempt("revert "+p,lambda p=p:e.run(["uci","revert",Path(p).name],required=False))
        attempt("restore "+p,lambda p=p:restore_one(d,p,meta["entries"][p]))
    if meta.get("guard_removed") and meta["plan"]["guard_running"]:
        if not guard_live():
            attempt("restore guard",lambda:nft_batch(read(d/"guard.before.nft"),d))
    if meta.get("nikki_restart_attempted"):
        attempt("restart Nikki",lambda:restart("nikki"))
    if meta.get("mosdns_restart_attempted"):
        attempt("restart MosDNS",lambda:restart("mosdns"))
    if "/etc/config/dhcp" in meta["mutated"] and e.sha("/etc/config/dhcp")!=meta["protected"].get("/etc/config/dhcp"):
        attempt("restore DHCP",lambda:restore_one(d,"/etc/config/dhcp",meta["entries"]["/etc/config/dhcp"]))
        attempt("reload DHCP service",lambda:e.run(["/etc/init.d/dnsmasq","reload"],seconds=50))
    if CRON in meta["mutated"] and meta["entries"].get(CRON) is not None:
        attempt("restore cron",lambda:cron_install(read(d/"files"/CRON.lstrip("/")),d))
    attempt("DNS health",health)
    if file_state(PROTECT)!=meta["protected"]:
        errors.append("protected configuration differs; no automatic overwrite")
    meta["state"]="rollback_failed" if errors else "rolled_back"
    meta["rollback_errors"]=errors
    journal(d,meta)
    return errors

def apply(plan):
    if plan.get("blockers"):raise e.Blocked("迁移预检有阻断项")
    if LATEST.is_file():
        last=Path(e.load(LATEST).get("backup",""))
        if last.parent==BACK and (last/"journal.json").is_file() and e.load(last/"journal.json").get("state") in ("applying","rollback_failed"):
            raise e.Blocked("上次迁移状态未恢复，请先现场核对备份")
    if plan["no_changes"]:
        r={"state":"no_changes","message":"没有已知旧补丁需要迁移","production_active":False}
        e.atomic_json(RESULT,r);print_json(r);return
    health()
    d,meta=snapshot(plan)
    # Verify that no target changed between scan, backup, and apply.
    if file_state(plan["pre_hash"])!=plan["pre_hash"]:
        raise e.Blocked("备份期间配置改变，请重新扫描")
    before_rt=nikki_other(nikki_runtime()) if plan["restart_nikki"] else None
    old_handlers={}
    def interrupted(signum,frame):raise KeyboardInterrupt
    for sig in (signal.SIGTERM,signal.SIGINT,signal.SIGHUP):old_handlers[sig]=signal.signal(sig,interrupted)
    try:
        meta["state"]="applying";journal(d,meta)
        # Prevent the known old updater from recreating patched files.
        if plan["cron_rows"]:
            mark(d,meta,CRON);cron_install(clean_cron(read(CRON))[0],d)
        for p,src in plan["restore"].items():
            if e.sha(src["source"])!=src["sha256"]:raise e.Blocked("原版备份在扫描后改变")
            mark(d,meta,p);copy_atomic(src["source"],p)
            if p==INIT:os.chmod(p,0o755)
        if plan["whitelist_rows"]:
            mark(d,meta,WHITE);write_atomic(WHITE,clean_white(read(WHITE))[0])
        if plan["ad_sources"] or plan["delete_direct_flag"]:
            mark(d,meta,MOSCFG)
            for v in plan["ad_sources"]:e.run(["uci","del_list","mosdns.config.ad_source="+v])
            if plan["delete_direct_flag"]:e.run(["uci","delete","mosdns.config.tgeek_direct_dns"])
            e.run(["uci","commit","mosdns"])
        if plan["remove_nikki_ads"]:
            mark(d,meta,NICFG)
            # Provider file is handled last; keep it until old runtime is detached.
            if PROVIDER in meta["entries"]:mark(d,meta,PROVIDER)
            for sw in plan["clear_mixin"]:e.run(["uci","set","nikki.mixin."+sw+"=0"])
            for s in N_SECTIONS:e.run(["uci","delete","nikki."+s])
            e.run(["uci","commit","nikki"])
            meta["nikki_restart_attempted"]=True;journal(d,meta)
            restart("nikki")
            rt=nikki_runtime()
            if nikki_other(rt)!=before_rt or N_RULE in rt.get("rules",[]) or NNAME in (rt.get("rule-providers") or {}):
                raise e.Blocked("Nikki 原规则/组/DNS 与迁移前不同，自动回滚")
        if plan["restart_mosdns"]:
            if CRON in meta["entries"]:mark(d,meta,CRON)
            if "/etc/config/dhcp" in meta["entries"]:mark(d,meta,"/etc/config/dhcp")
            meta["mosdns_restart_attempted"]=True;journal(d,meta)
            restart("mosdns")
        health()
        if file_state(PROTECT)!=meta["protected"]:
            raise e.Blocked("检测到受保护配置变化，停止并回滚 DNS 文件")
        # Ensure a restart no longer references any removed local rule.
        native=e.load(e.NATIVE)
        for p in plan["remove_files"]:
            if p in OLD_RULES and Path(p).name in json.dumps(native):
                raise e.Blocked("旧规则仍被实际配置引用："+Path(p).name)
        if plan["guard"]:
            if plan["guard_running"] and not guard_valid(guard_live()):raise e.Blocked("DNS Guard 结构变化")
            mark(d,meta,GUARD);Path(GUARD).unlink()
            e.run(["fw4","check"],seconds=30)
            if plan["guard_running"]:
                # Journal before operation: recovery checks whether the chain is missing.
                meta["guard_removed"]=True;journal(d,meta)
                nft_batch(GUARD_CMD,d)
        for p in plan["remove_files"]:
            mark(d,meta,p)
            if Path(p).is_file():Path(p).unlink()
        if plan["remove_nikki_ads"] and PROVIDER in meta["entries"] and Path(PROVIDER).is_file():
            if NNAME in read(e.NIKKI):raise e.Blocked("运行配置仍引用旧 provider")
            Path(PROVIDER).unlink()
        health()
        if file_state(PROTECT)!=meta["protected"]:raise e.Blocked("受保护配置发生变化")
        meta["state"]="committed";meta["post_hash"]=file_state(plan["paths"]+list(e.PROTECTED))
        journal(d,meta)
        r={"state":"committed","backup":str(d),"actions":plan["actions"],"production_active":False,
            "message":"旧补丁迁移成功，现有生产 DNS 保留；请继续独立测试"}
        e.atomic_json(RESULT,r);PLAN.unlink(missing_ok=True);print_json(r)
    except (Exception,KeyboardInterrupt) as ex:
        # Ignore new signals during recovery to avoid interrupting restoration.
        for sig in old_handlers:signal.signal(sig,signal.SIG_IGN)
        errors=rollback(d,meta)
        r={"state":meta["state"],"backup":str(d),"error":str(ex) if isinstance(ex,e.Blocked) else type(ex).__name__,
            "rollback_errors":errors,"production_active":False}
        e.atomic_json(RESULT,r);print_json(r)
        raise e.Blocked("迁移失败，详见迁移结果与备份")
    finally:
        for sig,h in old_handlers.items():signal.signal(sig,h)

def manual_rollback():
    if not LATEST.is_file():raise e.Blocked("无迁移备份")
    d=Path(e.load(LATEST)["backup"])
    if d.parent!=BACK or d.is_symlink() or not (d/"journal.json").is_file():
        raise e.Blocked("备份位置无效")
    meta=e.load(d/"journal.json")
    if meta.get("state")!="committed":
        raise e.Blocked("仅支持最近一次已完成迁移的安全回退；中断事务需现场检查备份")
    if config_changes() or file_state(meta["post_hash"])!=meta["post_hash"]:
        raise e.Blocked("迁移后配置已变更，拒绝覆盖；请手动核对备份")
    # Validate backups before changing any file.
    for p,entry in meta["entries"].items():
        if entry is not None and e.sha(d/"files"/p.lstrip("/"))!=entry["sha256"]:
            raise e.Blocked("备份摘要不匹配："+p)
    errors=rollback(d,meta,manual=True)
    r={"state":meta["state"],"backup":str(d),"rollback_errors":errors,"production_active":False}
    e.atomic_json(RESULT,r);PLAN.unlink(missing_ok=True);print_json(r)
    if errors:raise e.Blocked("回退不完整，请现场检查")

def main(mode):
    with e.locked():
        if mode=="dry-run":
            p=scan();e.atomic_json(PLAN,p);print_json(p);return int(bool(p["blockers"]))
        if mode=="apply":
            if not PLAN.is_file():raise e.Blocked("先执行 migrate --dry-run")
            old=e.load(PLAN)
            new=scan()
            if old.get("plan_id")!=new.get("plan_id"):
                e.atomic_json(PLAN,new);print_json(new)
                raise e.Blocked("扫描结果已变化，请确认新计划后再次执行")
            e.atomic_json(RESULT,{"state":"starting","production_active":False})
            try:
                apply(new)
            except e.Blocked as exc:
                if e.load(RESULT).get("state")=="starting":
                    e.atomic_json(RESULT,{"state":"blocked","error":str(exc),"production_active":False})
                raise
        elif mode=="rollback":
            manual_rollback()
        else:raise e.Blocked("未知迁移操作")
    return 0
