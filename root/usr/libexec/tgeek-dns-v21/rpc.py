#!/usr/bin/env python3
"""Restricted rpcd executable backend. Accepts only enumerated operations."""
import contextlib
import fcntl
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time

import engine as e
import production as prod
import native

BASE=e.BASE
JOB=BASE/"luci-job.json"
METHODS={"status":{}, "start":{"action":"", "confirm":True, "group":"","settings":""}}
COMMANDS={"scan":["migrate","--dry-run"],"apply":["migrate","--apply"],
          "rollback":["migrate","--rollback"], "legacy-stop":["production-stop"],"native-check":["integration-check"],"native-diagnose":["integration-diagnose"],"native-audit":["integration-audit"],"native-restore-check":["integration-restore-check"],"native-apply":["integration-apply"],
          "native-confirm":["integration-confirm"],"native-stop":["integration-stop"],"native-update":["integration-update"],
          "native-ads-rollback":["integration-ads-rollback"],"native-settings":["integration-settings"]}

def emit(data):
    print(json.dumps(data,ensure_ascii=False,separators=(",",":")))

def get(path, default=None):
    if path.is_symlink():return default
    try:return e.load(path)
    except (OSError,ValueError):return default

def ensure_base():
    os.umask(0o077)
    BASE.mkdir(mode=0o700,exist_ok=True)
    st=BASE.lstat()
    if BASE.is_symlink() or st.st_uid!=0 or st.st_mode & 0o077:
        raise e.Blocked("unsafe state directory")

@contextlib.contextmanager
def launch_lock():
    ensure_base()
    with (BASE/"luci-launch.lock").open("a+") as f:
        fcntl.flock(f,fcntl.LOCK_EX)
        yield

def alive(j):
    pid=j.get("pid")
    if not isinstance(pid,int) or pid<=1:return False
    try:
        cmd=(Path("/proc")/str(pid)/"cmdline").read_bytes().split(b"\0")
        return b"worker" in cmd and j["id"].encode() in cmd
    except (OSError,KeyError):return False

def job_state():
    j=get(JOB,{})
    if j.get("state")=="running" and not alive(j):
        j=dict(j,state="interrupted",message="后台任务已中断，请检查备份或重新扫描")
    return j

def display_plan(p):
    if not isinstance(p,dict):return None
    return {k:p.get(k) for k in ("version","actions","blockers","warnings","no_changes","plan_id",
                                  "restart_mosdns","restart_nikki","package_manager","whitelist_rows","cron_rows")}

def status():
    ensure_base()
    j=job_state()
    p=display_plan(get(BASE/"migration-plan.json"))
    r=get(BASE/"migration-result.json")
    t=get(BASE/"test-result.json")
    c=get(BASE/"luci-check.json")
    integration=native.status()
    pp=get(BASE/"native-plan.json")
    if isinstance(pp,dict):
        pp={k:pp.get(k) for k in ("version","group","groups","blockers","warnings","acl","plan_id","proxy_verification","tun_dns_plan","geo_export","bootstrap")}
    if isinstance(pp,dict) and isinstance(pp.get("geo_export"),dict):
        gp=pp["geo_export"];pp["geo_export"]={"tags":gp.get("tags",[]),"count":len(gp.get("files",[]))}
    return {"version":e.VERSION,"integration":integration,"integration_plan":pp,"diagnostic":get(BASE/"native-diagnostic.json"),"audit":get(BASE/"native-audit.json"),"restore_check":get(BASE/"native-restore-check.json"),"integration_result":get(BASE/"native-result.json"),"job":j,
            "plan":p,"migration":r,"test":t,"check":c}

def start(arg):
    action=arg.get("action")
    if action not in COMMANDS:return {"ok":False,"message":"未知操作"}
    if action not in ("scan","native-check","native-diagnose","native-audit","native-restore-check") and arg.get("confirm") is not True:
        return {"ok":False,"message":"需明确确认操作"}
    if action in ("scan","apply","rollback") and native.active():
        return {"ok":False,"message":"先停止联合配置"}
    payload=None
    if action=="native-settings":
        raw=arg.get("settings","")
        if not isinstance(raw,str) or len(raw)>262144:return {"ok":False,"message":"配置过大"}
        payload=native.settings(json.loads(raw))
    if action in ("native-update","native-ads-rollback"):
        payload=arg.get("group") or None
        if payload is not None and payload not in {row[0] for row in native.ads_v3.sources(native.settings()) if row[2]}:return {"ok":False,"message":"无效或未启用的广告源"}
        if action=="native-ads-rollback" and not payload:return {"ok":False,"message":"请选择广告源"}
    with launch_lock():
        if job_state().get("state")=="running":return {"ok":False,"message":"已有后台任务运行"}
        job={"id":secrets.token_hex(12),"action":action,"state":"running","started":int(time.time())}
        if action in ("native-update","native-ads-rollback") and payload:job["source"]=payload
        if action=="native-settings":
            payload_file=BASE/("settings-"+job["id"]+".json")
            e.atomic_json(payload_file,payload)
        # Lock parent holds until PID recorded; worker first acquires same lock.
        e.atomic_json(JOB,job)
        cmd=["/usr/bin/python3",str(Path(__file__).resolve()),"worker",job["id"],action]
        p=subprocess.Popen(cmd,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                           start_new_session=True,close_fds=True)
        job["pid"]=p.pid;e.atomic_json(JOB,job)
    return {"ok":True,"job":job}

def worker(job_id,action):
    if action not in COMMANDS:return 2
    with launch_lock():
        j=get(JOB,{})
        if j.get("id")!=job_id or j.get("state")!="running" or j.get("pid")!=os.getpid():
            return 2
    # No arbitrary inputs, no shell. CLI has its own shared operation lock.
    # Do not impose a timeout on migration: killing the transaction mid-rollback is unsafe.
    try:
        cmd=["/usr/bin/tgeek-dns"]+COMMANDS[action]
        if action in ("native-update","native-ads-rollback") and j.get("source"):cmd+=["--source",j["source"]]
        payload_file=None
        if action=="native-settings":
            payload_file=BASE/("settings-"+job_id+".json")
            cmd+=["--settings-file",str(payload_file)]
        try:p=subprocess.run(cmd,capture_output=True,text=True)
        finally:
            if payload_file:payload_file.unlink(missing_ok=True)
        if action.startswith("native-") or action=="legacy-stop":
            result={"ok":p.returncode==0,"action":action}
            if p.returncode:
                # Native CLI emits controlled failures and no raw configuration.
                try:
                    v=json.loads(p.stdout)
                    msg=v.get("error") or ("；".join(v.get("blockers",[])) if v.get("blockers") else None)
                    result["message"]=(str(msg)[:1000] if msg else "操作未通过；检查预检或 SSH 输出")
                except (OSError,ValueError,TypeError):result["message"]="操作未通过；检查预检或 SSH 输出"
            e.atomic_json(BASE/"native-result.json",result)
        if action=="check":
            try:
                v=json.loads(p.stdout);e.atomic_json(BASE/"luci-check.json",v)
            except (ValueError,OSError):pass
        # Never expose raw stdout/stderr (could contain sensitive app data).
        state="success" if p.returncode==0 else "failed"
        msg="操作完成" if p.returncode==0 else (result.get("message") if action.startswith("native-") or action=="legacy-stop" else "操作未通过，请查看扫描/迁移/测试结果或 SSH 输出")
        msg=msg or "操作未通过，请查看 SSH 输出"
    except OSError:
        state="failed";msg="无法执行独立 DNS 引擎"
    with launch_lock():
        j=get(JOB,{})
        if j.get("id")==job_id:
            j.update(state=state,message=msg,finished=int(time.time()))
            e.atomic_json(JOB,j)
    return 0

def main():
    try:
        if len(sys.argv)==2 and sys.argv[1]=="list":emit(METHODS);return 0
        if len(sys.argv)==4 and sys.argv[1]=="worker":return worker(sys.argv[2],sys.argv[3])
        if len(sys.argv)==3 and sys.argv[1]=="call":
            if sys.argv[2]=="status":emit(status());return 0
            if sys.argv[2]=="start":
                arg=json.loads(sys.stdin.read(300000) or "{}")
                if not isinstance(arg,dict):raise ValueError
                emit(start(arg));return 0
        emit({"ok":False,"message":"unsupported RPC method"})
        return 0
    except (OSError,ValueError,KeyError,e.Blocked):
        emit({"ok":False,"message":"DNS Engine backend unavailable"})
        return 0

if __name__=="__main__":sys.exit(main())
