"""V3 independent advertisement feed normalization and version management."""
import copy
import hashlib
import ipaddress
import re
import time

AWA="https://raw.githubusercontent.com/TG-Twilight/AWAvenue-Ads-Rule/main/Filters/AWAvenue-Ads-Rule-Mosdns_v5.txt"
YOUTUBE="https://raw.githubusercontent.com/kboghdady/youTube_ads_4_pi-hole/refs/heads/master/youtubelist.txt"
# Exact-only YouTube entries: never block the entire video service domain.
YT_PROTECTED={"youtube.com","www.youtube.com","s.youtube.com","googlevideo.com","youtu.be","youtubei.googleapis.com","ytimg.com"}

def sources(opts):
    rows=[("awa",AWA,opts["awa"]),("youtube",YOUTUBE,opts.get("youtube",False))]
    rows.extend(("custom-"+hashlib.sha256(u.encode()).hexdigest()[:24],u,True) for u in opts["subscriptions"] if u not in (AWA,YOUTUBE))
    return rows

def normalize(text, canonical, *, youtube=False):
    """Conservative formats: plain domains, MosDNS, Hosts, domain-only AdGuard, Clash DOMAIN/DOMAIN-SUFFIX."""
    if len(text)>3_000_000:raise ValueError("rule body too large")
    out=[]
    for line in text.splitlines():
        s=line.strip()
        if not s or s.startswith(("#","!")) or s=="payload:":continue
        if s.startswith("- "):s=s[2:].strip().strip("'\u0022").strip()
        elif s.startswith("[") and s.endswith("]"):continue
        s=s.split(" #",1)[0].strip()
        if s.startswith("@@"):raise ValueError("AdGuard exceptions must be handled explicitly; feed rejected")
        if s.startswith("||") and s.endswith("^"):s="domain:"+s[2:-1]
        elif s.startswith("DOMAIN-SUFFIX,"):s="domain:"+s.split(",",1)[1]
        elif s.startswith("DOMAIN,"):s="full:"+s.split(",",1)[1]
        elif s.startswith("+."):s="domain:"+s[2:]
        else:
            parts=s.split()
            if len(parts)>1:
                try:ip=ipaddress.ip_address(parts[0])
                except ValueError:raise ValueError("unsupported rule syntax")
                if not (ip.is_unspecified or ip.is_loopback):raise ValueError("unsupported Hosts mapping")
                for name in parts[1:]:
                    if name.lower() not in ("localhost","localhost.localdomain","local","broadcasthost"):out.append("full:"+name)
                continue
        if youtube:s="full:"+s.removeprefix("domain:").removeprefix("full:")
        out.append(s)
    rows=canonical("\n".join(out),ads=True)
    if youtube:
        rows=[s for s in rows if s.startswith("full:") and s[5:] not in YT_PROTECTED]
    return rows

def evolve(previous, configured, fetch, *, target=None, rollback=False, now=None):
    """Pure transaction plan: failed sources retain last good data; successes can advance independently."""
    state=copy.deepcopy(previous); reports={}; now=int(time.time()) if now is None else now
    enabled={key:url for key,url,on in configured if on}
    if target is not None and target not in enabled:raise ValueError("source not enabled")
    for key,url in enabled.items():
        if target is not None and key!=target:continue
        old=state.get(key,{}); rows=old.get("rows",[])
        try:
            if rollback:
                history=old.get("history",[])
                if not history:raise ValueError("no previous version")
                new=history[0]; history=[rows]+history[1:3]
            else:
                new=fetch(url,key)
                if len(new)<10 or (len(rows)>=100 and len(new)<len(rows)//2):raise ValueError("unexpected rule count")
                history=([rows]+old.get("history",[])[:2]) if rows and new!=rows else old.get("history",[])
            state[key]={"url":url,"rows":new,"history":history,"updated":now}
            reports[key]={"ok":True,"count":len(new),"updated":now}
        except Exception as ex:
            reports[key]={"ok":False,"count":len(rows),"error":str(ex)[:120] if type(ex).__name__ in ("Blocked","ValueError") else type(ex).__name__,"attempted":now}
    merged=set()
    for key,url in enabled.items():merged.update(state.get(key,{}).get("rows",[]))
    if len(merged)>50000:raise ValueError("merged rules exceed limit")
    return state,sorted(merged),reports

def public_status(state, configured, reports=None):
    return [{"id":key,"url":url,"enabled":on,"count":len(state.get(key,{}).get("rows",[])),
             "updated":state.get(key,{}).get("updated"),"history":len(state.get(key,{}).get("history",[])),
             "last":(reports or {}).get(key)} for key,url,on in configured]
