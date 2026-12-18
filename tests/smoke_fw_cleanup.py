"""Run only in a fresh, isolated Linux network namespace with CAP_NET_ADMIN."""
import json
import pathlib
import subprocess
import sys
import tempfile
from unittest.mock import patch

sys.path.insert(0,str(pathlib.Path(__file__).parents[1]/"root/usr/libexec/tgeek-dns-v21"))
import engine as e
import native as n

assert sys.argv[1:]==["--isolated-netns"],"Explicit isolated namespace required"
def nft(text):
    subprocess.run(["nft","-f","-"],input=text,text=True,check=True)

# Refuse to touch an existing fw4 table, even in a namespace.
p=subprocess.run(["nft","list","table","inet","fw4"],capture_output=True)
assert p.returncode != 0,"Refusing to touch an existing fw4 table"
nft("table inet fw4 {\n"+n.FW_TEXT+"\nchain unrelated_fixture { counter; }\n}\n")
run=e.run
def wrap(args,*a,**kw):
    if args==["fw4","print"]:
        return "table inet fw4 { chain unrelated_fixture { counter; } }"
    return run(args,*a,**kw)
with tempfile.TemporaryDirectory() as tmp, patch.object(n,"INCLUDE",pathlib.Path(tmp)/"absent.nft"),patch.object(e,"run",side_effect=wrap):
    j={"manifest":{str(n.INCLUDE):None}}
    try:
        n.cleanup_fw_residue(j)
        raise AssertionError("Nonempty chains were not blocked")
    except e.Blocked:pass
    assert set(n.fw_objects())==set(n.FW_NAMES)
    # Model the observed company-router state after fw4 reload.
    nft("flush chain inet fw4 tdge22_dns_classify\nflush chain inet fw4 tdge22_dns_input\n")
    n.cleanup_fw_residue(j)
    assert n.fw_objects()==[]
    data=json.loads(run(["nft","-j","list","chain","inet","fw4","unrelated_fixture"]))
    assert any("rule" in x for x in data["nftables"])
print("Empty V2.2 chains/sets cleaned; unrelated chain and rule preserved")
