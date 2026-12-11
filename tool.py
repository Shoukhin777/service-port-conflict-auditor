# Created and owned by Shoukhin.
"""Offline symbolic listener conflict audit."""
import argparse,json
from collections import defaultdict

def label(x):
    if not isinstance(x,str) or not x.strip() or len(x)>128:raise ValueError("invalid label")
    return x
def port(x):
    if type(x) is not int or not 1<=x<=65535:raise ValueError("invalid port")
    return x
def audit(d):
    if not isinstance(d,dict):raise ValueError("object required")
    entries=d.get("listeners")
    if not isinstance(entries,list) or len(entries)>2000:raise ValueError("invalid listener inventory")
    groups=defaultdict(list);seen=set()
    for x in entries:
        if not isinstance(x,dict):raise ValueError("invalid listener")
        i=label(x.get("id"));host=label(x.get("host"));address=label(x.get("address"));proto=x.get("protocol");family=x.get("family")
        if i in seen or proto not in ("tcp","udp") or type(family) is not int or family not in (4,6):raise ValueError("invalid listener identity or family")
        seen.add(i);a=port(x.get("first"));b=port(x.get("last"))
        if a>b:raise ValueError("inverted port range")
        groups[(host,proto,family)].append((a,b,i,address))
    findings=[];count=0;limit=10000
    for (host,proto,family),items in sorted(groups.items()):
        items.sort();active=[]
        for a,b,i,address in items:
            active=[x for x in active if x[1]>=a]
            for c,z,j,other in active:
                if address=="*" or other=="*" or address==other:
                    count+=1
                    if len(findings)<limit:
                        findings.append({"listeners":sorted([i,j]),"host":host,"protocol":proto,"family":family,"first":max(a,c),"last":min(b,z)})
            active.append((a,b,i,address))
    findings.sort(key=lambda x:(x["host"],x["protocol"],x["family"],x["listeners"]))
    return {"listener_count":len(entries),"conflict_count":count,"findings":findings,"findings_truncated":count>limit,"passed":count==0}
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("file");a=p.parse_args()
    try:
        with open(a.file,encoding="utf-8") as f:r=audit(json.load(f))
        print(json.dumps(r,indent=2));return 0 if r["passed"] else 1
    except (OSError,ValueError):p.error("invalid listener inventory")
if __name__=="__main__":raise SystemExit(main())
