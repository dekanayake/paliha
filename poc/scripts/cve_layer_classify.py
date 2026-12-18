#!/usr/bin/env python3
"""Pull all NVD CVEs, keep 2015-2025 with CVE-assigned CVSS severity in
{CRITICAL,HIGH,MEDIUM}, and map each to a guard layer from its CWE + attack
vector. Severity is ALWAYS the CVE's own CVSS baseSeverity, never re-ranked.

Layers: 1 edge/mesh  2 patch/runtime-config  3 in-proc entry/read-path
        4 in-proc function guard  5 platform containment  6 data read-path
Output: cve-analysis/all_cves.csv  + printed aggregates.
"""
import csv, json, os, sys, time, urllib.request

OUT = "/work/cve-analysis"
os.makedirs(OUT, exist_ok=True)
API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE = 2000
YEARS = set(range(2015, 2026))
KEEP_SEV = {"CRITICAL", "HIGH", "MEDIUM"}

MEMCORR = {119,120,121,122,124,125,126,127,787,415,416,590,761,762,822,824,
           843,190,191,680,476,681,672,369}
INJECT  = {74,77,78,88,89,90,91,93,94,95,96,97,98,99,113,116,564,610,611,
           643,652,776,827,917,918,1321,1336,22,23,36,40}
DESER   = {502}
DOS     = {400,405,770,771,834,920,1333,674}
PRIVLOC = {250,264,266,267,268,269,271,272,273,276,277,278,279,280,732,648,
           15,426,427}
AUTHZ   = {284,285,287,288,290,294,295,306,346,347,352,384,521,522,565,601,
           613,620,639,640,862,863}

def cwe_nums(cve):
    out=set()
    for w in cve.get("weaknesses",[]):
        for d in w.get("description",[]):
            v=d.get("value","")
            if v.startswith("CWE-") and v[4:].isdigit():
                out.add(int(v[4:]))
    return out

def sev_and_av(cve):
    m=cve.get("metrics",{})
    for key in ("cvssMetricV31","cvssMetricV30"):
        if m.get(key):
            d=m[key][0]["cvssData"]
            return d.get("baseSeverity"), d.get("attackVector")
    if m.get("cvssMetricV2"):
        e=m["cvssMetricV2"][0]
        return e.get("baseSeverity"), e["cvssData"].get("accessVector")
    return None, None

def classify(cwes, av):
    """Return (primary_layer, applicable_set). Deterministic priority."""
    local = av in ("LOCAL","PHYSICAL","ADJACENT_NETWORK","ADJACENT")
    if local or (cwes & PRIVLOC):
        return 5, {5,2}
    if cwes & MEMCORR:
        return 4, {4,2,5}
    if cwes & INJECT:
        return 1, {1,5,3}
    if cwes & DESER:
        return 3, {3,2,1}
    if cwes & DOS:
        return 5, {5,1,2}
    if cwes & AUTHZ:
        return 2, {2,5}
    return 2, {2}          # unknown / NVD-CWE-Other / noinfo -> patch default

def fetch(idx, tries=6):
    url=f"{API}?resultsPerPage={PAGE}&startIndex={idx}"
    for t in range(tries):
        try:
            req=urllib.request.Request(url, headers={"User-Agent":"cve-layer-classifier/1.0"})
            with urllib.request.urlopen(req, timeout=60) as r:
                return json.load(r)
        except Exception as e:
            wait=30*(t+1)
            print(f"  retry {t+1} at idx {idx}: {type(e).__name__} -> sleep {wait}s", flush=True)
            time.sleep(wait)
    raise RuntimeError(f"failed idx {idx}")

def main():
    first=fetch(0)
    total=first["totalResults"]
    print(f"total CVEs in NVD: {total}", flush=True)
    kept=0; seen=0
    by_year_layer={}; by_sev={}; by_layer={}; default_hits=0; no_cwe=0
    fcsv=open(f"{OUT}/all_cves.csv","w",newline="")
    w=csv.writer(fcsv)
    w.writerow(["cve","year","severity","attackVector","cwes","primary_layer","applicable_layers"])
    idx=0
    while idx<total:
        data=first if idx==0 else fetch(idx)
        for item in data.get("vulnerabilities",[]):
            cve=item["cve"]; seen+=1
            if cve.get("vulnStatus") in ("Rejected",): continue
            year=int(cve["published"][:4])
            sev,av=sev_and_av(cve)
            if year not in YEARS or sev not in KEEP_SEV: continue
            cwes=cwe_nums(cve)
            if not cwes: no_cwe+=1
            prim,app=classify(cwes,av)
            if prim==2 and not (cwes & (MEMCORR|INJECT|DESER|DOS|PRIVLOC|AUTHZ)):
                default_hits+=1
            w.writerow([cve["id"],year,sev,av or "",
                        "|".join(f"CWE-{c}" for c in sorted(cwes)),
                        prim,"|".join(map(str,sorted(app)))])
            kept+=1
            by_year_layer[(year,prim)]=by_year_layer.get((year,prim),0)+1
            by_sev[sev]=by_sev.get(sev,0)+1
            by_layer[prim]=by_layer.get(prim,0)+1
        idx+=PAGE
        if (idx//PAGE)%10==0:
            print(f"  page {idx//PAGE} / {total//PAGE+1}  seen={seen} kept={kept}", flush=True)
        time.sleep(6.5)   # respect no-key rate limit (5 req / 30s)
    fcsv.close()
    json.dump({"by_year_layer":{f"{y}:{l}":n for (y,l),n in by_year_layer.items()},
               "by_sev":by_sev,"by_layer":by_layer,"kept":kept,
               "no_cwe":no_cwe,"default_layer2":default_hits},
              open(f"{OUT}/summary.json","w"),indent=2)
    print("=== DONE ===",flush=True)
    print("kept:",kept,"| no CWE:",no_cwe,"| fell to layer-2 default:",default_hits,flush=True)
    print("by severity:",by_sev,flush=True)
    print("by primary layer:",dict(sorted(by_layer.items())),flush=True)

if __name__=="__main__":
    main()
