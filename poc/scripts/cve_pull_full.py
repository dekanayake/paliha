#!/usr/bin/env python3
"""FINAL pull: every NVD CVE, keep 2015-2025 Critical/High/Medium, and SAVE the
product list so all later bucketing is offline. One row per CVE.
Columns: cve,year,severity,attackVector,cwes,primary_layer,products
  products = up to 20 distinct 'part:vendor:product' joined by ';'
"""
import csv, json, os, time, urllib.request
OUT="/work/cve-analysis"; os.makedirs(OUT,exist_ok=True)
API="https://services.nvd.nist.gov/rest/json/cves/2.0"; PAGE=2000
YEARS=set(range(2015,2026)); KEEP_SEV={"CRITICAL","HIGH","MEDIUM"}
MEMCORR={119,120,121,122,124,125,126,127,787,415,416,590,761,762,822,824,843,190,191,680,476,681,672,369}
INJECT={74,77,78,79,80,83,87,88,89,90,91,93,94,95,96,97,98,99,113,116,564,610,611,643,652,776,827,917,918,1321,1336,22,23,36,40,434}
DESER={502}; DOS={400,405,770,771,834,920,1333,674,835,401,399}
PRIVLOC={250,264,266,267,268,269,271,272,273,276,277,278,279,280,732,648,15,426,427}
AUTHZ={284,285,287,288,290,294,295,306,346,347,352,384,521,522,565,601,613,620,639,640,862,863}
def cwe_nums(cve):
    o=set()
    for w in cve.get("weaknesses",[]):
        for d in w.get("description",[]):
            v=d.get("value","")
            if v.startswith("CWE-") and v[4:].isdigit(): o.add(int(v[4:]))
    return o
def sev_av(cve):
    m=cve.get("metrics",{})
    for k in ("cvssMetricV31","cvssMetricV30"):
        if m.get(k):
            d=m[k][0]["cvssData"]; return d.get("baseSeverity"),d.get("attackVector")
    if m.get("cvssMetricV2"):
        e=m["cvssMetricV2"][0]; return e.get("baseSeverity"),e["cvssData"].get("accessVector")
    return None,None
def classify(cwes,av):
    if av in ("LOCAL","PHYSICAL","ADJACENT_NETWORK","ADJACENT") or (cwes&PRIVLOC): return 5
    if cwes&MEMCORR: return 4
    if cwes&INJECT: return 1
    if cwes&DESER: return 3
    if cwes&DOS: return 5
    if cwes&AUTHZ: return 2
    return 2
def products(cve):
    s=[]
    for cfg in cve.get("configurations",[]):
        for node in cfg.get("nodes",[]):
            for m in node.get("cpeMatch",[]):
                c=m.get("criteria","").split(":")
                if len(c)>5:
                    t=f"{c[2]}:{c[3]}:{c[4]}"
                    if t not in s: s.append(t)
    return ";".join(s[:20])
def fetch(idx,tries=6):
    url=f"{API}?resultsPerPage={PAGE}&startIndex={idx}"
    for t in range(tries):
        try:
            req=urllib.request.Request(url,headers={"User-Agent":"cve-full-pull/1.0"})
            with urllib.request.urlopen(req,timeout=90) as r: return json.load(r)
        except Exception as e:
            w=30*(t+1); print(f"  retry {t+1} idx {idx}: {type(e).__name__} -> {w}s",flush=True); time.sleep(w)
    raise RuntimeError(f"fail {idx}")
def main():
    first=fetch(0); total=first["totalResults"]; print("total:",total,flush=True)
    kept=0; f=open(f"{OUT}/all_cves_full.csv","w",newline=""); w=csv.writer(f)
    w.writerow(["cve","year","severity","attackVector","cwes","primary_layer","products"])
    idx=0
    while idx<total:
        data=first if idx==0 else fetch(idx)
        for it in data.get("vulnerabilities",[]):
            cve=it["cve"]
            if cve.get("vulnStatus")=="Rejected": continue
            year=int(cve["published"][:4]); sev,av=sev_av(cve)
            if year not in YEARS or sev not in KEEP_SEV: continue
            cwes=cwe_nums(cve)
            w.writerow([cve["id"],year,sev,av or "","|".join(f"CWE-{c}" for c in sorted(cwes)),
                        classify(cwes,av),products(cve)]); kept+=1
        idx+=PAGE
        if (idx//PAGE)%10==0: print(f"  page {idx//PAGE}/{total//PAGE+1} kept={kept}",flush=True)
        time.sleep(6.5)
    f.close()
    json.dump({"kept":kept,"total":total},open(f"{OUT}/summary_full.json","w"),indent=2)
    print("=== DONE === kept:",kept,flush=True)
if __name__=="__main__": main()
