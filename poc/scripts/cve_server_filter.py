#!/usr/bin/env python3
"""Re-pull all NVD CVEs, keep 2015-2025 Critical/High/Medium (CVE's own CVSS),
and classify each as server-side vs client/OS/hardware from its CPE products.
Keep server-side; map each to a guard layer. Output: cve-analysis/server_side.csv
"""
import csv, json, os, time, urllib.request
OUT="/work/cve-analysis"; os.makedirs(OUT,exist_ok=True)
API="https://services.nvd.nist.gov/rest/json/cves/2.0"; PAGE=2000
YEARS=set(range(2015,2026)); KEEP_SEV={"CRITICAL","HIGH","MEDIUM"}

MEMCORR={119,120,121,122,124,125,126,127,787,415,416,590,761,762,822,824,843,190,191,680,476,681,672,369}
INJECT={74,77,78,79,80,83,87,88,89,90,91,93,94,95,96,97,98,99,113,116,564,610,611,643,652,776,827,917,918,1321,1336,22,23,36,40,434,1333}
DESER={502}; DOS={400,405,770,771,834,920,1333,674,835,401,399}
PRIVLOC={250,264,266,267,268,269,271,272,273,276,277,278,279,280,732,648,15,426,427}
AUTHZ={284,285,287,288,290,294,295,306,346,347,352,384,521,522,565,601,613,620,639,640,862,863}

# server-side software keywords (matched against vendor/product in CPE)
SERVER=["http_server","apache","httpd","nginx","tomcat","jboss","wildfly","websphere",
"weblogic","struts","spring","log4j","openssl","libssl","zlib","libxml","libcurl","curl",
"jenkins","gitlab","gitea","bamboo","teamcity","confluence","jira","bitbucket","crowd","fisheye",
"wordpress","drupal","joomla","magento","typo3","php","phpmyadmin","laravel","symfony","cakephp",
"node.js","nodejs","elasticsearch","kibana","logstash","solr","lucene","opensearch",
"redis","memcached","mongodb","postgresql","postgres","mysql","mariadb","sqlite","couchdb","cassandra",
"rabbitmq","activemq","kafka","zookeeper","etcd","consul","vault","nats",
"grafana","prometheus","kubernetes","kubelet","docker","containerd","runc","cri-o","podman",
"harbor","argo","helm","istio","envoy","traefik","haproxy","varnish","squid",
"liferay","alfresco","nexus","artifactory","sonarqube","sonatype",
"zabbix","nagios","cacti","openfire","xwiki","moodle","mediawiki","dokuwiki","gitbook",
"flink","spark","hadoop","hive","druid","superset","airflow","nifi","storm","hbase","zeppelin",
"minio","keycloak","wso2","camel","cxf","dubbo","shiro","fastjson","jackson","xstream","jolokia",
"django","flask","werkzeug","pillow","requests","urllib3","tornado","gunicorn","uwsgi",
"golang","go_","rust","ruby","rails","puma","unicorn","sinatra","padrino",
"dotnet",".net_core","asp.net","kestrel","iis_","coldfusion","railo","lucee",
"glassfish","payara","jetty","undertow","netty","vert.x","quarkus","micronaut","dropwizard",
"strapi","nestjs","next.js","nuxt","fastapi","spring_boot","spring_framework","springframework",
"apache_","mod_","openssh","sshd","proftpd","vsftpd","postfix","sendmail","exim","dovecot",
"bind","dnsmasq","unbound","powerdns","samba","nfs","rsync","openldap","freeradius",
"webmin","cpanel","plesk","directadmin","phpbb","mybb","vbulletin","discourse","mattermost",
"rocketchat","nextcloud","owncloud","seafile","gitweb","cgit","subversion","gerrit",
"prestashop","opencart","oscommerce","shopware","woocommerce","bigtree","concrete5","contao",
"grafana","splunk","graylog","fluentd","telegraf","influxdb","victoria","thanos","loki",
"saltstack","salt","puppet","chef","ansible","terraform","packer","nomad",
"struts2","weblogic_server","application_server","web_server","portal_server","identity_manager",
"businessworks","tibco","mulesoft","apigee","kong","tyk","wso2","gravitee"]
# client/endpoint keywords -> never server
CLIENT=["flash_player","internet_explorer","firefox","chrome","safari","edge","thunderbird",
"acrobat","acrobat_reader","reader","air","shockwave","quicktime","itunes",
"office","word","excel","powerpoint","outlook","onenote","visio","access","publisher",
"windows","win32","macos","mac_os_x","ios","ipados","watchos","tvos","android","iphone",
"android","chromeos","silverlight","jre","jdk" if 0 else "zzz",
"photoshop","illustrator","indesign","premiere","after_effects","lightroom","bridge",
"vlc","media_player","winamp","foobar","audacity","gimp","inkscape","blender",
"notepad","7-zip","winrar","winzip","putty","filezilla_client","teamviewer","anydesk",
"skype","zoom","teams","webex_meetings","discord","telegram","whatsapp","signal",
"antivirus","defender","mcafee","norton","symantec_endpoint","kaspersky","bitdefender"]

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
    local=av in ("LOCAL","PHYSICAL","ADJACENT_NETWORK","ADJACENT")
    if local or (cwes&PRIVLOC): return 5
    if cwes&MEMCORR: return 4
    if cwes&INJECT: return 1
    if cwes&DESER: return 3
    if cwes&DOS: return 5
    if cwes&AUTHZ: return 2
    return 2
def cpes(cve):
    out=[]
    for cfg in cve.get("configurations",[]):
        for node in cfg.get("nodes",[]):
            for m in node.get("cpeMatch",[]):
                c=m.get("criteria","").split(":")
                if len(c)>5: out.append((c[2],c[3],c[4]))  # part,vendor,product
    return out
def side(cpe_list):
    if not cpe_list: return "no_cpe"
    has_server=has_client=has_app=has_oshw=False; hit=""
    for part,vendor,prod in cpe_list:
        s=(vendor+" "+prod).lower()
        if part in ("o","h"): has_oshw=True
        if part=="a": has_app=True
        for k in SERVER:
            if k in s: has_server=True; hit=hit or f"{vendor}:{prod}"
        for k in CLIENT:
            if k and k in s: has_client=True
    if has_server: return "server:"+hit
    if has_client: return "client"
    if has_oshw and not has_app: return "os_hw"
    if has_app: return "unclear_app"
    return "unclear"

def fetch(idx,tries=6):
    url=f"{API}?resultsPerPage={PAGE}&startIndex={idx}"
    for t in range(tries):
        try:
            req=urllib.request.Request(url,headers={"User-Agent":"cve-server-filter/1.0"})
            with urllib.request.urlopen(req,timeout=90) as r: return json.load(r)
        except Exception as e:
            w=30*(t+1); print(f"  retry {t+1} idx {idx}: {type(e).__name__} -> {w}s",flush=True); time.sleep(w)
    raise RuntimeError(f"fail {idx}")

def main():
    first=fetch(0); total=first["totalResults"]; print("total:",total,flush=True)
    kept=0; server=0; bucket={}; by_layer={}; by_sev={}
    f=open(f"{OUT}/server_side.csv","w",newline=""); w=csv.writer(f)
    w.writerow(["cve","year","severity","attackVector","cwes","primary_layer","matched_product"])
    idx=0
    while idx<total:
        data=first if idx==0 else fetch(idx)
        for it in data.get("vulnerabilities",[]):
            cve=it["cve"]
            if cve.get("vulnStatus")=="Rejected": continue
            year=int(cve["published"][:4]); sev,av=sev_av(cve)
            if year not in YEARS or sev not in KEEP_SEV: continue
            kept+=1
            sd=side(cpes(cve)); tag=sd.split(":")[0]; bucket[tag]=bucket.get(tag,0)+1
            if tag!="server": continue
            server+=1
            cwes=cwe_nums(cve); L=classify(cwes,av)
            by_layer[L]=by_layer.get(L,0)+1; by_sev[sev]=by_sev.get(sev,0)+1
            w.writerow([cve["id"],year,sev,av or "","|".join(f"CWE-{c}" for c in sorted(cwes)),L,sd[7:]])
        idx+=PAGE
        if (idx//PAGE)%10==0: print(f"  page {idx//PAGE}/{total//PAGE+1} kept={kept} server={server}",flush=True)
        time.sleep(6.5)
    f.close()
    json.dump({"kept":kept,"server":server,"buckets":bucket,"by_layer":by_layer,"by_sev":by_sev},
              open(f"{OUT}/summary_server.json","w"),indent=2)
    print("=== DONE ===",flush=True); print("kept:",kept,"server:",server,flush=True)
    print("buckets:",bucket,flush=True); print("server by layer:",dict(sorted(by_layer.items())),flush=True)

if __name__=="__main__": main()
