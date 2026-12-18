#!/usr/bin/env python3
"""Offline: read all_cves_full.csv, bucket each CVE by its saved products into
container-relevant (server apps + Linux base-image packages + kernel) vs
excluded (windows/mac/mobile/firmware/desktop) vs unclear. No network."""
import csv, collections, sys
CSV="/work/cve-analysis/all_cves_full.csv"; OUT="/work/cve-analysis"
LN={1:"L1 edge/mesh",2:"L2 patch/config",3:"L3 read-path",4:"L4 fn-guard",5:"L5 containment"}
SERVER=["http_server","apache","httpd","nginx","tomcat","jboss","wildfly","websphere","weblogic",
"struts","spring","log4j","jenkins","gitlab","gitea","confluence","jira","bitbucket",
"wordpress","drupal","joomla","magento","typo3","phpmyadmin","laravel","symfony",
"nodejs","node.js","elasticsearch","kibana","logstash","solr","opensearch",
"redis","memcached","mongodb","postgresql","mysql","mariadb","couchdb","cassandra",
"rabbitmq","activemq","kafka","zookeeper","etcd","consul","vault","nats",
"grafana","prometheus","kubernetes","kubelet","docker","containerd","runc","cri-o","podman",
"harbor","argo","helm","istio","envoy","traefik","haproxy","varnish","squid",
"liferay","alfresco","nexus","artifactory","sonarqube","zabbix","nagios","cacti","xwiki",
"moodle","mediawiki","dokuwiki","flink","spark","hadoop","hive","druid","superset","airflow",
"nifi","hbase","minio","keycloak","wso2","dubbo","shiro","fastjson","jackson","xstream","jolokia",
"django","flask","werkzeug","tornado","gunicorn","uwsgi","rails","puma","glassfish","payara",
"jetty","undertow","netty","quarkus","micronaut","strapi","nestjs","fastapi","coldfusion",
"nextcloud","owncloud","seafile","gerrit","subversion","prestashop","opencart","shopware",
"splunk","graylog","fluentd","influxdb","victoriametrics","loki","saltstack","puppet","chef",
"ansible","terraform","nomad","tibco","mulesoft","kong","webmin","cpanel","plesk","phpbb",
"discourse","mattermost","rocketchat","wso2","openfire","proftpd","vsftpd","postfix","exim",
"dovecot","bind","powerdns","openldap","freeradius","samba","application_server","web_server"]
# Linux base-image userspace + kernel (ships inside a container image / shared node kernel)
LINUX=["linux_kernel","glibc","gnu","bash","coreutils","gzip","tar","wget","grep","sed","gawk",
"openssl","libssl","zlib","libxml2","libxslt","curl","libcurl","busybox","musl","systemd",
"dbus","util-linux","pam","linux-pam","shadow","sudo","openssh","expat","pcre","pcre2",
"krb5","gnutls","libgcrypt","nss","e2fsprogs","cpio","xz","xz-utils","liblzma","bzip2",
"libtasn1","ncurses","readline","sqlite","perl","libtiff","libpng","libjpeg","freetype",
"libssh","libssh2","nghttp2","c-ares","libyaml","libxcrypt","gmp","libgd","libarchive",
"apr","apr-util"," libwebp".strip(),"openldap","cyrus-sasl","audit","rsync","gnupg","gpg"]
# hard excludes (endpoint / OS not container-relevant / hardware)
EXCL_PROD=["flash_player","internet_explorer","firefox","chrome","safari","microsoft_edge",
"thunderbird","acrobat","air","shockwave","quicktime","itunes","office","word","excel",
"powerpoint","outlook","onenote","visio","silverlight","photoshop","illustrator","indesign",
"premiere","vlc","winamp","gimp","notepad++","7-zip","winrar","winzip","putty","filezilla",
"teamviewer","skype","zoom","teams","discord","telegram","whatsapp"]
EXCL_OS=["windows","win32","mac_os","macos","mac_os_x","ios","ipados","watchos","tvos","android",
"iphone_os","chrome_os","chromeos"]

def bucket(prodfield):
    if not prodfield: return ("no_cpe","")
    parts=prodfield.split(";"); has_app=False; hit=""
    for p in parts:
        seg=p.split(":")
        part=seg[0] if seg else ""; vp=(seg[1]+" "+seg[2]).lower() if len(seg)>2 else p.lower()
        if part=="a": has_app=True
        for k in SERVER:
            if k in vp: return ("server",p)
        for k in LINUX:
            if k and k in vp: return ("linux",p)
    # no container hit: decide excluded vs unclear
    for p in parts:
        seg=p.split(":"); part=seg[0] if seg else ""
        vp=(seg[1]+" "+seg[2]).lower() if len(seg)>2 else p.lower()
        for k in EXCL_PROD:
            if k in vp: return ("client",p)
        for k in EXCL_OS:
            if k in vp: return ("os_excl",p)
        if part=="h": return ("hardware",p)
    return ("unclear_app" if has_app else "unclear","")

def main():
    b=collections.Counter(); cont_layer=collections.Counter(); cont_sev=collections.Counter()
    sub=collections.Counter()
    fo=open(f"{OUT}/container_side.csv","w",newline=""); w=csv.writer(fo)
    w.writerow(["cve","year","severity","attackVector","cwes","primary_layer","kind","matched_product"])
    for r in csv.DictReader(open(CSV)):
        kind,hit=bucket(r["products"]); b[kind]+=1
        if kind in ("server","linux"):
            sub[kind]+=1
            L=int(r["primary_layer"]); cont_layer[L]+=1; cont_sev[r["severity"]]+=1
            w.writerow([r["cve"],r["year"],r["severity"],r["attackVector"],r["cwes"],L,kind,hit])
    fo.close()
    cont=sub["server"]+sub["linux"]
    print("buckets:",dict(b))
    print(f"\nCONTAINER-RELEVANT total: {cont}  (server-app {sub['server']} + linux-pkg/kernel {sub['linux']})")
    print("container by layer:",{LN[k]:v for k,v in sorted(cont_layer.items())})
    print("container by severity:",dict(cont_sev))
    import json;json.dump({"buckets":dict(b),"container":cont,"server":sub["server"],
        "linux":sub["linux"],"by_layer":dict(cont_layer),"by_sev":dict(cont_sev)},
        open(f"{OUT}/summary_container.json","w"),indent=2)
if __name__=="__main__": main()
