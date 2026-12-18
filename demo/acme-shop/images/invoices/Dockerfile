# v2 of the invoices service: the same CGI script on Debian 12 (bash 5.2,
# not affected by Shellshock). v1 is the vulnerables/cve-2014-6271 image
# (Debian 7, bash 4.2 vulnerable).
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends apache2 procps \
    && rm -rf /var/lib/apt/lists/* && a2enmod cgi
COPY vulnerable /usr/lib/cgi-bin/vulnerable
RUN chmod 755 /usr/lib/cgi-bin/vulnerable
EXPOSE 80
CMD ["apache2ctl", "-D", "FOREGROUND"]
