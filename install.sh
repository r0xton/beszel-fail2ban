#!/bin/sh
set -eu
cd "$(dirname "$0")"
if [ "$(id -u)" != 0 ]; then
    echo 'Bitte als root auf dem Fail2ban-Host ausführen.' >&2
    exit 1
fi
command -v systemctl >/dev/null
[ -x /usr/bin/python3 ] && [ -x /usr/bin/fail2ban-client ] || {
    echo 'Python 3 und /usr/bin/fail2ban-client müssen vorhanden sein.' >&2; exit 1;
}
# Test live status before installing anything.
/usr/bin/python3 ./beszel-fail2ban.py >/dev/null
install -d -o root -g root -m 0755 /usr/local/libexec /var/lib/beszel-fail2ban
install -o root -g root -m 0755 beszel-fail2ban.py /usr/local/libexec/beszel-fail2ban.py
install -o root -g root -m 0755 check_metrics.py /usr/local/libexec/beszel-fail2ban-check.py
install -o root -g root -m 0755 beszel-fail2ban-geoip-update.sh /usr/local/libexec/beszel-fail2ban-geoip-update.sh
install -o root -g root -m 0644 beszel-fail2ban.service beszel-fail2ban.timer \
    beszel-fail2ban-geoip.service beszel-fail2ban-geoip.timer /etc/systemd/system/
systemctl daemon-reload
# Optional GeoIP (country counts only): needs python3-maxminddb and the DB-IP database.
if /usr/bin/python3 -c 'import maxminddb' 2>/dev/null; then
    systemctl enable beszel-fail2ban-geoip.timer
    systemctl start beszel-fail2ban-geoip.timer
    [ -f /var/lib/beszel-fail2ban/geoip/dbip-country-lite.mmdb ] || \
        systemctl start beszel-fail2ban-geoip.service || echo 'Hinweis: GeoIP-Download fehlgeschlagen, Timer versucht es erneut.' >&2
else
    echo 'Hinweis: python3-maxminddb fehlt (apt install python3-maxminddb), GeoIP bleibt aus.' >&2
fi
systemctl start beszel-fail2ban.service
systemctl enable --now beszel-fail2ban.timer
printf '\nMetrikdatei:\n'
cat /var/lib/beszel-fail2ban/metrics.prom
