#!/bin/sh
# Lädt die monatliche DB-IP "IP to Country Lite"-Datenbank (CC BY 4.0, https://db-ip.com)
# und ersetzt sie atomar, wenn sie gültig ist. Keine Daten werden gesendet.
set -eu
DIR=${GEOIP_DIR:-/var/lib/beszel-fail2ban/geoip}
DB="$DIR/dbip-country-lite.mmdb"
mkdir -p "$DIR"
TMP=$(mktemp -d "$DIR/.update.XXXXXX")
trap 'rm -rf "$TMP"' EXIT
ok=
for month in "$(date -u +%Y-%m)" "$(date -u -d '-1 month' +%Y-%m 2>/dev/null || date -u -v-1m +%Y-%m)"; do
    if curl -fsSL --max-time 120 -o "$TMP/db.mmdb.gz" "https://download.db-ip.com/free/dbip-country-lite-$month.mmdb.gz"; then
        ok=$month; break
    fi
done
[ -n "$ok" ] || { echo 'Download der DB-IP-Datenbank fehlgeschlagen.' >&2; exit 1; }
gunzip "$TMP/db.mmdb.gz"
/usr/bin/python3 - "$TMP/db.mmdb" <<'PY'
import sys, maxminddb
with maxminddb.open_database(sys.argv[1]) as r:
    assert 'Country' in r.metadata().database_type, r.metadata().database_type
    assert r.get('8.8.8.8')['country']['iso_code'] == 'US'
PY
chmod 0644 "$TMP/db.mmdb"
mv -f "$TMP/db.mmdb" "$DB"
echo "GeoIP-Datenbank aktualisiert: DB-IP Country Lite $ok"
