#!/usr/bin/env python3
"""Read-only Fail2ban status collector for Beszel custom metrics (v0.5)."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

FIELDS = (
    ('Currently banned', 'fail2ban_currently_banned', 'gauge', 'Active bans in this jail.'),
    ('Currently failed', 'fail2ban_currently_failed', 'gauge', 'Current failure count in this jail.'),
    ('Total banned', 'fail2ban_banned_total', 'counter', 'Ban count reported by this jail; can reset.'),
    ('Total failed', 'fail2ban_failed_total', 'counter', 'Failure count reported by this jail; can reset.'),
)
CLIENT = '/usr/bin/fail2ban-client'
METRICS_PATH = '/var/lib/beszel-fail2ban/metrics.prom'
GEOIP_DB = '/var/lib/beszel-fail2ban/geoip/dbip-country-lite.mmdb'
GEOIP_TOP = 10          # countries charted individually; the rest is summed as "other"
GEO_METRIC = 'fail2ban_banned_ips_by_country'
GEO_SPECIAL = {'other': 'Andere Länder', 'unknown': 'Unbekannt/privat'}
# Charts for the Beszel agent's metrics: section (PR henrygd/beszel#2562):
# (metrics, chart title, description, counters mode).
CHARTS = (
    (['fail2ban_collection_success', 'fail2ban_geoip_available'], 'Fail2ban Collector',
     '1 = alle Jails abgefragt bzw. GeoIP-Datenbank geladen', None),
    (['fail2ban_jails', 'fail2ban_active_bans', 'fail2ban_banned_ips'], 'Fail2ban Übersicht',
     'Aktive Jails, Summe der Sperren aller Jails und eindeutig gesperrte IPs', None),
    ([GEO_METRIC], 'Fail2ban – Gesperrte IPs nach Land',
     f'Eindeutige aktiv gesperrte IPs, Top {GEOIP_TOP} Länder. IP Geolocation by DB-IP (CC BY 4.0)', None),
    (['fail2ban_currently_banned'], 'Fail2ban – Aktive Sperren je Jail', 'Aktuell gesperrte Adressen', None),
    (['fail2ban_currently_failed'], 'Fail2ban – Aktuelle Fehlversuche je Jail', 'Fehlversuche im findtime-Fenster', None),
    (['fail2ban_banned_total'], 'Fail2ban – Neue Sperren je Jail', 'Zuwachs zwischen zwei Abfragen', 'delta'),
    (['fail2ban_failed_total'], 'Fail2ban – Neue Fehlversuche je Jail', 'Zuwachs zwischen zwei Abfragen', 'delta'),
)
GLOBAL_NAMES = {'fail2ban_collection_success': 'Erfolg', 'fail2ban_geoip_available': 'GeoIP-Datenbank',
                'fail2ban_jails': 'Aktive Jails', 'fail2ban_active_bans': 'Aktive Sperren',
                'fail2ban_banned_ips': 'Gesperrte IPs (eindeutig)'}


def metric(name, kind, help_text, samples):
    return [f'# HELP {name} {help_text}', f'# TYPE {name} {kind}', *samples]


def status(*args, deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError('Collection deadline exceeded')
    return subprocess.run([CLIENT, 'status', *args], check=True,
                          capture_output=True, text=True, timeout=min(5, remaining),
                          env={**os.environ, 'LC_ALL': 'C'}).stdout


def label(value):
    return value.replace('\\', '\\\\').replace('"', '\\"').replace('\n', '\\n')


def health(ok):
    return metric('fail2ban_collection_success', 'gauge',
                  'Whether all Fail2ban status queries completed successfully.',
                  [f'fail2ban_collection_success {int(ok)}'])


def jail_list(deadline):
    match = re.search(r'Jail list:[ \t]*([^\r\n]*)', status(deadline=deadline))
    if match is None:
        raise ValueError('Missing Jail list in Fail2ban response')
    jails = sorted(j.strip() for j in match.group(1).split(',') if j.strip())
    if len(jails) != len(set(jails)):
        raise ValueError('Duplicate jail names')
    return jails


def open_geoip(path=GEOIP_DB):
    """Return a MaxMind DB reader, or None if the module or database is unavailable."""
    try:
        import maxminddb
        return maxminddb.open_database(str(path))
    except Exception:  # ImportError, OSError, InvalidDatabaseError (ValueError)
        return None


def country_of(reader, ip):
    try:
        record = reader.get(ip)
    except ValueError:
        return 'unknown'
    code = ((record or {}).get('country') or {}).get('iso_code')
    return code if isinstance(code, str) and re.fullmatch(r'[A-Z]{2}', code) else 'unknown'


def country_counts(ips, reader, top=GEOIP_TOP):
    """Count IPs per ISO country code: the top countries, the rest as "other"."""
    counts = {}
    for ip in ips:
        country = country_of(reader, ip)
        counts[country] = counts.get(country, 0) + 1
    ranked = sorted((c for c in counts if c not in GEO_SPECIAL), key=lambda c: (-counts[c], c))
    result = {c: counts[c] for c in ranked[:top]}
    if ranked[top:]:
        result['other'] = sum(counts[c] for c in ranked[top:])
    if 'unknown' in counts:
        result['unknown'] = counts['unknown']
    return result


def banned_ips(output):
    match = re.search(r'Banned IP list:[ \t]*([^\r\n]*)', output)
    ips = set()
    for token in (match.group(1).split() if match else ()):
        try:
            ips.add(str(ipaddress.ip_address(token)))
        except ValueError:
            pass  # e.g. a network or hostname: not counted
    return ips


def collect(geoip_path=GEOIP_DB):
    deadline = time.monotonic() + 20
    jails = jail_list(deadline)
    lines = health(True)
    lines += metric('fail2ban_jails', 'gauge', 'Number of active jails.',
                    [f'fail2ban_jails {len(jails)}'])
    samples = {name: [] for _, name, _, _ in FIELDS}
    active = 0
    ips = set()
    for jail in jails:
        if jail.startswith('-'):
            raise ValueError(f'Unsupported jail name: {jail}')
        output = status(jail, deadline=deadline)
        ips |= banned_ips(output)
        for field, name, _, _ in FIELDS:
            match = re.search(re.escape(field) + r':[ \t]*(\d+)[ \t]*\r?$', output, re.M)
            if match is None:
                raise ValueError(f'Missing {field} in jail {jail}')
            value = int(match.group(1))
            samples[name].append(f'{name}{{jail="{label(jail)}"}} {value}')
            if field == 'Currently banned':
                active += value
    lines += metric('fail2ban_active_bans', 'gauge',
                    'Sum of active bans across jails; not distinct IPs.',
                    [f'fail2ban_active_bans {active}'])
    for _, name, kind, help_text in FIELDS:
        if samples[name]:
            lines += metric(name, kind, help_text, samples[name])
    # Country counts only; IP addresses are never written.
    lines += metric('fail2ban_banned_ips', 'gauge', 'Distinct IPs currently banned in any jail.',
                    [f'fail2ban_banned_ips {len(ips)}'])
    reader = open_geoip(geoip_path)
    lines += metric('fail2ban_geoip_available', 'gauge', 'Whether the GeoIP country database could be opened.',
                    [f'fail2ban_geoip_available {int(reader is not None)}'])
    if reader is not None:
        with reader:
            geo = country_counts(ips, reader)
        if geo:
            lines += metric(GEO_METRIC, 'gauge', 'Distinct banned IPs per country (DB-IP Lite).',
                            [f'{GEO_METRIC}{{country="{c}"}} {n}' for c, n in geo.items()])
    return '\n'.join(lines) + '\n'


def series_key(name, label_value):
    # Mirrors the agent's seriesKey(): label values are sanitised to [\w]+ runs joined by "_".
    value = re.sub(r'[^\w]+', '_', label_value).strip('_')
    return f'{name}_{value}' if value else name


def country_names(path=GEOIP_DB):
    """Map ISO codes to German country names from the database (takes a few seconds)."""
    reader = open_geoip(path)
    names = {}
    if reader is None:
        return names
    with reader:
        for _, record in reader:
            country = (record or {}).get('country') or {}
            code, n = country.get('iso_code'), country.get('names') or {}
            if code and code not in names:
                names[code] = n.get('de') or n.get('en') or code
    return names


def agent_config(jails, metrics_path=METRICS_PATH, countries=None):
    """Return a Beszel agent config.yml (metrics: section) with legend names per jail and country."""
    countries = {**(countries or {}), **GEO_SPECIAL}
    q = json.dumps  # JSON strings are valid YAML scalars
    per_jail = {name for _, name, _, _ in FIELDS}
    lines = ['# Generated by beszel-fail2ban.py --agent-config; re-run when jails change.',
             '# Beszel custom metrics (PR henrygd/beszel#2562).', 'metrics:',
             f'  max_series: {min(256, 5 + 4 * len(jails) + GEOIP_TOP + 2 + 16)}', '  sources:']
    for names, title, description, counters in CHARTS:
        lines += [f'    - path: {q(metrics_path)}', '      max_age: 90s',
                  f'      include: [{", ".join(names)}]']
        if counters:
            lines.append(f'      counters: {counters}')
        lines += ['      chart:', f'        title: {q(title, ensure_ascii=False)}',
                  f'        description: {q(description, ensure_ascii=False)}', '      display_names:']
        for name in names:
            if name in per_jail:
                lines += [f'        {q(series_key(name, j))}: {q(j, ensure_ascii=False)}' for j in jails]
            elif name == GEO_METRIC:
                lines += [f'        {q(series_key(name, c))}: {q(n, ensure_ascii=False)}'
                          for c, n in sorted(countries.items())]
            else:
                lines.append(f'        {name}: {q(GLOBAL_NAMES[name], ensure_ascii=False)}')
    return '\n'.join(lines) + '\n'


def publish(path, data):
    # The output directory must be owned by root and not writable by other users.
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    temp = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=path.parent, delete=False) as f:
            temp = Path(f.name)
            f.write(data)
            os.fchmod(f.fileno(), 0o644)
        os.replace(temp, path)
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, help='Atomically replace this file (default: stdout)')
    parser.add_argument('--agent-config', metavar='PATH',
                        help='Write a Beszel agent config.yml for the current jails to PATH (- = stdout) and exit')
    parser.add_argument('--metrics-path', default=METRICS_PATH, help='Metrics file path used in --agent-config')
    parser.add_argument('--geoip-db', default=GEOIP_DB, help='DB-IP/MaxMind country database (.mmdb)')
    args = parser.parse_args(argv)
    if args.agent_config:
        try:
            data = agent_config(jail_list(time.monotonic() + 10), args.metrics_path, country_names(args.geoip_db))
            if args.agent_config == '-':
                sys.stdout.write(data)
            else:
                publish(Path(args.agent_config), data)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            print(f'Cannot create agent config: {exc}', file=sys.stderr)
            return 1
        return 0
    result = 0
    try:
        data = collect(args.geoip_db)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f'Fail2ban collection failed: {exc}', file=sys.stderr)
        # Never publish fabricated zero counts or keep old counts on a known failure.
        data = '\n'.join(health(False)) + '\n'
        result = 1
    try:
        if args.output:
            publish(args.output, data)
        else:
            sys.stdout.write(data)
    except OSError as exc:
        print(f'Cannot publish metrics: {exc}', file=sys.stderr)
        return 1
    return result


if __name__ == '__main__':
    sys.exit(main())
