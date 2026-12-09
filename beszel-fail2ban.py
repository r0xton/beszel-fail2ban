#!/usr/bin/env python3
"""Read-only Fail2ban status collector for Beszel custom metrics (v0.3)."""
import argparse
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


def collect():
    deadline = time.monotonic() + 20
    match = re.search(r'Jail list:[ \t]*([^\r\n]*)', status(deadline=deadline))
    if match is None:
        raise ValueError('Missing Jail list in Fail2ban response')
    jails = sorted(j.strip() for j in match.group(1).split(',') if j.strip())
    if len(jails) != len(set(jails)):
        raise ValueError('Duplicate jail names')
    lines = health(True)
    lines += metric('fail2ban_jails', 'gauge', 'Number of active jails.',
                    [f'fail2ban_jails {len(jails)}'])
    samples = {name: [] for _, name, _, _ in FIELDS}
    active = 0
    for jail in jails:
        if jail.startswith('-'):
            raise ValueError(f'Unsupported jail name: {jail}')
        output = status(jail, deadline=deadline)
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
    args = parser.parse_args(argv)
    result = 0
    try:
        data = collect()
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
