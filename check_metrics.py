#!/usr/bin/env python3
"""Validate the local Fail2ban metrics file, without invoking Fail2ban."""
import argparse
import re
import sys
import time
from pathlib import Path


def check(path, max_age, now=None):
    now = time.time() if now is None else now
    # Open once so a concurrent atomic replacement cannot mix stat and data.
    with path.open('r', encoding='utf-8') as f:
        import os
        age = now - os.fstat(f.fileno()).st_mtime
        if age < -5 or age > max_age:
            raise ValueError(f'Metric file age invalid: {age:.1f} s')
        data = f.read(65537)
    if len(data.encode('utf-8')) > 65536:
        raise ValueError('Metric file exceeds experimental Beszel 64 KiB limit')
    if not re.search(r'^fail2ban_collection_success 1$', data, re.M):
        raise ValueError('Collector did not report success')
    count = re.search(r'^fail2ban_jails (\d+)$', data, re.M)
    total = re.search(r'^fail2ban_active_bans (\d+)$', data, re.M)
    if count is None or total is None:
        raise ValueError('Missing global metrics')
    fields = ['fail2ban_currently_banned', 'fail2ban_currently_failed',
              'fail2ban_banned_total', 'fail2ban_failed_total']
    labels = None
    for name in fields:
        pairs = re.findall(r'^' + name + r'\{jail="((?:\\.|[^"\\])*)"\} (\d+)$', data, re.M)
        seen = {key for key, _ in pairs}
        if len(pairs) != int(count[1]) or len(seen) != len(pairs) or (labels is not None and seen != labels):
            raise ValueError(f'Inconsistent jail series: {name}')
        labels = seen
        if name == fields[0] and sum(int(v) for _, v in pairs) != int(total[1]):
            raise ValueError('Active ban sum does not match jail values')
    return age, int(count[1]), int(total[1])


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--path', type=Path, default=Path('/var/lib/beszel-fail2ban/metrics.prom'))
    p.add_argument('--max-age', type=int, default=90)
    a = p.parse_args()
    try:
        age, jails, bans = check(a.path, a.max_age)
    except (OSError, ValueError) as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        return 1
    print(f'OK: {age:.1f}s old; {jails} jails; {bans} active bans (not unique IPs)')
    return 0


if __name__ == '__main__':
    sys.exit(main())
