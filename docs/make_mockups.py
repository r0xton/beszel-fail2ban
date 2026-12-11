#!/usr/bin/env python3
"""Generate the README mockups docs/mockup.en.svg and docs/mockup.de.svg.

The mockups imitate the custom metric charts of Beszel PR #2562 (line charts with
title, description and legend only). Titles, descriptions and legend names match
what `beszel-fail2ban.py --agent-config` generates (German); the English version
translates them. Sample data is random but consistent: countries sum to unique IPs,
sshd + proxmox = unique IPs, active bans = unique IPs + recidive.

Usage: python3 docs/make_mockups.py   (from the repository root or anywhere)
Changing the image content? Rename the files, GitHub caches images by path.
"""
import random
from pathlib import Path

TEXT = {
    'de': {
        'countries': ['China', 'Vereinigte Staaten', 'Russland', 'Niederlande', 'Deutschland', 'Brasilien'],
        'charts': [
            ('Fail2ban – Aktive Sperren je Jail', 'Aktuell gesperrte Adressen'),
            ('Fail2ban – Gesperrte IPs nach Land',
             'Eindeutige aktiv gesperrte IPs, Top 10 Länder. IP Geolocation by DB-IP (CC BY 4.0)'),
            ('Fail2ban Übersicht', 'Aktive Jails, Summe der Sperren aller Jails und eindeutig gesperrte IPs'),
            ('Fail2ban – Neue Sperren je Jail', 'Zuwachs zwischen zwei Abfragen'),
        ],
        'overview': ['Aktive Jails', 'Aktive Sperren', 'Gesperrte IPs (eindeutig)'],
    },
    'en': {
        'countries': ['China', 'United States', 'Russia', 'Netherlands', 'Germany', 'Brazil'],
        'charts': [
            ('Fail2ban – Active bans by jail', 'Currently banned addresses'),
            ('Fail2ban – Banned IPs by country',
             'Unique actively banned IPs, top 10 countries. IP Geolocation by DB-IP (CC BY 4.0)'),
            ('Fail2ban overview', 'Active jails, total bans across all jails and unique banned IPs'),
            ('Fail2ban – New bans by jail', 'Increase between two queries'),
        ],
        'overview': ['Active jails', 'Active bans', 'Banned IPs (unique)'],
    },
}
N = 145  # 12 hours of 5-minute points
COLORS = ['#4f8ef7', '#e5534b', '#e8a03c', '#4cc9c0', '#a96ee8', '#5fbf6a']
W, H, CW, CH, GAP = 1400, 780, 677, 362, 16


def sample_data(seed=11):
    rnd = random.Random(seed)

    def walk(start, lo, hi, p=0.25, up=0.5):
        v = [start]
        for _ in range(N - 1):
            x = v[-1]
            if rnd.random() < p:
                x += 1 if rnd.random() < up else -1
            v.append(min(hi, max(lo, x)))
        return v

    countries = [walk(17, 12, 24, .3, .55), walk(9, 6, 13), walk(7, 4, 10),
                 walk(4, 2, 7), walk(3, 1, 5), walk(2, 1, 4)]
    unique = [sum(c[i] for c in countries) for i in range(N)]
    proxmox = [min(u - 5, x) for u, x in zip(unique, walk(4, 2, 7))]
    sshd = [u - p for u, p in zip(unique, proxmox)]
    recidive = [min(s, x) for s, x in zip(sshd, walk(8, 5, 12, .15))]
    active = [u + r for u, r in zip(unique, recidive)]

    def increase(v):
        return [0] + [max(0, v[i] - v[i - 1]) for i in range(1, N)]

    return {'countries': countries, 'unique': unique, 'active': active, 'jails': [3] * N,
            'sshd': sshd, 'recidive': recidive, 'proxmox': proxmox,
            'new': [increase(sshd), increase(recidive), increase(proxmox)]}


def step_for(maximum):
    for s in (1, 2, 4, 5, 10, 15, 20, 25, 50, 100):
        if maximum / s <= 4:
            return s
    return 200


def render(lang, d):
    t = TEXT[lang]
    jails = [('sshd', d['sshd']), ('recidive', d['recidive']), ('proxmox', d['proxmox'])]
    series = [
        jails,
        list(zip(t['countries'], d['countries'])),
        list(zip(t['overview'], (d['jails'], d['active'], d['unique']))),
        [(name, v) for (name, _), v in zip(jails, d['new'])],
    ]
    o = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" '
         'font-family="-apple-system,Segoe UI,Helvetica,Arial,sans-serif">',
         f'<rect width="{W}" height="{H}" rx="14" fill="#18181a"/>']
    for k, ((title, desc), lines) in enumerate(zip(t['charts'], series)):
        x0, y0 = GAP + (k % 2) * (CW + GAP), GAP + (k // 2) * (CH + GAP)
        o.append(f'<rect x="{x0}" y="{y0}" width="{CW}" height="{CH}" rx="12" fill="#1f2023" stroke="#333539"/>')
        o.append(f'<text x="{x0 + 24}" y="{y0 + 42}" fill="#f4f4f5" font-size="23" font-weight="700" '
                 f'letter-spacing="-.3">{title}</text>')
        o.append(f'<text x="{x0 + 24}" y="{y0 + 66}" fill="#c4c4c8" font-size="13.5">{desc}</text>')
        mx = max(max(v) for _, v in lines)
        st = step_for(mx)
        top = st * (int(mx / st) + 1)
        px0, px1, py0, py1 = x0 + 64, x0 + CW - 24, y0 + 98, y0 + CH - 86
        for tick in range(0, top + 1, st):
            y = py1 - (py1 - py0) * tick / top
            o.append(f'<line x1="{px0}" x2="{px1}" y1="{y:.1f}" y2="{y:.1f}" stroke="#36383c"/>')
            o.append(f'<text x="{px0 - 12}" y="{y + 4:.1f}" fill="#c4c4c8" font-size="12" '
                     f'text-anchor="end">{tick}</text>')
        for hour in range(8, 20, 2):
            x = px0 + (px1 - px0) * (hour - 7.5) / 12
            o.append(f'<line x1="{x:.1f}" x2="{x:.1f}" y1="{py1}" y2="{py1 + 5}" stroke="#55585e"/>')
            o.append(f'<text x="{x:.1f}" y="{py1 + 21}" fill="#c4c4c8" font-size="12" '
                     f'text-anchor="middle">{hour:02d}:00</text>')
        for j, (_, v) in enumerate(lines):
            pts = ' '.join(f'{px0 + (px1 - px0) * i / (N - 1):.1f},{py1 - (py1 - py0) * val / top:.1f}'
                           for i, val in enumerate(v))
            o.append(f'<polyline points="{pts}" fill="none" stroke="{COLORS[j]}" stroke-width="1.6" '
                     'stroke-linejoin="round"/>')
        widths = [len(name) * 6.6 + 30 for name, _ in lines]
        lx, ly = x0 + CW / 2 - sum(widths) / 2, py1 + 52
        for j, (name, _) in enumerate(lines):
            o.append(f'<rect x="{lx:.1f}" y="{ly - 9}" width="9" height="9" rx="1.5" fill="{COLORS[j]}"/>')
            o.append(f'<text x="{lx + 15:.1f}" y="{ly}" fill="#e4e4e7" font-size="12">{name}</text>')
            lx += widths[j]
    o.append('</svg>')
    return '\n'.join(o) + '\n'


def main():
    data = sample_data()
    out = Path(__file__).resolve().parent
    for lang in TEXT:
        (out / f'mockup.{lang}.svg').write_text(render(lang, data), encoding='utf-8')
        print(f'wrote {out / f"mockup.{lang}.svg"}')


if __name__ == '__main__':
    main()
