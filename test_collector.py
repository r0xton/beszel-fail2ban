import contextlib
import datetime
import gzip
import importlib.util
import io
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('collector', Path(__file__).with_name('beszel-fail2ban.py'))
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)
REAL_EXTERNAL_EVENTS = c.external_events


def jail(banned, failed, total_banned, total_failed):
    return f'''Status for the jail: test
|- Filter
|  |- Currently failed: {failed}
|  `- Total failed: {total_failed}
`- Actions
   |- Currently banned: {banned}
   |- Total banned: {total_banned}
   `- Banned IP list: 192.0.2.2
'''


class FakeReader:
    DB = {'192.0.2.2': 'CN', '192.0.2.3': 'CN', '198.51.100.1': 'US', '203.0.113.9': 'RU'}

    def get(self, ip):
        code = self.DB.get(ip)
        return {'country': {'iso_code': code, 'names': {'de': code + '-de'}}} if code else None

    def __iter__(self):
        return iter([(None, self.get(ip)) for ip in self.DB] + [(None, None)])

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def jail_ips(*ips):
    return jail(len(ips), 0, len(ips), 0).replace('Banned IP list: 192.0.2.2', 'Banned IP list:\t' + ' '.join(ips))


class CollectorTests(unittest.TestCase):
    def setUp(self):
        patcher = patch.object(c, 'open_geoip', return_value=None)
        self.open_geoip = patcher.start()
        self.addCleanup(patcher.stop)
        # Never read the real log of the machine running the tests.
        events = patch.object(c, 'external_events', return_value=[])
        self.addCleanup(events.stop)
        events.start()

    def test_geo_counts_distinct_ips(self):
        self.open_geoip.return_value = FakeReader()
        out_a = jail_ips('192.0.2.2', '192.0.2.3', '10.0.0.1')
        out_b = jail_ips('192.0.2.2', '198.51.100.1', 'not-an-ip')
        with patch.object(c, 'status', side_effect=['Jail list: a, b', out_a, out_b]):
            output = c.collect()
        self.assertIn('fail2ban_banned_ips 4\n', output)
        self.assertIn('fail2ban_geoip_available 1\n', output)
        self.assertIn('fail2ban_banned_ips_by_country{country="CN"} 2\n', output)
        self.assertIn('fail2ban_banned_ips_by_country{country="US"} 1\n', output)
        self.assertIn('fail2ban_banned_ips_by_country{country="unknown"} 1\n', output)
        for ip in ('192.0.2.2', '10.0.0.1', '198.51.100.1'):
            self.assertNotIn(ip, output)

    def test_geo_unavailable(self):
        with patch.object(c, 'status', side_effect=['Jail list: a', jail_ips('192.0.2.2')]):
            output = c.collect()
        self.assertIn('fail2ban_geoip_available 0\n', output)
        self.assertIn('fail2ban_banned_ips 1\n', output)
        self.assertNotIn('by_country', output)

    def test_geo_top_and_other(self):
        reader = FakeReader()
        counts = c.country_counts(['192.0.2.2', '192.0.2.3', '198.51.100.1', '203.0.113.9', '10.1.1.1'], reader, top=1)
        self.assertEqual(counts, {'CN': 2, 'other': 2, 'unknown': 1})

    def test_country_names(self):
        self.open_geoip.return_value = FakeReader()
        self.assertEqual(c.country_names(), {'CN': 'CN-de', 'US': 'US-de', 'RU': 'RU-de'})

    def test_agent_config_countries(self):
        cfg = c.agent_config(['sshd'], countries={'CN': 'China'})
        self.assertIn('"fail2ban_banned_ips_by_country_CN": "China"', cfg)
        self.assertIn('"fail2ban_banned_ips_by_country_other": "Andere Länder"', cfg)
        self.assertIn('fail2ban_geoip_available: "GeoIP-Datenbank"', cfg)

    def test_two_jails(self):
        with patch.object(c, 'status', side_effect=['Jail list:\tsshd, nginx\n', jail(2, 1, 15, 20), jail(3, 5, 25, 50)]):
            output = c.collect()
        self.assertIn('fail2ban_jails 2\n', output)
        self.assertIn('fail2ban_active_bans 5\n', output)
        self.assertIn('fail2ban_banned_total{jail="sshd"} 25', output)
        self.assertNotIn('192.0.2.2', output)

    def test_no_jails(self):
        with patch.object(c, 'status', return_value='Jail list:\t\n'):
            output = c.collect()
        self.assertIn('fail2ban_jails 0\n', output)
        self.assertIn('fail2ban_active_bans 0\n', output)

    def test_malformed(self):
        with patch.object(c, 'status', side_effect=['Jail list: sshd', 'Currently banned: 0']):
            with self.assertRaises(ValueError):
                c.collect()

    def test_failure_overwrites_old_counts(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/'metrics.prom'
            path.write_text('fail2ban_active_bans 15\n')
            with patch.object(c, 'status', side_effect=subprocess.TimeoutExpired('fail2ban-client', 5)), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(c.main(['--output', str(path)]), 1)
            self.assertIn('fail2ban_collection_success 0\n', path.read_text())
            self.assertNotIn('fail2ban_active_bans', path.read_text())

    def test_atomic_publish(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/'metrics.prom'
            c.publish(path, 'old\n')
            inode = path.stat().st_ino
            c.publish(path, 'new\n')
            self.assertEqual(path.read_text(), 'new\n')
            self.assertNotEqual(path.stat().st_ino, inode)
            self.assertEqual(path.stat().st_mode & 0o777, 0o644)
            self.assertEqual(list(Path(d).iterdir()), [path])

    def test_argument_like_jail_rejected(self):
        with patch.object(c, 'status', return_value='Jail list: --help') as mocked:
            with self.assertRaises(ValueError):
                c.collect()
            self.assertEqual(mocked.call_count, 1)

    def test_agent_config(self):
        cfg = c.agent_config(['arcane-web', 'sshd'], '/m.prom')
        self.assertIn('"fail2ban_currently_banned_arcane_web": "arcane-web"', cfg)
        self.assertIn('"fail2ban_failed_total_sshd": "sshd"', cfg)
        self.assertIn('fail2ban_active_bans: "Aktive Sperren"', cfg)
        self.assertEqual(cfg.count('path: "/m.prom"'), len(c.CHARTS))
        self.assertEqual(cfg.count('counters: delta'), 2)
        self.assertIn('Fail2ban Übersicht', cfg)
        self.assertNotIn('\t', cfg)

    def test_agent_config_cli(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/'config.yml'
            with patch.object(c, 'status', return_value='Jail list:\tsshd, my jail\n'):
                self.assertEqual(c.main(['--agent-config', str(path)]), 0)
            text = path.read_text()
            self.assertIn('"fail2ban_currently_failed_my_jail": "my jail"', text)
            self.assertEqual(path.stat().st_mode & 0o777, 0o644)

    def test_external_events(self):
        now = datetime.datetime(2026, 12, 29, 12, 0, 0).timestamp()
        line = '{} fail2ban.{}        [1]: {}  [{}] {} {}\n'
        def ban(day, jail, ip, what='Ban'):
            return line.format(f'2026-12-{day} 11:00:00,123', 'actions', 'NOTICE', jail, what, ip)
        def found(day, jail, ip):
            return line.format(f'2026-12-{day} 11:00:00,123', 'filter', 'INFO', jail, 'Found', ip + ' - 2026-12-29 11:00:00')
        with tempfile.TemporaryDirectory() as d:
            log = Path(d)/'fail2ban.log'
            log.write_text(ban(29, 'web', '8.8.8.8') + ban(29, 'web', '8.8.8.8', 'Restore Ban')
                           + ban(29, 'recidive', '8.8.8.8') + ban(29, 'sshd', '192.168.1.5')
                           + ban(29, 'web', '203.0.113.5') + found(29, 'web', '9.9.9.9') + 'garbage\n')
            Path(d, 'fail2ban.log.1').write_text(found(25, 'web', '9.9.9.9'))
            with gzip.open(Path(d, 'fail2ban.log.2.gz'), 'wt') as f:
                f.write(ban(10, 'web', '1.1.1.1'))
            Path(d, 'fail2ban.log.bak').write_text(ban(29, 'web', '1.1.1.1'))
            events = REAL_EXTERNAL_EVENTS(log, now)
            with self.assertRaises(OSError):
                REAL_EXTERNAL_EVENTS(Path(d)/'missing.log', now)
        out = '\n'.join(c.external_metrics(events, ['recidive', 'sshd', 'web']))
        for expected in ('bans{window="24h"} 1', 'bans{window="7d"} 1', 'bans{window="30d"} 2',
                         'failures{window="24h"} 1', 'failures{window="7d"} 2',
                         'bans_by_jail{jail="web"} 1', 'bans_by_jail{jail="recidive"} 1', 'bans_by_jail{jail="sshd"} 0'):
            self.assertIn('fail2ban_external_' + expected, out)

    def test_agent_config_external(self):
        cfg = c.agent_config(['sshd'])
        self.assertIn('"fail2ban_external_bans_24h": "Sperren, 24 Stunden"', cfg)
        self.assertIn('"fail2ban_external_failures_by_jail_sshd": "sshd"', cfg)

    def test_series_key(self):
        self.assertEqual(c.series_key('m', 'a-b..c'), 'm_a_b_c')
        self.assertEqual(c.series_key('m', '--'), 'm')

    def test_escaping(self):
        self.assertEqual(c.label('a"b\\c\n'), 'a\\"b\\\\c\\n')


if __name__ == '__main__':
    unittest.main()
