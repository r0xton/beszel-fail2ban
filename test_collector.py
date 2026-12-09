import contextlib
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


class CollectorTests(unittest.TestCase):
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

    def test_series_key(self):
        self.assertEqual(c.series_key('m', 'a-b..c'), 'm_a_b_c')
        self.assertEqual(c.series_key('m', '--'), 'm')

    def test_escaping(self):
        self.assertEqual(c.label('a"b\\c\n'), 'a\\"b\\\\c\\n')


if __name__ == '__main__':
    unittest.main()
