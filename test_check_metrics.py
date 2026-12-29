import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from test_collector import c, jail
from check_metrics import check


class CheckTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / 'metrics.prom'
        events = patch.object(c, 'external_events', return_value=[])
        self.addCleanup(events.stop)
        events.start()
        with patch.object(c, 'status', side_effect=['Jail list: sshd', jail(2, 1, 5, 6)]):
            self.data = c.collect()
        self.path.write_text(self.data)

    def test_valid(self):
        self.assertEqual(check(self.path, 90)[1:], (1, 2))

    def test_stale(self):
        os.utime(self.path, (time.time()-100, time.time()-100))
        with self.assertRaisesRegex(ValueError, 'age'):
            check(self.path, 90)

    def test_failure(self):
        self.path.write_text('fail2ban_collection_success 0\n')
        with self.assertRaisesRegex(ValueError, 'success'):
            check(self.path, 90)

    def test_inconsistent(self):
        self.path.write_text(self.data.replace('fail2ban_active_bans 2', 'fail2ban_active_bans 3'))
        with self.assertRaisesRegex(ValueError, 'sum'):
            check(self.path, 90)

    def test_missing_jail(self):
        self.path.write_text(self.data.replace('fail2ban_banned_total{jail="sshd"} 5\n', ''))
        with self.assertRaisesRegex(ValueError, 'series'):
            check(self.path, 90)

    def test_zero_jails(self):
        with patch.object(c, 'status', return_value='Jail list: '):
            self.path.write_text(c.collect())
        self.assertEqual(check(self.path, 90)[1:], (0, 0))
