import unittest
from logsentinel.parsers.ssh_auth import parse_auth_lines
from logsentinel.parsers.web_access import parse_web_lines
from logsentinel.parsers.win_event import parse_windows_events


class ParsersTest(unittest.TestCase):
    def test_ssh_parser(self):
        lines = [
            "Dec 12 10:01:02 srv sshd[123]: Failed password for root from 203.0.113.5 port 52211 ssh2",
            "Dec 12 10:01:05 srv sshd[124]: Invalid user admin from 203.0.113.5 port 52212",
        ]
        evs = parse_auth_lines(lines)
        self.assertEqual(len(evs), 2)
        self.assertEqual(evs[0].ip, "203.0.113.5")

    def test_web_parser(self):
        lines = [
            '198.51.100.9 - - [12/Dec/2026:10:00:00 +0300] "GET /.env HTTP/1.1" 404 153',
            '198.51.100.9 - - [12/Dec/2026:10:00:01 +0300] "GET /wp-login.php HTTP/1.1" 404 153',
        ]
        evs = parse_web_lines(lines)
        self.assertEqual(len(evs), 2)
        self.assertEqual(evs[0].event_type, "suspicious_probe")

    def test_windows_4625_parser(self):
        lines = ["2026-12-12 EventID=4625 Account=Administrator SourceIP=192.0.2.44"]
        evs = parse_windows_events(lines)
        self.assertEqual(len(evs), 1)
        self.assertEqual(evs[0].user, "Administrator")


if __name__ == "__main__":
    unittest.main()
