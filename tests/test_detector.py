import unittest
from logsentinel.blocklist import export_ufw_commands, export_windows_netsh
from logsentinel.detector import detect_anomalies, top_offenders
from logsentinel.models import LogEvent


class DetectorTest(unittest.TestCase):
    def test_ssh_bruteforce_and_exports(self):
        evs = [LogEvent("ssh", "failed_password", "203.0.113.10", "root", "raw") for _ in range(6)]
        alerts = detect_anomalies(evs, ssh_threshold=5)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].rule, "LS-SSH-BRUTE")
        self.assertIn("ufw deny from 203.0.113.10", export_ufw_commands(alerts))
        self.assertIn("remoteip=203.0.113.10", export_windows_netsh(alerts))
        self.assertEqual(top_offenders(evs, 1), [("203.0.113.10", 6)])


if __name__ == "__main__":
    unittest.main()
