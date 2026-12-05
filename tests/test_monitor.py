"""Unit tests for the Automated Log Monitoring and Alerting System."""

from pathlib import Path
import tempfile
import unittest

from log_ingestor import read_log_lines
from pattern_detector import analyze_line, detect_brute_force_ips
from report_generator import generate_reports


class TestLogMonitor(unittest.TestCase):
    """Test suite covering normal detection and edge cases."""

    def test_missing_file_raises_error(self) -> None:
        with self.assertRaises(FileNotFoundError):
            read_log_lines("non_existent_file.log")

    def test_empty_and_malformed_lines(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            log_path = Path(tmp_dir) / "empty_malformed.log"
            log_path.write_text("\n   \nCORRUPT_ENTRY_###_%%%_000\n", encoding="utf-8")
            lines = read_log_lines(str(log_path))
            self.assertEqual(len(lines), 1)
            events = analyze_line(lines[0], str(log_path), 1)
            self.assertEqual(events, [])

    def test_brute_force_and_report_generation(self) -> None:
        sample_lines = [
            "Dec 3 10:12:01 host sshd[1]: Failed password for root from 203.0.113.5 port 22 ssh2",
            "Dec 3 10:12:02 host sshd[1]: Failed password for root from 203.0.113.5 port 22 ssh2",
            "Dec 3 10:12:03 host sshd[1]: Failed password for root from 203.0.113.5 port 22 ssh2",
        ]
        events = []
        for idx, line in enumerate(sample_lines, start=1):
            events.extend(analyze_line(line, "auth.log", idx))

        bf_ips = detect_brute_force_ips(events, threshold=3)
        self.assertEqual(bf_ips, {"203.0.113.5": 6})

        with tempfile.TemporaryDirectory() as out_dir:
            paths = generate_reports(events, bf_ips, output_dir=out_dir)
            self.assertTrue(Path(paths["json"]).exists())
            self.assertTrue(Path(paths["markdown"]).exists())


if __name__ == "__main__":
    unittest.main()