"""Main CLI entry point for the Automated Log Monitoring and Alerting System."""

import argparse
import logging
from pathlib import Path
import sys
from typing import List

from alert_manager import dispatch_alerts
from log_ingestor import read_log_lines, tail_log_file
from pattern_detector import SecurityEvent, analyze_line, detect_brute_force_ips
from report_generator import generate_reports

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)


def scan_files(file_paths: List[str]) -> List[SecurityEvent]:
    """Scan one or more log files in batch mode and return all security events."""
    all_events: List[SecurityEvent] = []
    for file_path in file_paths:
        try:
            lines = read_log_lines(file_path)
            logging.info("Loaded %d non-empty lines from %s", len(lines), file_path)
            for idx, line in enumerate(lines, start=1):
                all_events.extend(analyze_line(line, file_path, idx))
        except (FileNotFoundError, PermissionError, ValueError) as exc:
            logging.error("Skipping %s: %s", file_path, exc)
    return all_events


def parse_args() -> argparse.Namespace:
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        description="CYB 333 Automated Log Monitoring and Alerting System"
    )
    parser.add_argument(
        "-f",
        "--files",
        nargs="+",
        required=True,
        help="One or more log file paths to analyze (e.g., sample_logs/auth.log).",
    )
    parser.add_argument(
        "-o",
        "--output-dir",
        default="reports",
        help="Directory to save JSON and Markdown reports (default: reports).",
    )
    parser.add_argument(
        "-t",
        "--threshold",
        type=int,
        default=3,
        help="Failed login threshold to flag brute-force IPs (default: 3).",
    )
    parser.add_argument(
        "--live",
        action="store_true",
        help="Monitor a single log file continuously in real time.",
    )
    return parser.parse_args()


def main() -> int:
    """Execute log monitoring workflow."""
    args = parse_args()

    if args.live:
        target = args.files[0]
        logging.info("Starting live log monitoring on %s (Ctrl+C to stop)...", target)
        live_events: List[SecurityEvent] = []
        try:
            for line_num, line in enumerate(tail_log_file(target), start=1):
                matches = analyze_line(line, target, line_num)
                if matches:
                    live_events.extend(matches)
                    dispatch_alerts(matches, {}, min_severity="MEDIUM")
        except KeyboardInterrupt:
            logging.info("Live monitoring stopped by user.")
            if live_events:
                bf_ips = detect_brute_force_ips(live_events, args.threshold)
                paths = generate_reports(live_events, bf_ips, args.output_dir)
                logging.info("Saved session reports: %s", paths)
        except FileNotFoundError as exc:
            logging.error("%s", exc)
            return 1
        return 0

    events = scan_files(args.files)
    brute_force_ips = detect_brute_force_ips(events, threshold=args.threshold)
    report_paths = generate_reports(events, brute_force_ips, output_dir=args.output_dir)
    dispatch_alerts(events, brute_force_ips, min_severity="HIGH")

    print(f"\n[DONE] JSON Report:     {Path(report_paths['json'])}")
    print(f"[DONE] Markdown Report: {Path(report_paths['markdown'])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())