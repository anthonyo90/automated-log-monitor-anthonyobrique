# Automated Log Monitoring and Alerting System

A modular Python security tool built for **CYB 333** that ingests system and authentication logs, detects suspicious activity patterns, generates structured security reports, and dispatches alerts.

## Project Structure

- `main.py` — Command-line entry point and workflow orchestrator
- `log_ingestor.py` — Parses and normalizes log entries from target files
- `pattern_detector.py` — Identifies brute-force attempts, unauthorized access, and anomalous events
- `report_generator.py` — Exports scan findings into JSON and Markdown reports
- `alert_manager.py` — Handles alert thresholds and notification formatting
- `sample logs/` — Sample `auth.log` and `syslog` files for testing
- `tests/test_monitor.py` — Automated unit tests

## Usage

### Run a Batch Log Scan
```bash
python main.py -f "sample logs/auth.log" "sample logs/syslog"

python -m unittest discover -s tests

