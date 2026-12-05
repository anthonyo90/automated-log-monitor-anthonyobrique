"""Report generation module outputting JSON and Markdown summaries."""

from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Dict, List

from pattern_detector import SecurityEvent


def generate_reports(
    events: List[SecurityEvent],
    brute_force_ips: Dict[str, int],
    output_dir: str = "reports",
) -> Dict[str, str]:
    """Generate both JSON and Markdown summary reports from detected events.

    Args:
        events: List of matched SecurityEvent objects.
        brute_force_ips: Dictionary of IPs exceeding brute-force threshold.
        output_dir: Directory where report files will be saved.

    Returns:
        Dictionary with paths to generated 'json' and 'markdown' files.
    """
    out_path = Path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    generated_at = datetime.now(timezone.utc).isoformat()
    severity_counts = dict(Counter(event.severity for event in events))

    report_payload = {
        "generated_at_utc": generated_at,
        "total_events": len(events),
        "severity_summary": severity_counts,
        "brute_force_suspects": brute_force_ips,
        "events": [event.to_dict() for event in events],
    }

    json_file = out_path / f"security_report_{timestamp}.json"
    md_file = out_path / f"security_report_{timestamp}.md"

    with json_file.open("w", encoding="utf-8") as jf:
        json.dump(report_payload, jf, indent=4)

    md_lines = [
        "# Automated Security Log Monitoring Report",
        f"- **Generated (UTC):** {generated_at}",
        f"- **Total Anomalies Detected:** {len(events)}",
        "",
        "## Severity Breakdown",
        f"- **CRITICAL:** {severity_counts.get('CRITICAL', 0)}",
        f"- **HIGH:** {severity_counts.get('HIGH', 0)}",
        f"- **MEDIUM:** {severity_counts.get('MEDIUM', 0)}",
        f"- **LOW:** {severity_counts.get('LOW', 0)}",
        "",
        "## Brute-Force IP Suspects",
    ]

    if brute_force_ips:
        for ip, count in brute_force_ips.items():
            md_lines.append(f"- `{ip}`: {count} failed authentication attempts")
    else:
        md_lines.append("- None detected above threshold.")

    md_lines.extend(
        [
            "",
            "## Detailed Event Log",
            "| Rule ID | Severity | Event | Source File | Line | IP Address | User |",
            "| :--- | :--- | :--- | :--- | :---: | :--- | :--- |",
        ]
    )

    if events:
        for ev in events:
            md_lines.append(
                f"| {ev.rule_id} | {ev.severity} | {ev.event_name} | "
                f"{Path(ev.source_file).name} | {ev.line_number} | "
                f"{ev.source_ip or 'N/A'} | {ev.username or 'N/A'} |"
            )
    else:
        md_lines.append("| - | - | No security anomalies detected | - | - | - | - |")

    with md_file.open("w", encoding="utf-8") as mf:
        mf.write("\n".join(md_lines) + "\n")

    return {"json": str(json_file), "markdown": str(md_file)}