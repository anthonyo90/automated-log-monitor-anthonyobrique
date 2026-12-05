"""Alerting module for terminal warnings and optional webhook delivery."""

import json
import logging
import os
from typing import Dict, List
import urllib.error
import urllib.request

from pattern_detector import SecurityEvent

logger = logging.getLogger(__name__)


def dispatch_alerts(
    events: List[SecurityEvent],
    brute_force_ips: Dict[str, int],
    min_severity: str = "HIGH",
) -> int:
    """Send console alerts (and optional webhook alert) for qualifying events.

    Reads optional ALERT_WEBHOOK_URL from environment variables so secrets are
    never hardcoded in source control.

    Args:
        events: Detected security events.
        brute_force_ips: Map of suspected brute-force source IPs.
        min_severity: Minimum severity level ('MEDIUM', 'HIGH', 'CRITICAL').

    Returns:
        Count of alerts triggered.
    """
    severity_rank = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
    threshold_rank = severity_rank.get(min_severity.upper(), 3)

    alert_events = [
        ev for ev in events if severity_rank.get(ev.severity, 0) >= threshold_rank
    ]

    if not alert_events and not brute_force_ips:
        print("[INFO] No high-priority alerts triggered.")
        return 0

    print("\n" + "=" * 60)
    print(f"[SECURITY ALERT] {len(alert_events)} high-priority event(s) detected!")
    print("=" * 60)

    for ev in alert_events:
        print(
            f"[{ev.severity}] ({ev.rule_id}) {ev.event_name} | "
            f"File: {ev.source_file}:{ev.line_number} | "
            f"IP: {ev.source_ip or 'N/A'} | User: {ev.username or 'N/A'}"
        )

    for ip, count in brute_force_ips.items():
        print(
            f"[ALERT - BRUTE FORCE] IP {ip} recorded {count} failed login attempts."
        )

    webhook_url = os.getenv("ALERT_WEBHOOK_URL", "").strip()
    if webhook_url:
        _send_webhook_notification(webhook_url, alert_events, brute_force_ips)

    return len(alert_events) + len(brute_force_ips)


def _send_webhook_notification(
    webhook_url: str,
    alert_events: List[SecurityEvent],
    brute_force_ips: Dict[str, int],
) -> None:
    """Post a JSON alert summary to an external webhook endpoint safely."""
    payload = json.dumps(
        {
            "text": (
                f"CYB 333 Security Alert: {len(alert_events)} critical/high events "
                f"and {len(brute_force_ips)} brute-force IP(s) detected."
            ),
            "brute_force_ips": brute_force_ips,
        }
    ).encode("utf-8")

    req = urllib.request.Request(
        webhook_url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            logger.info("Webhook alert delivered (HTTP %s).", resp.status)
    except urllib.error.URLError as exc:
        logger.warning("Webhook alert delivery failed: %s", exc)