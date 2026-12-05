"""Regex-based security event detection and severity classification."""

from dataclasses import asdict, dataclass
import re
from typing import Dict, List, Optional


@dataclass
class DetectionRule:
    """Represents a single regex detection signature."""

    rule_id: str
    name: str
    severity: str
    pattern: re.Pattern[str]
    description: str


@dataclass
class SecurityEvent:
    """Structured representation of a matched security anomaly."""

    rule_id: str
    event_name: str
    severity: str
    source_file: str
    line_number: int
    source_ip: Optional[str]
    username: Optional[str]
    raw_log: str

    def to_dict(self) -> Dict[str, object]:
        """Convert event dataclass to a serializable dictionary."""
        return asdict(self)


DEFAULT_RULES: List[DetectionRule] = [
    DetectionRule(
        rule_id="SEC-001",
        name="Failed SSH Login Attempt",
        severity="MEDIUM",
        pattern=re.compile(
            r"Failed password for (?:invalid user )?(?P<user>\S+) "
            r"from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})",
            re.IGNORECASE,
        ),
        description="Detects failed SSH password authentication attempts.",
    ),
    DetectionRule(
        rule_id="SEC-002",
        name="Root Login Attempt",
        severity="HIGH",
        pattern=re.compile(
            r"(?:Failed|Accepted) password for (?P<user>root) "
            r"from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})",
            re.IGNORECASE,
        ),
        description="Detects direct SSH authentication attempts targeting root.",
    ),
    DetectionRule(
        rule_id="SEC-003",
        name="Sudo Privilege Escalation / Unauthorized Sudo",
        severity="HIGH",
        pattern=re.compile(
            r"sudo:\s+(?P<user>\S+)\s+:.*(?:COMMAND=(?P<cmd>.+)|user NOT in sudoers)",
            re.IGNORECASE,
        ),
        description="Detects sudo command execution or unauthorized sudo attempts.",
    ),
    DetectionRule(
        rule_id="SEC-004",
        name="Unauthorized Configuration or Account Modification",
        severity="CRITICAL",
        pattern=re.compile(
            r"(?:useradd|usermod|userdel|passwd|visudo|chmod\s+777|"
            r"modified\s+/etc/(?:passwd|shadow|sudoers|ssh/sshd_config))",
            re.IGNORECASE,
        ),
        description="Detects critical system account or configuration modifications.",
    ),
    DetectionRule(
        rule_id="SEC-005",
        name="Brute-Force / Invalid User Enumeration",
        severity="HIGH",
        pattern=re.compile(
            r"Invalid user (?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})",
            re.IGNORECASE,
        ),
        description="Detects repeated probing with non-existent usernames.",
    ),
]


def analyze_line(
    line: str,
    source_file: str,
    line_number: int,
    rules: Optional[List[DetectionRule]] = None,
) -> List[SecurityEvent]:
    """Evaluate a single log line against all active detection rules.

    Args:
        line: Raw log entry text.
        source_file: Name or path of the log file being analyzed.
        line_number: 1-based line index in the source file.
        rules: Optional custom rule list; defaults to DEFAULT_RULES.

    Returns:
        List of SecurityEvent objects matched on this line.
    """
    active_rules = rules if rules is not None else DEFAULT_RULES
    matches: List[SecurityEvent] = []

    for rule in active_rules:
        match = rule.pattern.search(line)
        if match:
            groups = match.groupdict()
            matches.append(
                SecurityEvent(
                    rule_id=rule.rule_id,
                    event_name=rule.name,
                    severity=rule.severity,
                    source_file=source_file,
                    line_number=line_number,
                    source_ip=groups.get("ip"),
                    username=groups.get("user"),
                    raw_log=line,
                )
            )
    return matches


def detect_brute_force_ips(
    events: List[SecurityEvent], threshold: int = 3
) -> Dict[str, int]:
    """Identify IP addresses exceeding a failed-login threshold.

    Args:
        events: List of detected SecurityEvent items.
        threshold: Minimum failed attempts to flag as brute force.

    Returns:
        Dictionary mapping offending IP addresses to failure counts.
    """
    ip_counts: Dict[str, int] = {}
    for event in events:
        if event.rule_id in {"SEC-001", "SEC-002", "SEC-005"} and event.source_ip:
            ip_counts[event.source_ip] = ip_counts.get(event.source_ip, 0) + 1

    return {ip: count for ip, count in ip_counts.items() if count >= threshold}