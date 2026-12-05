"""Log ingestion module for batch reading and real-time file tailing."""

from pathlib import Path
import time
from typing import Generator, List


def read_log_lines(file_path: str) -> List[str]:
    """Read all lines from a log file safely with UTF-8 fallback.

    Args:
        file_path: Path to the target log file.

    Returns:
        A list of stripped log lines.

    Raises:
        FileNotFoundError: If the log file does not exist.
        PermissionError: If read permissions are denied.
    """
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"Log file not found: {file_path}")
    if not path.is_file():
        raise ValueError(f"Path is not a valid file: {file_path}")

    with path.open("r", encoding="utf-8", errors="replace") as log_file:
        return [line.rstrip("\r\n") for line in log_file if line.strip()]


def tail_log_file(
    file_path: str,
    poll_interval: float = 0.5,
    max_iterations: int | None = None,
) -> Generator[str, None, None]:
    """Continuously yield new lines appended to a log file (live monitoring).

    Args:
        file_path: Path to the log file to monitor.
        poll_interval: Seconds to wait between checks for new lines.
        max_iterations: Optional loop limit for controlled testing.

    Yields:
        Newly appended non-empty log lines.
    """
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"Log file not found: {file_path}")

    iterations = 0
    with path.open("r", encoding="utf-8", errors="replace") as log_file:
        log_file.seek(0, 2)  # Jump to end of file
        while max_iterations is None or iterations < max_iterations:
            line = log_file.readline()
            if line:
                cleaned = line.rstrip("\r\n")
                if cleaned.strip():
                    yield cleaned
            else:
                time.sleep(poll_interval)
                iterations += 1