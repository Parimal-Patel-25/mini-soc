
import re
from datetime import datetime
from pathlib import Path
from typing import Iterator


AUTH_LOG_PATH = Path("/var/log/auth.log")

AUTH_LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\S+)\s+"
    r"(?P<hostname>\S+)\s+"
    r"(?P<process>[\w./@()-]+)"
    r"(?:\[(?P<pid>\d+)\])?:\s*"
    r"(?P<message>.*)$"
)


def parse_auth_line(line: str) -> dict | None:
    """Parse one authentication log line into a normalized event."""

    match = AUTH_LOG_PATTERN.match(line.strip())

    if not match:
        return None

    data = match.groupdict()

    try:
        timestamp = datetime.fromisoformat(data["timestamp"])
    except ValueError:
        timestamp = None

    return {
        "timestamp": timestamp.isoformat() if timestamp else data["timestamp"],
        "source": "auth.log",
        "hostname": data["hostname"],
        "process": data["process"],
        "pid": int(data["pid"]) if data["pid"] else None,
        "message": data["message"],
        "raw": line.rstrip("\n"),
    }


def collect_auth_events(
    log_path: Path = AUTH_LOG_PATH,
) -> Iterator[dict]:
    """Read authentication logs and yield normalized events."""

    with log_path.open("r", encoding="utf-8", errors="replace") as log_file:
        for line in log_file:
            event = parse_auth_line(line)

            if event is not None:
                yield event
