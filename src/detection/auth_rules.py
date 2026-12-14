
import re
from collections import defaultdict
from datetime import datetime, timedelta


FAILED_AUTH_PATTERNS = [
    re.compile(r"failed password", re.IGNORECASE),
    re.compile(r"authentication failure", re.IGNORECASE),
    re.compile(r"failed login", re.IGNORECASE),
]

THRESHOLD = 5
TIME_WINDOW = timedelta(minutes=5)


def is_failed_authentication(message: str) -> bool:
    """Determine whether a log message represents failed authentication."""

    return any(
        pattern.search(message)
        for pattern in FAILED_AUTH_PATTERNS
    )


def detect_repeated_failed_logins(events: list[dict]) -> list[dict]:
    """Detect five or more failed authentication attempts within five minutes."""

    failed_events = [
        event for event in events
        if is_failed_authentication(event["message"])
    ]

    failed_events.sort(key=lambda event: event["timestamp"])

    grouped_events = defaultdict(list)

    for event in failed_events:
        message = event["message"]

        ip_match = re.search(
            r"(?:from\s+|rhost=)(\d{1,3}(?:\.\d{1,3}){3})",
            message,
            re.IGNORECASE,
        )

        user_match = re.search(
            r"(?:for (?:invalid user )?|user=)([\w.-]+)",
            message,
            re.IGNORECASE,
        )

        source = (
            ip_match.group(1)
            if ip_match
            else user_match.group(1)
            if user_match
            else "unknown"
        )

        grouped_events[source].append(event)

    alerts = []

    for source, source_events in grouped_events.items():
        for index, event in enumerate(source_events):
            start_time = datetime.fromisoformat(event["timestamp"])
            window_end = start_time + TIME_WINDOW

            matching_events = [
                candidate
                for candidate in source_events[index:]
                if datetime.fromisoformat(candidate["timestamp"]) <= window_end
            ]

            if len(matching_events) >= THRESHOLD:
                alerts.append({
                    "rule_name": "Multiple Failed Login Attempts",
                    "severity": "high",
                    "source": source,
                    "attempt_count": len(matching_events),
                    "first_seen": matching_events[0]["timestamp"],
                    "last_seen": matching_events[-1]["timestamp"],
                    "description": (
                        f"{len(matching_events)} failed authentication "
                        f"attempts detected for {source} within five minutes."
                    ),
                })
                break

    return alerts
