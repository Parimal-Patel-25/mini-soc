from src.detection.auth_rules import (
    is_failed_authentication,
    detect_repeated_failed_logins,
)


def make_event(timestamp, message):
    return {
        "timestamp": timestamp,
        "message": message,
    }


def test_identifies_failed_authentication():
    assert is_failed_authentication(
        "Failed password for testuser from 192.168.1.10"
    )


def test_ignores_successful_authentication():
    assert not is_failed_authentication(
        "Accepted password for testuser from 192.168.1.10"
    )


def test_detects_repeated_failed_logins():
    events = [
        make_event(
            f"2026-12-14T12:0{i}:00-06:00",
            "Failed password for testuser from 192.168.1.10",
        )
        for i in range(5)
    ]

    alerts = detect_repeated_failed_logins(events)

    assert len(alerts) == 1
    assert alerts[0]["severity"] == "high"
    assert alerts[0]["attempt_count"] == 5
    assert alerts[0]["source"] == "192.168.1.10"


def test_does_not_alert_below_threshold():
    events = [
        make_event(
            f"2026-12-14T12:0{i}:00-06:00",
            "Failed password for testuser from 192.168.1.10",
        )
        for i in range(4)
    ]

    alerts = detect_repeated_failed_logins(events)

    assert alerts == []


def test_does_not_alert_outside_time_window():
    events = [
        make_event(
            "2026-12-14T12:00:00-06:00",
            "Failed password for testuser from 192.168.1.10",
        ),
        make_event(
            "2026-12-14T12:01:00-06:00",
            "Failed password for testuser from 192.168.1.10",
        ),
        make_event(
            "2026-12-14T12:02:00-06:00",
            "Failed password for testuser from 192.168.1.10",
        ),
        make_event(
            "2026-12-14T12:06:00-06:00",
            "Failed password for testuser from 192.168.1.10",
        ),
        make_event(
            "2026-12-14T12:07:00-06:00",
            "Failed password for testuser from 192.168.1.10",
        ),
    ]

    alerts = detect_repeated_failed_logins(events)

    assert alerts == []
