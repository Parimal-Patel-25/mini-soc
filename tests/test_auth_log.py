
from src.collector.auth_log import parse_auth_line


def test_parse_valid_auth_log_line():
    line = (
        "2026-12-14T12:56:25.254331-06:00 "
        "DESKTOP-TEST login[1234]: "
        "pam_unix(login:session): session opened for user test"
    )

    event = parse_auth_line(line)

    assert event is not None
    assert event["source"] == "auth.log"
    assert event["hostname"] == "DESKTOP-TEST"
    assert event["process"] == "login"
    assert event["pid"] == 1234
    assert "session opened for user test" in event["message"]


def test_parse_line_without_pid():
    line = (
        "2026-12-14T12:56:25.254331-06:00 "
        "DESKTOP-TEST login: authentication successful"
    )

    event = parse_auth_line(line)

    assert event is not None
    assert event["process"] == "login"
    assert event["pid"] is None


def test_parse_invalid_line():
    line = "This is not a valid authentication log entry"

    event = parse_auth_line(line)

    assert event is None
