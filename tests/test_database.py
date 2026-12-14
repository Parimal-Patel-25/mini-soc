
import sqlite3

from src.database import initialize_database, insert_event, get_events


def test_database_creates_tables(tmp_path, monkeypatch):
    test_database = tmp_path / "test_mini_soc.db"

    monkeypatch.setattr(
        "src.database.DATABASE_PATH",
        test_database,
    )

    initialize_database()

    connection = sqlite3.connect(test_database)

    tables = {
        row[0]
        for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        )
    }

    connection.close()

    assert "events" in tables
    assert "alerts" in tables


def test_insert_event(tmp_path, monkeypatch):
    test_database = tmp_path / "test_mini_soc.db"

    monkeypatch.setattr(
        "src.database.DATABASE_PATH",
        test_database,
    )

    initialize_database()

    event = {
        "timestamp": "2026-12-14T12:00:00-06:00",
        "source": "auth.log",
        "hostname": "TEST-HOST",
        "process": "sshd",
        "pid": 1234,
        "message": "Failed password for test user",
        "raw": "Example raw authentication log",
    }

    result = insert_event(event)

    assert result is True

    events = get_events()

    assert len(events) == 1
    assert events[0]["hostname"] == "TEST-HOST"
    assert events[0]["process"] == "sshd"


def test_duplicate_event_is_rejected(tmp_path, monkeypatch):
    test_database = tmp_path / "test_mini_soc.db"

    monkeypatch.setattr(
        "src.database.DATABASE_PATH",
        test_database,
    )

    initialize_database()

    event = {
        "timestamp": "2026-12-14T12:00:00-06:00",
        "source": "auth.log",
        "hostname": "TEST-HOST",
        "process": "sshd",
        "pid": 1234,
        "message": "Failed password for test user",
        "raw": "Example raw authentication log",
    }

    first_insert = insert_event(event)
    second_insert = insert_event(event)

    assert first_insert is True
    assert second_insert is False
    assert len(get_events()) == 1
