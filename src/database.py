
import sqlite3
from pathlib import Path


DATABASE_PATH = Path(__file__).resolve().parent.parent / "data" / "mini_soc.db"


def get_connection() -> sqlite3.Connection:
    """Create a connection to the Mini SOC database."""

    DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row

    return connection


def initialize_database() -> None:
    """Create the database tables if they do not already exist."""

    with get_connection() as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                source TEXT NOT NULL,
                hostname TEXT NOT NULL,
                process TEXT NOT NULL,
                pid INTEGER,
                message TEXT NOT NULL,
                raw TEXT NOT NULL,
                event_hash TEXT NOT NULL UNIQUE,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )

        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id INTEGER NOT NULL,
                rule_name TEXT NOT NULL,
                severity TEXT NOT NULL,
                description TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'open',
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (event_id) REFERENCES events(id)
            )
            """
        )


def insert_event(event: dict) -> bool:
    """Insert a normalized event, ignoring duplicates.

    Returns True if inserted, False if already present.
    """

    import hashlib
    import json

    event_hash = hashlib.sha256(
        json.dumps(event, sort_keys=True).encode("utf-8")
    ).hexdigest()

    with get_connection() as connection:
        cursor = connection.execute(
            """
            INSERT OR IGNORE INTO events (
                timestamp,
                source,
                hostname,
                process,
                pid,
                message,
                raw,
                event_hash
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event["timestamp"],
                event["source"],
                event["hostname"],
                event["process"],
                event["pid"],
                event["message"],
                event["raw"],
                event_hash,
            ),
        )

        return cursor.rowcount == 1


def get_events(limit: int = 100) -> list[dict]:
    """Retrieve the newest events from the database."""

    with get_connection() as connection:
        rows = connection.execute(
            """
            SELECT *
            FROM events
            ORDER BY timestamp DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()

    return [dict(row) for row in rows]
