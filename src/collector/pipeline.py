
from src.collector.auth_log import collect_auth_events
from src.database import initialize_database, insert_event


def ingest_auth_logs() -> dict:
    """Collect authentication logs and store new events."""

    initialize_database()

    total = 0
    inserted = 0
    duplicates = 0

    for event in collect_auth_events():
        total += 1

        if insert_event(event):
            inserted += 1
        else:
            duplicates += 1

    return {
        "source": "auth.log",
        "total_events": total,
        "inserted_events": inserted,
        "duplicate_events": duplicates,
    }


if __name__ == "__main__":
    results = ingest_auth_logs()

    print("\nMini SOC - Authentication Log Ingestion")
    print("---------------------------------------")
    print(f"Source: {results['source']}")
    print(f"Events processed: {results['total_events']}")
    print(f"New events stored: {results['inserted_events']}")
    print(f"Duplicates skipped: {results['duplicate_events']}")
