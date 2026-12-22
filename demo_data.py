from datetime import datetime, timedelta, timezone


def demo_events():
    now = datetime.now(timezone.utc)

    return [
        {
            "timestamp": (now - timedelta(minutes=i)).isoformat(),
            "record_id": i + 1,
            "event_id": 4625 if i < 5 else 4624,
            "account": "demo-user",
            "source_ip": "192.0.2.10",
            "logon_type": "3"
        }
        for i in range(8)
    ]