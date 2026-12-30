
import unittest
from datetime import datetime, timedelta, timezone

from risk import assess_risk

START = datetime(2026, 12, 28, 12, tzinfo=timezone.utc)


def event(minute, event_id=4625, account="demo-user",
          source_ip="192.0.2.10"):
    return {
        "timestamp": (START + timedelta(minutes=minute)).isoformat(),
        "event_id": event_id,
        "account": account,
        "source_ip": source_ip,
        "logon_type": "3",
    }


class RiskTests(unittest.TestCase):

    def test_empty(self):
        self.assertEqual(assess_risk([])["score"], 0)

    def test_repeated_failures(self):
        result = assess_risk([event(i) for i in range(5)])
        self.assertEqual(result["score"], 40)
        self.assertEqual(result["level"], "MEDIUM")

    def test_success_after_failures(self):
        result = assess_risk(
            [event(i) for i in range(5)] + [event(5, 4624)]
        )
        self.assertEqual(result["score"], 70)
        self.assertEqual(result["correlated_groups"], 1)

    def test_critical(self):
        result = assess_risk(
            [event(i) for i in range(10)] + [event(10, 4624)]
        )
        self.assertEqual(result["level"], "CRITICAL")

    def test_unrelated_account(self):
        result = assess_risk(
            [event(i) for i in range(5)]
            + [event(5, 4624, account="other")]
        )
        self.assertEqual(result["correlated_groups"], 0)

    def test_unrelated_source(self):
        result = assess_risk(
            [event(i) for i in range(5)]
            + [event(5, 4624, source_ip="192.0.2.11")]
        )
        self.assertEqual(result["correlated_groups"], 0)

    def test_success_before_failures(self):
        result = assess_risk(
            [event(0, 4624)] + [event(i) for i in range(1, 6)]
        )
        self.assertEqual(result["correlated_groups"], 0)

    def test_outside_window(self):
        result = assess_risk([event(i * 15) for i in range(5)])
        self.assertEqual(result["score"], 0)

    def test_invalid_event(self):
        result = assess_risk([
            {"event_id": 4625, "logon_type": "3"}
        ])
        self.assertEqual(result["skipped_events"], 1)

    def test_privacy(self):
        result = assess_risk([event(i) for i in range(5)])
        self.assertNotIn("demo-user", str(result))
        self.assertNotIn("192.0.2.10", str(result))

    # Password spraying tests

    def test_password_spraying(self):
        events = [
            event(i, account=f"user-{i}")
            for i in range(5)
        ]
        result = assess_risk(events)

        self.assertEqual(result["spraying_groups"], 1)
        self.assertEqual(result["score"], 60)
        self.assertEqual(result["level"], "HIGH")

    def test_password_spraying_different_sources(self):
        events = [
            event(i, account=f"user-{i}",
                  source_ip=f"192.0.2.{i + 10}")
            for i in range(5)
        ]
        result = assess_risk(events)

        self.assertEqual(result["spraying_groups"], 0)

    def test_password_spraying_outside_window(self):
        events = [
            event(i * 15, account=f"user-{i}")
            for i in range(5)
        ]
        result = assess_risk(events)

        self.assertEqual(result["spraying_groups"], 0)

    def test_password_spraying_same_account(self):
        events = [
            event(i, account="same-user")
            for i in range(5)
        ]
        result = assess_risk(events)

        self.assertEqual(result["spraying_groups"], 0)


if __name__ == "__main__":
    unittest.main()
