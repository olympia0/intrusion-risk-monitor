
"""Rule-based assessment of suspicious network login patterns."""

from collections import defaultdict, deque
from datetime import datetime, timedelta
from ipaddress import ip_address
import re

WINDOW = timedelta(minutes=10)
FAILURE_THRESHOLD = 5
SPRAYING_ACCOUNT_THRESHOLD = 5
SPRAYING_RISK_SCORE = 60


def risk_level(score):
    if score >= 75:
        return "CRITICAL"
    if score >= 50:
        return "HIGH"
    if score >= 25:
        return "MEDIUM"
    return "LOW"


def pattern_score(count, success=False):
    if count < FAILURE_THRESHOLD:
        return 0
    base = 70 if count >= 20 else 60 if count >= 10 else 40
    return min(100, base + (30 if success else 0))


def assess_risk(events):
    """Return aggregate findings; do not expose accounts or addresses."""
    groups = defaultdict(list)
    ip_groups = defaultdict(list)
    skipped = 0

    for event in events:
        if not isinstance(event, dict):
            skipped += 1
            continue

        event_id = event.get("event_id")

        if event_id not in (4624, 4625) or str(event.get("logon_type")) not in ("3", "10"):
            continue

        try:
            account = event["account"].strip().casefold()
            address = ip_address(event["source_ip"])
            stamp = re.sub(r"(\.\d{6})\d+", r"\1", event["timestamp"])
            timestamp = datetime.fromisoformat(stamp.replace("Z", "+00:00"))

            if not account or account == "-" or not timestamp.tzinfo:
                raise ValueError("Missing account or timezone")

            if address.is_unspecified or address.is_loopback:
                raise ValueError("No remote source")

        except (KeyError, ValueError, TypeError, AttributeError):
            skipped += 1
            continue

        groups[(account, str(address))].append((timestamp, event_id))
        ip_groups[str(address)].append((timestamp, account, event_id))

    score = 0
    flagged = 0
    correlated = 0
    spraying_groups = 0

    for records in groups.values():
        failures = deque()
        group_score = 0
        matched_success = False

        for timestamp, event_id in sorted(records):
            while failures and timestamp - failures[0] > WINDOW:
                failures.popleft()

            if event_id == 4625:
                failures.append(timestamp)
                candidate = pattern_score(len(failures))
            else:
                candidate = pattern_score(len(failures), success=True)
                matched_success |= candidate > 0
                failures.clear()

            group_score = max(group_score, candidate)

        flagged += group_score > 0
        correlated += matched_success
        score = max(score, group_score)

    # Detect possible password spraying across multiple accounts.
    for records in ip_groups.values():
        failures = deque()
        account_counts = defaultdict(int)

        for timestamp, account, event_id in sorted(records):
            while failures and timestamp - failures[0][0] > WINDOW:
                _, old_account = failures.popleft()
                account_counts[old_account] -= 1

                if account_counts[old_account] == 0:
                    del account_counts[old_account]

            if event_id == 4625:
                failures.append((timestamp, account))
                account_counts[account] += 1

                if len(account_counts) >= SPRAYING_ACCOUNT_THRESHOLD:
                    spraying_groups += 1
                    score = max(score, SPRAYING_RISK_SCORE)
                    break

    if spraying_groups:
        reason = (
            "Possible password spraying detected across multiple accounts "
            "from the same source."
        )
        action = (
            "Investigate the source and review authentication attempts "
            "across affected accounts."
        )
    elif correlated:
        reason = "Successful login after repeated failures for the same account and source."
        action = "Investigate the login and verify whether it was authorized."
    elif flagged:
        reason = "Repeated failed network login attempts within ten minutes."
        action = "Review authentication logs and investigate repeated failures."
    else:
        reason = "No supported suspicious pattern detected."
        action = "Continue monitoring; this does not prove the system is safe."

    return {
        "score": score,
        "level": risk_level(score),
        "flagged_groups": flagged,
        "correlated_groups": correlated,
        "spraying_groups": spraying_groups,
        "skipped_events": skipped,
        "analyzed_events": sum(len(records) for records in groups.values()),
        "reason": reason,
        "action": action,
    }
