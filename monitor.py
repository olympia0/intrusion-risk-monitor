
# Project: Intrusion Risk Monitor
# Author: Olympia
# Course: Applied Script

import argparse
import platform
import sys

from collector import collect_events, CollectionError, MAX_EVENTS
from demo_data import demo_events
from risk import assess_risk

VERSION = "0.3.0"


def valid_hours(value):
    try:
        hours = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("Hours must be an integer.")

    if not 1 <= hours <= 168:
        raise argparse.ArgumentTypeError("Hours must be between 1 and 168.")

    return hours


def main():
    parser = argparse.ArgumentParser(
        description="Intrusion Risk Monitor"
    )

    parser.add_argument("--version", action="version",
                        version=f"Intrusion Risk Monitor {VERSION}")

    parser.add_argument("--hours", type=valid_hours, default=24,
                        help="Hours of security logs to analyze.")

    parser.add_argument("--demo", action="store_true",
                        help="Use synthetic security events.")

    args = parser.parse_args()

    if sys.version_info < (3, 10):
        print("[ERROR] Python 3.10 or later is required.", file=sys.stderr)
        return 1

    if not args.demo and platform.system() != "Windows":
        print("[ERROR] Live collection requires Windows.", file=sys.stderr)
        return 1

    try:
        events = demo_events() if args.demo else collect_events(args.hours)
    except CollectionError as error:
        print(f"[ERROR] {error}", file=sys.stderr)
        return 1

    successful = sum(e["event_id"] == 4624 for e in events)
    failed = sum(e["event_id"] == 4625 for e in events)

    print("=" * 50)
    print("          INTRUSION RISK MONITOR")
    print(f"                 v{VERSION}")
    print("=" * 50)

    print(f"Mode: {'DEMO' if args.demo else 'LIVE'}")
    print(f"Time window: {args.hours} hours")
    print("-" * 50)
    print(f"Total events:        {len(events)}")
    print(f"Successful logins:   {successful}")
    print(f"Failed logins:       {failed}")
    print("-" * 50)

    if len(events) >= MAX_EVENTS:
        print("[WARNING] Event limit reached.")

    assessment = assess_risk(events)

    print("RISK ASSESSMENT")
    print(f"Risk score:          {assessment['score']}/100")
    print(f"Risk level:          {assessment['level']}")
    print(f"Flagged groups:      {assessment['flagged_groups']}")
    print(f"Correlated groups:   {assessment['correlated_groups']}")
    print(f"Password spraying:   {assessment['spraying_groups']}")
    print(f"Events analyzed:     {assessment['analyzed_events']}")
    print(f"Events skipped:      {assessment['skipped_events']}")
    print(f"Reason: {assessment['reason']}")
    print(f"Action: {assessment['action']}")
    print("Risk indicators are not proof of intrusion.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
