# Project: Intrusion Risk Monitor
# Author: Olympia
# Course: Applied Script

import argparse
import platform
import sys

from collector import collect_events, CollectionError, MAX_EVENTS
from demo_data import demo_events

VERSION = "0.2.0"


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

    return 0


if __name__ == "__main__":
    sys.exit(main())