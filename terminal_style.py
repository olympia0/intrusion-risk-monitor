"""Optional ANSI colors for interactive terminal output."""

import os
import sys

COLORS = {
    "pink": 218,
    "lavender": 183,
    "low": 120,
    "medium": 220,
    "high": 208,
    "critical": 196,
}


def colorize(value, tone):
    text = str(value)

    if not sys.stdout.isatty() or "NO_COLOR" in os.environ:
        return text

    if os.environ.get("TERM") == "dumb":
        return text

    return f"\033[38;5;{COLORS[tone]}m{text}\033[0m"


def risk_bar(score):
    filled = score * 20 // 100
    return "[" + "#" * filled + "-" * (20 - filled) + "]"