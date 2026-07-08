"""Terminal formatting helpers — plain, dependency-free, and CI-friendly."""
from __future__ import annotations

import json
import sys

UPSELL = (
    "secably.com — free online security tools + continuous domain monitoring. "
    "Port & full website vulnerability scans and always-on alerts: "
    "https://secably.com/?utm_source=cli&utm_medium=github&utm_campaign=secably-cli"
)

_COLORS = {"A": "92", "B": "92", "C": "93", "D": "93", "E": "91", "F": "91"}


def _tty() -> bool:
    return sys.stdout.isatty()


def dim(text: str) -> str:
    return f"\033[2m{text}\033[0m" if _tty() else text


def color_grade(grade: str) -> str:
    if not _tty():
        return grade
    code = _COLORS.get(grade, "0")
    return f"\033[1;{code}m{grade}\033[0m"


def emit_json(data: dict) -> None:
    json.dump(data, sys.stdout, indent=2, default=str)
    sys.stdout.write("\n")


def heading(text: str) -> None:
    print(f"\n{text}")
    print("-" * len(text))


def kv(key: str, value) -> None:
    print(f"  {key:<16} {value}")


def bullet(text: str, marker: str = "•") -> None:
    print(f"  {marker} {text}")


def footer() -> None:
    print()
    print(dim(UPSELL))
