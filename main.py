"""Command-line entry point.

Usage:
    python main.py https://a.com@b.com/
"""

from __future__ import annotations

import sys

import config
import settings
from classifier import classify

# Windows consoles often default to cp1252, which cannot encode the DFA glyphs
# (∅, ε, ✓).  Never let a display character crash the CLI.
try:
    sys.stdout.reconfigure(errors="replace")
except (AttributeError, ValueError):
    pass

_GLYPHS = {"∅": "dead", "ε": "empty", "✓": "match"}


def _state_label(state: str) -> str:
    for glyph, word in _GLYPHS.items():
        state = state.replace(glyph, word)
    return state


def main() -> None:
    settings.bootstrap()

    if len(sys.argv) != 2:
        print("Usage: python main.py <url>")
        raise SystemExit(1)

    result = classify(sys.argv[1])

    print(f"URL:            {result['url']}")
    print(f"Score:          {result['score']} / {config.MAX_SCORE}")
    print(f"Classification: {result['classification']}")
    print(f"Triggered:      {len(result['triggered'])} of 8")

    print("\nIndicator automata:")
    for detail in result["indicators"]:
        mark = "ACCEPT" if detail["accepted"] else "reject"
        print(
            f"  [{mark}] {detail['name']:<22} "
            f"weight={detail['weight']:>2}  final={_state_label(detail['final_state'])}"
        )

    if result["triggered"]:
        print("\nWhy:")
        for name in result["triggered"]:
            print(f"  - {name}")


if __name__ == "__main__":
    main()
