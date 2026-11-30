"""
Indicator 4: excessive dots or hyphens.

Operational rule (Table 1):
  Flag when the host has more than 3 dots or more than 1 hyphen.

TODO: design the DFA for this (states, alphabet, transitions) and implement
it in run(). States should track counts up to the threshold (bounded
counting), not an unbounded counter.
"""

NAME = "Dots or hyphens"
WEIGHT = 10

MAX_DOTS = 3
MAX_HYPHENS = 1


def run(url: str) -> bool:
    """Return True if this indicator is flagged for the given URL."""
    raise NotImplementedError
