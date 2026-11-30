"""
Indicator 6: excessive URL length.

Operational rule (Table 1):
  Flag when the URL exceeds 75 characters.

TODO: design the DFA for this (states, alphabet, transitions) and implement
it in run(). Bounded counting again: states can cap out at 76 (anything
beyond that is "still over the limit").
"""

NAME = "Long URL"
WEIGHT = 10

MAX_LENGTH = 75


def run(url: str) -> bool:
    """Return True if this indicator is flagged for the given URL."""
    raise NotImplementedError
