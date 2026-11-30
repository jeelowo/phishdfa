"""
Indicator 1: @ symbol in the authority component.

Operational rule (Table 1):
  Flag when @ appears before the first slash after the scheme.

TODO: design the DFA for this (states, alphabet, transitions) and implement
it in run(). Keep it a real state machine (loop over characters updating a
`state` variable) rather than a one-line `in` check, since the point of the
project is to show the automaton, not just get the right answer.
"""

NAME = "@ in authority"
WEIGHT = 20


def run(url: str) -> bool:
    """Return True if this indicator is flagged for the given URL."""
    raise NotImplementedError
