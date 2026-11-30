"""
Indicator 2: raw IPv4 address used as host.

Operational rule (Table 1):
  Flag when the host is a dotted-decimal IPv4 address.

TODO: design the DFA for this (states, alphabet, transitions) and implement
it in run().
"""

NAME = "Raw IPv4 host"
WEIGHT = 35


def run(url: str) -> bool:
    """Return True if this indicator is flagged for the given URL."""
    raise NotImplementedError
