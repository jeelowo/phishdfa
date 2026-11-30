"""
Indicator 3: suspicious top-level domain (TLD).

Operational rule (Table 1):
  Flag when the final label is in a fixed list (.tk, .zip, .xyz, .ru).

TODO: design the DFA for this (states, alphabet, transitions) and implement
it in run(). Keep the TLD list as a constant below so it's easy to update.
"""

NAME = "Suspicious TLD"
WEIGHT = 15

SUSPICIOUS_TLDS = {"tk", "zip", "xyz", "ru"}  # fill in the agreed-on list


def run(url: str) -> bool:
    """Return True if this indicator is flagged for the given URL."""
    raise NotImplementedError
