"""
Indicator 7: dangerous keyword in path or query.

Operational rule (Table 1):
  Flag when the path or query contains a listed word
  (login, verify, update, secure, account, ...).

TODO: design the DFA for this (states, alphabet, transitions) and implement
it in run(). Keep the keyword list as a constant below so it's easy to
update.
"""

NAME = "Dangerous keyword"
WEIGHT = 15

DANGEROUS_KEYWORDS = {"login", "verify", "update", "secure", "account"}  # fill in the agreed-on list


def run(url: str) -> bool:
    """Return True if this indicator is flagged for the given URL."""
    raise NotImplementedError
