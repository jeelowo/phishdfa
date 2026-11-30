"""
Indicator 5: lookalike subdomain structure.

Operational rule (Table 1):
  Flag when a subdomain combines a brand name with a misleading term.

TODO: design the DFA for this (states, alphabet, transitions) and implement
it in run(). Keep the brand-name and misleading-term lists as constants
below so they're easy to update.
"""

NAME = "Lookalike subdomain"
WEIGHT = 30

BRAND_NAMES = {"paypal", "gcash", "bdo", "bpi"}  # fill in the agreed-on list
MISLEADING_TERMS = {"secure", "verify", "login", "account"}  # fill in the agreed-on list


def run(url: str) -> bool:
    """Return True if this indicator is flagged for the given URL."""
    raise NotImplementedError
