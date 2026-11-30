"""
Indicator 8: use of URL shortener services.

Operational rule (Table 1):
  Flag when the host is a known shortener (bit.ly, tinyurl.com, t.co).

TODO: design the DFA for this (states, alphabet, transitions) and implement
it in run(). Keep the shortener list as a constant below so it's easy to
update.
"""

NAME = "URL shortener"
WEIGHT = 15

KNOWN_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co"}  # fill in the agreed-on list


def run(url: str) -> bool:
    """Return True if this indicator is flagged for the given URL."""
    raise NotImplementedError
