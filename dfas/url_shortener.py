"""Indicator 8: use of URL shortener services.

Operational rule (Table 1)
    Flag when the host is a known shortener.

Automaton
---------
An exact-match trie over the hosts in ``config.KNOWN_SHORTENERS``.  The input
is the host with a leading ``www.`` removed, so ``www.bit.ly`` is still
recognized.  A lookalike such as ``bit.ly.example.com`` ends in the dead state
because the automaton consumes the whole host, not a prefix of it.
"""

from __future__ import annotations

from config import KNOWN_SHORTENERS, WEIGHTS
from dfas.base import Trace, TrieDFA
from dfas.urlparser import parse_url

KEY = "url_shortener"
NAME = "URL shortener"
WEIGHT = WEIGHTS[KEY]
RULE = "Flag when the host is a known shortener."
INPUT_DESCRIPTION = "the host, with a leading www. removed"
ACCEPTING_TEXT = "{" + ", ".join(sorted(KNOWN_SHORTENERS)) + "}"

STATE_MEANING = {
    "ε": "start, no matching prefix yet",
    "bit.ly / tinyurl.com / t.co": "the whole host is a listed shortener (accepting)",
    "∅": "dead state",
}

DFA = TrieDFA(
    name=NAME,
    patterns=KNOWN_SHORTENERS,
    alphabet="letters, digits, '.' and every other host character",
)

DIAGRAM = """stateDiagram-v2
    state "bit.ly (accepting)" as bitly
    state "tinyurl.com (accepting)" as tinycom
    state "t.co (accepting)" as tco
    [*] --> root
    root --> b: b
    b --> bi: i
    bi --> bit: t
    bit --> bitdot: .
    bitdot --> bitl: l
    bitl --> bitly: y
    root --> t: t
    t --> ti: i
    ti --> tin: n
    tin --> tiny: y
    tiny --> tinyu: u
    tinyu --> tinyur: r
    tinyur --> tinyurl: l
    tinyurl --> tinydot: .
    tinydot --> tinyc: c
    tinyc --> tinyco: o
    tinyco --> tinycom: m
    t --> tdot: .
    tdot --> tc: c
    tc --> tco: o
    note right of bitly: www. is stripped before the scan
"""


def trace(url: str) -> Trace:
    return DFA.scan(parse_url(url).bare_host)


def run(url: str) -> bool:
    return trace(url).accepted
