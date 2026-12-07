"""Indicator 1: @ symbol in the authority component.

Operational rule (Table 1)
    Flag when @ appears before the first slash after the scheme.

Automaton
---------
The machine reads the raw URL one character at a time:

    q0   reading the scheme (or the start of a scheme-relative URL)
    q0c  a colon has been read
    q0d  the first slash after that colon has been read
    q1   inside the authority, before any slash / ? / #
    q2   an @ has been read in the authority  (the only accepting state)
    q3   dead: the authority ended without an @

Because q2 is absorbing, once an @ is seen the rest of the URL cannot change
the verdict.  q3 is absorbing for the same reason: a slash ends the authority.
"""

from __future__ import annotations

from config import WEIGHTS
from dfas.base import ClassDFA, Trace
from dfas.urlparser import parse_url

KEY = "at_symbol"
NAME = "@ in authority"
WEIGHT = WEIGHTS[KEY]
RULE = "Flag when @ appears before the first slash after the scheme."
INPUT_DESCRIPTION = "the normalized URL (a missing scheme is filled in with http://)"
ACCEPTING_TEXT = "{q2}"

STATE_MEANING = {
    "q0": "reading the scheme",
    "q0c": "colon after the scheme",
    "q0d": "one slash after the colon",
    "q1": "inside the authority (before /, ? or #)",
    "q2": "an @ was read inside the authority (accepting)",
    "q3": "dead: authority ended without an @",
}

TRANSITIONS: dict[str, dict[str, str]] = {
    "q0": {"colon": "q0c", "slash": "q0d", "*": "q0"},
    "q0c": {"colon": "q0c", "slash": "q0d", "*": "q0"},
    "q0d": {"slash": "q1", "*": "q3"},
    "q1": {
        "at": "q2",
        "slash": "q3",
        "query": "q3",
        "fragment": "q3",
        "*": "q1",
    },
    "q2": {"*": "q2"},
    "q3": {"*": "q3"},
}


def _classify(char: str) -> str:
    """Partition the alphabet into the classes the transition table uses."""
    if char == ":":
        return "colon"
    if char == "/":
        return "slash"
    if char == "@":
        return "at"
    if char == "?":
        return "query"
    if char == "#":
        return "fragment"
    return "other"


DFA = ClassDFA(
    name=NAME,
    alphabet="every character; grouped as colon, slash, at, other",
    start="q0",
    accepting={"q2"},
    transitions=TRANSITIONS,
    classify=_classify,
)

DIAGRAM = """stateDiagram-v2
    state "q2 (accepting)" as q2
    [*] --> q0
    q0 --> q0: other
    q0 --> q0c: colon
    q0 --> q0d: slash
    q0c --> q0c: colon
    q0c --> q0: other
    q0c --> q0d: slash
    q0d --> q1: slash
    q0d --> q3: other
    q1 --> q1: other
    q1 --> q2: at
    q1 --> q3: slash / query / fragment
    q2 --> q2: any
    q3 --> q3: any
"""


def trace(url: str) -> Trace:
    """Run the machine over the normalized URL.

    ``parse_url`` adds ``http://`` to a bare host such as ``a.com@b.com`` so
    the rule still applies to what a user types into the form.  The trace
    therefore reports the string that was actually scanned.
    """
    return DFA.scan(parse_url(url).normalized)


def run(url: str) -> bool:
    return trace(url).accepted
