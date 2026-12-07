"""Indicator 6: excessive URL length.

Operational rule (Table 1)
    Flag when the URL exceeds 75 characters.

Automaton
---------
A bounded counter: ``q0`` through ``q76``.  Each consumed character advances
one state, and ``q76`` is absorbing because anything beyond 75 characters is
"still over the limit".  The machine accepts exactly at ``q76``, so a 75
character URL is rejected and a 76 character URL is accepted.
"""

from __future__ import annotations

from config import MAX_URL_LENGTH, WEIGHTS
from dfas.base import ClassDFA, Trace
from dfas.urlparser import parse_url

KEY = "long_url"
NAME = "Long URL"
WEIGHT = WEIGHTS[KEY]
RULE = f"Flag when the URL is longer than {MAX_URL_LENGTH} characters."
INPUT_DESCRIPTION = "the URL exactly as typed (after stripping surrounding whitespace)"
ACCEPTING_TEXT = "{q76}"
MAX_LENGTH = MAX_URL_LENGTH

STATE_MEANING = {
    "q{n}": f"n characters consumed (capped at {MAX_LENGTH + 1})",
}

TRANSITIONS: dict[str, dict[str, str]] = {}
for count in range(MAX_LENGTH + 2):
    TRANSITIONS[f"q{count}"] = {
        "any": f"q{min(MAX_LENGTH + 1, count + 1)}",
    }

DFA = ClassDFA(
    name=NAME,
    alphabet="every character",
    start="q0",
    accepting={f"q{MAX_LENGTH + 1}"},
    transitions=TRANSITIONS,
    classify=lambda _char: "any",
)

DIAGRAM = """stateDiagram-v2
    state "q76 (accepting)" as q76
    [*] --> q0
    q0 --> q1: any
    q1 --> q2: any
    q2 --> q3: any
    q3 --> q75: one state per character
    q75 --> q76: any
    q76 --> q76: any
    note right of q76: entered on the 76th character
"""


def trace(url: str) -> Trace:
    # The rule is about the URL as typed, so the raw (stripped) string is used.
    return DFA.scan(parse_url(url).raw)


def run(url: str) -> bool:
    return trace(url).accepted
