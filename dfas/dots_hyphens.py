"""Indicator 4: excessive dots or hyphens in the host.

Operational rule (Table 1)
    Flag when the host has more than 3 dots or more than 1 hyphen.

Automaton
---------
Two bounded counters are combined into one product machine.  A state is
``q{d}{h}`` where ``d = min(4, dots)`` and ``h = min(2, hyphens)``.  Capping
the counters is what keeps the state set finite: once ``d`` reaches 4 (more
than three dots) or ``h`` reaches 2 (more than one hyphen), extra separators
stay in the same state.  The accepting states are exactly those where
``d == 4`` or ``h == 2``.

Every other character, including letters and digits, is a self-loop because
it does not change either count.
"""

from __future__ import annotations

from config import MAX_DOTS, MAX_HYPHENS, WEIGHTS
from dfas.base import ClassDFA, Trace
from dfas.urlparser import parse_url

KEY = "dots_hyphens"
NAME = "Dots or hyphens"
WEIGHT = WEIGHTS[KEY]
RULE = (
    f"Flag when the host has more than {MAX_DOTS} dots or more than "
    f"{MAX_HYPHENS} hyphens."
)
INPUT_DESCRIPTION = "the host"
ACCEPTING_TEXT = "states with d = 4 or h = 2"

STATE_MEANING = {
    "q{d}{h}": "d dots (capped at 4) and h hyphens (capped at 2)",
}

STATES = [f"q{d}{h}" for d in range(MAX_DOTS + 2) for h in range(MAX_HYPHENS + 2)]
ACCEPTING = {
    f"q{d}{h}"
    for d in range(MAX_DOTS + 2)
    for h in range(MAX_HYPHENS + 2)
    if d > MAX_DOTS or h > MAX_HYPHENS
}

TRANSITIONS: dict[str, dict[str, str]] = {}
for d in range(MAX_DOTS + 2):
    for h in range(MAX_HYPHENS + 2):
        state = f"q{d}{h}"
        TRANSITIONS[state] = {
            "dot": f"q{min(MAX_DOTS + 1, d + 1)}{h}",
            "hyphen": f"q{d}{min(MAX_HYPHENS + 1, h + 1)}",
            "*": state,
        }


def _classify(char: str) -> str:
    if char == ".":
        return "dot"
    if char == "-":
        return "hyphen"
    return "other"


DFA = ClassDFA(
    name=NAME,
    alphabet="every character; grouped as dot, hyphen, other",
    start="q00",
    accepting=ACCEPTING,
    transitions=TRANSITIONS,
    classify=_classify,
)

DIAGRAM = """stateDiagram-v2
    [*] --> q00
    q00 --> q10: dot
    q10 --> q20: dot
    q20 --> q30: dot
    q30 --> q40: dot
    q01 --> q11: dot
    q11 --> q21: dot
    q21 --> q31: dot
    q31 --> q41: dot
    q02 --> q12: dot
    q12 --> q22: dot
    q22 --> q32: dot
    q32 --> q42: dot
    q00 --> q01: hyphen
    q01 --> q02: hyphen
    q10 --> q11: hyphen
    q11 --> q12: hyphen
    q20 --> q21: hyphen
    q21 --> q22: hyphen
    q30 --> q31: hyphen
    q31 --> q32: hyphen
    q40 --> q41: hyphen
    q41 --> q42: hyphen
    note right of q42: accepting: q40-q42, q02, q12, q22, q32, q42
    note left of q00: every other character self-loops
"""


def trace(url: str) -> Trace:
    return DFA.scan(parse_url(url).host)


def run(url: str) -> bool:
    return trace(url).accepted
