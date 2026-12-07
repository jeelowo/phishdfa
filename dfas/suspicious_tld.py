"""Indicator 3: suspicious top-level domain (TLD).

Operational rule (Table 1)
    Flag when the final label of the host is in a fixed list.

Automaton
---------
The final label is run through a trie DFA whose accepting states are exactly
the listed TLDs in ``config.SUSPICIOUS_TLDS``.  The diagram below shows
``tk``, ``zip``, ``xyz`` and ``ru`` as representative branches; every other
listed TLD has the same shape.  A mismatch sends the machine to the dead
state, so ``example.tk`` is accepted while ``example.tk.example.com`` is not:
only the last label is ever fed to the machine, and that label is ``com``.

The list itself lives in ``config.SUSPICIOUS_TLDS`` so the group can change
it in one place.
"""

from __future__ import annotations

from config import SUSPICIOUS_TLDS, WEIGHTS
from dfas.base import Trace, TrieDFA
from dfas.urlparser import parse_url

KEY = "suspicious_tld"
NAME = "Suspicious TLD"
WEIGHT = WEIGHTS[KEY]
RULE = "Flag when the final host label is in the agreed TLD list."
INPUT_DESCRIPTION = "the final label of the host"
ACCEPTING_TEXT = "{" + ", ".join(sorted(SUSPICIOUS_TLDS)) + "}"

STATE_MEANING = {
    "ε": "start, no matching prefix yet",
    "tk": "the whole final label is tk (accepting)",
    "zip": "the whole final label is zip (accepting)",
    "xyz": "the whole final label is xyz (accepting)",
    "ru": "the whole final label is ru (accepting)",
    "∅": "dead state",
}

DFA = TrieDFA(
    name=NAME,
    patterns=SUSPICIOUS_TLDS,
    alphabet="letters of the final host label",
)

DIAGRAM = """stateDiagram-v2
    state "tk (accepting)" as tk
    state "zip (accepting)" as zip
    state "xyz (accepting)" as xyz
    state "ru (accepting)" as ru
    state "dead" as dead
    [*] --> root
    root --> t: t
    t --> tk: k
    root --> z: z
    z --> zi: i
    zi --> zip: p
    root --> x: x
    x --> xy: y
    xy --> xyz: z
    root --> r: r
    r --> ru: u
    root --> dead: other
    t --> dead: other
    z --> dead: other
    zi --> dead: other
    x --> dead: other
    xy --> dead: other
    r --> dead: other
    tk --> dead: other
    zip --> dead: other
    xyz --> dead: other
    ru --> dead: other
    dead --> dead: any
"""


def trace(url: str) -> Trace:
    parsed = parse_url(url)
    # No dot means no registrable host, so there is no final label to test.
    label = parsed.final_label if "." in parsed.host else ""
    return DFA.scan(label)


def run(url: str) -> bool:
    return trace(url).accepted
