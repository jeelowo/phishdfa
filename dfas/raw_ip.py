"""Indicator 2: raw IPv4 address used as the host.

Operational rule (Table 1)
    Flag when the host is a dotted-decimal IPv4 address.

Automaton
---------
This is the classic four-octet recognizer, written as a DFA instead of a
regex.  A state is ``(octet_index, value, digits)``:

* ``octet_index`` is 0..3 -- how many dots have been consumed,
* ``value`` is the numeric value of the octet being built (0..255),
* ``digits`` is how many digit characters it contains (0..3).

A dot is only legal after at least one digit and before the fourth octet.
Leading zeros (``01``), octets above 255, and a fifth octet all fall into the
single dead state.  Acceptance is checked only when the host ends, so
``192.168.1.1`` is accepted and ``192.168.1.1x`` is not.
"""

from __future__ import annotations

from config import WEIGHTS
from dfas.base import DFA, Trace
from dfas.urlparser import parse_url

KEY = "raw_ip"
NAME = "Raw IPv4 host"
WEIGHT = WEIGHTS[KEY]
RULE = "Flag when the host is a dotted-decimal IPv4 address."
INPUT_DESCRIPTION = "the host (userinfo and port are removed by the parser)"
ACCEPTING_TEXT = "states with octet_index = 3 and digits > 0"

STATE_MEANING = {
    "o_i=v": "octet i currently has value v and at least one digit",
    "o_i=∅": "octet i has no digits yet",
    "∅": "dead state",
}

TABLE = [
    ("o_i = v, 0 <= v <= 255, 0 < digits < 3", "digit c", "o_i = 10v + c, digits + 1"),
    ("o_i = v, 0 < digits < 3, 10v + c > 255", "digit c", "∅"),
    ("o_i = 0, digits = 1", "digit c", "∅ (leading zero)"),
    ("o_i = v, digits > 0", ".", "o_(i+1) = ∅"),
    ("o_3 = v, digits > 0", ".", "∅ (fifth octet)"),
    ("o_i = ∅", ".", "∅ (empty octet)"),
    ("any", "other", "∅"),
    ("∅", "any", "∅"),
]


class IPv4DFA(DFA):
    DEAD = ("dead",)

    def __init__(self) -> None:
        super().__init__(
            name=NAME,
            alphabet="digits 0-9, '.' and every other character",
            start=(0, 0, 0),
            accepting=(),
        )

    def delta(self, state: object, symbol: str) -> object:
        if state == self.DEAD:
            return self.DEAD
        index, value, digits = state  # type: ignore[misc]

        if symbol in "0123456789":
            if digits == 3:
                return self.DEAD
            if digits > 0 and value == 0:
                return self.DEAD  # leading zero, e.g. 01 or 00
            new_value = value * 10 + int(symbol)
            if new_value > 255:
                return self.DEAD
            return (index, new_value, digits + 1)

        if symbol == ".":
            if digits == 0 or index == 3:
                return self.DEAD
            return (index + 1, 0, 0)

        return self.DEAD

    def display(self, state: object) -> str:
        if state == self.DEAD:
            return "∅"
        index, value, digits = state  # type: ignore[misc]
        return f"o{index}=∅" if digits == 0 else f"o{index}={value}"

    def is_accepting(self, state: object) -> bool:
        if state == self.DEAD:
            return False
        index, _value, digits = state  # type: ignore[misc]
        return index == 3 and digits > 0

    def table(self):
        return TABLE


DFA = IPv4DFA()

DIAGRAM = """stateDiagram-v2
    state "octet 0" as o0
    state "octet 1" as o1
    state "octet 2" as o2
    state "octet 3 (accepting when input ends)" as o3
    state "dead" as dead
    [*] --> o0
    o0 --> o0: digit
    o1 --> o1: digit
    o2 --> o2: digit
    o3 --> o3: digit
    o0 --> o1: dot
    o1 --> o2: dot
    o2 --> o3: dot
    o3 --> dead: dot
    o0 --> dead: dot before a digit
    o0 --> dead: digit makes value > 255 / leading zero
    o1 --> dead: digit makes value > 255 / leading zero
    o2 --> dead: digit makes value > 255 / leading zero
    o3 --> dead: digit makes value > 255 / leading zero
    dead --> dead: any
"""


def trace(url: str) -> Trace:
    return DFA.scan(parse_url(url).host)


def run(url: str) -> bool:
    return trace(url).accepted
