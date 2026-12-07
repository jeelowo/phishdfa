"""Indicator 5: lookalike subdomain structure.

Operational rule (Table 1)
    Flag when a subdomain combines a brand name with a misleading term.

Automaton
---------
Before the automaton runs, the URL parser cuts the host down to its subdomain
(everything left of the last two labels).  The DFA then reads that string and
accepts if *any dot-separated label* is exactly one of the labels generated
from the two reference lists:

    paypal-secure, secure-paypal, gcash-login, login-gcash, ...

The states are trie prefixes plus one sticky bit ``found`` that remembers
whether an earlier label already matched.  A ``.`` resets the trie to the root
but keeps ``found``; that is how ``paypal-secure.login.example.com`` is still
accepted even though only the first label is a lookalike.

This is a finite language, so the trie is a genuine DFA: every (state,
symbol) pair has exactly one next state, and the dead state is absorbing.
"""

from __future__ import annotations

from config import BRAND_NAMES, LOOKALIKE_SEPARATOR, MISLEADING_TERMS, WEIGHTS
from dfas.base import DFA, Trace
from dfas.urlparser import parse_url

KEY = "lookalike_subdomain"
NAME = "Lookalike subdomain"
WEIGHT = WEIGHTS[KEY]
RULE = "Flag when a subdomain label combines a brand name with a misleading term."
INPUT_DESCRIPTION = "the subdomain (all labels left of the last two)"
ACCEPTING_TEXT = "states where found = true, or the trie node is a complete label"

STATE_MEANING = {
    "ε": "start of a label",
    "ε +M": "a previous label already matched (accepting when input ends)",
    "prefix": "trie prefix of a generated lookalike label",
    "prefix +M": "a previous label matched and this one is still being read",
    "∅": "dead state, until the next '.' resets the trie",
}

LOOKALIKE_LABELS = tuple(
    sorted(
        {
            label
            for brand in BRAND_NAMES
            for term in MISLEADING_TERMS
            for label in (
                f"{brand}{LOOKALIKE_SEPARATOR}{term}",
                f"{term}{LOOKALIKE_SEPARATOR}{brand}",
            )
        }
    )
)


class SubdomainTrieDFA(DFA):
    """Trie over labels with a sticky 'a previous label matched' bit."""

    DEAD = None

    def __init__(self, *, name: str, patterns: tuple[str, ...]) -> None:
        if not patterns:
            raise ValueError("SubdomainTrieDFA needs at least one pattern")

        self.patterns = tuple(sorted(patterns))
        self.goto: dict[str, dict[str, str]] = {"": {}}
        for pattern in self.patterns:
            node = ""
            for char in pattern:
                nxt = self.goto[node].get(char)
                if nxt is None:
                    nxt = node + char
                    self.goto[node][char] = nxt
                    self.goto.setdefault(nxt, {})
                node = nxt
        self.terminal = frozenset(self.patterns)

        super().__init__(
            name=name,
            alphabet="every character; '.' separates labels",
            start=("", False),
            accepting=(),
        )

    def display(self, state: object) -> str:
        node, found = state  # type: ignore[misc]
        if node is None:
            label = "∅"
        elif node == "":
            label = "ε"
        else:
            label = str(node)
        return f"{label} +M" if found else label

    def delta(self, state: object, symbol: str) -> object:
        node, found = state  # type: ignore[misc]

        if symbol == ".":
            # A label boundary: remember a complete match, then rewind the trie.
            matched = node is not None and node in self.terminal
            return ("", found or matched)

        if node is None:
            return (None, found)

        nxt = self.goto[node].get(symbol)
        if nxt is None:
            return (None, found)
        return (nxt, found)

    def is_accepting(self, state: object) -> bool:
        node, found = state  # type: ignore[misc]
        return found or (node is not None and node in self.terminal)

    def table(self):
        rows: list[tuple[str, str, str]] = []
        states = [(None, False), (None, True)]
        for node in self.goto:
            states.append((node, False))
            states.append((node, True))

        for node, found in states:
            source = self.display((node, found))
            if node is None:
                rows.append((source, ".", self.display(("", found))))
                rows.append((source, "other", source))
                continue
            for symbol, nxt in self.goto[node].items():
                rows.append((source, symbol, self.display((nxt, found))))
            rows.append((source, ".", self.display(("", found or node in self.terminal))))
            rows.append((source, "other", self.display((None, found))))
        return rows


DFA = SubdomainTrieDFA(name=NAME, patterns=LOOKALIKE_LABELS)

DIAGRAM = f"""stateDiagram-v2
    state "paypal-secure (accepting)" as secure
    [*] --> root
    root --> p: p
    p --> pa: a
    pa --> pay: y
    pay --> payp: p
    payp --> paypa: a
    paypa --> paypal: l
    paypal --> dash: -
    dash --> s: s
    s --> se: e
    se --> sec: c
    sec --> secu: u
    secu --> secur: r
    secur --> secure: e
    root --> root: dot
    secure --> root: dot
    note right of secure: {len(LOOKALIKE_LABELS)} labels are generated from {len(BRAND_NAMES)} brands x {len(MISLEADING_TERMS)} terms x 2 orders
    note left of root: every state also has a dead transition (not drawn) that resets on dot
"""


def trace(url: str) -> Trace:
    return DFA.scan(parse_url(url).subdomain)


def run(url: str) -> bool:
    return trace(url).accepted
