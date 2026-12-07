"""Indicator 7: dangerous keyword in the path or query.

Operational rule (Table 1)
    Flag when the path or query contains a listed word.

Automaton
---------
This is an Aho-Corasick machine, which is the standard way to make a DFA that
recognizes *any* of a finite set of words in one left-to-right pass.  The
states are trie prefixes plus a ``✓`` sink:

* each edge consumes one character of a keyword,
* failure links (computed once at construction) say where to resume after a
  mismatch, so no input is ever re-read,
* when a complete keyword is recognized the machine enters ``✓``, which is
  absorbing and is the only accepting state.

The input is lowercased first (``/LOGIN`` and ``/login`` behave the same), and
the alphabet is every character, so ``?next=/login`` is scanned correctly.
"""

from __future__ import annotations

from collections import deque

from config import DANGEROUS_KEYWORDS, WEIGHTS
from dfas.base import DFA, Trace
from dfas.urlparser import parse_url

KEY = "dangerous_keyword"
NAME = "Dangerous keyword"
WEIGHT = WEIGHTS[KEY]
RULE = "Flag when the path or query contains a listed word."
INPUT_DESCRIPTION = "path + '?' + query, lowercased"
ACCEPTING_TEXT = "{✓}"

STATE_MEANING = {
    "ε": "start / no partial keyword",
    "prefix": "characters read so far match a trie prefix",
    "✓": "a keyword has been found (accepting, absorbing)",
}


class KeywordDFA(DFA):
    MATCH = "✓"

    def __init__(self, *, name: str, patterns: frozenset[str]) -> None:
        patterns = sorted(patterns)
        if not patterns:
            raise ValueError("KeywordDFA needs at least one pattern")

        self.patterns = tuple(patterns)
        self.goto: dict[str, dict[str, str]] = {"": {}}
        self.output: dict[str, set[str]] = {}

        for pattern in patterns:
            node = ""
            for char in pattern:
                nxt = self.goto[node].get(char)
                if nxt is None:
                    nxt = node + char
                    self.goto[node][char] = nxt
                    self.goto.setdefault(nxt, {})
                node = nxt
            self.output.setdefault(node, set()).add(pattern)

        self.fail: dict[str, str] = {}
        queue: deque[str] = deque()
        for node in self.goto[""].values():
            self.fail[node] = ""
            queue.append(node)

        while queue:
            parent = queue.popleft()
            for char, child in self.goto[parent].items():
                queue.append(child)
                fallback = self.fail[parent]
                while fallback and char not in self.goto[fallback]:
                    fallback = self.fail[fallback]
                self.fail[child] = self.goto[fallback].get(char, "")
                if self.fail[child] == child:
                    self.fail[child] = ""
                if self.fail[child] in self.output:
                    self.output.setdefault(child, set()).update(
                        self.output[self.fail[child]]
                    )

        super().__init__(
            name=name,
            alphabet="every character (input is lowercased first)",
            start="",
            accepting={self.MATCH},
        )

    def display(self, state: object) -> str:
        if state == "":
            return "ε"
        return str(state)

    def delta(self, state: str, symbol: str) -> str:
        if state == self.MATCH:
            return self.MATCH

        current = state
        while current and symbol not in self.goto[current]:
            current = self.fail[current]
        nxt = self.goto[current].get(symbol, "")
        if nxt in self.output:
            return self.MATCH
        return nxt

    def is_accepting(self, state: str) -> bool:
        return state == self.MATCH

    def table(self):
        rows: list[tuple[str, str, str]] = []
        for node, edges in self.goto.items():
            for symbol, target in edges.items():
                rows.append((self.display(node), symbol, self.display(target)))
        return rows

    def failure_rows(self):
        return [(self.display(node), self.display(target)) for node, target in self.fail.items()]


DFA = KeywordDFA(name=NAME, patterns=DANGEROUS_KEYWORDS)

DIAGRAM = """stateDiagram-v2
    state "✓ (accepting)" as hit
    [*] --> root
    root --> l: l
    l --> lo: o
    lo --> log: g
    log --> logi: i
    logi --> login: n
    root --> v: v
    v --> ve: e
    ve --> ver: r
    ver --> veri: i
    veri --> verif: f
    verif --> verify: y
    logi --> hit: n
    verif --> hit: y
    hit --> hit: any
    note right of hit: update, secure and account have their own trie branches
    note left of root: failure links (not drawn) resume the scan after a mismatch
"""


def trace(url: str) -> Trace:
    return DFA.scan(parse_url(url).path_and_query.lower())


def run(url: str) -> bool:
    return trace(url).accepted
