"""A tiny, dependency-free DFA engine.

The project needs two things from an automaton beyond a yes/no answer:

* the exact sequence of states visited (for hand-tracing and for the web UI),
* a transition table that can be printed into the documentation.

Both live here so the eight indicators only declare their states and
transitions.  A machine is deterministic when ``delta`` returns exactly one
next state for every (state, symbol) pair; the ``ClassDFA`` helper makes that
obvious by storing a table and a symbol classifier, with a fallback for
"every other character".
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Iterable, Sequence

State = object
SymbolClass = Callable[[str], str]


@dataclass(frozen=True)
class Step:
    """One consumed character and the transition it caused."""

    index: int
    char: str
    source: str
    target: str

    @property
    def char_label(self) -> str:
        """A visible label for whitespace, so the UI never shows a blank."""
        return {" ": "␠", "\t": "⇥", "\n": "⏎", "\r": "␍"}.get(self.char, self.char)


@dataclass(frozen=True)
class Trace:
    """The complete run of a DFA over one input string."""

    text: str
    states: tuple[str, ...]
    steps: tuple[Step, ...]
    accepted: bool
    final_state: str

    @property
    def path(self) -> str:
        return " → ".join(self.states)

    @property
    def groups(self) -> tuple[tuple[str, int], ...]:
        """Collapse consecutive identical states into ``(state, count)``.

        A 20-character URL can spend many transitions in the same state; the
        grouped form is what the trace strip on the page uses.
        """
        groups: list[list[object]] = []
        for state in self.states:
            if groups and groups[-1][0] == state:
                groups[-1][1] += 1  # type: ignore[operator]
            else:
                groups.append([state, 1])
        return tuple((str(state), int(count)) for state, count in groups)

    def __len__(self) -> int:  # number of consumed characters
        return len(self.steps)


class DFA:
    """Base class: subclasses provide ``delta`` and (optionally) ``table``."""

    def __init__(
        self,
        *,
        name: str,
        alphabet: str,
        start: State,
        accepting: Iterable[State] = (),
    ) -> None:
        self.name = name
        self.alphabet = alphabet
        self.start = start
        self.accepting = frozenset(accepting)

    def delta(self, state: State, symbol: str) -> State:
        raise NotImplementedError

    def display(self, state: State) -> str:
        """How a state is written in a trace or a table."""
        return str(state)

    def is_accepting(self, state: State) -> bool:
        return state in self.accepting

    def scan(self, text: str) -> Trace:
        """Read *text* left to right and record every transition."""
        state = self.start
        states = [self.display(state)]
        steps: list[Step] = []
        for index, char in enumerate(text):
            nxt = self.delta(state, char)
            steps.append(Step(index, char, self.display(state), self.display(nxt)))
            state = nxt
            states.append(self.display(state))
        return Trace(
            text=text,
            states=tuple(states),
            steps=tuple(steps),
            accepted=self.is_accepting(state),
            final_state=self.display(state),
        )

    def table(self) -> Sequence[tuple[str, str, str]]:
        """Return ``(from, symbol, to)`` rows for the documentation."""
        raise NotImplementedError


class ClassDFA(DFA):
    """A DFA defined by a literal transition table plus a symbol classifier.

    ``transitions[state]`` maps a *symbol class* to a next state.  The special
    key ``"*"`` is the fallback for every character that has no class of its
    own, which keeps the tables small (e.g. only ``colon``, ``slash``, ``at``
    and ``other`` for the @ machine).
    """

    def __init__(
        self,
        *,
        name: str,
        alphabet: str,
        start: str,
        accepting: Iterable[str],
        transitions: dict[str, dict[str, str]],
        classify: SymbolClass,
    ) -> None:
        super().__init__(name=name, alphabet=alphabet, start=start, accepting=accepting)
        self.transitions = transitions
        self.classify = classify

    def delta(self, state: str, symbol: str) -> str:
        row = self.transitions[state]
        return row.get(self.classify(symbol), row.get("*", "dead"))

    def table(self) -> Sequence[tuple[str, str, str]]:
        rows: list[tuple[str, str, str]] = []
        for state, row in self.transitions.items():
            for symbol, target in row.items():
                rows.append((state, "other" if symbol == "*" else symbol, target))
        return rows


class TrieDFA(DFA):
    """A DFA that accepts exactly a finite set of strings.

    States are the prefixes of the patterns plus a dead state.  This is the
    classic dictionary/trie construction: the final state is accepting only
    when the whole input equals a pattern.
    """

    DEAD = "dead"

    def __init__(self, *, name: str, patterns: Iterable[str], alphabet: str) -> None:
        patterns = sorted(set(patterns))
        if not patterns:
            raise ValueError("TrieDFA needs at least one pattern")

        self.patterns = tuple(patterns)
        self.goto: dict[str, dict[str, str]] = {"": {}}
        for pattern in patterns:
            node = ""
            for char in pattern:
                nxt = self.goto[node].get(char)
                if nxt is None:
                    nxt = node + char
                    self.goto[node][char] = nxt
                    self.goto.setdefault(nxt, {})
                node = nxt
        self.terminal = frozenset(patterns)

        super().__init__(
            name=name,
            alphabet=alphabet,
            start="",
            accepting=self.terminal,
        )

    def display(self, state: State) -> str:
        if state == "":
            return "ε"
        if state == self.DEAD:
            return "∅"
        return str(state)

    def delta(self, state: str, symbol: str) -> str:
        if state == self.DEAD:
            return self.DEAD
        return self.goto.get(state, {}).get(symbol, self.DEAD)

    def table(self) -> Sequence[tuple[str, str, str]]:
        rows: list[tuple[str, str, str]] = []
        for node, edges in self.goto.items():
            for symbol, target in edges.items():
                rows.append((self.display(node), symbol, self.display(target)))
            rows.append((self.display(node), "other", "∅"))
        rows.append(("∅", "any", "∅"))
        return rows
