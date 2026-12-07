"""The eight indicator automata.

Each module exposes the same small interface:

    NAME, KEY, WEIGHT   metadata used by the classifier and the web UI
    DFA                 the machine itself
    trace(url) -> Trace    run it and keep every state transition
    run(url) -> bool       convenience wrapper around ``trace(url).accepted``

Keeping ``trace`` and ``run`` on the module (rather than only on the class)
lets the web page show the exact path the automaton took, which is the
project's main explainability requirement.
"""
