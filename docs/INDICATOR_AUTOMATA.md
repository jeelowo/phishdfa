# Indicator Automata — Code Blocks

Reference listings for the eight indicator DFAs described in *C. The Indicator
Automata*. Each listing uses the same layout as the `@ in authority` sample:
identity constants, the operational rule, the input slice, the accepting set,
the state meanings, the transition function, and the constructed machine.

The weights, thresholds, and reference lists are the defaults in `config.py`.

---

## 1. `@ in authority`

```python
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
```

---

## 2. `Raw IPv4 host`

```python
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

DEAD = ("dead",)


def delta(state, char):
    if state == DEAD:
        return DEAD

    index, value, digits = state

    if char in "0123456789":
        if digits == 3:
            return DEAD                      # more than three digits
        if digits > 0 and value == 0:
            return DEAD                      # leading zero, e.g. 01 or 00
        new_value = value * 10 + int(char)
        if new_value > 255:
            return DEAD                      # octet out of range
        return (index, new_value, digits + 1)

    if char == ".":
        if digits == 0 or index == 3:
            return DEAD                      # empty octet or fifth octet
        return (index + 1, 0, 0)

    return DEAD                              # any other character


def is_accepting(state):
    if state == DEAD:
        return False
    index, _value, digits = state
    return index == 3 and digits > 0         # four octets, last one non-empty


DFA = IPv4DFA(
    name=NAME,
    alphabet="digits 0-9, '.' and every other character",
    start=(0, 0, 0),
    accepting=(),                            # decided by is_accepting at end of input
)
```

---

## 3. `Suspicious TLD`

```python
KEY = "suspicious_tld"
NAME = "Suspicious TLD"
WEIGHT = WEIGHTS[KEY]
RULE = "Flag when the final host label is in the agreed TLD list."
INPUT_DESCRIPTION = "the final label of the host"
ACCEPTING_TEXT = "{" + ", ".join(sorted(SUSPICIOUS_TLDS)) + "}"

STATE_MEANING = {
    "ε": "start, no matching prefix yet",
    "prefix": "trie prefix of a listed TLD",
    "<tld>": "the whole final label is a listed TLD (accepting)",
    "∅": "dead state",
}

# Trie construction: one state per prefix of a listed TLD.
GOTO = {"": {}}
for pattern in SUSPICIOUS_TLDS:
    node = ""
    for char in pattern:
        GOTO[node].setdefault(char, node + char)
        GOTO.setdefault(node + char, {})
        node = node + char
TERMINAL = frozenset(SUSPICIOUS_TLDS)
DEAD = "∅"


def delta(state, char):
    if state == DEAD:
        return DEAD
    return GOTO[state].get(char, DEAD)


DFA = TrieDFA(
    name=NAME,
    patterns=SUSPICIOUS_TLDS,
    alphabet="letters of the final host label",
)
```

---

## 4. `Dots or hyphens`

```python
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

# A state is q{d}{h}; both counters saturate so the state set stays finite.
TRANSITIONS: dict[str, dict[str, str]] = {}
for d in range(MAX_DOTS + 2):
    for h in range(MAX_HYPHENS + 2):
        state = f"q{d}{h}"
        TRANSITIONS[state] = {
            "dot": f"q{min(MAX_DOTS + 1, d + 1)}{h}",
            "hyphen": f"q{d}{min(MAX_HYPHENS + 1, h + 1)}",
            "*": state,
        }

ACCEPTING = {
    f"q{d}{h}"
    for d in range(MAX_DOTS + 2)
    for h in range(MAX_HYPHENS + 2)
    if d > MAX_DOTS or h > MAX_HYPHENS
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
```

---

## 5. `Lookalike subdomain`

```python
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

# Finite language: brand + "-" + term and term + "-" + brand.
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

# Trie construction over the generated labels.
GOTO = {"": {}}
for pattern in LOOKALIKE_LABELS:
    node = ""
    for char in pattern:
        GOTO[node].setdefault(char, node + char)
        GOTO.setdefault(node + char, {})
        node = node + char
TERMINAL = frozenset(LOOKALIKE_LABELS)

DEAD = None


def delta(state, char):
    node, found = state

    if char == ".":
        # Label boundary: remember a complete match, then rewind the trie.
        matched = node is not None and node in TERMINAL
        return ("", found or matched)

    if node is None:
        return (None, found)

    nxt = GOTO[node].get(char)
    if nxt is None:
        return (None, found)
    return (nxt, found)


def is_accepting(state):
    node, found = state
    return found or (node is not None and node in TERMINAL)


DFA = SubdomainTrieDFA(
    name=NAME,
    patterns=LOOKALIKE_LABELS,
)
```

---

## 6. `Long URL`

```python
KEY = "long_url"
NAME = "Long URL"
WEIGHT = WEIGHTS[KEY]
RULE = f"Flag when the URL is longer than {MAX_URL_LENGTH} characters."
INPUT_DESCRIPTION = "the URL exactly as typed (after stripping surrounding whitespace)"
ACCEPTING_TEXT = "{q76}"

STATE_MEANING = {
    "q{n}": f"n characters consumed (capped at {MAX_URL_LENGTH + 1})",
}

# Bounded counter: one state per character, with the last state absorbing.
TRANSITIONS: dict[str, dict[str, str]] = {}
for count in range(MAX_URL_LENGTH + 2):
    TRANSITIONS[f"q{count}"] = {
        "any": f"q{min(MAX_URL_LENGTH + 1, count + 1)}",
    }


DFA = ClassDFA(
    name=NAME,
    alphabet="every character",
    start="q0",
    accepting={f"q{MAX_URL_LENGTH + 1}"},
    transitions=TRANSITIONS,
    classify=lambda _char: "any",
)
```

---

## 7. `Dangerous keyword`

```python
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

# Aho-Corasick construction: trie + failure links + output sets.
GOTO = {"": {}}
OUTPUT = {}
for pattern in DANGEROUS_KEYWORDS:
    node = ""
    for char in pattern:
        GOTO[node].setdefault(char, node + char)
        GOTO.setdefault(node + char, {})
        node = node + char
    OUTPUT.setdefault(node, set()).add(pattern)

FAIL = {}
queue = deque()
for node in GOTO[""].values():
    FAIL[node] = ""
    queue.append(node)

while queue:
    parent = queue.popleft()
    for char, child in GOTO[parent].items():
        queue.append(child)
        fallback = FAIL[parent]
        while fallback and char not in GOTO[fallback]:
            fallback = FAIL[fallback]
        FAIL[child] = GOTO[fallback].get(char, "")
        if FAIL[child] == child:
            FAIL[child] = ""
        if FAIL[child] in OUTPUT:
            OUTPUT.setdefault(child, set()).update(OUTPUT[FAIL[child]])


def delta(state, char):
    if state == "✓":
        return "✓"                           # already matched: stay accepting

    current = state
    while current and char not in GOTO[current]:
        current = FAIL[current]              # follow failure links

    nxt = GOTO[current].get(char, "")
    if nxt in OUTPUT:
        return "✓"                           # a complete keyword was read
    return nxt


def is_accepting(state):
    return state == "✓"


DFA = KeywordDFA(
    name=NAME,
    patterns=DANGEROUS_KEYWORDS,
)
```

---

## 8. `URL shortener`

```python
KEY = "url_shortener"
NAME = "URL shortener"
WEIGHT = WEIGHTS[KEY]
RULE = "Flag when the host is a known shortener."
INPUT_DESCRIPTION = "the host, with a leading www. removed"
ACCEPTING_TEXT = "{" + ", ".join(sorted(KNOWN_SHORTENERS)) + "}"

STATE_MEANING = {
    "ε": "start, no matching prefix yet",
    "<host>": "the whole host is a listed shortener (accepting)",
    "∅": "dead state",
}

# Exact-match trie: the whole host must equal one listed shortener.
GOTO = {"": {}}
for pattern in KNOWN_SHORTENERS:
    node = ""
    for char in pattern:
        GOTO[node].setdefault(char, node + char)
        GOTO.setdefault(node + char, {})
        node = node + char
TERMINAL = frozenset(KNOWN_SHORTENERS)
DEAD = "∅"


def delta(state, char):
    if state == DEAD:
        return DEAD
    return GOTO[state].get(char, DEAD)


DFA = TrieDFA(
    name=NAME,
    patterns=KNOWN_SHORTENERS,
    alphabet="letters, digits, '.' and every other host character",
)
```
